// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/services.dart';

import 'api_client.dart';
import 'models.dart';
import 'platform_features.dart';
import 'secure_store.dart';

enum _Answer { renewed, refused, upgradeConflict, upgradeUnknown, unavailable }

typedef _Outcome = ({String? token, Object? failure});
typedef _RevocationId = (String, String?, bool);
typedef _RevocationSnapshot = ({
  List<PendingRevocation> entries,
  bool readable,
  bool canRecover,
  bool hasRecovery,
});

/// A sign-out the server has not confirmed yet: the request that ends the
/// session, sent again until the server answers it.
class PendingRevocation {
  /// Ends a renewable session with its refresh token.
  const PendingRevocation.refresh(this.token, {this.replacesRequestId})
    : requestId = null,
      renewsFirst = false;

  /// Ends a classic session: the API has no route that ends one, so it is
  /// converted (which retires the classic token) and the session that the
  /// conversion returns is ended at once. [requestId] is the conversion's,
  /// stored before it is first sent: only that same request may be
  /// presented again, as for any session request.
  const PendingRevocation.classic(this.token, String this.requestId)
    : replacesRequestId = null,
      renewsFirst = false;

  /// Ends a renewable session whose renewal was stored but never answered:
  /// the server may have committed it, which retires [token]. That same
  /// renewal ([requestId]) is presented again to learn the current refresh
  /// token, which is then ended. A renewal the server refuses otherwise than
  /// with 401 leaves [token] current: it is ended directly.
  const PendingRevocation.renewal(this.token, String this.requestId)
    : replacesRequestId = null,
      renewsFirst = true;

  final String token;
  final String? requestId;

  // If only the recovery queue could be updated, the primary may still
  // contain the already-answered request that produced this refresh token.
  final String? replacesRequestId;

  /// The pending renewal is presented again before the logout.
  final bool renewsFirst;

  /// The classic token is converted before the logout.
  bool get convertsFirst => requestId != null && !renewsFirst;

  _RevocationId get _id => (token, requestId, renewsFirst);

  Map<String, String> toJson() => {
    'kind': renewsFirst
        ? 'renewal'
        : convertsFirst
        ? 'classic'
        : 'refresh',
    'token': token,
    if (requestId case final id?) 'request_id': id,
    if (replacesRequestId case final id?) 'replaces_request_id': id,
  };

  static PendingRevocation? tryParse(Object? value) {
    if (value is! Map) return null;
    final token = value['token'];
    if (token is! String ||
        RegExp(r'^[\x21-\x7e]{1,8192}$').stringMatch(token) != token) {
      return null;
    }
    switch (value['kind']) {
      case 'refresh':
        final replaced = value['replaces_request_id'];
        return PendingRevocation.refresh(
          token,
          replacesRequestId: replaced is String &&
                  RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(replaced)
              ? replaced
              : null,
        );
      case 'classic':
        final requestId = value['request_id'];
        if (!SessionRenewal.isApiToken(token) ||
            requestId is! String ||
            !RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(requestId)) {
          return null;
        }
        return PendingRevocation.classic(token, requestId);
      case 'renewal':
        final requestId = value['request_id'];
        if (requestId is! String ||
            !RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(requestId)) {
          return null;
        }
        return PendingRevocation.renewal(token, requestId);
    }
    return null;
  }
}

/// Where unconfirmed sign-outs wait, protected like the session itself
/// (the same native protected store, DPAPI or Keychain, its own record).
class SessionRevocationStore {
  const SessionRevocationStore() : _key = key;

  // A failure can be specific to the primary item. A second Keychain item
  // lets us preserve new sign-outs without overwriting an unreadable queue.
  const SessionRevocationStore._recovery() : _key = recoveryKey;
  final String _key;

  // Resolved per call: the name depends on the host (PlatformFeatures).
  static MethodChannel get _channel =>
      MethodChannel(PlatformFeatures.nativeChannel('secure_store'));
  static const key = 'pending_session_revocations';
  static const recoveryKey = 'pending_session_revocations_recovery';

  /// Only a recognized record can be edited. A newer client may have
  /// stored a format that this version cannot replay.
  Future<List<PendingRevocation>> read() async {
    final value = await _channel.invokeMethod<String>('read', {'key': _key});
    if (value == null) return const [];
    final Object? json;
    try {
      json = jsonDecode(value);
    } on FormatException {
      // Do not propagate the decoder exception containing the stored bytes.
      throw const FormatException('Invalid session revocation record.');
    }
    if (json is! Map || json['version'] != 1 || json['entries'] is! List) {
      throw const FormatException('Unknown session revocation record.');
    }
    final stored = json['entries'] as List;
    final entries = stored
        .map(PendingRevocation.tryParse)
        .whereType<PendingRevocation>()
        .toList(growable: false);
    if (entries.length != stored.length) await write(entries);
    return entries;
  }

  Future<void> write(List<PendingRevocation> entries) => entries.isEmpty
      ? _channel.invokeMethod<void>('delete', {'key': _key})
      : _channel.invokeMethod<void>('write', {
          'key': _key,
          'value': jsonEncode({
            'version': 1,
            'entries': [for (final entry in entries) entry.toJson()],
          }),
        });
}

/// Converts, renews and ends the account session as the API's session
/// renewal contract describes.
///
/// Every operation and every replacement or removal of the stored session
/// runs in one queue, so none of them overlap. A request is stored with its
/// route, presented token and request ID before it is sent and, until it is
/// answered, only that same request is sent again. A refresh token that a
/// rotation may have retired is therefore never presented with a new request
/// ID, which the server would treat as a replay and revoke the session.
class SessionRenewal {
  SessionRenewal({
    required this._api,
    required this._store,
    DateTime Function()? now,
    Duration Function()? elapsed,
    Future<void> Function(Duration delay)? wait,
    Random? random,
    this._revocations = const SessionRevocationStore(),
  }) : _now = now ?? DateTime.now,
       _elapsed = elapsed ?? startRetryClock(),
       _wait = wait ?? Future<void>.delayed,
       _random = random ?? Random.secure();

  /// Access that expires within this margin is renewed before it is used.
  static const renewalMargin = Duration(minutes: 5);
  // Waits between the attempts of one operation when the server gave no
  // Retry-After. After the last attempt, or before a longer Retry-After, the
  // request stays stored and is sent again by a later use after that time.
  static const _retryDelays = [Duration(seconds: 1), Duration(seconds: 3)];
  static const _retryPause = Duration(seconds: 10);
  static const _longestWait = Duration(seconds: 30);
  // Every caller waits behind the operation in the queue: a new attempt
  // starts only while the time spent and the wait before it stay within
  // this budget. With the client's own request timeout, one operation then
  // holds the queue for about 30 s at most, never minutes.
  static const _retryBudget = Duration(seconds: 10);
  // How long a sign-out waits for the server's confirmation before the
  // local session ends anyway; the revocation is then sent again later.
  static const signOutRevocationWait = Duration(seconds: 10);
  // Unconfirmed revocations are sent again at most this often, from the
  // next sign-in or authenticated call.
  static const revocationRetryPause = Duration(minutes: 5);
  static const _maxPendingRevocations = 8;

  final ApiClient _api;
  final SecureStore _store;
  final DateTime Function() _now;
  final Duration Function() _elapsed;
  final Future<void> Function(Duration) _wait;
  final Random _random;
  final SessionRevocationStore _revocations;
  static const _recovery = SessionRevocationStore._recovery();
  // Serialize the local record independently of the network. A slow replay
  // must not delay recording another sign-out before clearing its session.
  Future<void> _revocationQueue = Future.value();
  Future<void> _revocationSends = Future.value();
  void Function()? _releaseRotationWait;
  int _pendingSignOuts = 0;
  DateTime? _nextRevocationAttempt;
  // Entries the native store refused to keep: still sent again in this run.
  final _unstoredRevocations = <PendingRevocation>[];
  // An answered rotation may have replaced a classic request with a refresh
  // token while the queue could not be updated. Do not send both on replay.
  final _supersededRevocations = <_RevocationId>{};

  Future<void> _queue = Future.value();
  int _running = 0;
  Future<_Outcome>? _settling;
  // Changes when the stored session is replaced or ended: retries stop.
  int _generation = 0;
  // The server does not know the upgrade route: classic sessions stay as
  // they are in this run.
  bool _upgradeClosed = false;
  // A presented token the server refused, or converted elsewhere, for the
  // stored session. The next session starts without it.
  String? _refused;
  // The access tokens this session's rotations replaced, newest last.
  // Requests still carrying one are answered 401 and are retried once with
  // the current one: a long command keeps its token over several rotations.
  final _retired = <String>[];
  static const _maxRetired = 16;
  Duration? _retryAt;
  Object? _failure;

  /// The API gives every access token as 43 base64url characters (32 bytes)
  /// and its upgrade route refuses any other bearer. A stored token of
  /// another form is a classic session this client neither converts nor
  /// renews.
  static bool isApiToken(String value) =>
      RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(value);

  /// The access token for an authenticated call, renewed first when it
  /// expires within [renewalMargin]. Null when no session is stored.
  Future<String?> accessToken() async {
    final generation = _generation;
    if (_pendingSignOuts != 0) return null;
    final token = await _store.token();
    if (generation != _generation) return null;
    // An authenticated call means the API may be reachable again: a
    // sign-out it never confirmed is sent again, without delaying the call.
    if (token != null) unawaited(replayRevocations());
    // A classic token of another form is handed out as stored, without
    // delaying the caller.
    if (token == null || !isApiToken(token)) return token;
    final settled = await current(token);
    return generation == _generation ? settled : null;
  }

  /// [token], as just read from storage, once a pending request has been
  /// answered, the access renewed when due and, with [upgrade], a classic
  /// session converted. A temporary failure keeps the token in use.
  Future<String> current(String token, {bool upgrade = false}) async {
    if (!isApiToken(token)) return token;
    return (await _settle(upgrade: upgrade)).token ?? token;
  }

  /// After an account route answered [rejected] with 401: the token for a
  /// single retry when the stored session was renewed meanwhile, or when its
  /// access had expired and renewing it succeeded. A temporary renewal
  /// failure is thrown instead of the 401, so the local session is kept.
  /// Null leaves the 401 to the caller's usual handling.
  Future<String?> retryToken(String rejected) async {
    if (!isApiToken(rejected)) return null;
    final generation = _generation;
    // Validate inside the rotation queue. Otherwise save(B) can run between
    // validating A's rejected token and selecting the token for its retry.
    final outcome = await _serial<_Outcome?>(() async {
      if (generation != _generation || _pendingSignOuts != 0) return null;
      if (!_retired.contains(rejected) && rejected != await _store.token()) {
        return null;
      }
      if (generation != _generation) return null;
      return _run(upgrade: false, expired: rejected);
    });
    if (outcome == null || generation != _generation) return null;
    // A failure first: a token restored by the request may itself have
    // expired, and presenting it would end the session.
    if (outcome.failure case final failure?) throw failure;
    final token = outcome.token;
    return token != null && token != rejected ? token : null;
  }

  /// Stores a new classic session (sign-in).
  Future<void> save(String token) =>
      _replace(() => _store.saveToken(token)).whenComplete(
        // The network answered a sign-in: a previous sign-out that the
        // server never confirmed is sent again, in the background.
        () => unawaited(replayRevocations()),
      );

  /// Removes the stored session (expired or refused).
  Future<void> clear() => _replace(_store.clearToken);

  /// Only errors about the record itself qualify for a local reset.
  /// An inaccessible or locked store may contain a perfectly valid session.
  static bool corruptSessionRead(Object error) =>
      error is FormatException ||
      (error is PlatformException &&
          const {
            'storage_corrupt',
            'secure_storage_corrupt',
            'storage_decryption_failed',
          }.contains(error.code));

  /// Called after explicit confirmation. Check again in the rotation queue
  /// so a readable or newer session never gets deleted by a stale dialog.
  Future<bool> clearIfCorrupt() {
    final generation = _generation;
    return _serial(() async {
      try {
        await _store.token();
        return false;
      } catch (error) {
        if (!corruptSessionRead(error)) rethrow;
      }
      if (generation != _generation || _pendingSignOuts != 0) return false;
      _generation++;
      _forgetRotationState();
      await _store.clearToken();
      return true;
    });
  }

  /// Ends the session on the server, then removes the stored session
  /// whatever the answer. A renewable session is ended with its refresh
  /// token; a classic one is converted and the resulting session ended
  /// (see [PendingRevocation.classic]). The revocation is stored before it
  /// is sent; one the server has not confirmed within
  /// [signOutRevocationWait] (unreachable, timeout, 429, 5xx) stays stored
  /// and is sent again by a later sign-in or authenticated call, or by
  /// [replayRevocations] at startup.
  Future<void> signOut({Duration elapsed = Duration.zero}) {
    // Include time already spent stopping the VPN or queued behind a
    // renewal. Durable local writes are never interrupted by this deadline.
    _pendingSignOuts++;
    final deadline = Completer<void>();
    void expireWait() {
      deadline.complete();
      _releaseRotationWait?.call();
    }

    Timer? timer;
    if (elapsed < signOutRevocationWait) {
      timer = Timer(signOutRevocationWait - elapsed, expireWait);
    } else {
      expireWait();
    }
    return _replace(() async {
      try {
        final revocation = await _retryLocalIo(_revocationForStoredSession);
        if (revocation != null) {
          await _enqueueRevocation(revocation);
          if (!deadline.isCompleted) {
            _nextRevocationAttempt = _now().add(revocationRetryPause);
            await Future.any([_sendRevocations(), deadline.future]);
          }
        }
      } catch (_) {
        // The local session ends now whatever happened on the server.
      }
      await _store.clearToken();
    }).whenComplete(() {
      timer?.cancel();
      _pendingSignOuts--;
    });
  }

  /// Ends the session of a refused sign-in, whose [token] was never stored.
  /// Asked once: nothing is kept for a later attempt.
  Future<void> discard(String token) async {
    if (!isApiToken(token) || _upgradeClosed) return;
    await _revoke(PendingRevocation.classic(token, _requestId()));
  }

  /// Sends again the sign-outs the server has not confirmed. At most once
  /// per [revocationRetryPause] unless [force]; never throws.
  Future<void> replayRevocations({bool force = false}) {
    final next = _nextRevocationAttempt;
    if (!force && next != null && _now().isBefore(next)) {
      return Future<void>.value();
    }
    _nextRevocationAttempt = _now().add(revocationRetryPause);
    return _sendRevocations().catchError((Object _) {});
  }

  Future<PendingRevocation?> _revocationForStoredSession() async {
    final token = await _store.token();
    // A token of another form: the session contract offers no request that
    // ends it, and a token is never sent to a route that does not expect
    // it. It is removed locally. (Only an API-form token can belong to a
    // renewable session, as in [accessToken].)
    if (token == null || !isApiToken(token)) return null;
    final session = await _store.renewableSession();
    if (session != null) {
      final pending = session.pending;
      if (pending == null) {
        return PendingRevocation.refresh(session.tokens!.refreshToken);
      }
      // A request is pending and the server may have committed it, which
      // retires the token it presents: the same request is replayed to
      // learn the session that is current, which is then ended.
      return pending.upgrade
          ? PendingRevocation.classic(pending.token, pending.requestId)
          : PendingRevocation.renewal(pending.token, pending.requestId);
    }
    // A classic session is converted, then ended; a server without the
    // conversion route leaves no request that can end it.
    if (_upgradeClosed) return null;
    return PendingRevocation.classic(token, _requestId());
  }

  Future<T> _serialRevocations<T>(Future<T> Function() operation) {
    final result = _revocationQueue.then((_) => operation());
    _revocationQueue = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }

  // Only for idempotent local I/O inside its serialization queue. Native
  // writes report storage_error with a stage. Do not retry validation,
  // decoding, a denied read, or errors the native store already retried.
  static Future<T> _retryLocalIo<T>(Future<T> Function() operation) async {
    for (var attempt = 1; ; attempt++) {
      try {
        return await operation();
      } on PlatformException catch (error) {
        final nativeWrite = switch ((error.code, error.details)) {
          ('storage_error', {
            'stage': 'secure_store_write' || 'secure_store_delete',
            'attempts': 1,
          }) => true,
          _ => false,
        };
        if (attempt >= 3 || (error.code != 'storage_io_error' && !nativeWrite)) {
          rethrow;
        }
      }
    }
  }

  Future<_RevocationSnapshot> _readRevocations() async {
    List<PendingRevocation>? stored;
    try {
      stored = await _retryLocalIo(_revocations.read);
    } catch (_) {
      // Only a missing item is an empty list. Keep unreadable bytes intact.
    }
    List<PendingRevocation>? recovery;
    if (PlatformFeatures.isMacOS) {
      try {
        recovery = await _retryLocalIo(_recovery.read);
      } catch (_) {
        // Preserve the second item too if it is temporarily unavailable.
      }
    }
    final candidates = [...?stored, ...?recovery, ..._unstoredRevocations];
    final replaced = candidates.map((e) => e.replacesRequestId).nonNulls.toSet();
    final entries = <PendingRevocation>[];
    for (final entry in candidates) {
      if (replaced.contains(entry.requestId)) continue;
      if (_supersededRevocations.contains(entry._id)) continue;
      if (!entries.any((known) => known.token == entry.token)) {
        entries.add(entry);
      }
    }
    return (
      entries: entries,
      readable: stored != null,
      canRecover: recovery != null,
      hasRecovery: recovery?.isNotEmpty ?? false,
    );
  }

  Future<void> _writeRevocations(_RevocationSnapshot snapshot) async {
    final entries = snapshot.entries;
    final kept = entries.length > _maxPendingRevocations
        ? entries.sublist(entries.length - _maxPendingRevocations)
        : entries;
    if (snapshot.readable) {
      try {
        await _retryLocalIo(() => _revocations.write(kept));
        // Clear recovery only after committing its contents. A crash
        // between the two writes is handled by deduplicating on read.
        if (snapshot.hasRecovery) {
          await _retryLocalIo(() => _recovery.write(const []));
        }
        _unstoredRevocations.clear();
        _supersededRevocations.clear();
        return;
      } catch (_) {
        // A macOS Keychain failure can be specific to one item.
      }
    }
    if (snapshot.canRecover && (kept.isNotEmpty || snapshot.hasRecovery)) {
      try {
        await _retryLocalIo(() => _recovery.write(kept));
      } catch (_) {
        // If both items are unavailable only this process can retry.
      }
    }
    _unstoredRevocations
      ..clear()
      ..addAll(kept);
  }

  // Stored before it is first sent: a lost answer is recovered by sending
  // the same request again.
  Future<void> _enqueueRevocation(PendingRevocation entry) =>
      _serialRevocations(() async {
        final snapshot = await _readRevocations();
        // Local deletion can fail after a conversion was sent. A second
        // sign-out must replay its original idempotency key.
        final previous = snapshot.entries.indexWhere(
          (known) =>
              known.token == entry.token &&
              known.convertsFirst == entry.convertsFirst &&
              known.renewsFirst == entry.renewsFirst,
        );
        if (previous < 0) {
          snapshot.entries.add(entry);
        }
        await _writeRevocations(snapshot);
      });

  Future<void> _sendRevocations() {
    final sending = _revocationSends.then((_) async {
      final entries = await _serialRevocations(() async {
        final snapshot = await _readRevocations();
        if (snapshot.readable &&
            (snapshot.hasRecovery ||
                _unstoredRevocations.isNotEmpty ||
                _supersededRevocations.isNotEmpty)) {
          await _writeRevocations(snapshot);
        }
        return snapshot.entries;
      });
      for (final entry in entries) {
        final next = await _revoke(entry);
        // Other sign-outs can be stored during the network call. Apply
        // only this answer to the corresponding request in the latest list.
        await _serialRevocations(() async {
          final snapshot = await _readRevocations();
          final latest = snapshot.entries;
          final index = latest.indexWhere((item) => item._id == entry._id);
          if (index < 0 && snapshot.readable) return;
          if (next?._id != entry._id) {
            _supersededRevocations.add(entry._id);
            if (_supersededRevocations.length > _maxPendingRevocations) {
              _supersededRevocations.remove(_supersededRevocations.first);
            }
          }
          if (index >= 0) latest.removeAt(index);
          if (next != null) latest.insert(index < 0 ? latest.length : index, next);
          await _writeRevocations(snapshot);
        });
      }
    });
    _revocationSends = sending.catchError((Object _) {});
    return sending;
  }

  /// Null once the server ended the session, or can never be asked to;
  /// otherwise the request to send again.
  Future<PendingRevocation?> _revoke(PendingRevocation entry) async {
    var refreshToken = entry.token;
    if (entry.convertsFirst) {
      try {
        refreshToken = (await _api.rotateSession(
          upgrade: true,
          token: entry.token,
          requestId: entry.requestId!,
        )).refreshToken;
      } on ApiException catch (error) {
        final status = error.observedHttpStatus;
        if (status == HttpStatus.notFound) {
          // The server has no conversion route: no request of its contract
          // can end the classic token, and its logout route expects a
          // refresh token, never a classic one. Nothing is left to send.
          _upgradeClosed = true;
          return null;
        }
        // 401: the token no longer opens a session. 409
        // session_upgrade_conflict: it was converted elsewhere and is
        // retired. Other refusals do not change on a new attempt.
        return _isTemporary(error) ? entry : null;
      } catch (_) {
        return entry;
      }
    } else if (entry.renewsFirst) {
      try {
        refreshToken = (await _api.rotateSession(
          upgrade: false,
          token: entry.token,
          requestId: entry.requestId!,
        )).refreshToken;
      } on ApiException catch (error) {
        // 401: the presented token no longer opens a session, so a rotation
        // it committed would have been answered; nothing is left to end.
        if (error.observedHttpStatus == HttpStatus.unauthorized) return null;
        if (_isTemporary(error)) return entry;
        // Refused for another reason: the renewal was never committed and
        // the token it presents is still the current one.
      } catch (_) {
        return entry;
      }
    }
    final ended = PendingRevocation.refresh(
      refreshToken,
      replacesRequestId: entry.requestId ?? entry.replacesRequestId,
    );
    try {
      await _api.logout(refreshToken);
      return null;
    } on ApiException catch (error) {
      // 401: the session is already ended or unknown.
      return _isTemporary(error) ? ended : null;
    } catch (_) {
      return ended;
    }
  }

  // The request may succeed later: the server or the network failed, or
  // the server asked to come back.
  static bool _isTemporary(ApiException error) {
    final status = error.observedHttpStatus;
    if (status == null) return true;
    if (status == HttpStatus.conflict) {
      return error.errorCode == 'session_transition';
    }
    return status == HttpStatus.requestTimeout ||
        status == HttpStatus.tooManyRequests ||
        status >= 500;
  }

  /// Stops retrying (the controller is disposed).
  void close() => _generation++;

  Future<void> _replace(Future<void> Function() change) {
    _generation++;
    return _serial(() {
      _forgetRotationState();
      return change();
    });
  }

  void _forgetRotationState() {
    _refused = null;
    _retired.clear();
    _retryAt = null;
    _failure = null;
  }

  // Runs at once when nothing else runs, else after everything queued.
  Future<T> _serial<T>(Future<T> Function() operation) {
    Future<T> run() async {
      try {
        return await operation();
      } finally {
        _running--;
      }
    }

    final result = _running++ == 0 ? run() : _queue.then((_) => run());
    _queue = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }

  // Concurrent callers share one operation. A conversion is queued on its own.
  Future<_Outcome> _settle({required bool upgrade}) {
    if (upgrade) return _serial(() => _run(upgrade: true));
    return _settling ??= _serial(() => _run(upgrade: false))
        .whenComplete(() => _settling = null);
  }

  /// [expired]: an access token the server refused, renewed even when the
  /// local clock does not call it due, if it is still the stored one.
  Future<_Outcome> _run({required bool upgrade, String? expired}) async {
    // A caller queued before sign-out may start after its deadline. It must
    // not start a second renewal while sign-out is waiting to clear storage.
    if (_pendingSignOuts > 0) return (token: null, failure: null);
    final generation = _generation;
    var session = await _store.renewableSession();
    final classic = session == null ? await _store.token() : null;
    Object? failure;
    // A pending request found in storage may restore an access that has
    // expired since: then, and only then, one new request follows at once.
    // A fresh request is never followed by another, so that a clock running
    // ahead cannot rotate twice and retire tokens still in use.
    final rotations = session?.pending != null ? 2 : 1;
    for (
      var rotation = 0;
      rotation < rotations && generation == _generation;
      rotation++
    ) {
      final tokens = session?.tokens;
      var pending = session?.pending;
      if (pending == null) {
        if (tokens != null) {
          final refused = rotation == 0 && tokens.accessToken == expired;
          if ((!_due(tokens.expiresAt) && !refused) ||
              tokens.refreshToken == _refused) {
            break;
          }
          pending = PendingSessionRequest(
            upgrade: false,
            token: tokens.refreshToken,
            requestId: _requestId(),
          );
        } else {
          if (!upgrade ||
              classic == null ||
              !isApiToken(classic) ||
              _upgradeClosed ||
              classic == _refused) {
            break;
          }
          pending = PendingSessionRequest(
            upgrade: true,
            token: classic,
            requestId: _requestId(),
          );
        }
        final next = RenewableSession(tokens: tokens, pending: pending);
        // Stored before it is sent: the server may commit it and its answer
        // be lost, and only this same request can then recover the result.
        // Unstored, it is not sent, and the session in use stays as it is.
        try {
          await _store.saveRenewableSession(next);
        } catch (error) {
          failure = error;
          break;
        }
        session = next;
      } else if (pending.token == _refused) {
        break;
      }
      final (answer, renewed) = await _send(pending, generation);
      if (answer == _Answer.renewed) {
        _retired.add(session!.accessToken);
        if (_retired.length > _maxRetired) _retired.removeAt(0);
        session = RenewableSession(tokens: renewed);
        // One replacement stores the pair and drops the answered request.
        await _store.saveRenewableSession(session);
      } else if (answer == _Answer.refused ||
          answer == _Answer.upgradeConflict) {
        // Another instance may have stored a newer result meanwhile.
        final latest = await _store.renewableSession();
        if (latest != null &&
            latest.pending == null &&
            latest.accessToken != session!.accessToken) {
          session = latest;
        } else if (answer == _Answer.refused) {
          // Sign-in again follows from the 401 of the next account call.
          _refused = pending.token;
          break;
        } else {
          // Converted elsewhere: this classic session, and only this one,
          // stays as it is.
          _refused = pending.token;
          await _store.clearRenewableSession();
          session = null;
        }
      } else if (answer == _Answer.upgradeUnknown) {
        // The server does not know the contract yet.
        _upgradeClosed = true;
        await _store.clearRenewableSession();
        session = null;
      } else {
        // The request stays stored, to be sent again as it is.
        failure = _failure;
        break;
      }
    }
    return (token: session?.accessToken ?? classic, failure: failure);
  }

  // Only network waits are interruptible. The rotation's request ID is
  // already durable. On timeout sign-out retains that pending request for
  // later replay, and a late answer cannot restore the cleared session.
  Future<T?> _waitForRotation<T>(Future<T> operation) async {
    final interrupted = Completer<T?>();
    _releaseRotationWait = () {
      if (!interrupted.isCompleted) interrupted.complete(null);
    };
    try {
      return await Future.any<T?>([operation, interrupted.future]);
    } finally {
      _releaseRotationWait = null;
    }
  }

  Future<(_Answer, SessionTokens?)> _send(
    PendingSessionRequest pending,
    int generation,
  ) async {
    if (_retryAt case final retryAt? when _elapsed() < retryAt) {
      return (_Answer.unavailable, null);
    }
    final started = _elapsed();
    for (var attempt = 0; generation == _generation; attempt++) {
      Duration? retryAfter;
      try {
        final tokens = await _waitForRotation(
          _api.rotateSession(
            upgrade: pending.upgrade,
            token: pending.token,
            requestId: pending.requestId,
          ),
        );
        if (tokens == null) return (_Answer.unavailable, null);
        _retryAt = null;
        _failure = null;
        return (_Answer.renewed, tokens);
      } on ApiException catch (error) {
        final status = error.observedHttpStatus;
        if (error.isUnauthorized && status == HttpStatus.unauthorized) {
          return (_Answer.refused, null);
        }
        if (pending.upgrade && status == HttpStatus.notFound) {
          return (_Answer.upgradeUnknown, null);
        }
        if (pending.upgrade &&
            status == HttpStatus.conflict &&
            error.errorCode == 'session_upgrade_conflict') {
          return (_Answer.upgradeConflict, null);
        }
        // 409 session_transition, 429, 5xx, an invalid answer or a local
        // failure: the request may or may not have been committed.
        _failure = error;
        if (error.retryAfterSeconds case final seconds?) {
          retryAfter = Duration(seconds: seconds);
        }
      } catch (error) {
        // A lost answer or an unreachable server.
        _failure = error;
      }
      final delay =
          retryAfter ??
          (attempt < _retryDelays.length ? _retryDelays[attempt] : _retryPause);
      // Callers queue behind this operation: past the budget (a slow
      // attempt, a long Retry-After), the request waits for a later use.
      final spent = _elapsed() - started;
      if (attempt == _retryDelays.length ||
          delay > _longestWait ||
          spent + delay > _retryBudget) {
        _retryAt = _elapsed() + delay;
        break;
      }
      if (generation == _generation) await _waitForRotation(_wait(delay));
    }
    return (_Answer.unavailable, null);
  }

  // Judged by the server's clock, which set [expiresAt]. A computer whose
  // clock runs ahead would otherwise renew at every call. Its own clock only
  // decides before the first answer of the API, whose date then corrects it.
  bool _due(DateTime expiresAt) => !_now()
      .add(_api.serverClockOffset ?? Duration.zero)
      .isBefore(expiresAt.subtract(renewalMargin));

  String _requestId() => base64Url
      .encode(List<int>.generate(32, (_) => _random.nextInt(256)))
      .replaceAll('=', '');
}
