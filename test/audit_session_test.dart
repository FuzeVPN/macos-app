// SPDX-License-Identifier: MPL-2.0
// Regression for an intermittent Keychain read failure during sign-out.
// Every value and the API are synthetic. No network or real storage.
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/session_renewal.dart';

import 'support/desktop_platforms.dart';

class _Api extends Fake implements ApiClient {
  final ended = <String>[];
  final upgraded = <String>[];
  bool failLogout = false;
  bool loseUpgrade = false;

  @override
  Future<SessionTokens> rotateSession({
    required bool upgrade,
    required String token,
    required String requestId,
  }) async {
    upgraded.add(requestId);
    if (loseUpgrade) throw const SocketException('lost response');
    return SessionTokens(
      accessToken: 'c' * 43,
      expiresAt: DateTime.utc(2100),
      refreshToken: 'new-refresh',
      refreshExpiresAt: DateTime.utc(2100),
    );
  }

  @override
  Future<void> logout(String refreshToken) async {
    ended.add(refreshToken);
    if (failLogout) throw const SocketException('offline');
  }
}

class _Account extends Fake implements SecureStore {
  RenewableSession? session = RenewableSession(
    tokens: SessionTokens(
      accessToken: 'b' * 43,
      expiresAt: DateTime.utc(2099),
      refreshToken: 'synthetic-B',
      refreshExpiresAt: DateTime.utc(2100),
    ),
  );

  @override
  Future<String?> token() async {
    if (failTokenReads > 0) {
      failTokenReads--;
      throw PlatformException(code: 'storage_io_error');
    }
    return session?.accessToken ?? classic;
  }

  String? classic;
  int failTokenReads = 0;
  bool failDelete = false;

  @override
  Future<void> saveToken(String value) async {
    session = null;
    classic = value;
  }

  @override
  Future<RenewableSession?> renewableSession() async => session;

  @override
  Future<void> clearToken() async {
    if (failDelete) throw PlatformException(code: 'storage_error');
    classic = null;
    session = null;
  }
}

class _Queue extends SessionRevocationStore {
  var disk = [const PendingRevocation.refresh('synthetic-A')];
  var failed = false;
  var locked = false;
  var writes = 0;
  var failuresLeft = 0;
  int? failFromWrite;
  var failedWriteCount = 0;

  @override
  Future<List<PendingRevocation>> read() async {
    if (failuresLeft > 0) {
      failuresLeft--;
      throw PlatformException(code: 'storage_io_error');
    }
    if (!failed || locked) {
      failed = true;
      throw PlatformException(code: 'storage_io_error');
    }
    return [...disk];
  }

  @override
  Future<void> write(List<PendingRevocation> entries) async {
    writes++;
    if (failFromWrite != null &&
        writes >= failFromWrite! &&
        failedWriteCount > 0) {
      failedWriteCount--;
      throw PlatformException(
        code: 'storage_error',
        details: const {
          'stage': 'secure_store_write',
          'attempts': 1,
          'os_status': -36,
        },
      );
    }
    disk = [...entries];
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));
  test('audit revocation - a transient queue read error must not erase a previous sign-out', () async {
    final api = _Api();
    final account = _Account();
    final queue = _Queue();
    final sessions = SessionRenewal(
      api: api,
      store: account,
      revocations: queue,
    );

    // The local stop already consumed the network budget for sign-out B.
    await sessions.signOut(elapsed: SessionRenewal.signOutRevocationWait);
    expect(queue.failed, isTrue);
    expect(await account.token(), isNull);
    expect(api.ended, isEmpty);

    // The store works again. Replay must cover both outstanding sign-outs.
    await sessions.replayRevocations(force: true);
    expect(api.ended, unorderedEquals(['synthetic-A', 'synthetic-B']));
    expect(queue.disk, isEmpty);
  });

  test(
    'a single read failure preserves both sign-outs across restart',
    () async {
      final api = _Api();
      final account = _Account();
      final queue = _Queue();
      SessionRenewal launch() =>
          SessionRenewal(api: api, store: account, revocations: queue);
      final first = launch();
      await first.signOut(elapsed: SessionRenewal.signOutRevocationWait);
      first.close();
      expect(api.ended, isEmpty);
      await launch().replayRevocations();
      expect(api.ended, unorderedEquals(['synthetic-A', 'synthetic-B']));
      expect(queue.disk, isEmpty);
    },
  );

  test('no writes from a failed read, merge when storage recovers', () async {
    final api = _Api();
    final queue = _Queue()..locked = true;
    final sessions = SessionRenewal(
      api: api,
      store: _Account(),
      revocations: queue,
    );
    await sessions.signOut(elapsed: SessionRenewal.signOutRevocationWait);
    expect(queue.writes, 0);
    expect(queue.disk.single.token, 'synthetic-A');
    queue.locked = false;
    await sessions.replayRevocations(force: true);
    expect(api.ended, unorderedEquals(['synthetic-A', 'synthetic-B']));
    expect(queue.disk, isEmpty);
  });

  test(
    'an unrecognized queue is preserved when a new sign-out arrives',
    () async {
      const channel = MethodChannel('com.fuzevpn/secure_store');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final mutations = <String>[];
      var record = '';
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'read') return record;
        mutations.add(call.method);
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      for (final value in [
        '{"version":2,"entries":[{"kind":"refresh","token":"synthetic-A"}]}',
        '{"version":1,"entries":[',
      ]) {
        record = value;
        final api = _Api();
        final sessions = SessionRenewal(api: api, store: _Account());
        await sessions.signOut();
        expect(api.ended, ['synthetic-B']);
        expect(mutations, isEmpty);
        sessions.close();
      }
    },
  );

  for (final fault in ['token', 'queue-write', 'queue-read-twice']) {
    test('preserves both sign-outs across restart after $fault', () async {
      final api = _Api();
      final account = _Account();
      final queue = _Queue()..failed = true;
      if (fault == 'token') account.failTokenReads = 1;
      if (fault == 'queue-write') {
        queue
          ..failFromWrite = 1
          ..failedWriteCount = 1;
      }
      if (fault == 'queue-read-twice') queue.failuresLeft = 2;
      SessionRenewal launch() =>
          SessionRenewal(api: api, store: account, revocations: queue);
      final first = launch();
      await first.signOut(elapsed: SessionRenewal.signOutRevocationWait);
      first.close();
      await launch().replayRevocations(force: true);
      expect(api.ended, unorderedEquals(['synthetic-A', 'synthetic-B']));
      expect(queue.disk, isEmpty);
    });
  }

  test(
    'a refresh replaces a conversion even if its queue write failed',
    () async {
      final api = _Api()..failLogout = true;
      final account = _Account()
        ..session = null
        ..classic = 'a' * 43;
      final queue = _Queue()
        ..disk = []
        ..failFromWrite = 2
        ..failedWriteCount = 3;
      final sessions = SessionRenewal(
        api: api,
        store: account,
        revocations: queue,
      );
      await sessions.signOut();
      expect(queue.disk.single.convertsFirst, isTrue);
      api.failLogout = false;
      await sessions.replayRevocations(force: true);
      expect(api.upgraded, hasLength(1));
      expect(api.ended, ['new-refresh', 'new-refresh']);
      expect(queue.disk, isEmpty);
    },
  );

  test(
    'retrying local removal preserves the unanswered conversion ID',
    () async {
      final api = _Api()..loseUpgrade = true;
      final account = _Account()
        ..session = null
        ..classic = 'a' * 43
        ..failDelete = true;
      final queue = _Queue()..disk = [];
      final sessions = SessionRenewal(
        api: api,
        store: account,
        revocations: queue,
      );
      await expectLater(sessions.signOut(), throwsA(isA<PlatformException>()));
      final original = queue.disk.single.requestId;
      expect(original, isNotNull);
      api.loseUpgrade = false;
      account.failDelete = false;
      await sessions.signOut();
      expect(api.upgraded, [original, original]);
      expect(api.ended, ['new-refresh']);
      expect(queue.disk, isEmpty);
    },
  );

  test('a delayed 401 cannot retry with the next account', () async {
    final a = 'a' * 43;
    final b = 'b' * 43;
    final api = _Api();
    final account = _Account()
      ..session = null
      ..classic = a;
    final sessions = SessionRenewal(
      api: api,
      store: account,
      revocations: _Queue()..disk = [],
    );
    final retry = sessions.retryToken(a);
    await sessions.save(b);
    expect(await retry, isNull);
    expect(await account.token(), b);
    expect(api.upgraded, isEmpty);
  });

  test(
    'an in-flight access lookup cannot settle on the next account',
    () async {
      final account = _Account();
      final sessions = SessionRenewal(
        api: _Api(),
        store: account,
        revocations: _Queue()..disk = [],
      );
      final lookup = sessions.accessToken();
      final b = 'z' * 43;
      await sessions.save(b);
      expect(await lookup, isNull);
      expect(await sessions.accessToken(), b);
    },
  );

  for (final fault in ['read', 'write', 'conversion']) {
    test(
      'a separate Keychain record survives a primary $fault outage',
      () async {
        const primary = SessionRevocationStore.key;
        const recovery = SessionRevocationStore.recoveryKey;
        final disk = <String, String>{};
        var outage = false;
        final converting = fault == 'conversion';
        final api = _Api()..failLogout = converting;
        const channel = MethodChannel('com.fuzevpn/secure_store');
        final messenger =
            TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
        messenger.setMockMethodCallHandler(channel, (call) async {
          final args = call.arguments as Map;
          final key = args['key'] as String;
          final conversionWrite =
              converting && api.upgraded.isNotEmpty && call.method == 'write';
          if (key == primary &&
              outage &&
              (call.method == fault || conversionWrite)) {
            throw PlatformException(
              code: fault == 'read' ? 'storage_io_error' : 'storage_error',
              details: const {'stage': 'secure_store_write', 'attempts': 6},
            );
          }
          switch (call.method) {
            case 'read':
              return disk[key];
            case 'write':
              disk[key] = args['value'] as String;
            case 'delete':
              disk.remove(key);
          }
          return null;
        });
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
        final account = _Account();
        if (converting) {
          account
            ..session = null
            ..classic = 'y' * 43;
        } else {
          await const SessionRevocationStore().write([
            const PendingRevocation.refresh('synthetic-A'),
          ]);
        }
        final original = disk[primary];
        outage = true;
        final first = SessionRenewal(api: api, store: account);
        await first.signOut(
          elapsed: converting
              ? Duration.zero
              : SessionRenewal.signOutRevocationWait,
        );
        first.close();
        if (converting) {
          expect(disk[primary], contains(api.upgraded.single));
          expect(disk[recovery], contains('new-refresh'));
        } else {
          expect(disk[primary], original);
          expect(disk[recovery], contains('synthetic-B'));
        }
        expect(await account.token(), isNull);
        outage = false;
        api.failLogout = false;
        final next = SessionRenewal(api: api, store: account);
        await next.replayRevocations(force: true);
        if (converting) {
          expect(api.upgraded, hasLength(1));
          expect(api.ended, ['new-refresh', 'new-refresh']);
        } else {
          expect(api.ended, unorderedEquals(['synthetic-A', 'synthetic-B']));
        }
        expect(disk, isEmpty);
      },
    );
  }
}
