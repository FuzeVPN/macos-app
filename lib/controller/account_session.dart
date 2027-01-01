// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:math';

import '../core/models.dart';
import 'controller_trace.dart';

/// The signed-in account as this window knows it: the profile, the epoch
/// that tells whether an asynchronous result still belongs to the current
/// session, the sign-in and sign-out in progress, and the verification of a
/// session saved by an earlier launch. [AppController] performs the
/// requests; this class owns the state they share and the retry schedule
/// of the saved-session verification.
class AccountSession {
  UserProfile? profile;

  /// Bumped whenever the session changes (sign-in, sign-out, expiry): a
  /// result read under an earlier epoch is discarded.
  int epoch = 0;
  bool isSigningOut = false;
  bool isExpiring = false;

  /// The service refused the saved session, or none is left while the VPN is
  /// still in use: only a new sign-in brings the account back.
  bool expired = false;
  bool signInInProgress = false;
  int signInGeneration = 0;

  /// The protected write of a new session token, awaited before anything
  /// reads it back.
  Future<void>? tokenWrite;

  /// The saved session has not been validated against the server yet.
  bool validationPending = false;

  /// Failed reads always preserve the saved session. Only a format error
  /// permits offering a separate, user-confirmed local reset.
  bool storageUnavailable = false;
  bool storageCorrupt = false;
  String? verificationErrorMessage;
  bool recoveryInProgress = false;
  Timer? _verificationTimer;
  int? _deferredVerificationEpoch;
  bool get verificationDeferredByServer => _deferredVerificationEpoch == epoch;
  int verificationRetries = 0;
  static const verificationDelays = [500, 1500, 3000];

  /// While a kill switch blocks the traffic, nothing tells that the Internet
  /// is back: the verification goes on, at the last of these delays.
  static const blockedVerificationDelays = [
    ...verificationDelays,
    10000,
    30000,
    60000,
    300000,
  ];

  bool get verificationPending => validationPending || storageUnavailable;
  bool get hasScheduledVerification => _verificationTimer != null;

  /// Whether a result read under [readEpoch] for [userId] still belongs to
  /// this session.
  bool isCurrent(int readEpoch, String? userId) =>
      !isSigningOut && readEpoch == epoch && userId == profile?.userId;

  void markStorageReadable() {
    storageUnavailable = false;
    storageCorrupt = false;
    verificationErrorMessage = null;
  }

  /// A definitive answer or an account change ends the pending check.
  /// A successful storage read alone still needs server verification.
  void finishVerification() {
    validationPending = false;
    storageUnavailable = false;
    verificationErrorMessage = null;
    cancelVerificationRetry();
  }

  /// A failed read cannot establish absence. Automatic checks never erase
  /// the stored session.
  void markStorageUnreadable({bool corrupt = false}) {
    storageUnavailable = true;
    storageCorrupt = corrupt;
    validationPending = true;
    verificationErrorMessage = 'Votre session enregistrée ne peut pas être lue. Réessayez la vérification.';
  }

  void cancelVerificationRetry() {
    _verificationTimer?.cancel();
    _verificationTimer = null;
    _deferredVerificationEpoch = null;
    verificationRetries = 0;
  }

  /// A server delay replaces the ordinary retry timer. Timer measures a
  /// duration independently of civil time and gates manual and foreground reads.
  void deferVerification(Duration delay, void Function(int) onDue) {
    _verificationTimer?.cancel();
    _deferredVerificationEpoch = epoch;
    _verificationTimer = Timer(delay, () {
      _verificationTimer = null;
      final current = verificationDeferredByServer;
      _deferredVerificationEpoch = null;
      if (current) onDue(epoch);
    });
  }

  /// A failed sign-in keeps the previous saved credential and its retry delay.
  /// The new profile is read directly, and a successful replacement clears
  /// the previous verification timer along with the saved-session state.
  int beginSignInEpoch() {
    final deferred = verificationDeferredByServer;
    epoch++;
    if (deferred) {
      _deferredVerificationEpoch = epoch;
    } else {
      cancelVerificationRetry();
    }
    return epoch;
  }

  /// Schedules the next verification after the next of [delays]; false when
  /// one is already scheduled or [delays] are used up, unless [endless]
  /// repeats the last one. [onDue] runs unless the session changed meanwhile.
  bool scheduleVerificationRetry(
    List<int> delays,
    bool Function(int scheduledEpoch) stillCurrent,
    void Function(int scheduledEpoch) onDue, {
    bool endless = false,
  }) {
    if (_verificationTimer != null ||
        (!endless && verificationRetries >= delays.length)) {
      return false;
    }
    final scheduledEpoch = epoch;
    final delay = delays[min(verificationRetries++, delays.length - 1)];
    _verificationTimer = Timer(Duration(milliseconds: delay), () {
      _verificationTimer = null;
      if (stillCurrent(scheduledEpoch)) onDue(scheduledEpoch);
    });
    return true;
  }

  /// Records a step of the saved-session verification in the local trace.
  static void traceVerification(
    String event, {
    String? code,
    Object? error,
    String stage = 'session_validation',
    int? durationMs,
  }) {
    if (error != null) {
      traceControllerFailure(
        'account',
        stage,
        error,
        event: event,
        durationMs: durationMs,
      );
      return;
    }
    traceControllerPhase(
      'account',
      stage,
      event,
      code: code,
      durationMs: durationMs,
    );
  }
}
