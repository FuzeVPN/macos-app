// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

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
  bool signInInProgress = false;
  int signInGeneration = 0;

  /// The protected write of a new session token, awaited before anything
  /// reads it back.
  Future<void>? tokenWrite;

  /// The saved session has not been validated against the server yet.
  bool validationPending = false;

  /// The protected store could not read the saved session: it stays on
  /// disk and only a passive verification is offered.
  bool storageUnavailable = false;
  String? verificationErrorMessage;
  bool recoveryInProgress = false;
  Timer? _verificationTimer;
  int verificationRetries = 0;
  static const verificationDelays = [500, 1500, 3000];

  bool get verificationPending => validationPending || storageUnavailable;
  bool get hasScheduledVerification => _verificationTimer != null;

  /// Whether a result read under [readEpoch] for [userId] still belongs to
  /// this session.
  bool isCurrent(int readEpoch, String? userId) =>
      !isSigningOut && readEpoch == epoch && userId == profile?.userId;

  void markStorageReadable() {
    storageUnavailable = false;
    verificationErrorMessage = null;
  }

  /// A failed protected-store read cannot establish that no account was
  /// saved: the value stays on disk and only passive verification runs.
  void markStorageUnreadable() {
    storageUnavailable = true;
    validationPending = true;
    verificationErrorMessage = 'Votre session enregistrée ne peut pas être lue. Réessayez la vérification.';
  }

  void cancelVerificationRetry() {
    _verificationTimer?.cancel();
    _verificationTimer = null;
    verificationRetries = 0;
  }

  /// Schedules the next verification after the next of [delays]; false when
  /// one is already scheduled or [delays] are used up. [onDue] runs unless
  /// the session changed meanwhile.
  bool scheduleVerificationRetry(
    List<int> delays,
    bool Function(int scheduledEpoch) stillCurrent,
    void Function(int scheduledEpoch) onDue,
  ) {
    if (_verificationTimer != null || verificationRetries >= delays.length) {
      return false;
    }
    final scheduledEpoch = epoch;
    final delay = delays[verificationRetries++];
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
