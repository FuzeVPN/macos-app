// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import '../core/models.dart';

/// The server-side location migration this device follows: its state, the
/// destination it targets, the notices shown about it and the polling that
/// follows it until it ends. [AppController] runs the migration's steps
/// (requests, tunnel suspension, reconnection); this class owns what
/// persists between them and when the next poll happens.
class LocationMigrationTracker {
  LocationMigrationTracker({required this._now});

  final DateTime Function() _now;

  /// Public destination selected for the pending migration, never active
  /// early.
  Location? pendingTargetLocation;
  LocationMigration? migration;
  String? message;
  String? error;
  bool isPolling = false;
  bool resumeMarkerMissing = false;
  Set<VpnProtocol> restoredProtocols = const {};

  /// The protocol to reconnect once the migration is ready, if any.
  VpnProtocol? reconnectProtocol;

  /// The user asked for that reconnection (a Connect that started the
  /// migration or waited for it), rather than a connection that the
  /// application started by itself.
  bool reconnectRequestedByUser = false;

  /// When the current migration began to be followed, on the injectable
  /// clock.
  DateTime? pollingStartedAt;

  /// Bumped whenever polling stops: a timer or poll of an earlier epoch
  /// does nothing.
  int epoch = 0;
  Timer? _timer;

  static const fastPollingWindow = Duration(seconds: 120);
  static const slowPollSeconds = 30;

  /// Even a terminal response needs to be reconciled with the device and
  /// its durable marker before a different move may start.
  bool get isActive => migration != null;

  /// Polls the server's migration until it ends. Every path that keeps a
  /// migration (and therefore refuses connections) keeps following it: past
  /// the first two minutes, at a slower pace instead of never again.
  /// [onDue] runs when the poll is due, unless polling stopped meanwhile.
  void schedulePoll(int seconds, void Function() onDue) {
    _timer?.cancel();
    // Any path that follows a migration starts the fast window's clock.
    final startedAt = pollingStartedAt ??= _now();
    final slowPolling = _now().difference(startedAt) >= fastPollingWindow;
    final delay = slowPolling
        ? seconds.clamp(slowPollSeconds, 120)
        : seconds.clamp(1, 120);
    final scheduled = epoch;
    _timer = Timer(Duration(seconds: delay), () {
      if (scheduled == epoch) {
        _timer = null;
        onDue();
      }
    });
  }

  bool get hasScheduledPoll => _timer != null;

  /// Drops the scheduled poll only; the epoch and a poll in flight stay.
  void cancelScheduledPoll() {
    _timer?.cancel();
    _timer = null;
  }

  void cancelPolling() {
    epoch++;
    _timer?.cancel();
    _timer = null;
    isPolling = false;
  }

  /// Forgets the migration entirely, its notices included.
  void clear() {
    cancelPolling();
    migration = null;
    pendingTargetLocation = null;
    message = null;
    error = null;
    resumeMarkerMissing = false;
    restoredProtocols = const {};
    reconnectProtocol = null;
    reconnectRequestedByUser = false;
    pollingStartedAt = null;
  }
}
