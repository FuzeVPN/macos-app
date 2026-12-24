// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import '../core/models.dart';

/// When the automatic reconnection takes over a migration that ends without
/// a tunnel.
enum TunnelRestoration {
  /// No tunnel was lost: the user connects again.
  none,

  /// A tunnel was stopped for the migration: when the service is what failed.
  afterServiceFailure,

  /// An attempt to reconnect asked for the migration: as after any attempt.
  afterAnyFailure,
}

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
  VpnProtocol? get reconnectProtocol => _reconnectProtocol;
  set reconnectProtocol(VpnProtocol? value) {
    _reconnectProtocol = value;
    if (value == null) restoration = TunnelRestoration.none;
  }

  VpnProtocol? _reconnectProtocol;

  /// What follows that reconnection when it fails, or never comes.
  TunnelRestoration restoration = TunnelRestoration.none;

  /// The user asked for that reconnection (a Connect that started the
  /// migration or waited for it), rather than a connection that the
  /// application started by itself.
  bool reconnectRequestedByUser = false;

  /// This run started the migration or saw it in progress. A resumed one
  /// that is already ready can have been overtaken by a later move.
  bool observed = false;

  /// How many times a ready migration found the device listed elsewhere.
  int unconfirmedArrivals = 0;

  /// The destination of a change the server is carrying out without having
  /// given its identifier here: only the device list tells when it ends.
  Location? awaitedTarget;

  /// The account was loaded for a connection, which went first: a change
  /// stored by an earlier run has not been looked for yet.
  bool storedUnread = false;

  /// The location chosen since the last change: it is wanted more than the
  /// destination of a change stored earlier.
  String? chosenLocationId;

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

  /// Past the first two minutes, a change is followed at a slower pace.
  bool get pollsSlowly {
    final startedAt = pollingStartedAt;
    return startedAt != null &&
        _now().difference(startedAt) >= fastPollingWindow;
  }

  /// Polls the server's migration until it ends. Every path that keeps a
  /// migration (and therefore refuses connections) keeps following it: past
  /// the first two minutes, at a slower pace instead of never again.
  /// [onDue] runs when the poll is due, unless polling stopped meanwhile.
  void schedulePoll(int seconds, void Function() onDue) {
    _timer?.cancel();
    // Any path that follows a migration starts the fast window's clock.
    pollingStartedAt ??= _now();
    final delay = pollsSlowly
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

  /// Nothing reconnects after the migration any more. Without its
  /// identifier, nothing else is left to follow either.
  void cancelReconnect() {
    reconnectProtocol = null;
    if (awaitedTarget == null) return;
    awaitedTarget = null;
    pollingStartedAt = null;
    message = null;
    error = null;
    cancelPolling();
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
    observed = false;
    unconfirmedArrivals = 0;
    awaitedTarget = null;
    storedUnread = false;
    chosenLocationId = null;
    pollingStartedAt = null;
  }
}
