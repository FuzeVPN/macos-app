// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'secure_store.dart';
import 'window_bridge.dart';

/// Short-lived hint for the first automatic attempt. A hint identifies a
/// protocol, never a particular Stealth relay, address or transport.
class AutomaticNetworkMemory {
  AutomaticNetworkMemory({
    required this._window,
    required this._store,
    required this._now,
  });

  final WindowBridge _window;
  final SecureStore _store;
  final DateTime Function() _now;
  static const _day = Duration(days: 1);
  int _generation = 0;
  ({String network, String location, DateTime since})? _attempt;

  /// Always start with WireGuard if the network is ambiguous or has changed.
  /// A different node also needs its own successful test.
  Future<int> firstStep(String locationId) async {
    final generation = ++_generation;
    _attempt = null;
    try {
      final network = await _window.physicalNetworkId();
      if (network == null || network.isEmpty || generation != _generation) {
        return 0;
      }
      final saved = await _store.automaticNetworkMemory();
      if (generation != _generation) return 0;
      final now = _now().toUtc();
      _attempt = (network: network, location: locationId, since: now);
      if (saved == null) return 0;
      if (jsonDecode(saved) case {
        'version': 1,
        'network': final String previous,
        'location': final String location,
        'step': final int step,
        'since': final int timestamp,
      }) {
        final since = DateTime.fromMillisecondsSinceEpoch(
          timestamp,
          isUtc: true,
        );
        final age = now.difference(since);
        if (previous == network &&
            !age.isNegative &&
            age < _day &&
            (step == 1 || step == 2)) {
          if (location != locationId) return 0;
          // Repeated successes must not postpone the daily direct attempt.
          _attempt = (network: network, location: locationId, since: since);
          return step;
        }
      }
      await _store.saveAutomaticNetworkMemory(null);
    } catch (_) {
      // Older runtimes and corrupt/unreadable records cannot block a tunnel.
    }
    return 0;
  }

  /// Called after an authenticated connection. Do not assign a result from
  /// one network to another if Windows roamed during the handshake.
  Future<void> remember(String locationId, int step) async {
    final attempt = _attempt;
    if (attempt == null ||
        attempt.location != locationId ||
        step < 0 ||
        step > 2) {
      return;
    }
    final generation = _generation;
    _attempt = null;
    try {
      final network = await _window.physicalNetworkId();
      if (generation != _generation) return;
      final age = _now().toUtc().difference(attempt.since);
      if (step == 0 ||
          network != attempt.network ||
          age.isNegative ||
          age >= _day) {
        await _store.saveAutomaticNetworkMemory(null);
        return;
      }
      await _store.saveAutomaticNetworkMemory(
        jsonEncode({
          'version': 1,
          'network': network,
          'location': locationId,
          'step': step,
          'since': attempt.since.millisecondsSinceEpoch,
        }),
      );
    } catch (_) {
      // A best-effort write cannot invalidate the successful connection.
    }
  }
}
