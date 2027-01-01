// SPDX-License-Identifier: MPL-2.0
// The collaborators AppController delegates to (audit 1.3.1, section 7):
// each owns one concern's state and local rules. Synthetic data only.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/controller/account_session.dart';
import 'package:fuzevpn_macos/controller/app_preferences.dart';
import 'package:fuzevpn_macos/controller/device_registry.dart';
import 'package:fuzevpn_macos/controller/location_migration_tracker.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';

import 'support/device_store.dart';

const _paris = Location(
  id: 'paris',
  city: 'Paris',
  countryCode: 'FR',
  displayName: 'Paris',
);
const _berlin = Location(
  id: 'berlin',
  city: 'Berlin',
  countryCode: 'DE',
  displayName: 'Berlin',
);
const _oslo = Location(
  id: 'oslo',
  city: 'Oslo',
  countryCode: 'NO',
  displayName: 'Oslo',
);

class _Store extends SecureStore with FakeDeviceStore {
  String? removedDeviceAccountValue;
  @override
  Future<String?> removedDeviceAccount() async => removedDeviceAccountValue;
  @override
  Future<void> saveRemovedDeviceAccount(String value) async {
    removedDeviceAccountValue = value;
  }

  @override
  Future<void> clearRemovedDeviceAccount() async {
    removedDeviceAccountValue = null;
  }

  bool failWrites = false;
  SecuritySettings? savedSecurity;
  List<String>? savedRecent;

  void _check() {
    if (failWrites) throw StateError('synthetic write failure');
  }

  @override
  Future<void> saveSecuritySettings(SecuritySettings value) async {
    _check();
    savedSecurity = value;
  }

  @override
  Future<void> saveFavoriteLocationIds(Iterable<String> values) async =>
      _check();

  @override
  Future<void> saveRecentLocationIds(Iterable<String> values) async {
    _check();
    savedRecent = values.toList();
  }

  @override
  Future<void> saveSplitTunnelSettings(SplitTunnelSettings value) async =>
      _check();

  @override
  Future<void> saveThemeMode(String value) async => _check();
}

class _Window extends WindowBridge {
  const _Window(this.name);
  final String? name;

  @override
  Future<String> deviceName() async =>
      name ?? (throw StateError('Window bridge unavailable'));
}

VpnDevice _device(String id, int day) => VpnDevice(
  deviceId: id,
  name: id,
  location: null,
  createdAt: DateTime.utc(2026, 1, day),
);

void main() {
  group('AppPreferences', () {
    AppPreferences preferences(_Store store, {List<int>? notified}) =>
        AppPreferences(
          store: store,
          window: const _Window('pc'),
          notify: () => notified?.add(1),
          isDisposed: () => false,
        );

    test('orders favorites first, then recent locations, then by name', () {
      final value = preferences(_Store())
        ..favoriteLocationIds = {'oslo'}
        ..recentLocationIds = ['paris'];
      expect(value.order(const [_paris, _berlin, _oslo]), const [
        _oslo,
        _paris,
        _berlin,
      ]);
      expect(value.isFavorite(_oslo), isTrue);
      expect(value.isRecent(_paris), isTrue);
    });

    test('keeps the five most recent locations, newest first', () async {
      final store = _Store();
      final value = preferences(store);
      for (final id in ['a', 'b', 'c', 'd', 'e', 'f', 'b']) {
        value.recordRecent(id);
      }
      expect(value.recentLocationIds, ['b', 'f', 'e', 'd', 'c']);
      await Future<void>.delayed(Duration.zero);
      expect(store.savedRecent, ['b', 'f', 'e', 'd', 'c']);
    });

    test('a refused favorite write restores the previous favorites', () async {
      final value = preferences(_Store()..failWrites = true);
      await value.toggleFavorite(_paris);
      expect(value.favoriteLocationIds, isEmpty);
      expect(value.experienceSettingsError, isNotNull);
    });

    test('a security change commits only once durable and allowed', () async {
      final store = _Store();
      final value = preferences(store);
      var applied = 0;
      final write = value.persistSecurity(
        killSwitch: false,
        mayStart: () => true,
        mayCommit: () => true,
        onApplied: () => applied++,
      );
      // Reserved before the queue runs: no connection may start meanwhile.
      expect(value.securityWritesPending, 1);
      await write;
      expect(value.killSwitchEnabled, isFalse);
      expect(store.savedSecurity?.killSwitch, isFalse);
      expect(applied, 1);
      expect(value.securityWritesPending, 0);

      var allowed = true;
      final refused = value.persistSecurity(
        killSwitch: true,
        mayStart: () => true,
        mayCommit: () => allowed,
        onApplied: () => applied++,
      );
      allowed = false;
      await refused;
      expect(value.killSwitchEnabled, isFalse, reason: 'never applied');
      expect(applied, 1);
    });

    test('a synchronous listener queues its change after the first', () async {
      final store = _Store();
      final events = <String>[];
      late final AppPreferences value;
      late final Future<bool> second;
      var queued = false;

      Future<bool> save(ThemeMode mode) => value.persistExperience(
        () {
          events.add('write ${mode.name}');
          return store.saveThemeMode(mode.name);
        },
        () {
          events.add('apply ${mode.name}');
          value.themeMode = mode;
        },
        'failure',
      );

      value = AppPreferences(
        store: store,
        window: const _Window('pc'),
        isDisposed: () => false,
        notify: () {
          if (queued) return;
          queued = true;
          second = save(ThemeMode.system);
        },
      );

      final first = save(ThemeMode.dark);
      expect(value.experienceWritesPending, 2);
      expect(await Future.wait([first, second]), [true, true]);
      expect(events, [
        'write dark',
        'apply dark',
        'write system',
        'apply system',
      ]);
      expect(value.themeMode, ThemeMode.system);
      expect(value.experienceWritesPending, 0);
    });

    test('an experience write that fails keeps the old value', () async {
      final value = preferences(_Store()..failWrites = true);
      final saved = await value.persistExperience(
        () async => throw StateError('synthetic'),
        () => value.themeMode = ThemeMode.dark,
        'failure',
      );
      expect(saved, isFalse);
      expect(value.themeMode, ThemeMode.light);
      expect(value.experienceSettingsError, 'failure');
      expect(value.experienceWritesPending, 0);
    });
  });

  group('DeviceRegistry', () {
    test('finds this PC and the device a limit dialog offers to replace', () {
      final registry = DeviceRegistry(window: const _Window('pc'))
        ..devices = [_device('c', 3), _device('a', 1), _device('b', 2)]
        ..bind('b');
      expect(registry.current?.deviceId, 'b');
      expect(registry.isCurrent(_device('b', 9)), isTrue);
      expect(registry.penultimate?.deviceId, 'b');
      registry.removeLocally('b');
      expect(registry.current, isNull);
      expect(registry.devices.map((device) => device.deviceId), ['c', 'a']);
    });

    test('a new binding invalidates snapshots and an unsaved binding', () {
      final registry = DeviceRegistry(window: const _Window('pc'))
        ..unsavedDeviceId = 'old';
      final epoch = registry.mutationEpoch;
      registry.bind('new');
      expect(registry.mutationEpoch, epoch + 1);
      expect(registry.unsavedDeviceId, isNull);
      registry
        ..unsavedDeviceId = 'kept'
        ..bind('kept');
      expect(registry.unsavedDeviceId, 'kept');
    });

    test('reads the device name once, with a safe fallback', () async {
      expect(
        await DeviceRegistry(window: const _Window('  Desk  ')).name(),
        'Desk',
      );
      expect(
        await DeviceRegistry(window: const _Window(' ')).name(),
        'FuzeVPN -- Windows',
      );
      final unavailable = DeviceRegistry(window: const _Window(null));
      expect(await unavailable.name(), 'FuzeVPN -- Windows');
      expect(await unavailable.name(), WindowBridge.fallbackDeviceName);
    });
  });

  group('LocationMigrationTracker', () {
    testWidgets('polls fast for two minutes, then slowly, until cancelled', (
      tester,
    ) async {
      var now = DateTime.utc(2026, 12, 5, 10);
      final tracker = LocationMigrationTracker(now: () => now);
      var polls = 0;
      tracker.schedulePoll(5, () => polls++);
      await tester.pump(const Duration(seconds: 5));
      expect(polls, 1);
      // Past the fast window, a short delay is stretched to the slow pace.
      now = now.add(const Duration(minutes: 3));
      tracker.schedulePoll(5, () => polls++);
      await tester.pump(const Duration(seconds: 29));
      expect(polls, 1);
      expect(tracker.hasScheduledPoll, isTrue);
      await tester.pump(const Duration(seconds: 1));
      expect(polls, 2);
      tracker.schedulePoll(1, () => polls++);
      tracker.cancelPolling();
      await tester.pump(const Duration(minutes: 2));
      expect(polls, 2, reason: 'a cancelled poll never runs');
    });

    test('clearing forgets the migration and its notices', () {
      final tracker =
          LocationMigrationTracker(now: () => DateTime.utc(2026, 12, 5))
            ..pendingTargetLocation = _paris
            ..message = 'message'
            ..error = 'error'
            ..reconnectProtocol = VpnProtocol.openVpn
            ..isPolling = true;
      final epoch = tracker.epoch;
      tracker.clear();
      expect(tracker.pendingTargetLocation, isNull);
      expect(tracker.message, isNull);
      expect(tracker.error, isNull);
      expect(tracker.reconnectProtocol, isNull);
      expect(tracker.isPolling, isFalse);
      expect(tracker.isActive, isFalse);
      expect(tracker.epoch, epoch + 1);
    });
  });

  group('AccountSession', () {
    test('a result belongs only to the session and account it was read in', () {
      final session = AccountSession()
        ..profile = const UserProfile(
          userId: 'user-1',
          email: 'user@example.invalid',
          firstName: 'Test',
          emailVerified: true,
        );
      final epoch = session.epoch;
      expect(session.isCurrent(epoch, 'user-1'), isTrue);
      expect(session.isCurrent(epoch, 'user-2'), isFalse);
      session.epoch++;
      expect(session.isCurrent(epoch, 'user-1'), isFalse);
      session.isSigningOut = true;
      expect(session.isCurrent(session.epoch, 'user-1'), isFalse);
    });

    test('an unreadable saved session stays pending until read again', () {
      final session = AccountSession()..markStorageUnreadable();
      expect(session.verificationPending, isTrue);
      expect(session.verificationErrorMessage, isNotNull);
      session.markStorageReadable();
      expect(session.storageUnavailable, isFalse);
      expect(session.verificationErrorMessage, isNull);
      expect(session.validationPending, isTrue, reason: 'still unvalidated');
    });

    testWidgets('verification retries follow their delays, then stop', (
      tester,
    ) async {
      final session = AccountSession();
      final due = <int>[];
      bool schedule() => session.scheduleVerificationRetry(
        const [500, 1500],
        (epoch) => epoch == session.epoch,
        due.add,
      );
      expect(schedule(), isTrue);
      expect(schedule(), isFalse, reason: 'one retry at a time');
      await tester.pump(const Duration(milliseconds: 500));
      expect(due, [0]);
      expect(schedule(), isTrue);
      session.epoch++;
      await tester.pump(const Duration(milliseconds: 1500));
      expect(due, [0], reason: 'a retry of an earlier session never runs');
      expect(schedule(), isFalse, reason: 'delays used up');
      session.cancelVerificationRetry();
      expect(schedule(), isTrue);
      session.cancelVerificationRetry();
    });
  });
}
