// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/openvpn_bridge.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/wireguard_bridge.dart';

import 'native_protection_status_fixture.dart';
import 'support/device_store.dart';

const _dual = Location(
  id: 'dual',
  city: 'Frankfurt',
  countryCode: 'DE',
  displayName: 'Dual',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);
const _wireGuardOnly = Location(
  id: 'wg-only',
  city: 'Paris',
  countryCode: 'FR',
  displayName: 'WireGuard',
  supportedProtocols: {VpnProtocol.wireGuard},
);
const _openVpnOnly = Location(
  id: 'ovpn-only',
  city: 'London',
  countryCode: 'GB',
  displayName: 'OpenVPN',
  supportedProtocols: {VpnProtocol.openVpn},
);
const _profile = UserProfile(
  userId: 'user-1',
  email: 'client@example.test',
  firstName: 'Client',
  emailVerified: true,
);

LocationMigration _migration(
  String target, {
  LocationMigrationStatus status = LocationMigrationStatus.ready,
}) => LocationMigration(
  migrationId: 'migration-1',
  deviceId: 'device-1',
  sourceLocationId: _dual.id,
  targetLocationId: target,
  status: status,
  retryAfterSeconds: 120,
);
VpnDevice _device(Location? location) => VpnDevice(
  deviceId: 'device-1',
  name: 'Synthetic device',
  location: location,
  createdAt: null,
);

class _Harness {
  _Harness({DateTime Function()? now}) {
    app =
        AppController(
            api: api,
            store: store,
            wireguard: wireguard,
            openVpn: openVpn,
            now: now,
          )
          ..profile = _profile
          ..locations = const [_dual, _wireGuardOnly, _openVpnOnly]
          ..selectedLocation = _dual
          ..currentDeviceId = 'device-1'
          ..devices = [_device(_dual)]
          ..realDeviceLocation = _dual
          ..openVpnRuntimeAvailable = true
          ..isLoadingLocations = false;
  }
  final api = _Api();
  final store = _Store();
  final wireguard = _WireGuard();
  final openVpn = _OpenVpn();
  late final AppController app;

  void connected(VpnProtocol protocol) {
    app
      ..protocolPreference = VpnProtocolPreference.automatic
      ..vpnProtocol = protocol
      ..vpnStatus = VpnStatus.connected
      ..activeProtocol = protocol
      ..tunnelLocationId = _dual.id;
    if (protocol == VpnProtocol.wireGuard) {
      wireguard.connected = true;
      wireguard.protectionActive = true;
    } else {
      openVpn.connected = true;
      openVpn.protectionActive = true;
    }
  }

  Future<void> pendingMigration() async {
    app.protocolPreference = VpnProtocolPreference.openVpn;
    app.vpnProtocol = VpnProtocol.openVpn;
    api.startResult = _migration(
      _openVpnOnly.id,
      status: LocationMigrationStatus.draining,
    );
    await app.prepareLocationChange(_openVpnOnly);
    await app.startPreparedLocationMigration();
    expect(store.marker, isNotNull);
    expect(app.isLocationMigrationActive, isTrue);
  }

  void dispose() {
    app.dispose();
    api.close();
  }
}

void main() {
  test(
    'AUDIT-M1 a blocked migration does not consume the next destination',
    () async {
      const next = Location(
        id: 'next',
        city: 'Rome',
        countryCode: 'IT',
        displayName: 'Next',
        supportedProtocols: {VpnProtocol.openVpn},
      );
      final h = _Harness();
      addTearDown(h.dispose);
      h.api.catalogue = const [_dual, _openVpnOnly, next];
      h.app.locations = h.api.catalogue;
      await h.pendingMigration();
      h.api.pollResults = [
        _migration(_openVpnOnly.id, status: LocationMigrationStatus.blocked),
      ];
      await h.app.pollLocationMigrationNow();
      expect(h.app.isLocationMigrationActive, isFalse);
      h.api.startResult = _migration(
        next.id,
        status: LocationMigrationStatus.draining,
      );
      h.app.protocolPreference = VpnProtocolPreference.openVpn;
      h.app.vpnProtocol = VpnProtocol.openVpn;
      await h.app.prepareLocationChange(next);
      expect(h.app.selectedLocation?.id, next.id);
      expect(h.app.requiresExplicitDisconnect, isFalse);
      await h.app.quickConnect();
      expect(h.api.startCalls, 2);
      expect(h.store.marker?.targetLocationId, next.id);
    },
  );

  test(
    'AUDIT-M2 automatic keeps the confirmed server after key failure',
    () async {
      const otherDual = Location(
        id: 'dual-2',
        city: 'Amsterdam',
        countryCode: 'NL',
        displayName: 'Dual 2',
        supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
      );
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(VpnProtocol.wireGuard);
      h.api.catalogue = const [_dual, otherDual];
      h.app.locations = h.api.catalogue;
      h.wireguard.failPublicKey = true;
      h.api.startResult = _migration(
        otherDual.id,
        status: LocationMigrationStatus.draining,
      );
      await h.app.prepareLocationChange(otherDual);
      await h.app.confirmPreparedLocationChange();
      expect(h.app.selectedLocation?.id, otherDual.id);
      expect(h.api.startCalls, 0);
      expect(h.openVpn.importCalls, 0);
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.app.vpnStatus, VpnStatus.blocked);
    },
  );

  test('a manual WireGuard move never falls back to OpenVPN', () async {
    const target = Location(
      id: 'other',
      city: 'Rome',
      countryCode: 'IT',
      displayName: 'Other',
      supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
    );
    final h = _Harness();
    addTearDown(h.dispose);
    h.connected(VpnProtocol.wireGuard);
    h.app.protocolPreference = VpnProtocolPreference.wireGuard;
    h.api.catalogue = const [_dual, target];
    h.app.locations = h.api.catalogue;
    h.wireguard.failPublicKey = true;
    await h.app.prepareLocationChange(target);
    await h.app.confirmPreparedLocationChange();
    expect(h.app.selectedLocation?.id, target.id);
    expect(h.api.startCalls, 0);
    expect(h.openVpn.importCalls, 0);
    expect(h.app.isLocationMigrationActive, isFalse);
    expect(h.app.vpnStatus, isNot(VpnStatus.connected));
  });

  test('blocked restart waits for a device read before clearing its marker', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.store.marker = const StoredLocationMigration(
      migrationId: 'migration-1',
      deviceId: 'device-1',
      targetLocationId: 'ovpn-only',
      userId: 'user-1',
    );
    h.api.pollResults = [
      _migration(_openVpnOnly.id, status: LocationMigrationStatus.blocked),
    ];
    h.api.deviceFailure = const ApiException(
      statusCode: 503,
      errorCode: 'service_unavailable',
    );
    await h.app.resumeLocationMigration();
    expect(h.app.isLocationMigrationActive, isTrue);
    expect(h.store.marker, isNotNull);
    expect(
      await h.app.prepareLocationChange(_wireGuardOnly),
      LocationChangePreparation.migrationInProgress,
    );
    h.api.deviceFailure = null;
    await h.app.pollLocationMigrationNow();
    expect(h.api.pollCalls, 1);
    expect(h.app.isLocationMigrationActive, isFalse);
    expect(h.store.marker, isNull);
    expect(h.app.selectedLocation, _dual);
    expect(h.openVpn.importCalls, 0);
  });

  test('LOC01 manual OpenVPN resolves destination before stopping WireGuard', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.connected(VpnProtocol.wireGuard);
    h.app
      ..protocolPreference = VpnProtocolPreference.openVpn
      ..vpnProtocol = VpnProtocol.openVpn;
    h.api.startResult = _migration(_openVpnOnly.id);
    h.api.deviceAfterStart = _device(_openVpnOnly);
    expect(
      await h.app.prepareLocationChange(_openVpnOnly),
      LocationChangePreparation.confirmationRequired,
    );
    await h.app.confirmPreparedLocationChange();
    expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    expect(h.app.activeProtocol, VpnProtocol.openVpn);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.wireguard.suspendCalls, 1);
    expect(h.wireguard.disconnectCalls, 0);
    expect(h.wireguard.resetCalls, 0);
    expect(h.openVpn.importCalls, 1);
    expect(h.api.startCalls, 1);
  });

  test(
    'LOC01 switching from manual OpenVPN to automatic suspends the actual source',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(VpnProtocol.openVpn);
      expect(
        await h.app.prepareLocationChange(_wireGuardOnly),
        LocationChangePreparation.confirmationRequired,
      );
      await h.app.confirmPreparedLocationChange();
      expect(h.app.selectedLocation?.id, _wireGuardOnly.id);
      expect(h.app.activeProtocol, VpnProtocol.wireGuard);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.openVpn.suspendCalls, 1);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.wireguard.connectCalls, 1);
      expect(h.api.startCalls, 0);
    },
  );

  test(
    'LOC01 failed cross-protocol migration retains the prepared source protection',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(VpnProtocol.wireGuard);
      h.app
        ..protocolPreference = VpnProtocolPreference.openVpn
        ..vpnProtocol = VpnProtocol.openVpn;
      h.api.startFailure = const ApiException(
        statusCode: 503,
        observedHttpStatus: 503,
        errorCode: 'target_unavailable',
      );
      await h.app.prepareLocationChange(_openVpnOnly);
      await h.app.confirmPreparedLocationChange();
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.requiresExplicitDisconnect, isTrue);
      expect(h.wireguard.protectionActive, isTrue);
      expect(h.wireguard.connected, isFalse);
      expect(h.wireguard.disconnectCalls, 0);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.openVpn.importCalls, 0);
      expect(h.app.selectedLocation?.id, _dual.id);
    },
  );

  test(
    'LOC01 incompatible destination is rejected before interrupting active tunnel',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.connected(VpnProtocol.wireGuard);
      h.app.protocolPreference = VpnProtocolPreference.wireGuard;
      await h.app.prepareLocationChange(_openVpnOnly);
      await h.app.confirmPreparedLocationChange();
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.selectedLocation?.id, _dual.id);
      expect(h.wireguard.connected, isTrue);
      expect(h.wireguard.suspendCalls, 0);
      expect(h.wireguard.disconnectCalls, 0);
      expect(h.api.startCalls, 0);
    },
  );

  for (final preference in [
    VpnProtocolPreference.wireGuard,
    VpnProtocolPreference.automatic,
    VpnProtocolPreference.openVpn,
  ]) {
    test(
      'LOC02 refreshLocations then quickConnect respects $preference without saved selection',
      () async {
        final h = _Harness();
        addTearDown(h.dispose);
        h.app
          ..selectedLocation = null
          ..protocolPreference = preference
          ..vpnProtocol = preference == VpnProtocolPreference.openVpn
              ? VpnProtocol.openVpn
              : VpnProtocol.wireGuard;
        h.api.catalogue = preference == VpnProtocolPreference.openVpn
            ? const [_wireGuardOnly, _openVpnOnly]
            : const [_openVpnOnly, _wireGuardOnly];
        // There is no enrolled logical device during the first connection.
        h.app.currentDeviceId = null;
        h.app.devices = const [];
        await h.app.refreshLocations();
        await h.app.quickConnect();
        final expectedProtocol = preference == VpnProtocolPreference.openVpn
            ? VpnProtocol.openVpn
            : VpnProtocol.wireGuard;
        expect(h.app.activeProtocol, expectedProtocol);
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(
          h.app.selectedLocation?.id,
          expectedProtocol == VpnProtocol.openVpn
              ? _openVpnOnly.id
              : _wireGuardOnly.id,
        );
      },
    );
  }

  test('LOC02 explicit incompatible saved choice is preserved', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.app.selectedLocation = null;
    h.api.catalogue = const [_openVpnOnly, _wireGuardOnly];
    await h.app.refreshLocations(_openVpnOnly.id);
    await h.app.quickConnect();
    expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    expect(h.app.vpnStatus, VpnStatus.error);
    expect(h.wireguard.connectCalls, 0);
    expect(h.openVpn.importCalls, 0);
  });

  test(
    'LOC03 missing migration reconciles confirmed source and retains network protection',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.openVpn.protectionActive = true;
      h.app.vpnStatus = VpnStatus.blocked;
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.api.deviceCalls, 1);
      expect(h.app.locationMigration, isNull);
      expect(h.store.marker, isNull);
      expect(h.app.selectedLocation?.id, _dual.id);
      expect(h.app.realDeviceLocation?.id, _dual.id);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.openVpn.protectionActive, isTrue);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.wireguard.disconnectCalls, 0);
      expect(h.openVpn.importCalls, 0);
    },
  );

  test(
    'LOC03 missing migration accepts confirmed destination without reconnecting',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.currentDevice = _device(_openVpnOnly);
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.app.locationMigration, isNull);
      expect(h.store.marker, isNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
      expect(h.openVpn.importCalls, 0);
    },
  );

  test('LOC03 missing migration keeps recovery marker while device state is unavailable', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    h.api.deviceFailure = const ApiException(
      statusCode: 503,
      errorCode: 'service_unavailable',
    );
    h.api.currentDevice = _device(null);
    h.api.pollFailure = const ApiException(
      statusCode: 404,
      observedHttpStatus: 404,
      errorCode: 'not_found',
    );
    await h.app.pollLocationMigrationNow();
    expect(h.app.isLocationMigrationActive, isTrue);
    expect(h.store.marker, isNotNull);
    expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    expect(h.openVpn.disconnectCalls, 0);
  });

  testWidgets(
    'LOC03 a migration kept after an unconfirmed 404 is followed again',
    (tester) async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.deviceFailure = const ApiException(
        statusCode: 503,
        errorCode: 'service_unavailable',
      );
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.app.isLocationMigrationActive, isTrue);
      final devicesBefore = h.api.deviceCalls;
      // It still refuses connections, so it is never left without a poll: once
      // the device list answers, the 404 is reconciled.
      h.api.deviceFailure = null;
      await tester.pump(const Duration(seconds: 31));
      await tester.pump();
      expect(h.api.deviceCalls, greaterThan(devicesBefore));
      expect(h.app.locationMigration, isNull);
      expect(h.store.marker, isNull);
      expect(h.app.selectedLocation?.id, _dual.id);
    },
  );

  test(
    'LOC03 missing migration of a device listed without location ends it',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.currentDevice = _device(null);
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      // The server has no migration and no location to confirm: keeping the
      // marker would refuse every connection until the next launch.
      expect(h.app.locationMigration, isNull);
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.store.marker, isNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
      expect(h.app.locationMigrationError, isNotNull);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.openVpn.importCalls, 0);
    },
  );

  test(
    'LOC03 terminal reconciliation clears a persisted marker after restart',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      h.store.marker = const StoredLocationMigration(
        migrationId: 'migration-1',
        deviceId: 'device-1',
        targetLocationId: 'ovpn-only',
        userId: 'user-1',
      );
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.resumeLocationMigration();
      expect(h.api.deviceCalls, 1);
      expect(h.store.marker, isNull);
      expect(h.app.locationMigration, isNull);
      expect(h.app.selectedLocation?.id, _dual.id);
      expect(h.openVpn.disconnectCalls, 0);
    },
  );

  test(
    'LOC03 cannot discard recovery state when protected marker deletion fails',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.store.failMarkerClear = true;
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.store.marker, isNotNull);
      h.store.failMarkerClear = false;
      await h.app.pollLocationMigrationNow();
      expect(h.app.locationMigration, isNull);
      expect(h.store.marker, isNull);
    },
  );

  test(
    'LOC03 locally synthesized not_found cannot discard the recovery marker',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.api.deviceCalls, 0);
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.store.marker, isNotNull);
    },
  );

  test(
    'LOC03 confirmed deleted device clears binding without releasing protection',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.currentDevice = null;
      h.openVpn.protectionActive = true;
      h.app.vpnStatus = VpnStatus.blocked;
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      await h.app.pollLocationMigrationNow();
      expect(h.app.currentDeviceId, isNull);
      expect(h.app.locationMigration, isNull);
      expect(h.store.marker, isNull);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.openVpn.protectionActive, isTrue);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.wireguard.resetCalls, 0);
    },
  );

  test(
    'LOC03 delayed reconciliation cannot commit to a different account',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.devicesGate = Completer<void>();
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      final poll = h.app.pollLocationMigrationNow();
      await h.api.devicesStarted.future;
      h.app.profile = const UserProfile(
        userId: 'user-2',
        email: 'other@example.test',
        firstName: 'Other',
        emailVerified: true,
      );
      h.api.devicesGate!.complete();
      await poll;
      expect(h.store.marker, isNotNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
      expect(h.openVpn.disconnectCalls, 0);
    },
  );

  test('LOC03 delayed reconciliation cannot erase a newer migration', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    h.api.devicesGate = Completer<void>();
    h.api.pollFailure = const ApiException(
      statusCode: 404,
      observedHttpStatus: 404,
      errorCode: 'not_found',
    );
    final poll = h.app.pollLocationMigrationNow();
    await h.api.devicesStarted.future;
    final newer = LocationMigration(
      migrationId: 'migration-2',
      deviceId: 'device-1',
      sourceLocationId: _dual.id,
      targetLocationId: _wireGuardOnly.id,
      status: LocationMigrationStatus.draining,
      retryAfterSeconds: 120,
    );
    h.app.locationMigration = newer;
    h.store.marker = const StoredLocationMigration(
      migrationId: 'migration-2',
      deviceId: 'device-1',
      targetLocationId: 'wg-only',
      userId: 'user-1',
    );
    h.api.devicesGate!.complete();
    await poll;
    expect(h.app.locationMigration, same(newer));
    expect(h.store.marker?.migrationId, 'migration-2');
  });

  test(
    'LOC03 discarded device response cannot confirm an old cached location',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.devicesGate = Completer<void>();
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      final poll = h.app.pollLocationMigrationNow();
      await h.api.devicesStarted.future;
      // Re-enrollment can retain the same logical id while invalidating reads.
      h.app.currentDeviceId = 'device-1';
      h.api.devicesGate!.complete();
      await poll;
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.store.marker, isNotNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    },
  );

  test(
    'LOC03 device mutation during durable selection cannot erase migration marker',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.store.selectedWriteGate = Completer<void>();
      h.store.selectedWriteStarted = Completer<void>();
      h.api.pollFailure = const ApiException(
        statusCode: 404,
        observedHttpStatus: 404,
        errorCode: 'not_found',
      );
      final poll = h.app.pollLocationMigrationNow();
      await h.store.selectedWriteStarted!.future;
      // The accepted device snapshot ceases to attest the current binding while
      // its confirmed location is still being written to protected storage.
      h.app.currentDeviceId = 'device-1';
      h.store.selectedWriteGate!.complete();
      await poll;
      expect(h.app.isLocationMigrationActive, isTrue);
      expect(h.store.marker, isNotNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    },
  );
  // Audit v1.3.1: a failed suspension during a location change.
  test('AUD a source tunnel that survives its stop stays connected, never '
      'orphaned in disconnecting (kill switch off)', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.connected(VpnProtocol.openVpn);
    h.app
      ..protocolPreference = VpnProtocolPreference.openVpn
      ..killSwitchEnabled = false;
    h.openVpn.tunnelSurvivesStop = true;
    expect(
      await h.app.prepareLocationChange(_openVpnOnly),
      LocationChangePreparation.confirmationRequired,
    );
    await h.app.startPreparedLocationMigration();
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.activeProtocol, VpnProtocol.openVpn);
    expect(h.app.isConnectionBusy, isFalse);
    expect(h.api.startCalls, 0);
    expect(h.app.locationMigration, isNull);
    expect(h.app.locationMigrationMessage, isNull);
    expect(h.app.locationMigrationError, isNotNull);
    expect(h.app.errorMessage, isNotNull);
  });

  test('AUD a kill switch that cannot be prepared for a location change leaves '
      'the working tunnel connected', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.connected(VpnProtocol.wireGuard);
    h.wireguard.failPrepare = true;
    expect(
      await h.app.prepareLocationChange(_wireGuardOnly),
      LocationChangePreparation.confirmationRequired,
    );
    await h.app.confirmPreparedLocationChange();
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.activeProtocol, VpnProtocol.wireGuard);
    expect(h.app.tunnelLocationId, isNot(_wireGuardOnly.id));
    expect(h.app.retainsBlockingProtection, isFalse);
    expect(h.app.pendingTargetLocation, isNull);
    expect(h.app.isConnectionBusy, isFalse);
    expect(h.wireguard.connected, isTrue);
    expect(h.wireguard.suspendCalls, 0);
    expect(h.wireguard.disconnectCalls, 0);
    expect(h.wireguard.connectCalls, 0);
    expect(
      h.app.errorMessage,
      'Windows n’a pas pu préparer ou finaliser la protection réseau WireGuard.',
    );
  });

  test(
    'AUDIT-R1 a protocol change cancels only the queued reconnect',
    () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.app.protocolPreference = VpnProtocolPreference.openVpn;
      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      await h.app.setProtocolPreference(VpnProtocolPreference.wireGuard);

      h.api.deviceAfterStart = _device(_openVpnOnly);
      h.api.pollResults = [_migration(_openVpnOnly.id)];
      await h.app.pollLocationMigrationNow();
      expect(h.app.locationMigration, isNull);
      expect(h.app.selectedLocation?.id, _openVpnOnly.id);
      expect(h.app.vpnProtocol, VpnProtocol.wireGuard);
      expect(h.openVpn.importCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
    },
  );

  // Audit v1.3.1: a Connect click during a migration is kept.
  test('AUD Connect during a migration connects once it is ready', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    h.app.protocolPreference = VpnProtocolPreference.openVpn;
    await h.app.quickConnect();
    expect(h.app.errorMessage, h.app.locationMigrationMessage);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    expect(h.openVpn.importCalls, 0);
    expect(h.app.isConnectionBusy, isFalse);

    h.api.deviceAfterStart = _device(_openVpnOnly);
    h.api.pollResults = [_migration(_openVpnOnly.id)];
    await h.app.pollLocationMigrationNow();
    for (var turn = 0; turn < 20 && h.app.isConnectionBusy; turn++) {
      await Future<void>.delayed(Duration.zero);
    }
    expect(h.app.locationMigration, isNull);
    expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    expect(h.openVpn.importCalls, 1);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.activeProtocol, VpnProtocol.openVpn);
  });

  // Audit v1.3.1: every path that keeps a migration keeps following it.
  testWidgets('AUD an explicit stop during finalization finalizes the '
      'migration again, without reconnecting', (tester) async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    h.app.protocolPreference = VpnProtocolPreference.openVpn;
    await h.app.quickConnect();
    expect(h.app.errorMessage, h.app.locationMigrationMessage);
    h.api.deviceAfterStart = _device(_openVpnOnly);
    h.api.pollResults = [_migration(_openVpnOnly.id)];
    h.store.selectedWriteGate = Completer<void>();
    h.store.selectedWriteStarted = Completer<void>();
    final poll = h.app.pollLocationMigrationNow();
    await h.store.selectedWriteStarted!.future;
    expect(h.app.canCancelConnection, isTrue);
    final stop = h.app.disconnectVpn();
    h.store.selectedWriteGate!.complete();
    h.store.selectedWriteGate = null;
    await poll;
    await stop;
    // The cancelled finalization leaves the ready migration followed.
    await tester.pump(const Duration(seconds: 3));
    await tester.pump();
    expect(h.app.locationMigration, isNull);
    expect(h.app.isLocationMigrationActive, isFalse);
    expect(h.app.selectedLocation?.id, _openVpnOnly.id);
    expect(h.store.marker, isNull);
    // The stop cancelled the reconnection the Connect click had queued.
    expect(h.openVpn.importCalls, 0);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
  });

  testWidgets('AUD a migration is still followed after two minutes, slowly', (
    tester,
  ) async {
    var now = DateTime.utc(2026, 12, 5, 12);
    final h = _Harness(now: () => now);
    await h.pendingMigration();
    final draining = LocationMigration(
      migrationId: 'migration-1',
      deviceId: 'device-1',
      sourceLocationId: _dual.id,
      targetLocationId: _openVpnOnly.id,
      status: LocationMigrationStatus.draining,
      retryAfterSeconds: 2,
    );
    h.api.pollResults = [draining];
    now = now.add(const Duration(seconds: 130));
    await h.app.pollLocationMigrationNow();
    final polls = h.api.pollCalls;
    expect(h.app.isLocationMigrationActive, isTrue);
    await tester.pump(const Duration(seconds: 5));
    expect(h.api.pollCalls, polls);
    await tester.pump(const Duration(seconds: 30));
    await tester.pump();
    expect(h.api.pollCalls, polls + 1);
    expect(h.app.isLocationMigrationActive, isTrue);
    h.dispose();
  });

  testWidgets('AUD an unreadable session postpones following a migration, '
      'never abandons it', (tester) async {
    final h = _Harness();
    await h.pendingMigration();
    h.api.pollResults = [
      LocationMigration(
        migrationId: 'migration-1',
        deviceId: 'device-1',
        sourceLocationId: _dual.id,
        targetLocationId: _openVpnOnly.id,
        status: LocationMigrationStatus.draining,
        retryAfterSeconds: 2,
      ),
    ];
    h.store.tokenUnavailable = true;
    await h.app.pollLocationMigrationNow();
    expect(h.api.pollCalls, 0);
    expect(h.app.isLocationMigrationActive, isTrue);
    expect(h.app.locationMigrationError, isNotNull);
    h.store.tokenUnavailable = false;
    await tester.pump(const Duration(seconds: 6));
    await tester.pump();
    expect(h.api.pollCalls, 1);
    h.dispose();
  });

  test('AUD a 404 over a retained kill switch no longer says the change '
      'continues', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    h.openVpn.protectionActive = true;
    h.app
      ..vpnStatus = VpnStatus.blocked
      ..errorMessage =
          'Le changement de serveur continue. Le kill switch bloque le trafic jusqu’à la reconnexion ou une déconnexion explicite.';
    h.api.pollFailure = const ApiException(
      statusCode: 404,
      observedHttpStatus: 404,
      errorCode: 'not_found',
    );
    await h.app.pollLocationMigrationNow();
    expect(h.app.locationMigration, isNull);
    expect(h.app.vpnStatus, VpnStatus.blocked);
    expect(
      h.app.errorMessage,
      'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.',
    );
    expect(h.app.canRetryConnection, isTrue);
  });

  for (final code in const [
    'location_migration_conflict',
    'location_migration_blocked',
    'target_unavailable',
  ]) {
    test('AUD a terminal $code poll error ends the migration through the '
        'device list instead of refusing connections for good', () async {
      final h = _Harness();
      addTearDown(h.dispose);
      await h.pendingMigration();
      h.api.pollFailure = ApiException(
        statusCode: 409,
        observedHttpStatus: 409,
        errorCode: code,
      );
      await h.app.pollLocationMigrationNow();
      expect(h.app.locationMigration, isNull);
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.store.marker, isNull);
      expect(h.app.selectedLocation?.id, _dual.id);
      expect(h.app.locationMigrationError, isNotNull);
      expect(h.openVpn.disconnectCalls, 0);
      expect(h.openVpn.importCalls, 0);
    });
  }

  test('AUD a terminal poll error with an unreachable device list keeps the '
      'migration', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    await h.pendingMigration();
    h.api
      ..deviceFailure = const ApiException(
        statusCode: 503,
        errorCode: 'service_unavailable',
      )
      ..pollFailure = const ApiException(
        statusCode: 409,
        observedHttpStatus: 409,
        errorCode: 'location_migration_conflict',
      );
    await h.app.pollLocationMigrationNow();
    expect(h.app.isLocationMigrationActive, isTrue);
    expect(h.store.marker, isNotNull);
  });

  testWidgets('AUD a 404 reconciliation superseded by another device list is '
      'followed again', (tester) async {
    final h = _Harness();
    await h.pendingMigration();
    h.api.devicesGate = Completer<void>();
    h.api.pollFailure = const ApiException(
      statusCode: 404,
      observedHttpStatus: 404,
      errorCode: 'not_found',
    );
    final poll = h.app.pollLocationMigrationNow();
    await h.api.devicesStarted.future;
    // Another device read (the Devices page, for example) supersedes the
    // snapshot this reconciliation waits for.
    h.app.currentDeviceId = 'device-1';
    h.api.devicesGate!.complete();
    await poll;
    expect(h.app.isLocationMigrationActive, isTrue);
    expect(h.store.marker, isNotNull);
    await tester.pump(const Duration(seconds: 31));
    await tester.pump();
    expect(h.app.locationMigration, isNull);
    expect(h.store.marker, isNull);
    expect(h.app.selectedLocation?.id, _dual.id);
    h.dispose();
  });

  test('AUD a tunnel that comes up after an unconfirmed connect never shows '
      'the location of the previous tunnel', () async {
    final h = _Harness();
    addTearDown(h.dispose);
    h.app
      ..protocolPreference = VpnProtocolPreference.wireGuard
      ..vpnProtocol = VpnProtocol.wireGuard;
    await h.app.quickConnect();
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.tunnelLocationId, _dual.id);
    await h.app.disconnectVpn();
    expect(h.app.vpnStatus, VpnStatus.disconnected);

    // The device now belongs to another location; its connect is not
    // confirmed although the runtime then reports the tunnel up.
    h.api.currentDevice = _device(_wireGuardOnly);
    h.app
      ..devices = [_device(_wireGuardOnly)]
      ..realDeviceLocation = _wireGuardOnly
      ..selectedLocation = _wireGuardOnly;
    h.wireguard.connectFailure = PlatformException(
      code: 'broker_response_timeout',
    );
    await h.app.quickConnect();
    expect(h.wireguard.connectCalls, 2);
    // The running tunnel is shown (A-PrepFail), but every native connect
    // forgets the cached location first: unknown, never the previous one.
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.activeProtocol, VpnProtocol.wireGuard);
    expect(h.app.tunnelLocationId, isNull);
  });

  test('AUD automatic never requests an OpenVPN migration after a key '
      'failure at a new location', () async {
    const otherDual = Location(
      id: 'dual-2',
      city: 'Amsterdam',
      countryCode: 'NL',
      displayName: 'Dual 2',
      supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
    );
    final h = _Harness();
    addTearDown(h.dispose);
    h.api.catalogue = const [_dual, otherDual];
    h.app
      ..locations = const [_dual, otherDual]
      ..protocolPreference = VpnProtocolPreference.automatic
      ..selectedLocation = otherDual;
    // The server still holds this device on [_dual]: the WireGuard attempt
    // failed before it could register the new location.
    h.wireguard.failPublicKey = true;
    h.api.startResult = _migration(
      otherDual.id,
      status: LocationMigrationStatus.draining,
    );
    await h.app.quickConnect();
    expect(h.wireguard.connectCalls, 0);
    expect(h.openVpn.importCalls, 0);
    expect(h.api.startCalls, 0);
    expect(h.app.isLocationMigrationActive, isFalse);
    expect(h.app.selectedLocation, same(otherDual));
    expect(h.app.vpnStatus, isNot(VpnStatus.connected));
    expect(h.app.tunnelLocationId, isNull);
  });
}

class _Api extends ApiClient {
  _Api() : super(baseUri: Uri.parse('http://synthetic.invalid/'));
  List<Location> catalogue = const [_dual, _wireGuardOnly, _openVpnOnly];
  VpnDevice? currentDevice = _device(_dual);
  VpnDevice? deviceAfterStart;
  LocationMigration? startResult;
  ApiException? pollFailure;
  // Answers of successive polls; the last one repeats.
  List<LocationMigration> pollResults = const [];
  int pollCalls = 0;
  ApiException? deviceFailure;
  ApiException? startFailure;
  int deviceCalls = 0;
  int startCalls = 0;
  Completer<void>? devicesGate;
  final devicesStarted = Completer<void>();
  @override
  Future<List<Location>> locations() async => catalogue;
  @override
  Future<Subscription> subscription(String token) async => const Subscription(
    status: SubscriptionStatus.active,
    hasAccess: true,
    renewsAutomatically: false,
    cancelAtPeriodEnd: false,
  );
  @override
  Future<DeviceList> devices(String token) async {
    deviceCalls++;
    if (!devicesStarted.isCompleted) devicesStarted.complete();
    await devicesGate?.future;
    if (deviceFailure case final failure?) throw failure;
    return DeviceList(
      limit: 2,
      devices: currentDevice == null ? const [] : [currentDevice!],
    );
  }

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    startCalls++;
    if (startFailure case final failure?) throw failure;
    if (deviceAfterStart != null) currentDevice = deviceAfterStart;
    return startResult!;
  }

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    pollCalls++;
    if (pollFailure case final failure?) throw failure;
    if (pollResults.isNotEmpty) {
      final result = pollResults.first;
      if (pollResults.length > 1) pollResults = pollResults.sublist(1);
      if (result.status == LocationMigrationStatus.ready &&
          deviceAfterStart != null) {
        currentDevice = deviceAfterStart;
      }
      return result;
    }
    throw StateError('No synthetic migration update configured');
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    currentDevice = _device(
      catalogue.firstWhere((location) => location.id == locationId),
    );
    return const DeviceConfiguration(
      deviceId: 'device-1',
      address: '10.20.0.2/24',
      dns: ['1.1.1.1'],
      serverPublicKey: 'synthetic-key',
      endpoint: '198.51.100.1:51820',
      allowedIps: ['0.0.0.0/0'],
    );
  }

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async => OpenVpnActivation(
    deviceId: 'device-1',
    protocol: 'openvpn',
    certificatePem: 'synthetic',
    caCertificatePem: 'synthetic',
    tlsCryptV2ClientKey: 'synthetic',
    endpoint: '198.51.100.1',
    dns: const ['1.1.1.1'],
    address: '10.20.0.2/24',
    serverName: 'synthetic.invalid',
    remoteCertTlsServer: true,
    ciphers: const ['AES-256-GCM'],
    notAfter: DateTime.utc(2030),
  );
}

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

  // Like every store call the controller makes, the renewal marker stays
  // in this fake: an unmocked channel would never answer in a widget test.
  @override
  Future<String?> openVpnRenewalDeviceId() async => null;
  @override
  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) async {}
  @override
  Future<void> clearOpenVpnRenewalDeviceId() async {}
  @override
  Future<String?> openVpnRenewalCsrSha256() async => null;
  StoredLocationMigration? marker;
  bool failMarkerClear = false;
  bool tokenUnavailable = false;
  Completer<void>? selectedWriteGate;
  Completer<void>? selectedWriteStarted;
  @override
  Future<String?> token() async {
    if (tokenUnavailable) throw StateError('Synthetic unreadable session');
    return 'synthetic-token';
  }

  @override
  Future<void> saveVpnProtocol(String value) async {}
  @override
  Future<void> saveSelectedLocation(String id) async {
    final started = selectedWriteStarted;
    if (started != null && !started.isCompleted) started.complete();
    await selectedWriteGate?.future;
  }

  @override
  Future<void> saveCurrentDeviceId(String id) async {}
  @override
  Future<void> clearCurrentDeviceId() async {}
  @override
  Future<void> saveLocationMigration(StoredLocationMigration value) async =>
      marker = value;
  @override
  Future<StoredLocationMigration?> locationMigration() async => marker;
  @override
  Future<void> clearLocationMigration() async {
    if (failMarkerClear) {
      throw StateError('Synthetic protected storage failure');
    }
    marker = null;
  }
}

class _WireGuard extends WireGuardBridge with NativeProtectionStatusFixture {
  @override
  Future<bool> isAmneziaWgAvailable() async => false;

  // No connect interruption here (an older service or a portable
  // copy): the caller waits for the call in flight, as before.
  @override
  Future<bool> cancelConnect() async => false;

  bool connected = false;
  bool protectionActive = false;
  bool failPrepare = false;
  bool failPublicKey = false;
  int suspendCalls = 0;
  int disconnectCalls = 0;
  int resetCalls = 0;
  int connectCalls = 0;
  @override
  Future<void> prepareNetworkProtection() async {
    if (failPrepare) {
      throw PlatformException(code: 'network_protection_failed');
    }
    protectionActive = true;
  }

  @override
  Future<void> suspendForMigration() async {
    suspendCalls++;
    connected = false;
  }

  @override
  Future<bool> isConnected() async => connected;
  @override
  Future<bool> isNetworkProtectionActive() async => protectionActive;
  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    if (failPublicKey) throw PlatformException(code: 'storage_failure');
    return 'synthetic-key';
  }

  // A confirmation that never arrives although the tunnel comes up.
  PlatformException? connectFailure;
  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connectCalls++;
    connected = true;
    protectionActive = true;
    if (connectFailure case final failure?) throw failure;
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    connected = false;
    protectionActive = false;
  }

  @override
  Future<void> resetIdentity() async => resetCalls++;
}

class _OpenVpn extends OpenVpnBridge with NativeProtectionStatusFixture {
  // No connect interruption here (an older service or a portable
  // copy): the caller waits for the call in flight, as before.
  @override
  Future<bool> cancelConnect() async => false;

  bool connected = false;
  bool protectionActive = false;
  // A stop the runtime acknowledges while its tunnel keeps running.
  bool tunnelSurvivesStop = false;
  int suspendCalls = 0;
  int disconnectCalls = 0;
  int importCalls = 0;
  @override
  Future<void> prepareNetworkProtection() async => protectionActive = true;
  @override
  Future<void> suspendForMigration() async {
    suspendCalls++;
    if (!tunnelSurvivesStop) connected = false;
  }

  @override
  Future<bool> isConnected() async => connected;
  @override
  Future<bool> isNetworkProtectionActive() async => protectionActive;
  @override
  Future<String> getOrCreateCsr({
    required String accountId,
    required String deviceId,
  }) async => 'synthetic-csr';
  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    importCalls++;
    connected = true;
    protectionActive = true;
  }

  @override
  Future<void> disconnect() async {
    disconnectCalls++;
    if (tunnelSurvivesStop) return;
    connected = false;
    protectionActive = false;
  }
}
