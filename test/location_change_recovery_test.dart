// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'location_migration_test.dart'
    show
        MigrationApi,
        MigrationOpenVpn,
        MigrationStore,
        MigrationWireGuard,
        frankfurt1,
        frankfurt2,
        testProfile;
import 'support/desktop_platforms.dart';

void main() {
  for (final host in HostPlatform.values) {
    test('${host.name}: a server change leaves on a connection opened after '
        'the tunnel was suspended', () async {
      withHostPlatform(host);
      final log = <String>[];
      final api = _Api(log, device: _device(frankfurt1))
        ..startResult = _migration('draining');
      final openVpn = _OpenVpn(log)..connected = true;
      final controller = _controller(api: api, openVpn: openVpn);
      addTearDown(controller.dispose);

      await controller.prepareLocationChange(frankfurt2);
      await controller.startPreparedLocationMigration();

      final sent = log.indexOf('migration');
      expect(log.indexOf('suspend'), isNonNegative);
      expect(sent, greaterThan(log.indexOf('suspend')));
      expect(log.sublist(log.indexOf('suspend'), sent), contains('reset'));
    });
  }

  test('a change that ended at once keeps the notice of the connection that '
      'failed after it', () async {
    final api = _Api([], device: _device(frankfurt1))
      ..startResult = _migration('ready')
      ..deviceAfterStart = _device(frankfurt2);
    final openVpn = _OpenVpn([])
      ..connected = true
      ..failImports = true;
    final controller = _controller(api: api, openVpn: openVpn);
    addTearDown(controller.dispose);

    await controller.prepareLocationChange(frankfurt2);
    await controller.confirmPreparedLocationChange();

    expect(openVpn.importCalls, 1);
    expect(controller.isLocationMigrationActive, isFalse);
    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(
      controller.errorMessage,
      'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.',
    );
  });

  test('a change still in progress says that it continues', () async {
    final api = _Api([], device: _device(frankfurt1))
      ..startResult = _migration('draining');
    final openVpn = _OpenVpn([])..connected = true;
    final controller = _controller(api: api, openVpn: openVpn);
    addTearDown(controller.dispose);

    await controller.prepareLocationChange(frankfurt2);
    await controller.confirmPreparedLocationChange();

    expect(controller.isLocationMigrationActive, isTrue);
    expect(controller.vpnStatus, VpnStatus.blocked);
    expect(
      controller.errorMessage,
      startsWith('Le changement de serveur continue.'),
    );
  });

  for (final host in HostPlatform.values) {
    test('${host.name}: a request that never left is no pending change', () async {
      withHostPlatform(host);
      final api = _Api([], device: _device(frankfurt1))
        ..startError = const ApiException(
          statusCode: 503,
          errorCode: 'api_resolution_unavailable',
          localErrorCode: 'network_timeout',
        );
      final openVpn = _OpenVpn([])..connected = true;
      final controller = _controller(api: api, openVpn: openVpn);
      addTearDown(controller.dispose);

      await controller.prepareLocationChange(frankfurt2);
      await controller.confirmPreparedLocationChange();

      expect(controller.locationMigrationMessage, isNull);
      expect(
        controller.locationMigrationError,
        startsWith('La tentative de connexion réseau a échoué.'),
      );
      expect(controller.isLocationMigrationActive, isFalse);
      expect(controller.pendingTargetLocation, isNull);
    });

    for (final protocol in [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
      test('${host.name}: a refused change is no longer told after a '
          '${protocol.name} connection', () async {
        withHostPlatform(host);
        final api = _Api([], device: _device(frankfurt1))
          ..startError = const ApiException(
            statusCode: 503,
            errorCode: 'target_unavailable',
            observedHttpStatus: 503,
          );
        final openVpn = _OpenVpn([])..connected = true;
        final controller = _controller(api: api, openVpn: openVpn);
        addTearDown(controller.dispose);
        await controller.prepareLocationChange(frankfurt2);
        await controller.confirmPreparedLocationChange();
        expect(controller.locationMigrationError, isNotNull);

        await controller.disconnectVpn();
        controller
          ..vpnProtocol = protocol
          ..protocolPreference = protocol == VpnProtocol.openVpn
              ? VpnProtocolPreference.openVpn
              : VpnProtocolPreference.wireGuard;
        await controller.selectLocation(frankfurt1);
        await controller.toggleConnection();

        expect(controller.vpnStatus, VpnStatus.connected);
        expect(controller.activeProtocol, protocol);
        expect(controller.locationMigrationError, isNull);
        expect(controller.locationMigrationMessage, isNull);
      });
    }
  }

  test('choosing a WireGuard server drops the notice of a past change', () async {
    final api = _Api([], device: _device(frankfurt1));
    final controller = _controller(api: api, connected: false)
      ..vpnProtocol = VpnProtocol.wireGuard
      ..locationMigrationError = 'Le serveur cible est indisponible.';
    addTearDown(controller.dispose);

    expect(
      await controller.prepareLocationChange(frankfurt2),
      LocationChangePreparation.selectedLocally,
    );
    expect(controller.locationMigrationError, isNull);
  });

  test('a change whose device was removed never refuses connections', () async {
    final api = _Api([], device: _device(frankfurt1))
      ..startResult = _migration('draining');
    final store = _Store()..forgetGate = Completer<void>();
    final controller = _controller(api: api, store: store);
    addTearDown(controller.dispose);
    await controller.prepareLocationChange(frankfurt2);
    await controller.confirmPreparedLocationChange();
    expect(controller.isLocationMigrationActive, isTrue);

    // Another client removed the device, and a second list overtakes the
    // first while the binding is being erased.
    api.device = null;
    final first = controller.refreshDevices();
    await pumpEventQueue();
    expect(controller.currentDeviceId, isNull);
    final second = controller.refreshDevices();
    await pumpEventQueue();
    store.forgetGate!.complete();
    await Future.wait([first, second]);

    expect(controller.isLocationMigrationActive, isFalse);
    expect(store.marker, isNull);
    expect(
      controller.errorMessage,
      isNot(startsWith('Le changement de serveur continue')),
    );
  });

  test('an expired session is not told once the account is back', () async {
    final api = _Api([], device: _device(frankfurt1))
      ..startResult = _migration('draining')
      ..migrationPollFailure = const ApiException(
        statusCode: 401,
        errorCode: 'unauthorized',
        observedHttpStatus: 401,
      );
    final store = _Store();
    final controller = _controller(api: api, store: store, connected: false);
    addTearDown(controller.dispose);
    await controller.prepareLocationChange(frankfurt2);
    await controller.startPreparedLocationMigration();
    await controller.pollLocationMigrationNow();
    expect(controller.profile, isNull);
    expect(
      controller.locationMigrationError,
      'Votre session a expiré. Connectez-vous de nouveau.',
    );

    // The next account has no server change to resume.
    store.marker = null;
    expect(
      await controller.signIn(email: 'b@example.invalid', password: 's'),
      isTrue,
    );
    expect(controller.profile, isNotNull);
    expect(controller.locationMigrationError, isNull);
  });

  test('a long wait requested by the server is shortened, not refused', () {
    LocationMigration read(Object? seconds) => LocationMigration.fromJson({
      'migration_id': 'migration-1',
      'device_id': 'device-1',
      'source_location_id': 'frankfurt-01',
      'target_location_id': 'frankfurt-02',
      'status': 'draining',
      'retry_after_seconds': seconds,
    }, expectedDeviceId: 'device-1');

    expect(read(120).retryAfterSeconds, 120);
    expect(read(121).retryAfterSeconds, 120);
    expect(read(86400).retryAfterSeconds, 120);
    expect(() => read(-1), throwsFormatException);
  });
}

LocationMigration _migration(
  String status, {
  String source = 'frankfurt-01',
  String target = 'frankfurt-02',
}) => LocationMigration.fromJson({
  'migration_id': 'migration-1',
  'device_id': 'device-1',
  'source_location_id': source,
  'target_location_id': target,
  'status': status,
  'retry_after_seconds': 2,
}, expectedDeviceId: 'device-1');

VpnDevice _device(Location? location) => VpnDevice(
  deviceId: 'device-1',
  name: 'FuzeVPN',
  location: location,
  createdAt: DateTime.utc(2026, 8, 20),
);

/// Connected with OpenVPN at the location of the device, unless
/// [connected] says otherwise.
AppController _controller({
  required MigrationApi api,
  MigrationStore? store,
  MigrationWireGuard? wireguard,
  MigrationOpenVpn? openVpn,
  bool connected = true,
}) =>
    AppController(
        api: api,
        store: store ?? MigrationStore(),
        wireguard: wireguard ?? _WireGuard(),
        openVpn: openVpn ?? MigrationOpenVpn(),
      )
      ..profile = testProfile
      ..locations = const [frankfurt1, frankfurt2]
      ..selectedLocation = frankfurt1
      ..currentDeviceId = 'device-1'
      ..devices = [api.device!]
      ..realDeviceLocation = api.device!.location
      ..isLoadingLocations = false
      ..openVpnRuntimeAvailable = true
      ..protocolPreference = VpnProtocolPreference.openVpn
      ..vpnProtocol = VpnProtocol.openVpn
      ..vpnStatus = connected ? VpnStatus.connected : VpnStatus.disconnected
      ..activeProtocol = connected ? VpnProtocol.openVpn : null;

class _Api extends MigrationApi {
  _Api(this.log, {super.device});

  final List<String> log;

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async => const AuthSession(accessToken: 'synthetic');

  @override
  Future<UserProfile> me(String token) async => testProfile;

  @override
  void resetConnections() {
    log.add('reset');
    super.resetConnections();
  }

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) {
    log.add('migration');
    return super.startLocationMigration(
      token: token,
      deviceId: deviceId,
      locationId: locationId,
    );
  }
}

class _Store extends MigrationStore {
  Completer<void>? forgetGate;

  @override
  Future<void> saveToken(String value) async {}
  @override
  Future<void> clearToken() async {}
  @override
  Future<void> clearCurrentDeviceId() async => forgetGate?.future;
}

class _WireGuard extends MigrationWireGuard {
  @override
  Future<void> prepareIdentityForAccount(String accountId) async {}
}

class _OpenVpn extends MigrationOpenVpn {
  _OpenVpn(this.log);

  final List<String> log;
  bool failImports = false;

  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    if (!failImports) return super.importAndConnect(activation);
    importCalls++;
    throw PlatformException(code: 'openvpn_connection_timeout');
  }

  @override
  Future<void> suspendForMigration() {
    log.add('suspend');
    return super.suspendForMigration();
  }
}
