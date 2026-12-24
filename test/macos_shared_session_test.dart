// SPDX-License-Identifier: MPL-2.0
// macOS: WireGuard and OpenVPN share one VPN session, whose owner changes
// only while no engine runs, and which a Disconnect of its owner releases
// with its kill switch. Synthetic values only.

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'automatic_protocol_test.dart' as automatic;
import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

const _location = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);

class _Session {
  VpnProtocol? owner;
  VpnProtocol? engine;
  final log = <String>[];

  void prepare(VpnProtocol family) {
    log.add('${family.name}.prepare');
    if (engine == null) owner = family;
  }

  void suspend(VpnProtocol family) {
    log.add('${family.name}.suspend');
    engine = null;
  }

  void connect(VpnProtocol family) {
    log.add('${family.name}.connect');
    owner = family;
    engine = family;
  }

  void disconnect(VpnProtocol family) {
    log.add('${family.name}.disconnect');
    if (owner != family) return;
    log.add('released');
    owner = null;
    engine = null;
  }

  NetworkProtectionStatus status(VpnProtocol family) => NetworkProtectionStatus(
    active: owner == family,
    killSwitch: true,
    phase: owner != family
        ? 'inactive'
        : engine == null
        ? 'prepared'
        : 'tunnel',
  );
}

class _WireGuard extends automatic.AutomaticWireGuard {
  _WireGuard(this.session);
  final _Session session;
  static const _family = VpnProtocol.wireGuard;

  @override
  Future<bool> isConnected() async => session.engine == _family;
  @override
  Future<VpnProtocol?> activeProtocol() async => session.engine;
  @override
  Future<bool> isNetworkProtectionActive() async => session.owner == _family;
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      session.status(_family);
  @override
  Future<void> prepareNetworkProtection() async => session.prepare(_family);
  @override
  Future<void> suspendForMigration() async => session.suspend(_family);
  @override
  Future<void> connect(DeviceConfiguration configuration) async =>
      session.connect(_family);
  @override
  Future<void> disconnect() async => session.disconnect(_family);
}

class _OpenVpn extends automatic.AutomaticOpenVpn {
  _OpenVpn(this.session);
  final _Session session;
  bool importFails = false;
  static const _family = VpnProtocol.openVpn;

  @override
  Future<bool> isAvailable() async => true;
  @override
  Future<bool> isConnected() async => session.engine == _family;
  @override
  Future<bool> isNetworkProtectionActive() async => session.owner == _family;
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      session.status(_family);
  @override
  Future<void> prepareNetworkProtection() async => session.prepare(_family);
  @override
  Future<void> suspendForMigration() async => session.suspend(_family);
  @override
  Future<String> renewCsr({
    required String accountId,
    required String deviceId,
  }) async => 'csr-not-logged';
  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    if (importFails) {
      throw PlatformException(code: 'openvpn_connection_timeout');
    }
    session.connect(_family);
  }

  @override
  Future<void> disconnect() async => session.disconnect(_family);
  // As in the extension, only the engine stops with its profile.
  @override
  Future<void> deleteProfile() async {
    if (session.engine == _family) session.engine = null;
  }
}

class _Api extends fixtures.ProbeApi {
  /// The session each request finds: its owner, and whether an engine runs.
  void Function()? onRequest;

  /// The OpenVPN profile keeps the device on its server.
  bool locked = false;
  bool refusesRevocation = false;

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async {
    onRequest?.call();
    if (refusesRevocation) {
      throw const ApiException(
        statusCode: 503,
        observedHttpStatus: 503,
        errorCode: 'server_error',
      );
    }
    locked = false;
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) {
    onRequest?.call();
    if (locked) {
      throw const ApiException(
        statusCode: 409,
        observedHttpStatus: 409,
        errorCode: 'device_location_locked',
      );
    }
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<OpenVpnActivation> renewOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) {
    onRequest?.call();
    return createOpenVpnProfile(
      token: token,
      deviceId: deviceId,
      csrPem: csrPem,
    );
  }
}

({AppController app, _Session session, _Api api, _OpenVpn openVpn}) _running(
  VpnProtocol engine,
) {
  final session = _Session()
    ..owner = engine
    ..engine = engine;
  final api = _Api();
  final openVpn = _OpenVpn(session);
  final app =
      AppController(
          api: api,
          store: fixtures.ProbeStore(),
          window: fixtures.ProbeWindow(),
          wireguard: _WireGuard(session),
          openVpn: openVpn,
        )
        ..profile = fixtures.account
        ..locations = const [_location]
        ..selectedLocation = _location
        ..isLoadingLocations = false
        ..currentDeviceId = fixtures.device.deviceId
        ..devices = const [fixtures.device]
        ..realDeviceLocation = _location
        ..openVpnRuntimeAvailable = true
        ..activeProtocol = engine
        ..vpnProtocol = engine
        ..killSwitchEnabled = true;
  addTearDown(app.dispose);
  return (app: app, session: session, api: api, openVpn: openVpn);
}

void main() {
  setUp(() => withHostPlatform(HostPlatform.macos));

  test(
    'an OpenVPN renewal over a WireGuard tunnel keeps the session',
    () async {
      final h = _running(VpnProtocol.wireGuard);
      h.app
        ..protocolPreference = VpnProtocolPreference.openVpn
        ..vpnStatus = VpnStatus.connected;
      NetworkProtectionStatus? duringRequest;
      h.api.onRequest = () =>
          duringRequest = h.session.status(VpnProtocol.openVpn);

      await h.app.renewOpenVpnProfile();

      expect(h.session.log, isNot(contains('released')));
      expect(h.session.log, contains('wireGuard.suspend'));
      // The request leaves through the relay of a standby that blocks.
      expect(duringRequest?.blocksTraffic, isTrue);
      expect(duringRequest?.phase, 'prepared');
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.activeProtocol, VpnProtocol.openVpn);
    },
  );

  test('a renewal that fails after it stopped a WireGuard tunnel stays '
      'blocked', () async {
    final h = _running(VpnProtocol.wireGuard);
    h.app
      ..protocolPreference = VpnProtocolPreference.openVpn
      ..vpnStatus = VpnStatus.connected;
    h.openVpn.importFails = true;

    await h.app.renewOpenVpnProfile();

    expect(h.session.log, isNot(contains('released')));
    expect(h.app.vpnStatus, VpnStatus.blocked);
    expect(h.app.canDisconnectVpn, isTrue);
    await h.app.disconnectVpn();
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    expect(h.session.owner, isNull);
  });

  test(
    'a WireGuard connection over an OpenVPN tunnel keeps the session',
    () async {
      final h = _running(VpnProtocol.openVpn);
      // The window lost the state of a tunnel that still runs.
      h.app
        ..protocolPreference = VpnProtocolPreference.wireGuard
        ..vpnProtocol = VpnProtocol.wireGuard
        ..vpnStatus = VpnStatus.disconnected;
      NetworkProtectionStatus? duringRequest;
      h.api.onRequest = () =>
          duringRequest = h.session.status(VpnProtocol.wireGuard);

      await h.app.quickConnect();

      expect(h.session.log, isNot(contains('released')));
      expect(h.session.log, contains('openVpn.suspend'));
      expect(duringRequest?.blocksTraffic, isTrue);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.activeProtocol, VpnProtocol.wireGuard);
    },
  );

  group('a WireGuard connection that gives the OpenVPN profile back', () {
    for (final revoked in [true, false]) {
      for (final blocked in [true, false]) {
        test('keeps the kill switch of a tunnel that the extension has just '
            'resumed (from a blocked window: $blocked, profile given back: '
            '$revoked)', () async {
          final h = _running(VpnProtocol.openVpn);
          h.api
            ..locked = true
            ..refusesRevocation = !revoked;
          h.session.engine = null;
          h.app
            ..automaticReconnectEnabled = false
            ..vpnStatus = VpnStatus.connected;
          if (blocked) {
            await h.app.checkTunnelHealthNow();
            await h.app.checkTunnelHealthNow();
            expect(h.app.vpnStatus, VpnStatus.blocked);
          } else {
            h.app
              ..activeProtocol = null
              ..vpnStatus = VpnStatus.disconnected;
          }
          h.app
            ..protocolPreference = VpnProtocolPreference.wireGuard
            ..vpnProtocol = VpnProtocol.wireGuard;
          // The window has not seen it yet.
          h.session.engine = VpnProtocol.openVpn;
          final blocking = <bool>[];
          h.api.onRequest = () => blocking.add(
            VpnProtocol.values.any(
              (family) => h.session.status(family).blocksTraffic,
            ),
          );

          await (blocked ? h.app.retryConnection() : h.app.quickConnect());

          expect(h.session.log, contains('openVpn.suspend'));
          expect(h.session.log, isNot(contains('released')));
          // The first request may still find the tunnel up.
          expect(blocking.skip(1), everyElement(isTrue));
          expect(h.session.owner, VpnProtocol.wireGuard);
          expect(
            h.app.vpnStatus,
            revoked ? VpnStatus.connected : VpnStatus.blocked,
          );
          expect(h.app.activeProtocol, revoked ? VpnProtocol.wireGuard : null);
        });
      }
    }
  });
}
