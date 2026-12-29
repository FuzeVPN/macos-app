// SPDX-License-Identifier: MPL-2.0
// macOS: WireGuard and OpenVPN share one VPN session, whose owner changes
// only while no engine runs, and which a Disconnect of its owner releases
// with its kill switch. Synthetic values only.

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';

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
  bool foreign = false;
  void Function()? afterRelease;
  int presenceReads = 0;
  final log = <String>[];

  bool hasProtection(VpnProtocol family) {
    presenceReads++;
    return owner == family;
  }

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
    final callback = afterRelease;
    afterRelease = null;
    callback?.call();
  }

  NetworkProtectionStatus status(VpnProtocol family) => NetworkProtectionStatus(
    active: owner == family,
    ownedByAnotherUser: owner == family && foreign,
    killSwitch: true,
    killSwitchVerified: owner == family,
    sessionGeneration: foreign ? 'replacement' : 'session',
    appliedSplitMode: 'off',
    hasRouteExceptions: false,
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
  Future<bool> isNetworkProtectionActive() async =>
      session.hasProtection(_family);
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
  bool promotionFails = false;
  static const _family = VpnProtocol.openVpn;

  @override
  Future<bool> isAvailable() async => true;
  @override
  Future<bool> isConnected() async => session.engine == _family;
  @override
  Future<bool> isNetworkProtectionActive() async =>
      session.hasProtection(_family);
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
    if (promotionFails) {
      session.suspend(_family);
      // The runner retired the unprotected session after suspending Core.
      session.owner = null;
      throw PlatformException(code: 'openvpn_local_identity_failed');
    }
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

class _NoReconnectStore extends fixtures.ProbeStore {
  @override
  Future<SecuritySettings> securitySettings() async => const SecuritySettings(
    killSwitch: true,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: false,
  );
}

class _SuspendingWireGuard extends _WireGuard {
  _SuspendingWireGuard(super.session);

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (session.engine == VpnProtocol.wireGuard) {
      session.suspend(VpnProtocol.wireGuard);
    }
    return super.networkProtectionStatus();
  }
}

class _RecoveringWireGuard extends _WireGuard {
  _RecoveringWireGuard(super.session);
  bool _fail = true;
  bool _oldSnapshot = true;

  @override
  Future<bool> isConnected() async {
    if (_fail) {
      _fail = false;
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isConnected();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (!_oldSnapshot) return super.networkProtectionStatus();
    _oldSnapshot = false;
    // This parallel query sampled the session before OpenVPN took over.
    return const NetworkProtectionStatus(
      active: true,
      phase: 'tunnel',
      killSwitch: false,
      sessionOwner: 'wireguard',
      sessionGeneration: 'old-session',
    );
  }
}

class _ChangingOpenVpn extends _OpenVpn {
  _ChangingOpenVpn(
    super.session, {
    this.afterCheck = false,
    this.healthy = true,
  });
  final bool afterCheck;
  final bool healthy;

  @override
  Future<bool> isConnected() async {
    final before = session.engine == VpnProtocol.openVpn;
    if (session.engine == VpnProtocol.wireGuard) {
      session.connect(VpnProtocol.openVpn);
    }
    if (afterCheck) return before && healthy;
    return super.isConnected();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (session.engine != VpnProtocol.openVpn) {
      return super.networkProtectionStatus();
    }
    return const NetworkProtectionStatus(
      active: true,
      phase: 'tunnel',
      ownedByAnotherUser: true,
      killSwitch: false,
      sessionOwner: 'openvpn',
      sessionGeneration: 'other-session',
      appliedSplitMode: 'off',
      hasRouteExceptions: false,
    );
  }
}

void main() {
  setUp(() => withHostPlatform(HostPlatform.macos));

  for (final first in [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
    final next = first == VpnProtocol.wireGuard
        ? VpnProtocol.openVpn
        : VpnProtocol.wireGuard;
    for (final result in [
      'runtime_owned_by_another_user',
      'runtime_status_unavailable',
      'connection_cancelled',
      'broker_response_timeout',
      null,
    ]) {
      test(
        'disconnect ${first.name} leaves a replacement alone ($result)',
        () async {
          final h = _running(first);
          h.app.vpnStatus = VpnStatus.connected;
          h.session.afterRelease = () {
            h.session
              ..foreign = true
              ..connect(next);
            if (result != null) throw PlatformException(code: result);
          };
          await h.app.disconnectVpn();
          expect(h.session.log, [
            '${first.name}.disconnect',
            'released',
            '${next.name}.connect',
          ]);
          expect(h.session.engine, next);
          // Only a lost reply needs recovery from the single-family bit.
          expect(
            h.session.presenceReads,
            result == 'broker_response_timeout' ? 1 : 0,
          );
          expect(h.app.activeProtocol, next);
          expect(h.app.usesAnotherAccountsVpn, isTrue);
          expect(h.app.vpnStatus, VpnStatus.connected);
          // A new explicit action can target the other desktop's session.
          await h.app.disconnectVpn();
          expect(h.session.log.skip(3), [
            '${next.name}.disconnect',
            'released',
          ]);
          expect(h.session.engine, isNull);
          expect(h.app.vpnStatus, VpnStatus.disconnected);
        },
      );
    }
  }

  test(
    'failed identity promotion preserves the OpenVPN error after retirement',
    () async {
      final h = _running(VpnProtocol.openVpn);
      h.app
        ..killSwitchEnabled = false
        ..protocolPreference = VpnProtocolPreference.openVpn
        ..vpnStatus = VpnStatus.connected;
      h.openVpn.promotionFails = true;
      await h.app.renewOpenVpnProfile();
      expect(h.session.log, [
        'openVpn.disconnect',
        'released',
        'openVpn.connect',
        'openVpn.suspend',
      ]);
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.canDisconnectVpn, isFalse);
      expect(
        h.app.errorMessage,
        openVpnPlatformErrorMessage('openvpn_local_identity_failed'),
      );
    },
  );

  test('audit shared - a protocol change between reads must never trigger '
      'Disconnect', () async {
    final session = _Session()..connect(VpnProtocol.wireGuard);
    final app = AppController(
      api: _Api(),
      store: fixtures.ProbeStore(),
      window: fixtures.ProbeWindow(),
      wireguard: _WireGuard(session),
      openVpn: _ChangingOpenVpn(session),
    );
    addTearDown(app.dispose);
    await app.initialize();
    expect(session.log, ['wireGuard.connect', 'openVpn.connect']);
    expect(session.engine, VpnProtocol.openVpn);
    expect(app.usesAnotherAccountsVpn, isTrue);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.openVpn);
  });

  test('startup recovery resolves conflicting snapshots', () async {
    final session = _Session()..connect(VpnProtocol.wireGuard);
    final app = AppController(
      api: _Api(),
      store: fixtures.ProbeStore(),
      window: fixtures.ProbeWindow(),
      wireguard: _RecoveringWireGuard(session),
      openVpn: _ChangingOpenVpn(session),
    );
    addTearDown(app.dispose);
    await app.initialize();
    expect(session.log, ['wireGuard.connect', 'openVpn.connect']);
    expect(app.usesAnotherAccountsVpn, isTrue);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.openVpn);
  });

  test('an engine suspended after its health check is not connected', () async {
    final session = _Session()..connect(VpnProtocol.wireGuard);
    final app = AppController(
      api: _Api(),
      store: _NoReconnectStore(),
      window: fixtures.ProbeWindow(),
      wireguard: _SuspendingWireGuard(session),
      openVpn: _OpenVpn(session),
    );
    addTearDown(app.dispose);
    final statuses = <VpnStatus>[];
    app.addListener(() => statuses.add(app.vpnStatus));
    await app.initialize();
    expect(statuses, isNot(contains(VpnStatus.connected)));
    expect(app.vpnStatus, VpnStatus.blocked);
    expect(app.activeProtocol, isNull);
    expect(session.log, isNot(contains('released')));
  });

  for (final healthy in [true, false]) {
    test('owner changes after health reads (healthy: $healthy)', () async {
      final session = _Session()..connect(VpnProtocol.wireGuard);
      final app = AppController(
        api: _Api(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: _WireGuard(session),
        openVpn: _ChangingOpenVpn(session, afterCheck: true, healthy: healthy),
      );
      addTearDown(app.dispose);
      await app.initialize();
      expect(session.log, ['wireGuard.connect', 'openVpn.connect']);
      expect(app.usesAnotherAccountsVpn, isTrue);
      expect(app.vpnStatus, healthy ? VpnStatus.connected : VpnStatus.error);
      expect(app.activeProtocol, healthy ? VpnProtocol.openVpn : null);
    });
  }

  test('a cancelled removal resolves a newly switched session', () async {
    final session = _Session();
    final app = AppController(
      api: _Api(),
      store: fixtures.ProbeStore(),
      window: fixtures.ProbeWindow(),
      wireguard: _WireGuard(session),
      openVpn: _ChangingOpenVpn(session, afterCheck: true),
    );
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.canUninstallNetworkExtension, isTrue);
    session.connect(VpnProtocol.wireGuard);
    await app.uninstallNetworkExtension();
    expect(session.log, ['wireGuard.connect', 'openVpn.connect']);
    expect(app.usesAnotherAccountsVpn, isTrue);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.openVpn);
  });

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
