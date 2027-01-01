// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';
import 'support/device_server.dart' show serverA;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  for (final fromCache in [true, false]) {
    final code = fromCache
        ? 'openvpn_profile_rejected'
        : 'openvpn_profile_crypto_failed';
    testWidgets('macOS stops automatic OpenVPN retries after $code', (
      tester,
    ) async {
      final h = await _connected();
      try {
        h.engine
          ..connected = false
          ..cached = fromCache
          ..failure = code;
        await _elapse(tester, 30);
        expect(h.engine.replays, 1);
        expect(h.api.profiles, fromCache ? 0 : 1);
        expect(h.app.vpnStatus, VpnStatus.blocked);
        expect(h.app.errorMessage, openVpnPlatformErrorMessage(code));
        expect(h.app.canRetryWhileBlocked, isTrue);

        h.engine.confirmed = false;
        await _elapse(tester, 12);
        expect(h.app.vpnStatus, VpnStatus.error);
        expect(h.app.canRetryWhileBlocked, isFalse);
        h.engine.confirmed = true;
        await h.window.listener!(WindowsConnectivityEvent.systemResumed);
        await _elapse(tester, 360);
        expect(h.engine.replays, 1);
        expect(h.api.profiles, fromCache ? 0 : 1);
        expect(h.app.vpnStatus, VpnStatus.blocked);
        expect(h.app.errorMessage, openVpnPlatformErrorMessage(code));

        h.api.replaceProfile = true;
        await h.app.retryConnection();
        expect(h.api.profiles, fromCache ? 1 : 2);
        expect(h.engine.importCalls, 1);
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.app.activeProtocol, VpnProtocol.openVpn);
        h.engine
          ..cached = true
          ..connected = false;
        await _elapse(tester, 30);
        expect(h.engine.replays, 2);
        expect(h.app.vpnStatus, VpnStatus.connected);
      } finally {
        h.app.dispose();
      }
    });
  }

  testWidgets('macOS keeps retrying after an OpenVPN timeout', (tester) async {
    final h = await _connected();
    try {
      h.engine
        ..connected = false
        ..failure = 'openvpn_connection_timeout';
      await _elapse(tester, 60);
      expect(h.engine.replays, greaterThan(1));
      expect(h.app.vpnStatus, VpnStatus.blocked);
    } finally {
      h.app.dispose();
    }
  });

  for (final code in [
    'openvpn_no_server_response',
    'openvpn_connection_timeout',
  ]) {
    testWidgets('a new profile is asked for when no server answers the saved '
        'one ($code)', (tester) async {
      final h = await _connected();
      try {
        h.api.replaceProfile = true;
        h.engine
          ..connected = false
          ..failure = code;
        await _elapse(tester, 30);
        expect(h.engine.replays, 1);
        expect(h.api.profiles, 1);
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.app.activeProtocol, VpnProtocol.openVpn);
        expect(h.engine.releases, 0);
      } finally {
        h.app.dispose();
      }
    });
  }

  testWidgets('the window still names the server when it answers again after '
      'that request', (tester) async {
    final h = await _connected();
    try {
      await h.app.selectLocation(serverA);
      await _elapse(tester, 1);
      await h.app.disconnectVpn();
      await h.app.quickConnect();
      expect(h.app.tunnelLocationId, serverA.id);
      final replays = h.engine.replays;
      h.api.profiles = 0;
      h.engine
        ..connected = false
        ..failure = 'openvpn_no_server_response';
      for (var second = 0; second < 60 && h.api.profiles == 0; second++) {
        await _elapse(tester, 1);
      }
      await _elapse(tester, 3);
      expect(h.api.profiles, 1);
      expect(h.app.vpnStatus, VpnStatus.blocked);

      h.engine.failure = null;
      await _elapse(tester, 60);
      expect(h.engine.replays, replays + 2);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.tunnelLocationId, serverA.id);
    } finally {
      h.app.dispose();
    }
  });

  testWidgets('an attempt that ended as cancelled leaves the saved profile to '
      'the next one, without the service', (tester) async {
    // The window opened over the tunnel: it does not know its server.
    final h = await _connected();
    try {
      h.engine
        ..connected = false
        ..failure = connectionCancelledCode;
      await _elapse(tester, 20);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.tunnelLocationId, isNull);

      h.api.unreachable = true;
      h.engine.failure = null;
      await _elapse(tester, 60 * 6);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.errorMessage, isNull);
      expect(h.engine.importCalls, 0);
    } finally {
      h.app.dispose();
    }
  });

  testWidgets('Windows asks for the profile again after a failure on the same '
      'server, chosen again', (tester) async {
    withHostPlatform(HostPlatform.windows);
    final h = await _connected(killSwitch: false);
    try {
      await h.app.selectLocation(serverA);
      await h.app.disconnectVpn();
      await h.app.quickConnect();
      expect(h.app.tunnelLocationId, serverA.id);
      h.api.profiles = 0;
      h.engine
        ..connected = false
        ..protectionActive = false
        ..failure = 'openvpn_no_server_response';
      await _elapse(tester, 12);
      await h.app.prepareLocationChange(serverA);
      unawaited(h.app.quickConnect());
      await _elapse(tester, 4);
      expect(h.api.profiles, 1);
      h.api.replaceProfile = true;
      await _elapse(tester, 60);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.api.profiles, 2);
    } finally {
      h.app.dispose();
    }
  });

  testWidgets('a lasting silence is tried with the saved profile every other '
      'time', (
    tester,
  ) async {
    final h = await _connected();
    try {
      h.engine
        ..connected = false
        ..failure = 'openvpn_no_server_response';
      await _elapse(tester, 60 * 60);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.engine.replays, greaterThan(5));
      expect(h.api.profiles, closeTo(h.engine.replays, 1));
      expect(h.engine.releases, 0);

      // Without the service, the saved profile still connects.
      h.api.unreachable = true;
      h.engine.failure = null;
      await _elapse(tester, 60 * 11);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.engine.importCalls, 0);
    } finally {
      h.app.dispose();
    }
  });

  testWidgets('a computer removed from the account is not added again by that '
      'request', (tester) async {
    final h = await _connected();
    try {
      h.api.removed = true;
      h.engine
        ..connected = false
        ..failure = 'openvpn_no_server_response';
      await _elapse(tester, 60 * 11);
      expect(h.api.enrollments, 0);
      expect(
        h.app.deviceEnrollmentIssue?.message,
        startsWith('Cet appareil a été retiré de votre compte.'),
      );
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.engine.releases, 0);
    } finally {
      h.app.dispose();
    }
  });

  testWidgets('a refusal without a retained session leaves no block', (
    tester,
  ) async {
    final h = await _connected(killSwitch: false);
    try {
      h.engine
        ..connected = false
        ..failure = 'openvpn_profile_rejected';
      await _elapse(tester, 60);
      expect(h.engine.replays, 1);
      expect(h.api.profiles, 0);
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.reconnectsByItself, isFalse);
      expect(h.app.canRetryConnection, isTrue);
      expect(
        h.app.errorMessage,
        openVpnPlatformErrorMessage('openvpn_profile_rejected'),
      );
    } finally {
      h.app.dispose();
    }
  });
}

Future<void> _elapse(WidgetTester tester, int seconds) async {
  for (var i = 0; i < seconds; i++) {
    await tester.pump(const Duration(seconds: 1));
  }
}

Future<({AppController app, _Engine engine, ProbeWindow window, _Api api})>
_connected({bool killSwitch = true}) async {
  final engine = _Engine()
    ..connected = true
    ..appliedKillSwitch = killSwitch
    ..protectionActive = killSwitch;
  final window = ProbeWindow();
  final api = _Api();
  final app = AppController(
    api: api,
    store: _Store()..killSwitchSetting = killSwitch,
    wireguard: ProbeWireGuard()..appliedKillSwitch = killSwitch,
    openVpn: engine,
    window: window,
    updates: _NoUpdates(),
  );
  await app.initialize();
  expect(app.activeProtocol, VpnProtocol.openVpn);
  return (app: app, engine: engine, window: window, api: api);
}

class _Engine extends ProbeOpenVpn {
  int replays = 0;

  /// How often the session was ended, with its kill switch.
  int releases = 0;
  bool cached = true;
  bool confirmed = true;
  String? failure;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    final status = await super.networkProtectionStatus();
    return confirmed ? status : status.withoutConfirmation();
  }

  @override
  Future<bool> isAvailable() async => true;

  @override
  Future<void> disconnect() {
    releases++;
    return super.disconnect();
  }

  @override
  Future<bool> reconnect() async {
    replays++;
    if (!cached) return false;
    if (failure case final code?) throw PlatformException(code: code);
    return connected = true;
  }

  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    if (activation.certificatePem == 'new-certificate') failure = null;
    if (failure case final code?) throw PlatformException(code: code);
    await super.importAndConnect(activation);
  }
}

class _Api extends ProbeApi {
  int profiles = 0;
  bool replaceProfile = false;
  bool unreachable = false;

  /// The account no longer has this computer.
  bool removed = false;
  int enrollments = 0;

  @override
  Future<DeviceList> devices(String token) async =>
      removed ? const DeviceList(limit: 2, devices: []) : super.devices(token);

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) {
    enrollments++;
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<List<Location>> locations() async => [serverA];

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    if (unreachable) throw const SocketException('Simulated offline');
    profiles++;
    return OpenVpnActivation(
      deviceId: deviceId,
      protocol: 'openvpn',
      certificatePem: replaceProfile ? 'new-certificate' : 'old-certificate',
      caCertificatePem: 'ca',
      tlsCryptV2ClientKey: 'key',
      endpoint: '198.51.100.10',
      dns: const ['192.0.2.1'],
      address: '10.20.0.2/24',
      serverName: 'source.invalid',
      remoteCertTlsServer: true,
      ciphers: const ['AES-256-GCM'],
      notAfter: DateTime.utc(2099),
    );
  }
}

class _Store extends ProbeStore {
  @override
  Future<String?> vpnProtocol() async => 'openvpn';

  @override
  Future<String?> menuBarIcon() async => null;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}
