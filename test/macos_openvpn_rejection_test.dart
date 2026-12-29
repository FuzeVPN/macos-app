// SPDX-License-Identifier: MPL-2.0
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
      await _elapse(tester, 30);
      expect(h.engine.replays, greaterThan(1));
      expect(h.app.vpnStatus, VpnStatus.blocked);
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

  @override
  Future<List<Location>> locations() async => [serverA];

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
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
