// SPDX-License-Identifier: MPL-2.0
// The API client follows the tunnel: a connection kept from before a session
// started, came back or ended would hold the next request until it times
// out, and a relay address kept on macOS leads nowhere once a tunnel is up.
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';

import 'support/audit_fixtures.dart' as f;
import 'support/desktop_platforms.dart';

class _Api extends f.ProbeApi {
  _Api(this.log);

  final List<String> log;

  @override
  void resetConnections() => log.add('reset');

  @override
  void invalidateBootstrapCache() => log.add('forget addresses');

  @override
  Future<Subscription> subscription(String token) {
    log.add('subscription');
    return super.subscription(token);
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) {
    log.add('register');
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }
}

class _WireGuard extends f.ProbeWireGuard {
  _WireGuard(this.log);

  final List<String> log;

  @override
  Future<void> prepareNetworkProtection() async {
    await super.prepareNetworkProtection();
    log.add('prepared');
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    await super.connect(configuration);
    log.add('connected');
  }
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _Store extends f.ProbeStore {
  _Store({required this.reconnects});

  final bool reconnects;

  @override
  Future<SecuritySettings> securitySettings() async => SecuritySettings(
    killSwitch: true,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: reconnects,
  );

  // Read on macOS only. An unmocked channel never answers in fake time.
  @override
  Future<String?> menuBarIcon() async => null;
}

typedef _Harness = ({
  AppController app,
  _WireGuard wireGuard,
  List<String> log,
});

Future<_Harness> _start({
  bool connected = false,
  bool automaticReconnect = true,
}) async {
  final log = <String>[];
  final wireGuard = _WireGuard(log)
    ..connected = connected
    ..protectionActive = connected;
  final app = AppController(
    api: _Api(log),
    store: _Store(reconnects: automaticReconnect),
    window: f.ProbeWindow(),
    wireguard: wireGuard,
    openVpn: f.ProbeOpenVpn(),
    updates: _NoUpdates(),
  );
  await app.initialize();
  log.clear();
  return (app: app, wireGuard: wireGuard, log: log);
}

/// What the client drops when the tunnel changes. Windows resolves the API
/// the same way with and without one.
List<String> get _dropped => [
  if (PlatformFeatures.apiUnderKillSwitch) 'forget addresses',
  'reset',
];

void main() {
  for (final host in HostPlatform.values) {
    testWidgets('${host.name}: the enrollment that follows the kill switch '
        'leaves on a new connection', (tester) async {
      withHostPlatform(host);
      final h = await _start();
      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.connected);
      // The subscription check opened a connection just before the prepare.
      expect(h.log.first, 'subscription');
      final prepared = h.log.indexOf('prepared');
      final register = h.log.indexOf('register');
      expect(h.log.sublist(prepared + 1, register), _dropped);
      final connected = h.log.indexOf('connected');
      expect(
        h.log.sublist(connected + 1, connected + 1 + _dropped.length),
        _dropped,
      );
      h.app.dispose();
    });

    testWidgets('${host.name}: a tunnel that ended is followed', (
      tester,
    ) async {
      withHostPlatform(host);
      final h = await _start(connected: true);
      h.wireGuard.connected = false;
      await tester.pump(const Duration(seconds: 4));
      expect(h.log, isNot(contains('reset')));
      await tester.pump(const Duration(seconds: 4));
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.log, containsAllInOrder(_dropped));
      h.app.dispose();
    });
  }

  testWidgets('a tunnel that the extension resumed by itself is followed', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final h = await _start(connected: true, automaticReconnect: false);
    h.wireGuard.connected = false;
    await tester.pump(const Duration(seconds: 4));
    await tester.pump(const Duration(seconds: 4));
    expect(h.app.vpnStatus, VpnStatus.blocked);
    h.log.clear();
    h.wireGuard.connected = true;
    await tester.pump(const Duration(seconds: 4));
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.log, containsAllInOrder(_dropped));
    h.app.dispose();
  });
}
