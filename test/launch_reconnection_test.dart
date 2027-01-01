// SPDX-License-Identifier: MPL-2.0
// The automatic reconnection when FuzeVPN opens over a tunnel: while the
// account cannot be checked yet, and over a session that no longer works
// without the kill switch. Synthetic values only; the native runner has its
// own tests.

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  desktopPlatforms(() {
    group('a tunnel lost before the account is checked', _unchecked);
    group('without the kill switch', _silent);
  });
}

const _silentServer =
    'Le serveur VPN ne répond plus. Le trafic du VPN reste bloqué jusqu’à ce que le serveur réponde ou que vous vous déconnectiez.';

void _unchecked() {
  for (final killSwitch in [true, false]) {
    final mode = 'kill switch ${killSwitch ? 'on' : 'off'}';

    testWidgets('is resumed without the account ($mode)', (tester) async {
      final h = await _open(killSwitch: killSwitch, offline: true, up: true);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.savedSessionVerificationPending, isTrue);

      h.engine.stop(killSwitch: killSwitch);
      await _elapse(tester, const Duration(seconds: 20));
      expect(h.engine.reconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.errorMessage, isNull);
      expect(h.app.profile, isNull);

      h.api.offline = false;
      await h.window.listener!(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, const Duration(seconds: 5));
      expect(h.app.profile, account);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.engine.reconnectCalls, 1);
      h.app.dispose();
    });

    testWidgets('is resumed after a wake ($mode)', (tester) async {
      final h = await _open(killSwitch: killSwitch, offline: true, up: true);
      h.engine
        ..outage = true
        ..stop(killSwitch: killSwitch);
      // The quick attempts are over; the next one is minutes away.
      await _elapse(tester, const Duration(minutes: 3));
      final attempts = h.engine.reconnectCalls;
      expect(attempts, greaterThan(0));
      expect(h.app.vpnStatus, isNot(VpnStatus.connected));

      h.engine.outage = false;
      await h.window.listener!(WindowsConnectivityEvent.systemResumed);
      await _elapse(tester, const Duration(seconds: 5));
      expect(h.engine.reconnectCalls, attempts + 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      h.app.dispose();
    });

    testWidgets('is connected again once the service answers, with nothing '
        'to resume ($mode)', (tester) async {
      final h = await _open(killSwitch: killSwitch, offline: true, up: true);
      h.engine
        ..cached = false
        ..stop(killSwitch: killSwitch);
      await _elapse(tester, const Duration(seconds: 30));
      expect(h.app.vpnStatus, isNot(VpnStatus.connected));
      expect(h.engine.connectCalls, 0);
      expect(h.app.errorMessage, isNot(contains('Connectez-vous à votre')));

      h.api.offline = false;
      await _elapse(tester, const Duration(minutes: 6));
      if (killSwitch && PlatformFeatures.isWindows) {
        // The service is out of reach behind the filters of Windows.
        expect(h.app.vpnStatus, VpnStatus.blocked);
        expect(h.app.profile, isNull);
      } else {
        expect(h.engine.connectCalls, 1);
        expect(h.app.profile, account);
        expect(h.app.vpnStatus, VpnStatus.connected);
      }
      h.app.dispose();
    });
  }

  testWidgets('is given up when the service refuses the account', (
    tester,
  ) async {
    final h = await _open(killSwitch: false, offline: true, up: true);
    h.engine
      ..outage = true
      ..stop(killSwitch: false);
    await _elapse(tester, const Duration(seconds: 20));
    expect(h.engine.reconnectCalls, greaterThan(0));

    h.api
      ..offline = false
      ..refused = true;
    await h.app.retrySavedSessionVerification();
    expect(h.app.savedSessionVerificationPending, isFalse);
    final attempts = h.engine.reconnectCalls;
    h.engine.outage = false;
    await h.window.listener!(WindowsConnectivityEvent.networkAvailable);
    await _elapse(tester, const Duration(minutes: 11));
    expect(h.engine.reconnectCalls, attempts);
    expect(h.app.vpnStatus, isNot(VpnStatus.connected));
    h.app.dispose();
  });

  testWidgets('is not resumed after a Disconnect', (tester) async {
    final h = await _open(killSwitch: true, offline: true, up: true);
    h.engine
      ..outage = true
      ..stop(killSwitch: true);
    await _elapse(tester, const Duration(seconds: 20));
    await h.app.disconnectVpn();
    final attempts = h.engine.reconnectCalls;
    h
      ..engine.outage = false
      ..api.offline = false;
    await h.window.listener!(WindowsConnectivityEvent.systemResumed);
    await _elapse(tester, const Duration(minutes: 11));
    expect(h.engine.reconnectCalls, attempts);
    expect(h.engine.connectCalls, 0);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    h.app.dispose();
  });
}

void _silent() {
  // Windows gives normal access back by itself within seconds.
  int attempts() => PlatformFeatures.isMacOS ? 1 : 0;

  for (final standby in [false, true]) {
    testWidgets('opening over ${standby ? 'the IPv4-only standby' : 'a '
              'silent session'} connects again', (tester) async {
      final h = await _open(
        killSwitch: false,
        silent: !standby,
        standby: standby,
      );
      await _elapse(tester, const Duration(seconds: 5));
      expect(h.engine.reconnectCalls, attempts());
      if (attempts() == 1) {
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.app.errorMessage, isNull);
      }
      h.app.dispose();
    });
  }

  testWidgets('opening over a silent session tries again after a failure', (
    tester,
  ) async {
    final h = await _open(killSwitch: false, silent: true, outage: true);
    expect(h.engine.reconnectCalls, attempts());
    expect(h.app.vpnStatus, VpnStatus.error);
    if (PlatformFeatures.isMacOS) {
      expect(h.app.errorMessage, _silentServer);
      h.engine.outage = false;
      await _elapse(tester, const Duration(seconds: 10));
      expect(h.app.vpnStatus, VpnStatus.connected);
    }
    h.app.dispose();
  });

  testWidgets('opening leaves an extension that does not say what it runs', (
    tester,
  ) async {
    final h = await _open(killSwitch: false, silent: true, mute: true);
    await _elapse(tester, const Duration(seconds: 5));
    expect(h.engine.reconnectCalls, 0);
    h.app.dispose();
  });

  for (var read = 1; read <= 4; read++) {
    testWidgets('opening over a silent session connects again although read '
        '$read of the engine got no answer', (tester) async {
      final h = await _open(
        killSwitch: false,
        silent: true,
        unansweredRead: read,
      );
      await _elapse(tester, const Duration(seconds: 5));
      expect(h.engine.reconnectCalls, attempts());
      if (attempts() == 1) expect(h.app.vpnStatus, VpnStatus.connected);
      h.app.dispose();
    });
  }

  testWidgets('opening over a silent session waits for the user without the '
      'automatic reconnection', (tester) async {
    final h = await _open(
      killSwitch: false,
      silent: true,
      automaticReconnect: false,
    );
    await _elapse(tester, const Duration(minutes: 1));
    expect(h.engine.reconnectCalls, 0);
    expect(h.app.vpnStatus, VpnStatus.error);
    expect(h.app.requiresExplicitDisconnect, isTrue);
    h.app.dispose();
  });

  testWidgets('a server that answers again ends the error', (tester) async {
    final h = await _open(
      killSwitch: false,
      up: true,
      automaticReconnect: false,
    );
    expect(h.app.vpnStatus, VpnStatus.connected);
    h.engine.goSilent();
    await _elapse(tester, const Duration(seconds: 12));
    expect(h.app.vpnStatus, VpnStatus.error);
    if (PlatformFeatures.isWindows) {
      expect(
        h.app.errorMessage,
        'La connexion VPN s’est interrompue. Sans kill switch, le trafic reste bloqué quelques secondes, puis passe sans protection VPN.',
      );
      h.app.dispose();
      return;
    }
    expect(h.app.errorMessage, _silentServer);
    // The path of the requests changed once, not at each reading.
    final resets = h.api.resets;
    await _elapse(tester, const Duration(minutes: 1));
    expect(h.app.vpnStatus, VpnStatus.error);
    expect(h.app.errorMessage, _silentServer);
    expect(h.api.resets, resets);

    h.engine
      ..silent = false
      ..connected = true;
    await _elapse(tester, const Duration(seconds: 5));
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.errorMessage, isNull);
    expect(h.engine.reconnectCalls, 0);
    h.app.dispose();
  });
}

typedef _Harness = ({
  AppController app,
  _Api api,
  _Engine engine,
  ProbeWindow window,
});

Future<_Harness> _open({
  required bool killSwitch,
  bool offline = false,
  bool up = false,
  bool silent = false,
  bool standby = false,
  bool outage = false,
  bool mute = false,
  int? unansweredRead,
  bool automaticReconnect = true,
}) async {
  final api = _Api()..offline = offline;
  final engine = _Engine()
    ..connected = up
    ..silent = silent
    ..mute = mute
    ..unansweredRead = unansweredRead
    ..outage = outage
    ..protectionActive = up || silent || standby;
  final window = ProbeWindow();
  final app = AppController(
    api: api,
    store: _Store(killSwitch, automaticReconnect, ipv4: standby),
    wireguard: engine,
    openVpn: ProbeOpenVpn()..appliedKillSwitch = killSwitch,
    window: window,
    updates: _NoUpdates(),
  );
  await app.initialize();
  return (app: app, api: api, engine: engine, window: window);
}

Future<void> _elapse(WidgetTester tester, Duration total) async {
  const step = Duration(milliseconds: 500);
  for (var spent = Duration.zero; spent < total; spent += step) {
    await tester.pump(step);
  }
}

class _Engine extends ProbeWireGuard {
  /// The session and its routes stay, but the server does not answer.
  bool silent = false;

  /// Nothing answers a resume.
  bool outage = false;

  /// The runtime holds the configuration of its last tunnel.
  bool cached = true;

  /// The engine does not say whether its tunnel works.
  bool mute = false;

  /// The only read of it that gets no answer, counted from the first one.
  int? unansweredRead;
  int _reads = 0;

  void stop({required bool killSwitch}) {
    connected = false;
    protectionActive = killSwitch;
  }

  void goSilent() {
    connected = false;
    silent = true;
  }

  @override
  void configureNetworkProtection({
    required bool killSwitch,
    required bool dnsProtection,
    required bool webRtcProtection,
    bool ipv4Only = false,
  }) {
    super.configureNetworkProtection(
      killSwitch: killSwitch,
      dnsProtection: dnsProtection,
      webRtcProtection: webRtcProtection,
      ipv4Only: ipv4Only,
    );
    appliedKillSwitch = killSwitch;
  }

  @override
  Future<bool> isConnected() async {
    if (mute || ++_reads == unansweredRead) {
      throw PlatformException(code: 'runtime_unresponsive');
    }
    return super.isConnected();
  }

  @override
  Future<void> prepareNetworkProtection() async {
    prepareCalls++;
    // A preparation without the kill switch leaves no session of its own.
    if (appliedKillSwitch) protectionActive = true;
  }

  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    if (outage) throw PlatformException(code: 'wireguard_connection_timeout');
    if (!cached) return false;
    connected = true;
    silent = false;
    protectionActive = true;
    return true;
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    final tunnel = connected || silent;
    return NetworkProtectionStatus(
      active: tunnel || protectionActive,
      killSwitch: appliedKillSwitch,
      killSwitchVerified: (tunnel || protectionActive) && appliedKillSwitch,
      sessionGeneration: 'session',
      appliedSplitMode: 'off',
      hasRouteExceptions: false,
      phase: tunnel
          ? 'tunnel'
          : protectionActive
          ? 'prepared'
          : 'inactive',
    );
  }
}

class _Api extends ProbeApi {
  bool refused = false;
  int resets = 0;

  @override
  void resetConnections() {
    resets++;
    super.resetConnections();
  }

  @override
  Future<UserProfile> me(String token) async {
    final profile = await super.me(token);
    if (refused) {
      throw const ApiException(
        statusCode: 401,
        errorCode: 'unauthorized',
        observedHttpStatus: 401,
      );
    }
    return profile;
  }
}

class _Store extends ProbeStore {
  _Store(bool killSwitch, this.reconnects, {required this.ipv4}) {
    killSwitchSetting = killSwitch;
  }

  final bool reconnects;
  final bool ipv4;

  @override
  Future<SecuritySettings> securitySettings() async => SecuritySettings(
    killSwitch: killSwitchSetting,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: reconnects,
  );
  @override
  Future<bool> ipv4Only() async => ipv4;
  @override
  Future<String?> menuBarIcon() async => null;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}
