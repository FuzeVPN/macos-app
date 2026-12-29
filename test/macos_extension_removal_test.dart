// SPDX-License-Identifier: MPL-2.0
// macOS: removing the network extension is an explicit stop. It is offered
// whenever no session runs, after a failed connection too, and only a
// connection of the user installs the extension again. Synthetic values only.
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

const _removed = 'L’extension réseau FuzeVPN a été désinstallée.';
const _notRemoved =
    'L’extension réseau FuzeVPN n’a pas pu être désinstallée. Réessayez.';

class _Store extends ProbeStore {
  @override
  Future<String?> menuBarIcon() async => null;
}

class _Window extends ProbeWindow {
  NetworkExtensionUninstallStatus outcome =
      NetworkExtensionUninstallStatus.uninstalled;
  Completer<void>? gate;
  int removals = 0;

  @override
  Future<void> setLaunchAtStartup(bool enabled) async {}

  @override
  Future<NetworkExtensionUninstallStatus> uninstallNetworkExtension() async {
    removals++;
    await gate?.future;
    return outcome;
  }
}

class _WireGuard extends ProbeWireGuard {
  String? prepareError;

  /// Every start of a session, or attempt to.
  int starts = 0;

  @override
  Future<void> prepareNetworkProtection() async {
    starts++;
    if (prepareError case final code?) throw PlatformException(code: code);
    await super.prepareNetworkProtection();
  }

  @override
  Future<bool> reconnect() {
    starts++;
    return super.reconnect();
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) {
    starts++;
    return super.connect(configuration);
  }
}

typedef _Harness = ({
  AppController app,
  ProbeApi api,
  _WireGuard wireGuard,
  _Window window,
});

Future<_Harness> _launch({
  bool connected = false,
  bool offline = false,
  bool autoConnect = false,
  bool killSwitch = true,
}) async {
  final api = ProbeApi()..offline = offline;
  final window = _Window();
  final wireGuard = _WireGuard()
    ..connected = connected
    ..protectionActive = connected;
  final app = AppController(
    api: api,
    store: _Store()
      ..autoConnect = autoConnect
      ..killSwitchSetting = killSwitch,
    window: window,
    wireguard: wireGuard,
    openVpn: ProbeOpenVpn(),
  );
  await app.initialize();
  return (app: app, api: api, wireGuard: wireGuard, window: window);
}

Future<void> _elapse(WidgetTester tester, Duration total) async {
  const step = Duration(seconds: 1);
  for (var spent = Duration.zero; spent < total; spent += step) {
    await tester.pump(step);
  }
}

void main() {
  setUp(() => withHostPlatform(HostPlatform.macos));

  for (final remove in [true, false]) {
    testWidgets('nothing connects after the removal once the network is back '
        '(removed: $remove)', (tester) async {
      final h = await _launch(offline: true, autoConnect: true);
      if (remove) {
        expect(h.app.canUninstallNetworkExtension, isTrue);
        await h.app.uninstallNetworkExtension();
        expect(h.app.networkExtensionMessage, _removed);
      }
      h.api.offline = false;
      await h.window.listener!(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, const Duration(seconds: 90));
      expect(h.app.profile, isNotNull);
      expect(h.wireGuard.starts, remove ? 0 : isPositive);
      expect(
        h.app.vpnStatus,
        remove ? VpnStatus.disconnected : VpnStatus.connected,
      );
      h.app.dispose();
    });

    for (final killSwitch in [true, false]) {
      testWidgets('a dropped tunnel does not come back after the removal '
          '(removed: $remove, kill switch $killSwitch)', (tester) async {
        final h = await _launch(connected: true, killSwitch: killSwitch);
        h.wireGuard
          ..connected = false
          ..protectionActive = false;
        // Two monitor ticks confirm the drop.
        await _elapse(tester, const Duration(seconds: 9));
        expect(h.wireGuard.starts, 0);
        if (remove) {
          expect(h.app.canUninstallNetworkExtension, isTrue);
          // Held by the prompts of macOS.
          h.window.gate = Completer<void>();
          final removal = h.app.uninstallNetworkExtension();
          await _elapse(tester, const Duration(seconds: 30));
          expect(h.app.isUninstallingNetworkExtension, isTrue);
          expect(h.wireGuard.starts, 0);
          // Not even one of the user, which the removal would end.
          await h.app.quickConnect();
          expect(h.wireGuard.starts, 0);
          h.window.gate!.complete();
          await removal;
        }
        await _elapse(tester, const Duration(minutes: 1));
        expect(h.wireGuard.starts, remove ? 0 : isPositive);
        h.app.dispose();
      });
    }
  }

  for (final code in [
    'extension_approval_required',
    'vpn_permission_denied',
    'extension_install_failed',
  ]) {
    testWidgets('the extension can be removed after $code', (tester) async {
      final h = await _launch();
      h.wireGuard.prepareError = code;
      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.errorMessage, wireGuardPlatformErrorMessage(code));
      expect(h.app.canUninstallNetworkExtension, isTrue);

      await h.app.uninstallNetworkExtension();
      expect(h.window.removals, 1);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.errorMessage, isNull);
      expect(h.app.networkExtensionMessage, _removed);
      h.app.dispose();
    });
  }

  for (final tunnel in [true, false]) {
    testWidgets('a session that came back behind an error is shown, not '
        'removed (tunnel: $tunnel)', (tester) async {
      final h = await _launch();
      h.wireGuard.prepareError = 'extension_approval_required';
      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.error);
      h.wireGuard
        ..connected = tunnel
        ..protectionActive = true;

      await h.app.uninstallNetworkExtension();
      expect(h.window.removals, 0);
      expect(h.app.networkExtensionMessage, isNull);
      expect(
        h.app.vpnStatus,
        tunnel ? VpnStatus.connected : VpnStatus.blocked,
      );
      expect(h.app.canDisconnectVpn, isTrue);
      expect(h.app.canUninstallNetworkExtension, isFalse);
      h.app.dispose();
    });
  }

  for (final succeeds in [true, false]) {
    testWidgets('a connection of the user ends the notice of the removal '
        '(removed: $succeeds)', (tester) async {
      final h = await _launch();
      if (!succeeds) {
        h.window.outcome = NetworkExtensionUninstallStatus.failed;
      }
      await h.app.uninstallNetworkExtension();
      expect(h.app.networkExtensionMessage, succeeds ? _removed : _notRemoved);
      expect(h.app.networkExtensionFailed, !succeeds);

      await h.app.quickConnect();
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.networkExtensionMessage, isNull);
      expect(h.app.networkExtensionFailed, isFalse);
      h.app.dispose();
    });
  }
}
