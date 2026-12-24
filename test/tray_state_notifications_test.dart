// SPDX-License-Identifier: MPL-2.0
// The notification-area icon shows the VPN state, a failed connection that
// leaves Internet blocked is notified, and a voluntary sign-out is never
// presented as an unexpected interruption.

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/tray_controller.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _Window extends WindowBridge {
  final notifications = <String>[];
  int shown = 0;
  int cleared = 0;
  @override
  Future<void> show() async => shown++;
  @override
  Future<void> setTrayAvailable(bool available) async {}
  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => notifications.add('$title|$message');
  @override
  Future<void> clearNotification() async => cleared++;
}

class _Store extends fixtures.ProbeStore {
  @override
  Future<String?> windowsNotifications() async => 'true';
}

class _MissingResume extends fixtures.ProbeWireGuard {
  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    return false;
  }
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _TrayApp extends AppController {
  _TrayApp({bool signedIn = true})
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
      ) {
    language = AppLanguage.french;
    isInitialized = true;
    if (signedIn) profile = fixtures.account;
    windowsNotificationsEnabled = true;
  }

  bool signingOut = false;
  bool signingIn = false;
  bool stopping = false;
  bool resuming = false;
  bool anotherAccountsVpn = false;

  @override
  bool get usesAnotherAccountsVpn => anotherAccountsVpn;
  @override
  bool get isConnectionCommandRunning => resuming;
  @override
  bool get isSigningOut => signingOut;
  @override
  bool get isSigningIn => signingIn;
  @override
  bool get isStoppingVpn => stopping;

  void changed() => notifyListeners();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  desktopPlatforms(_tests);
}

void _tests() {
  late List<String> badges;
  late List<List<Map<Object?, Object?>>> menus;

  void mockTray() {
    badges = [];
    menus = [];
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(const MethodChannel('tray_manager'), (
      call,
    ) async {
      final arguments = call.arguments as Map<Object?, Object?>?;
      if (call.method == 'setIconBadge') {
        badges.add(arguments!['badge']! as String);
      }
      if (call.method == 'setContextMenu') {
        final menu = arguments!['menu']! as Map<Object?, Object?>;
        menus.add([
          for (final item in menu['items']! as List<Object?>)
            item! as Map<Object?, Object?>,
        ]);
      }
      return null;
    });
    addTearDown(
      () => messenger.setMockMethodCallHandler(
        const MethodChannel('tray_manager'),
        null,
      ),
    );
  }

  Future<(_TrayApp, _Window, TrayController)> start(
    WidgetTester tester, {
    bool signedIn = true,
  }) async {
    mockTray();
    final app = _TrayApp(signedIn: signedIn);
    final window = _Window();
    final controller = TrayController(app, window: window);
    addTearDown(app.dispose);
    addTearDown(controller.dispose);
    await controller.initialize();
    await tester.pump();
    return (app, window, controller);
  }

  Future<void> show(WidgetTester tester, _TrayApp app, VpnStatus status) async {
    app
      ..vpnStatus = status
      ..changed();
    await tester.pump();
  }

  testWidgets('the icon badge follows the VPN state', (tester) async {
    final (app, _, _) = await start(tester);
    expect(badges, ['none']);
    await show(tester, app, VpnStatus.connecting);
    await show(tester, app, VpnStatus.connected);
    await show(tester, app, VpnStatus.blocked);
    await show(tester, app, VpnStatus.error);
    await show(tester, app, VpnStatus.disconnected);
    expect(badges, [
      'none',
      'pending',
      'protected',
      'blocked',
      'alert',
      'none',
    ]);
    // An unchanged state sends nothing again.
    app.changed();
    await tester.pump();
    expect(badges, hasLength(6));
  });

  final range = SplitTunnelRange.tryParse('198.51.100.0/24')!;
  for (final (name, settings, status, message) in [
    (
      'inclusion',
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        mode: SplitTunnelMode.include,
        includedRanges: [range],
      ),
      'VPN : protection partielle',
      'Seules les adresses de votre liste passent par le VPN.',
    ),
    (
      'exclusion',
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        excludedRanges: [range],
      ),
      'VPN : protégé',
      'Votre connexion VPN est maintenant protégée.',
    ),
    (
      'a full tunnel',
      SplitTunnelSettings.disabled,
      'VPN : protégé',
      'Votre connexion VPN est maintenant protégée.',
    ),
  ]) {
    testWidgets('the menu and the notification show the coverage of $name', (
      tester,
    ) async {
      final (app, window, _) = await start(tester);
      app.splitTunnel = settings;
      await show(tester, app, VpnStatus.connecting);
      await show(tester, app, VpnStatus.connected);
      expect(app.tunnelLocation, isNull);
      expect(menus.last.map((item) => item['label']), contains(status));
      expect(badges.last, 'protected');
      expect(window.notifications, ['VPN connecté|$message']);
    });
  }

  testWidgets('the VPN of another account is never shown as protecting this '
      'one', (tester) async {
    final (app, window, _) = await start(tester);
    app.anotherAccountsVpn = true;
    for (final settings in [
      SplitTunnelSettings.disabled,
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        mode: SplitTunnelMode.include,
        includedRanges: [range],
      ),
    ]) {
      app.splitTunnel = settings;
      await show(tester, app, VpnStatus.connecting);
      await show(tester, app, VpnStatus.connected);
      expect(menus.last.map((item) => item['label']), contains('VPN connecté'));
      expect(badges.last, 'none');
      expect(window.notifications, [
        'VPN connecté|$otherAccountSessionMessage',
      ]);
      window.notifications.clear();
    }
    await show(tester, app, VpnStatus.blocked);
    expect(badges.last, 'blocked');
  });

  testWidgets('a failed connection that keeps Internet blocked is notified', (
    tester,
  ) async {
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connecting);
    await show(tester, app, VpnStatus.blocked);
    expect(window.notifications, [
      'Connexion VPN impossible|'
          'Internet est bloqué par les protections du VPN.',
    ]);
  });

  testWidgets('a failed startup resume alerts once after initialization', (
    tester,
  ) async {
    final (app, window, _) = await start(tester, signedIn: false);
    app.isInitialized = false;
    await show(tester, app, VpnStatus.blocked);
    app.resuming = true;
    await show(tester, app, VpnStatus.preparing);
    await show(tester, app, VpnStatus.connecting);
    await show(tester, app, VpnStatus.blocked);
    app.resuming = false;
    app.changed();
    await tester.pump();
    expect(window.notifications, isEmpty);
    app.isInitialized = true;
    app.changed();
    app.changed();
    await tester.pump();
    expect(window.notifications, [
      'Connexion VPN impossible|Internet est bloqué par les protections du VPN.',
    ]);
  });

  // macOS loads the account through the extension's relay while the kill
  // switch blocks traffic, and replaces a missing resume by a full connect;
  // without the account, it reports the missing resume as Windows does.
  for (final accountReachable in [true, false]) {
    final title = accountReachable
        ? 'a hidden startup with a missing resume connects through the relay '
              'or reports it once, without opening the window'
        : 'a hidden startup reports a missing resume once without opening the '
              'window when the account is unreachable';
    test(title, () async {
      mockTray();
      final wireGuard = _MissingResume()..protectionActive = true;
      final app = AppController(
        api: fixtures.ProbeApi()..offline = !accountReachable,
        store: _Store(),
        window: fixtures.ProbeWindow(),
        wireguard: wireGuard,
        openVpn: fixtures.ProbeOpenVpn(),
        updates: _NoUpdates(),
      );
      final window = _Window();
      final tray = TrayController(app, window: window);
      addTearDown(app.dispose);
      addTearDown(tray.dispose);
      await tray.initialize();
      await app.initialize();
      await pumpEventQueue();
      expect(wireGuard.reconnectCalls, 1);
      expect(window.shown, 0);
      if (PlatformFeatures.apiUnderKillSwitch && accountReachable) {
        expect(wireGuard.connectCalls, 1);
        expect(wireGuard.disconnectCalls, 0);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(window.notifications, isEmpty);
      } else {
        expect(wireGuard.connectCalls, 0);
        expect(app.vpnStatus, VpnStatus.blocked);
        expect(window.notifications, [
          'Connexion VPN impossible|Internet est bloqué par les protections du VPN.',
        ]);
      }
    });
  }

  for (final scenario in ['observation', 'recovered', 'disabled']) {
    testWidgets('no startup alert after $scenario', (tester) async {
      final (app, window, _) = await start(tester, signedIn: false);
      app.isInitialized = false;
      if (scenario != 'observation') {
        app.resuming = true;
        await show(tester, app, VpnStatus.preparing);
      }
      await show(tester, app, VpnStatus.blocked);
      app.resuming = false;
      if (scenario == 'recovered') await show(tester, app, VpnStatus.connected);
      if (scenario == 'disabled') app.windowsNotificationsEnabled = false;
      app.isInitialized = true;
      app.changed();
      await tester.pump();
      app.windowsNotificationsEnabled = true;
      app.changed();
      await tester.pump();
      expect(window.notifications, isEmpty);
    });
  }

  for (final outcome in [
    VpnStatus.connected,
    VpnStatus.error,
    VpnStatus.disconnected,
  ]) {
    testWidgets(
      'an intentional stop ending in $outcome reports the stop only',
      (tester) async {
        final (app, window, _) = await start(tester);
        await show(tester, app, VpnStatus.connected);
        window.notifications.clear();
        app.stopping = true;
        await show(tester, app, VpnStatus.disconnecting);
        await show(tester, app, outcome);
        expect(window.notifications, [
          if (outcome == VpnStatus.connected) 'FuzeVPN|Le tunnel VPN est toujours actif. Réessayez la déconnexion.',
          if (outcome == VpnStatus.error) 'FuzeVPN|La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.',
        ]);
      },
    );
  }

  testWidgets('a cancelled connect that keeps its kill switch is notified '
      'calmly, never as a failed connection', (tester) async {
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connecting);
    app.errorMessage = connectionCancelledBlockedMessage;
    await show(tester, app, VpnStatus.blocked);
    expect(window.notifications, [
      'VPN : trafic bloqué|'
          'La connexion VPN a été annulée. '
          'Le kill switch bloque toujours le trafic réseau.',
    ]);
    expect(
      window.notifications.single,
      isNot(startsWith('Connexion VPN impossible')),
    );
  });

  testWidgets('a voluntary sign-out is not an unexpected interruption', (
    tester,
  ) async {
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connected);
    window.notifications.clear();
    // The sign-out flag is seen once, then cleared before the last
    // notification that reports the disconnected state.
    app
      ..signingOut = true
      ..changed();
    await tester.pump();
    app
      ..signingOut = false
      ..vpnStatus = VpnStatus.disconnected
      ..changed();
    await tester.pump();
    expect(window.notifications, isEmpty);

    // A later, real interruption is still notified.
    await show(tester, app, VpnStatus.connected);
    window.notifications.clear();
    await show(tester, app, VpnStatus.disconnected);
    expect(window.notifications, hasLength(1));
    expect(window.notifications.single, startsWith('VPN déconnecté|'));
  });

  testWidgets('a sign-out that ends with no account never alerts', (
    tester,
  ) async {
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connected);
    window.notifications.clear();
    app
      ..profile = null
      ..vpnStatus = VpnStatus.disconnected
      ..changed();
    await tester.pump();
    expect(window.notifications, isEmpty);
  });

  testWidgets(
    'an automatic reconnection without a verified account still alerts',
    (tester) async {
      // The saved session could not be verified yet (offline at startup):
      // reconnection runs with no profile while the protection is retained.
      final (app, window, _) = await start(tester, signedIn: false);
      await show(tester, app, VpnStatus.connecting);
      await show(tester, app, VpnStatus.blocked);
      expect(window.notifications, [
        'Connexion VPN impossible|'
            'Internet est bloqué par les protections du VPN.',
      ]);
      window.notifications.clear();
      await show(tester, app, VpnStatus.connected);
      window.notifications.clear();
      await show(tester, app, VpnStatus.blocked);
      expect(window.notifications, hasLength(1));
      expect(window.notifications.single, startsWith('VPN déconnecté|'));
    },
  );

  testWidgets('a Disconnect that fails and keeps Internet blocked alerts', (
    tester,
  ) async {
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connected);
    window.notifications.clear();
    app.stopping = true;
    await show(tester, app, VpnStatus.disconnecting);
    await show(tester, app, VpnStatus.blocked);
    expect(window.notifications, [
      'VPN : trafic bloqué|'
          'Le kill switch bloque toujours le trafic réseau. '
          'Réessayez la déconnexion.',
    ]);
  });

  testWidgets('the last notification goes once a Disconnect has ended', (
    tester,
  ) async {
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connected);
    app.stopping = true;
    await show(tester, app, VpnStatus.disconnecting);
    // Refused: the message that says so stays.
    await show(tester, app, VpnStatus.blocked);
    expect(window.cleared, 0);
    await show(tester, app, VpnStatus.disconnecting);
    app.stopping = false;
    await show(tester, app, VpnStatus.disconnected);
    expect(window.cleared, 1);
    app.changed();
    await tester.pump();
    expect(window.cleared, 1);

    // An unexpected interruption is news: it stays.
    await show(tester, app, VpnStatus.connected);
    await show(tester, app, VpnStatus.disconnected);
    expect(window.notifications.last, startsWith('VPN déconnecté|'));
    expect(window.cleared, 1);
  });

  testWidgets('Connect is offered disabled while an account sign-in runs', (
    tester,
  ) async {
    final (app, _, _) = await start(tester);
    app
      ..signingIn = true
      ..changed();
    await tester.pump();
    final item = menus.last.firstWhere((item) => item['key'] == 'connection');
    expect(item['disabled'], isTrue);
  });
}
