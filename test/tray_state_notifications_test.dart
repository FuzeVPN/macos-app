// SPDX-License-Identifier: MPL-2.0
// The notification-area icon shows the VPN state, a failed connection that
// leaves Internet blocked is notified, and a voluntary sign-out is never
// presented as an unexpected interruption.

import 'dart:async';

import 'package:flutter/material.dart';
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
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _Window extends WindowBridge {
  final notifications = <String>[];
  Completer<void>? posting;
  String? delivered;
  int _revision = 0;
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
  }) async {
    final request = ++_revision;
    final content = '$title|$message';
    notifications.add(content);
    await posting?.future;
    // macOS drops stale permission replies on a new request or a clear.
    if (request == _revision) delivered = content;
  }

  @override
  Future<void> clearNotification() async {
    _revision++;
    cleared++;
    delivered = null;
  }
}

class _Store extends fixtures.ProbeStore {
  @override
  Future<String?> menuBarIcon() async => null;
  @override
  Future<String?> windowsNotifications() async => 'true';
}

class _ObservedWireGuard extends fixtures.ProbeWireGuard {
  String generation = 'first';
  String? mode = 'off';
  bool healthUnavailable = false;
  Completer<void>? statusGate;

  @override
  Future<bool> isConnected() async {
    if (healthUnavailable) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isConnected();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    await statusGate?.future;
    if (!connected) return super.networkProtectionStatus();
    return NetworkProtectionStatus(
      active: true,
      phase: 'tunnel',
      killSwitch: true,
      killSwitchVerified: mode != null,
      ownedByAnotherUser: ownedByAnotherUser,
      sessionOwner: 'wireguard',
      sessionGeneration: generation,
      appliedSplitMode: mode,
      hasRouteExceptions: mode == null ? null : mode != 'off',
    );
  }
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
  bool accountSessionExpired = false;
  @override
  bool retainedProtectionIsPartial = false;

  @override
  NetworkProtectionStatus? appliedTunnel = const NetworkProtectionStatus(
    active: true,
    phase: 'tunnel',
    killSwitch: true,
    killSwitchVerified: true,
    sessionGeneration: 'session',
    appliedSplitMode: 'off',
    hasRouteExceptions: false,
  );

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

  for (final (change, label, message) in [
    (
      'include',
      'VPN : protection partielle',
      'Seules certaines destinations passent par le VPN.',
    ),
    ('owner', 'VPN connecté', otherAccountSessionMessage),
    (
      'unknown',
      'Portée de la protection inconnue',
      'Portée de la protection inconnue',
    ),
    (
      'unchanged',
      'VPN : protégé',
      'Votre connexion VPN est maintenant protégée.',
    ),
  ]) {
    testWidgets('health recovery waits for the current routes on $change', (
      tester,
    ) async {
      if (!PlatformFeatures.sharedVpnConfiguration) {
        markTestSkipped('Only macOS reads the shared tunnel after recovery.');
        return;
      }
      mockTray();
      final engine = _ObservedWireGuard()
        ..connected = true
        ..protectionActive = true;
      final app = fixtures.makeController(store: _Store(), wg: engine);
      final window = _Window();
      final tray = TrayController(app, window: window);
      final status = Completer<void>();
      try {
        await app.initialize();
        await tray.initialize();
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pump();
        expect(find.text('Protégé'), findsOneWidget);
        engine.healthUnavailable = true;
        for (var i = 0; i < 3; i++) {
          await app.checkTunnelHealthNow();
        }
        await tester.pump();
        expect(app.vpnStatus, VpnStatus.error);
        expect(badges.last, 'alert');
        final previousCount = window.notifications.length;

        engine
          ..healthUnavailable = false
          ..generation = change == 'unchanged' ? 'first' : 'replacement'
          ..ownedByAnotherUser = change == 'owner'
          ..mode = switch (change) {
            'include' => 'include',
            'unknown' => null,
            _ => 'off',
          }
          ..statusGate = status;
        final recovery = app.checkTunnelHealthNow();
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 600));
        expect(app.vpnStatus, VpnStatus.error);
        expect(find.text('Protégé'), findsNothing);
        expect(badges.last, 'alert');
        expect(
          menus.last.map((item) => item['label']),
          isNot(contains('VPN : protégé')),
        );
        expect(window.notifications, hasLength(previousCount));

        status.complete();
        await recovery;
        await tester.pump();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.errorMessage, isNull);
        final full = change == 'unchanged';
        expect(find.text('Protégé'), full ? findsOneWidget : findsNothing);
        expect(badges.last, full ? 'protected' : 'none');
        expect(menus.last.map((item) => item['label']), contains(label));
        expect(window.notifications.skip(previousCount), [
          'VPN connecté|$message',
        ]);
        expect(window.delivered, window.notifications.last);
      } finally {
        if (!status.isCompleted) status.complete();
        await tester.pumpWidget(const SizedBox.shrink());
        tray.dispose();
        app.dispose();
      }
    });
  }

  for (final (change, label) in [
    ('include', 'VPN : protection partielle'),
    ('exclude', 'VPN : protection partielle'),
    ('owner', 'VPN connecté'),
    ('unknown', 'Portée de la protection inconnue'),
  ]) {
    testWidgets('a connected VPN retires stale protection on $change', (
      tester,
    ) async {
      if (!PlatformFeatures.notificationCenter) {
        markTestSkipped('Only macOS updates the coverage of a running VPN.');
        return;
      }
      mockTray();
      final engine = _ObservedWireGuard();
      final app = fixtures.makeController(store: _Store(), wg: engine);
      final window = _Window();
      final tray = TrayController(app, window: window);
      final permission = window.posting = Completer<void>();
      try {
        await app.initialize();
        await tray.initialize();
        expect(app.vpnStatus, VpnStatus.disconnected);
        engine.connected = true;
        await app.checkTunnelHealthNow();
        await tester.pump();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(badges.last, 'protected');
        expect(window.notifications, [
          'VPN connecté|Votre connexion VPN est maintenant protégée.',
        ]);

        // Reapplying equivalent settings does not invalidate this notice.
        engine.generation = 'equivalent';
        await app.checkTunnelHealthNow();
        await tester.pump();
        expect(window.cleared, 0);
        expect(window.notifications, hasLength(1));
        if (change == 'exclude') {
          permission.complete();
          await tester.pump();
          expect(window.delivered, window.notifications.single);
        }
        engine
          ..generation = 'replacement'
          ..ownedByAnotherUser = change == 'owner'
          ..mode = switch (change) {
            'unknown' => null,
            'owner' => 'off',
            _ => change,
          };
        await app.checkTunnelHealthNow();
        await tester.pump();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(menus.last.map((item) => item['label']), contains(label));
        expect(badges.last, 'none');
        expect(window.cleared, 1);
        if (!permission.isCompleted) permission.complete();
        await app.checkTunnelHealthNow();
        await tester.pump();
        expect(window.delivered, isNull);
        expect(window.notifications, hasLength(1));
        expect(window.cleared, 1);
      } finally {
        tray.dispose();
        app.dispose();
      }
    });
  }

  testWidgets('only a new location invalidates a location notice', (
    tester,
  ) async {
    final (app, window, _) = await start(tester);
    app
      ..locations = const [fixtures.source, fixtures.target]
      ..tunnelLocationId = fixtures.source.id;
    await show(tester, app, VpnStatus.connected);
    expect(window.delivered, 'VPN connecté|Connexion établie sur Source.');
    app
      ..language = AppLanguage.english
      ..changed();
    await tester.pump();
    expect(window.cleared, 0);
    app
      ..tunnelLocationId = fixtures.target.id
      ..changed();
    await tester.pump();
    expect(window.cleared, PlatformFeatures.notificationCenter ? 1 : 0);
    expect(window.notifications, hasLength(1));
  });

  for (final pending in [false, true]) {
    testWidgets('a namesake retires the location notice (pending: $pending)', (
      tester,
    ) async {
      final (app, window, _) = await start(tester);
      if (pending) window.posting = Completer<void>();
      app
        ..locations = const [
          Location(
            id: 'a',
            city: 'Berlin',
            countryCode: 'DE',
            displayName: 'Central',
          ),
          Location(
            id: 'b',
            city: 'Berlin',
            countryCode: 'DE',
            displayName: 'Central',
          ),
          Location(
            id: 'c',
            city: 'Paris',
            countryCode: 'FR',
            displayName: 'Central',
          ),
        ]
        ..tunnelLocationId = 'b';
      await show(tester, app, VpnStatus.connected);
      expect(window.notifications, [
        'VPN connecté|Connexion établie sur Central #2, Berlin, Allemagne.',
      ]);
      // Discovery stops offering the current server. It is still the known
      // tunnel, even with a different choice for the next connection.
      app
        ..realDeviceLocation = app.locations[1]
        ..selectedLocation = app.locations.first
        ..locations = [app.locations.first, app.locations.last]
        ..changed();
      await tester.pump();
      expect(window.cleared, 0);
      expect(app.locationNames.name(app.tunnelLocation!).title, 'Central #2');
      app
        ..language = AppLanguage.english
        ..changed();
      await tester.pump();
      expect(window.cleared, 0);
      // Same displayed title, same place, even the same number in the new
      // catalogue. The old request still belongs to another server.
      app
        ..locations = [
          app.locations.first,
          const Location(
            id: 'd',
            city: 'Berlin',
            countryCode: 'DE',
            displayName: 'Central',
          ),
          app.locations.last,
        ]
        ..tunnelLocationId = 'd'
        ..changed();
      await tester.pump();
      window.posting?.complete();
      await tester.pump();
      expect(window.notifications, hasLength(1));
      expect(window.cleared, PlatformFeatures.notificationCenter ? 1 : 0);
      expect(
        window.delivered,
        PlatformFeatures.notificationCenter
            ? null
            : window.notifications.single,
      );
    });
  }

  for (final newer in ['account expiry', 'failed stop']) {
    testWidgets('a coverage change keeps a newer $newer alert', (tester) async {
      if (!PlatformFeatures.notificationCenter) {
        markTestSkipped('Only macOS has a persistent notification center.');
        return;
      }
      final (app, window, _) = await start(tester);
      await show(tester, app, VpnStatus.connected);
      if (newer == 'account expiry') {
        app
          ..profile = null
          ..accountSessionExpired = true
          ..changed();
      } else {
        app.stopping = true;
        await show(tester, app, VpnStatus.disconnecting);
        await show(tester, app, VpnStatus.connected);
        app.stopping = false;
      }
      await tester.pump();
      expect(window.notifications, hasLength(2));
      final alert = window.notifications.last;
      expect(
        alert,
        startsWith(newer == 'account expiry' ? 'Session expirée|' : 'FuzeVPN|'),
      );
      app
        ..appliedTunnel = null
        ..changed();
      await tester.pump();
      expect(window.delivered, alert);
      expect(window.cleared, 0);
      expect(window.notifications, hasLength(2));
    });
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
      'LAN only',
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        allowLocalNetwork: true,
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
      if (PlatformFeatures.isMacOS) {
        // A restored inclusion can coexist with a saved exclusion.
        if (name == 'inclusion') {
          app.splitTunnel = SplitTunnelSettings.disabled.copyWith(
            enabled: true,
            excludedRanges: [range],
          );
        } else if (name == 'LAN only') {
          app.splitTunnel = settings;
          expect(app.splitTunnel.ranges, isEmpty);
        }
        app.appliedTunnel = NetworkProtectionStatus(
          active: true,
          phase: 'tunnel',
          killSwitch: true,
          killSwitchVerified: true,
          sessionGeneration: 'restored',
          appliedSplitMode: settings.effectiveMode,
          hasRouteExceptions: settings.isActive,
        );
      } else {
        app.splitTunnel = settings;
      }
      await show(tester, app, VpnStatus.connecting);
      await show(tester, app, VpnStatus.connected);
      expect(app.tunnelLocation, isNull);
      final split = PlatformFeatures.isMacOS && settings.isActive;
      expect(
        menus.last.map((item) => item['label']),
        contains(split ? 'VPN : protection partielle' : status),
      );
      expect(badges.last, split ? 'none' : 'protected');
      final description = !split
          ? message
          : name == 'inclusion'
          ? 'Seules certaines destinations passent par le VPN.'
          : 'Certaines destinations passent hors du VPN.';
      expect(window.notifications, ['VPN connecté|$description']);
    });
  }

  testWidgets('a filtered exclusion is absent from menu and notification', (
    tester,
  ) async {
    if (!PlatformFeatures.isMacOS) {
      markTestSkipped('Only macOS reports the applied route exceptions.');
      return;
    }
    final (app, window, _) = await start(tester);
    app.appliedTunnel = const NetworkProtectionStatus(
      active: true,
      phase: 'tunnel',
      killSwitch: true,
      killSwitchVerified: true,
      sessionGeneration: 'session',
      appliedSplitMode: 'exclude',
      appliedIpv4Only: true,
      hasRouteExceptions: false,
    );
    await show(tester, app, VpnStatus.connecting);
    await show(tester, app, VpnStatus.connected);
    expect(menus.last.map((item) => item['label']), contains('VPN : protégé'));
    expect(badges.last, 'protected');
    expect(window.notifications, [
      'VPN connecté|Votre connexion VPN est maintenant protégée.',
    ]);
  });

  testWidgets('unconfirmed coverage is neutral in menu and notification', (
    tester,
  ) async {
    if (PlatformFeatures.isWindows) {
      markTestSkipped('Only macOS reports the active session’s coverage.');
      return;
    }
    final (app, window, _) = await start(tester);
    app.appliedTunnel = null;
    await show(tester, app, VpnStatus.connecting);
    await show(tester, app, VpnStatus.connected);
    expect(
      menus.last.map((item) => item['label']),
      contains('Portée de la protection inconnue'),
    );
    expect(badges.last, 'none');
    expect(window.notifications, [
      'VPN connecté|Portée de la protection inconnue',
    ]);
  });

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

  for (final pending in [false, true]) {
    test(
      'a lost standby retires the block notice (pending: $pending)',
      () async {
        if (!PlatformFeatures.notificationCenter) {
          markTestSkipped('Only macOS passively observes a lost standby.');
          return;
        }
        mockTray();
        final engine = _MissingResume()..protectionActive = true;
        final app = AppController(
          api: fixtures.ProbeApi()..offline = true,
          store: _Store(),
          window: fixtures.ProbeWindow(),
          wireguard: engine,
          openVpn: fixtures.ProbeOpenVpn(),
          updates: _NoUpdates(),
        );
        final window = _Window();
        if (pending) window.posting = Completer<void>();
        final tray = TrayController(app, window: window);
        addTearDown(app.dispose);
        addTearDown(tray.dispose);
        await tray.initialize();
        await app.initialize();
        await pumpEventQueue();
        expect(app.confirmedBlockingProtection, isTrue);
        expect(window.notifications.single, contains('Internet est bloqué'));
        expect(
          window.delivered,
          pending ? isNull : window.notifications.single,
        );
        expect(window.cleared, 0);

        engine.protectionActive = false;
        await app.checkTunnelHealthNow();
        await pumpEventQueue();
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.requiresExplicitDisconnect, isFalse);
        expect(app.stoppedOutsideApp, isFalse);
        expect(menus.last[1]['label'], 'VPN : non protégé');
        expect(window.cleared, 1);
        window.posting?.complete();
        await app.checkTunnelHealthNow();
        await pumpEventQueue();
        expect(window.delivered, isNull);
        expect(window.notifications, hasLength(1));
        expect(window.cleared, 1);
      },
    );
  }

  for (final stop in [false, true]) {
    testWidgets(
      'a passive release clears a blocked ${stop ? 'stop' : 'cancel'}',
      (tester) async {
        final (app, window, _) = await start(tester);
        if (stop) {
          app.stopping = true;
          await show(tester, app, VpnStatus.disconnecting);
        } else {
          await show(tester, app, VpnStatus.connecting);
          app.errorMessage = connectionCancelledBlockedMessage;
        }
        await show(tester, app, VpnStatus.blocked);
        app.stopping = false;
        await show(tester, app, VpnStatus.blocked);
        expect(window.delivered, startsWith('VPN : trafic bloqué|'));
        expect(window.cleared, 0);
        await show(tester, app, VpnStatus.disconnected);
        await show(tester, app, VpnStatus.disconnected);
        expect(window.cleared, PlatformFeatures.notificationCenter ? 1 : 0);
        expect(window.notifications, hasLength(1));
      },
    );
  }

  testWidgets('a newer account expiry survives the loss of the block', (
    tester,
  ) async {
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connecting);
    await show(tester, app, VpnStatus.blocked);
    app
      ..profile = null
      ..accountSessionExpired = true;
    await show(tester, app, VpnStatus.blocked);
    expect(window.notifications, hasLength(2));
    app.accountSessionExpired = false;
    await show(tester, app, VpnStatus.disconnected);
    expect(window.delivered, startsWith('Session expirée|'));
    expect(window.cleared, 0);
  });

  testWidgets('an interruption notice survives the loss of the block', (
    tester,
  ) async {
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connected);
    await show(tester, app, VpnStatus.blocked);
    await show(tester, app, VpnStatus.disconnected);
    expect(window.delivered, startsWith('VPN déconnecté|'));
    expect(window.cleared, 0);
  });

  testWidgets('a late stop confirmation retires the retry notice', (
    tester,
  ) async {
    final (app, window, _) = await start(tester);
    app.stopping = true;
    await show(tester, app, VpnStatus.disconnecting);
    await show(tester, app, VpnStatus.error);
    app.stopping = false;
    await show(tester, app, VpnStatus.error);
    expect(window.delivered, contains('Réessayez la déconnexion.'));
    expect(window.cleared, 0);
    await show(tester, app, VpnStatus.disconnected);
    expect(window.cleared, PlatformFeatures.notificationCenter ? 1 : 0);
  });

  testWidgets('a standby notice follows the last confirmed scope', (
    tester,
  ) async {
    final (app, window, _) = await start(tester);
    await show(tester, app, VpnStatus.connecting);
    await show(tester, app, VpnStatus.blocked);
    app.retainedProtectionIsPartial = true;
    await show(tester, app, VpnStatus.error);
    await show(tester, app, VpnStatus.error);
    expect(window.delivered, contains('protections partielles'));
    app.retainedProtectionIsPartial = false;
    await show(tester, app, VpnStatus.error);
    await show(tester, app, VpnStatus.disconnected);
    expect(window.notifications, hasLength(2));
    if (PlatformFeatures.notificationCenter) {
      expect(window.delivered, isNull);
    } else {
      expect(window.cleared, 0);
    }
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

  testWidgets('turning notifications off cancels an outstanding request', (
    tester,
  ) async {
    if (!PlatformFeatures.isMacOS) {
      markTestSkipped('Only macOS clears outstanding notification requests.');
      return;
    }
    final (app, window, _) = await start(tester);
    final posting = window.posting = Completer<void>();
    await show(tester, app, VpnStatus.connected);
    expect(window.notifications, hasLength(1));
    app
      ..windowsNotificationsEnabled = false
      ..changed();
    await tester.pump();
    expect(window.cleared, 1);
    posting.complete();
    app.changed();
    await tester.pump();
    expect(window.cleared, 1);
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
