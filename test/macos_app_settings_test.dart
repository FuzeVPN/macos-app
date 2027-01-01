// SPDX-License-Identifier: MPL-2.0
// macOS: the login item and the menu bar icon follow the system and the
// saved choice of the user.
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/controller/app_preferences.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/tray_controller.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _Store extends fixtures.ProbeStore {
  // An unmocked channel never answers in fake time.
  String? menuBarIconValue;
  @override
  Future<String?> menuBarIcon() async => menuBarIconValue;
  @override
  Future<String?> windowsNotifications() async => 'true';
  @override
  Future<void> saveWindowsNotifications(bool value) async {}
}

class _Window extends fixtures.ProbeWindow {
  bool loginItem = false;
  final loginWrites = <bool>[];
  Completer<bool>? loginRead;
  Completer<void>? unregisterGate;
  PlatformException? loginItemError;
  NetworkExtensionUninstallStatus removal =
      NetworkExtensionUninstallStatus.uninstalled;
  int removals = 0;
  NotificationPermission? permission = NotificationPermission.notDetermined;
  NotificationPermission answer = NotificationPermission.granted;
  int permissionRequests = 0;
  Completer<NotificationPermission?>? permissionRead;
  Completer<NotificationPermission?>? permissionPrompt;

  @override
  Future<NotificationPermission?> notificationPermission() async {
    if (permissionRead case final read?) return read.future;
    return permission;
  }

  @override
  Future<NotificationPermission?> requestNotificationPermission() async {
    permissionRequests++;
    if (permissionPrompt case final prompt?) return prompt.future;
    if (permission == NotificationPermission.notDetermined) permission = answer;
    return permission;
  }

  @override
  Future<String?> networkExtensionError() async => null;

  @override
  Future<bool> isLaunchAtStartupEnabled() async => loginRead?.future ?? loginItem;

  @override
  Future<void> setLaunchAtStartup(bool enabled) async {
    loginWrites.add(enabled);
    if (!enabled) await unregisterGate?.future;
    if (loginItemError case final error?) throw error;
    loginItem = enabled;
  }

  @override
  Future<void> setTrayAvailable(bool available) async {}

  @override
  Future<NetworkExtensionUninstallStatus> uninstallNetworkExtension() async {
    removals++;
    return removal;
  }

  final notifications = <String>[];

  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => notifications.add(title);
}

/// A signed-in window that does not start by itself.
class _Shell extends AppController {
  _Shell(_Window window)
    : super(
        api: fixtures.ProbeApi(),
        store: _Store(),
        window: window,
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
      ) {
    profile = fixtures.account;
    language = AppLanguage.french;
    locations = const [fixtures.source];
    selectedLocation = fixtures.source;
    isLoadingLocations = false;
    isInitialized = true;
  }

  @override
  Future<void> initialize() async {}

  bool iconVisible = true;
  @override
  bool get menuBarIconVisible => iconVisible;

  bool ipv4Only = false;
  @override
  bool get ipv4OnlyEnabled => ipv4Only;

  void show(VpnStatus status) {
    vpnStatus = status;
    notifyListeners();
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('opening at login', () {
    test('a login item turned off in System Settings asks for the approval, '
        'then follows it', () async {
      withHostPlatform(HostPlatform.macos);
      final window = _Window()
        ..loginItemError = PlatformException(code: 'startup_approval_required');
      final app = fixtures.makeController(store: _Store(), window: window);
      addTearDown(app.dispose);

      await app.setLaunchWithWindows(true);
      expect(app.launchWithWindows, isFalse);
      expect(
        app.settingsPageError,
        AppPreferences.launchApprovalRequiredMessage,
      );

      // Back without the approval: nothing changes.
      await app.refreshLaunchWithWindows();
      expect(app.launchWithWindows, isFalse);
      expect(
        app.settingsPageError,
        AppPreferences.launchApprovalRequiredMessage,
      );

      window.loginItem = true;
      await app.refreshLaunchWithWindows();
      expect(app.launchWithWindows, isTrue);
      expect(app.settingsPageError, isNull);

      // Turned off again there.
      window.loginItem = false;
      await app.refreshLaunchWithWindows();
      expect(app.launchWithWindows, isFalse);
      expect(app.settingsPageError, isNull);
    });

    test('any other failure keeps its own text', () async {
      withHostPlatform(HostPlatform.macos);
      final window = _Window()
        ..loginItemError = PlatformException(code: 'startup_update_failed');
      final app = fixtures.makeController(store: _Store(), window: window);
      addTearDown(app.dispose);
      await app.setLaunchWithWindows(true);
      expect(
        app.settingsPageError,
        'Le lancement à l’ouverture de session n’a pas pu être modifié.',
      );
      withHostPlatform(HostPlatform.windows);
      await app.setLaunchWithWindows(true);
      expect(
        app.settingsPageError,
        'Le lancement avec Windows n’a pas pu être modifié.',
      );
    });

    testWidgets('it is read again when the window becomes active', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final window = _Window();
      final app = _Shell(window);
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      expect(app.launchWithWindows, isFalse);

      window.loginItem = true;
      tester.binding
        ..handleAppLifecycleStateChanged(AppLifecycleState.inactive)
        ..handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      expect(app.launchWithWindows, isTrue);
      await tester.pumpWidget(const SizedBox.shrink());
    });
  });

  group('notifications', () {
    for (final denied in [true, false]) {
      final decision = denied
          ? NotificationPermission.denied
          : NotificationPermission.granted;
      final older = denied
          ? NotificationPermission.notDetermined
          : NotificationPermission.denied;
      testWidgets('a late read cannot undo a $decision decision', (
        tester,
      ) async {
        withHostPlatform(HostPlatform.macos);
        final window = _Window()..answer = decision;
        final app = _Shell(window)..section = AppSection.settings;
        addTearDown(app.dispose);
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pumpAndSettle();
        final read = window.permissionRead =
            Completer<NotificationPermission?>();
        final refreshing = app.refreshNotificationPermission();
        await app.setWindowsNotifications(false);
        await app.setWindowsNotifications(true);
        await tester.pumpAndSettle();
        final tile = find.widgetWithText(SwitchListTile, 'Notifications macOS');
        void check() {
          expect(window.permission, decision);
          expect(tester.widget<SwitchListTile>(tile).value, !denied);
          expect(
            find.text(AppPreferences.notificationsRefusedMessage),
            denied ? findsOneWidget : findsNothing,
          );
        }

        check();
        read.complete(older);
        await refreshing;
        await tester.pumpAndSettle();
        check();
        await tester.pumpWidget(const SizedBox.shrink());
      });

      test('only the latest permission read applies ($decision)', () async {
        withHostPlatform(HostPlatform.macos);
        final window = _Window();
        final app = fixtures.makeController(store: _Store(), window: window);
        addTearDown(app.dispose);
        final read = window.permissionRead =
            Completer<NotificationPermission?>();
        final first = app.refreshNotificationPermission();
        window
          ..permissionRead = null
          ..permission = decision;
        await app.refreshNotificationPermission();
        read.complete(older);
        await first;
        expect(app.showsNotifications, !denied);
      });

      test(
        'a resume during the prompt reads its outcome ($decision)',
        () async {
          withHostPlatform(HostPlatform.macos);
          final window = _Window();
          final app = fixtures.makeController(store: _Store(), window: window);
          addTearDown(app.dispose);
          final prompt = window.permissionPrompt =
              Completer<NotificationPermission?>();
          final enabling = app.setWindowsNotifications(true);
          await pumpEventQueue();
          expect(window.permissionRequests, 1);
          final refreshing = app.refreshNotificationPermission();
          // The user returned from System Settings before the old answer.
          window.permission = decision;
          prompt.complete(older);
          await Future.wait([enabling, refreshing]);
          expect(app.showsNotifications, !denied);
          expect(app.settingsPageError, isNull);
        },
      );

      test(
        'a second notification choice supersedes the first ($decision)',
        () async {
          withHostPlatform(HostPlatform.macos);
          final window = _Window();
          final app = fixtures.makeController(store: _Store(), window: window);
          addTearDown(app.dispose);
          final prompt = window.permissionPrompt =
              Completer<NotificationPermission?>();
          final first = app.setWindowsNotifications(true);
          await pumpEventQueue();
          expect(window.permissionRequests, 1);
          await app.setWindowsNotifications(false);
          window
            ..permissionPrompt = null
            ..answer = decision;
          await app.setWindowsNotifications(true);
          prompt.complete(older);
          await first;
          expect(window.permissionRequests, 2);
          expect(app.showsNotifications, !denied);
          expect(
            app.settingsPageError,
            denied ? AppPreferences.notificationsRefusedMessage : null,
          );
        },
      );
    }

    test('turned on, they ask macOS for the permission', () async {
      withHostPlatform(HostPlatform.macos);
      final window = _Window();
      final app = fixtures.makeController(store: _Store(), window: window);
      addTearDown(app.dispose);
      await app.setWindowsNotifications(false);
      expect(app.showsNotifications, isFalse);
      expect(window.permissionRequests, 0);
      await app.setWindowsNotifications(true);
      expect(window.permissionRequests, 1);
      expect(app.showsNotifications, isTrue);
      expect(app.settingsPageError, isNull);

      withHostPlatform(HostPlatform.windows);
      await app.setWindowsNotifications(false);
      await app.setWindowsNotifications(true);
      expect(window.permissionRequests, 1);
    });

    test('refused, the switch stays off, says where to allow them, and '
        'follows System Settings', () async {
      withHostPlatform(HostPlatform.macos);
      final window = _Window()..answer = NotificationPermission.denied;
      final app = fixtures.makeController(store: _Store(), window: window);
      addTearDown(app.dispose);
      await app.setWindowsNotifications(true);
      expect(app.showsNotifications, isFalse);
      expect(
        app.settingsPageError,
        'Autorisez les notifications de FuzeVPN dans Réglages Système > Notifications.',
      );
      // Back without the permission: nothing changes.
      await app.refreshNotificationPermission();
      expect(app.showsNotifications, isFalse);
      expect(app.settingsPageError, AppPreferences.notificationsRefusedMessage);

      window.permission = NotificationPermission.granted;
      await app.refreshNotificationPermission();
      expect(app.showsNotifications, isTrue);
      expect(app.settingsPageError, isNull);

      // Not known: the saved choice is shown.
      window.permission = null;
      await app.refreshNotificationPermission();
      expect(app.showsNotifications, isTrue);
    });

    test('the permission is read at startup', () async {
      withHostPlatform(HostPlatform.macos);
      final window = _Window()..permission = NotificationPermission.denied;
      final app = fixtures.makeController(store: _Store(), window: window);
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.windowsNotificationsEnabled, isTrue);
      expect(app.showsNotifications, isFalse);
      expect(window.permissionRequests, 0);
    });

    testWidgets('the switch of the settings shows the permission, read again '
        'when the window becomes active', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final window = _Window()..permission = NotificationPermission.denied;
      final app = _Shell(window)..section = AppSection.settings;
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      bool shown() => tester
          .widget<SwitchListTile>(
            find.widgetWithText(SwitchListTile, 'Notifications macOS'),
          )
          .value;
      void activate() => tester.binding
        ..handleAppLifecycleStateChanged(AppLifecycleState.inactive)
        ..handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      activate();
      await tester.pumpAndSettle();
      expect(shown(), isFalse);

      window.permission = NotificationPermission.granted;
      activate();
      await tester.pumpAndSettle();
      expect(shown(), isTrue);
      await tester.pumpWidget(const SizedBox.shrink());
    });
  });

  test('the notification calls exist on macOS only', () async {
    const channel = MethodChannel('fuzevpn/window');
    final calls = <String>[];
    Object? answer = 'denied';
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      return answer;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    const window = WindowBridge();
    withHostPlatform(HostPlatform.windows);
    expect(await window.notificationPermission(), isNull);
    expect(await window.requestNotificationPermission(), isNull);
    await window.clearNotification();
    expect(calls, isEmpty);

    withHostPlatform(HostPlatform.macos);
    expect(
      await window.notificationPermission(),
      NotificationPermission.denied,
    );
    answer = 'granted';
    expect(
      await window.requestNotificationPermission(),
      NotificationPermission.granted,
    );
    answer = null;
    await window.clearNotification();
    expect(calls, [
      'notificationAuthorization',
      'requestNotificationAuthorization',
      'clearNotification',
    ]);
  });

  testWidgets('the sign-in window removes the network extension too', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final window = _Window();
    final app = _Shell(window)
      ..profile = null
      ..section = AppSection.settings;
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    // The settings are behind the sign-in window, which cannot be closed.
    expect(
      find
          .byKey(const ValueKey('settings-uninstall-network-extension'))
          .hitTestable(),
      findsNothing,
    );
    final uninstall = find.byKey(
      const ValueKey('sign-in-uninstall-network-extension'),
    );
    await tester.ensureVisible(uninstall);
    await tester.tap(uninstall);
    await tester.pumpAndSettle();
    expect(window.removals, 0);
    await tester.tap(
      find.byKey(const ValueKey('uninstall-network-extension-confirm')),
    );
    await tester.pumpAndSettle();
    expect(window.removals, 1);
    expect(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text('L’extension réseau FuzeVPN a été désinstallée.'),
      ),
      findsOneWidget,
    );

    // Not under a tunnel or a kill switch.
    app
      ..vpnStatus = VpnStatus.blocked
      ..notifyListeners();
    await tester.pumpAndSettle();
    expect(tester.widget<TextButton>(uninstall).onPressed, isNull);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  test('the removal of the network extension says what was removed', () async {
    withHostPlatform(HostPlatform.macos);
    for (final (outcome, message, removed) in [
      (
        NetworkExtensionUninstallStatus.uninstalled,
        'L’extension réseau FuzeVPN a été désinstallée.',
        true,
      ),
      (
        NetworkExtensionUninstallStatus.uninstalledAfterRestart,
        'L’extension réseau FuzeVPN sera entièrement retirée au prochain redémarrage de votre Mac.',
        true,
      ),
      (
        NetworkExtensionUninstallStatus.extensionKept,
        'La configuration VPN de FuzeVPN a été retirée, mais macOS a gardé l’extension réseau. Réessayez pour la désinstaller.',
        false,
      ),
      (
        NetworkExtensionUninstallStatus.failed,
        'L’extension réseau FuzeVPN n’a pas pu être désinstallée. Réessayez.',
        false,
      ),
    ]) {
      final window = _Window()
        ..loginItem = true
        ..removal = outcome;
      final app = _Shell(window)..launchWithWindows = true;
      addTearDown(app.dispose);
      await app.uninstallNetworkExtension();
      expect(app.networkExtensionMessage, message);
      expect(app.networkExtensionFailed, !removed, reason: '$outcome');
      // Removed: FuzeVPN no longer opens at login either.
      expect(window.loginItem, !removed, reason: '$outcome');
      expect(window.loginWrites, removed ? [false] : isEmpty);
    }
  });

  test('removal unregisters a login item even with a false switch and '
      'ignores a stale refresh', () async {
    withHostPlatform(HostPlatform.macos);
    final window = _Window()
      ..loginItem = true
      ..loginRead = Completer<bool>();
    final app = _Shell(window);
    addTearDown(app.dispose);
    final refresh = app.refreshLaunchWithWindows();
    expect(app.launchWithWindows, isFalse);
    await app.uninstallNetworkExtension();
    expect(window.loginWrites, [false]);
    expect(window.loginItem, isFalse);
    window.loginRead!.complete(true);
    await refresh;
    expect(app.launchWithWindows, isFalse);
    expect(app.networkExtensionFailed, isFalse);
  });

  testWidgets('a failed login item removal is visible even from sign-in, '
      'and the switch reflects the actual login item', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final window = _Window()
      ..loginItem = true
      ..loginItemError = PlatformException(code: 'startup_update_failed');
    final app = _Shell(window)..profile = null;
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    expect(app.launchWithWindows, isFalse);
    await app.uninstallNetworkExtension();
    await tester.pumpAndSettle();
    expect(window.loginWrites, [false]);
    expect(app.networkExtensionFailed, isTrue);
    expect(app.launchWithWindows, isTrue);
    final dialog = find.byType(AlertDialog);
    for (final text in [
      'L’extension réseau FuzeVPN a été désinstallée.',
      'Le lancement à l’ouverture de session n’a pas pu être modifié.',
    ]) {
      expect(
        find.descendant(of: dialog, matching: find.textContaining(text)),
        findsOneWidget,
      );
    }

    window.loginItemError = null;
    await app.uninstallNetworkExtension();
    await tester.pumpAndSettle();
    expect(app.networkExtensionFailed, isFalse);
    expect(app.launchWithWindows, isFalse);
    expect(find.textContaining('Le lancement à l’ouverture'), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('a login item pending removal cannot be enabled again until '
      'the removal has finished', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final window = _Window()
      ..loginItem = true
      ..unregisterGate = Completer<void>()
      ..removal = NetworkExtensionUninstallStatus.uninstalledAfterRestart;
    final app = _Shell(window);
    addTearDown(app.dispose);
    final removal = app.uninstallNetworkExtension();
    await tester.pump();
    expect(window.loginWrites, [false]);
    expect(app.isUninstallingNetworkExtension, isTrue);
    await app.setLaunchWithWindows(true);
    expect(window.loginWrites, [false]);
    window.unregisterGate!.complete();
    await removal;
    expect(app.isUninstallingNetworkExtension, isFalse);

    final reopened = _Shell(window)..launchWithWindows = true;
    addTearDown(reopened.dispose);
    await reopened.refreshLaunchWithWindows();
    expect(reopened.launchWithWindows, isFalse);
    await reopened.setLaunchWithWindows(true);
    expect(window.loginWrites, [false, true]);
  });

  group('the protection settings', () {
    Future<_Shell> open(
      WidgetTester tester,
      HostPlatform host,
      SplitTunnelSettings split, {
      bool ipv4Only = false,
    }) async {
      withHostPlatform(host);
      tester.view
        ..physicalSize = const Size(1200, 4000)
        ..devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final app = _Shell(_Window())
        ..section = AppSection.settings
        ..ipv4Only = ipv4Only
        ..splitTunnel = split;
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('settings-category-privacy')));
      await tester.pumpAndSettle();
      return app;
    }

    final domains = [SplitTunnelDomain.tryParse('example.com')!];
    final exclude = SplitTunnelSettings.disabled.copyWith(
      enabled: true,
      excludedDomains: domains,
    );
    final include = SplitTunnelSettings.disabled.copyWith(
      enabled: true,
      mode: SplitTunnelMode.include,
      includedDomains: domains,
    );
    final promises = RegExp(
      'ou un redémarrage|jamais en dehors|adresses de la liste restent '
      'bloquées si|ces exceptions restent actives',
    );
    const resets = 'il peut couper des connexions en cours';
    const sharedAddresses =
        'Les sites hébergés sur les mêmes adresses IP qu’un domaine de la liste suivent la même règle.';

    testWidgets('P07/P08: full routes and empty lists do not advertise '
        'standby exceptions or separate DNS and WebRTC controls', (tester) async {
      for (final split in [
        SplitTunnelSettings.disabled,
        include.copyWith(includedDomains: const []),
        exclude.copyWith(excludedDomains: const []),
      ]) {
        final app = await open(tester, HostPlatform.macos, split);
        for (final (dns, webRtc) in [
          (true, true),
          (true, false),
          (false, true),
          (false, false),
        ]) {
          app
            ..dnsProtectionEnabled = dns
            ..webRtcProtectionEnabled = webRtc
            ..show(VpnStatus.disconnected);
          await tester.pumpAndSettle();
          expect(find.textContaining('Avant son activation'), findsOneWidget);
          expect(find.textContaining('extension réseau s’arrête'), findsOneWidget);
          expect(find.textContaining('en mode pont'), findsOneWidget);
          expect(find.textContaining('En mode NAT'), findsOneWidget);
          expect(find.textContaining('règles de routage'), findsOneWidget);
          expect(find.textContaining('Si le kill switch prend'), findsNothing);
          expect(find.textContaining('certaines demandes DNS'), findsNothing);
          expect(find.textContaining('Protection garantie'), findsNothing);
          expect(find.textContaining('tout le trafic passe'), findsNothing);
          expect(
            find.text('Tunnel fractionné — Inactif'),
            split.mode == SplitTunnelMode.include ? findsOne : findsNothing,
          );
          expect(find.textContaining('aux serveurs OpenVPN'), findsNothing);
          expect(find.textContaining('n’obtiennent pas d’adresse'), findsNothing);
          for (final name in ['Protection DNS', 'Protection WebRTC']) {
            expect(find.widgetWithText(SwitchListTile, name), findsNothing);
          }
          expect(find.widgetWithText(SwitchListTile, 'Kill switch'), findsOne);
        }
        await tester.pumpWidget(const SizedBox.shrink());
      }
    });

    testWidgets('promise on macOS only what the extension enforces', (
      tester,
    ) async {
      await open(tester, HostPlatform.macos, exclude);
      expect(find.textContaining(promises), findsNothing);
      expect(
        find.textContaining('Avant son activation ou si l’extension réseau s’arrête'),
        findsOneWidget,
      );
      expect(find.text(sharedAddresses), findsOneWidget);
      expect(
        find.textContaining('mais les domaines exclus sont bloqués.'),
        findsOneWidget,
      );
      expect(find.textContaining('les plages exclues'), findsOneWidget);
      expect(find.textContaining('Le DNS passe toujours'), findsNothing);
      expect(find.textContaining('tout Internet est bloqué'), findsNothing);
      expect(find.textContaining('certaines demandes DNS'), findsNothing);
      expect(find.textContaining(resets), findsOneWidget);
      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('P07/P09: IPv4-only on macOS marks IPv6 exclusions inactive '
        'and limits the standby notice to IPv4 ranges and LAN', (tester) async {
      final v4 = SplitTunnelRange.tryParse('198.51.100.0/24')!;
      final v6 = SplitTunnelRange.tryParse('2001:db8::/32')!;
      const notice =
          'Si le kill switch prend le relais, seules les exclusions IPv4 par plage ou réseau local restent actives. Les domaines exclus sont bloqués.';
      final unqualified = find.textContaining('restent accessibles');
      final inactive = find.text('Inactif — IPv4 uniquement');
      for (final (ranges, lan, domain) in [
        ([v6], false, false),
        ([v4, v6], false, false),
        ([v4], false, false),
        (<SplitTunnelRange>[], true, false),
        ([v6], true, false),
        ([v6], false, true),
        (<SplitTunnelRange>[], false, true),
      ]) {
        final split = SplitTunnelSettings.disabled.copyWith(
          enabled: true,
          excludedRanges: ranges,
          allowLocalNetwork: lan,
          excludedDomains: domain ? domains : const [],
        );
        final app = await open(tester, HostPlatform.macos, split, ipv4Only: true);
        expect(find.text(notice), findsOne);
        expect(unqualified, findsNothing);
        expect(find.text(sharedAddresses), domain ? findsOne : findsNothing);
        for (final range in ranges) {
          final tile = find.byKey(ValueKey('split-tunnel-range-${range.cidr}'));
          expect(tile, findsOne);
          expect(
            find.descendant(of: tile, matching: inactive),
            range.isIpv6 ? findsOne : findsNothing,
          );
          expect(
            find.descendant(of: tile, matching: find.byTooltip('Retirer')),
            findsOne,
          );
        }

        app
          ..ipv4Only = false
          ..show(VpnStatus.disconnected);
        await tester.pumpAndSettle();
        expect(find.text(notice), findsNothing);
        expect(unqualified, findsOne);
        expect(inactive, findsNothing);
        expect(app.splitTunnel.excludedRanges, ranges);
        await tester.pumpWidget(const SizedBox.shrink());
      }

      for (final (host, split, expected) in [
        (
          HostPlatform.macos,
          include.copyWith(includedRanges: [v6]),
          'le blocage s’étend au-delà des adresses de la liste.',
        ),
        (
          HostPlatform.windows,
          exclude.copyWith(excludedRanges: [v6]),
          'ces exceptions restent actives si le VPN se coupe.',
        ),
      ]) {
        await open(tester, host, split, ipv4Only: true);
        expect(find.text(notice), findsNothing);
        expect(inactive, findsNothing);
        expect(find.textContaining(expected), findsOne);
        await tester.pumpWidget(const SizedBox.shrink());
      }
    });

    testWidgets('say on macOS that the kill switch blocks more than the list', (
      tester,
    ) async {
      await open(tester, HostPlatform.macos, include);
      expect(find.textContaining(promises), findsNothing);
      expect(find.textContaining('Le DNS passe toujours'), findsNothing);
      expect(find.textContaining('tout Internet est bloqué'), findsNothing);
      for (final text in [
        'Si le kill switch prend le relais, le blocage s’étend au-delà des adresses de la liste.',
        'sauf s’ils ne partagent que l’adresse d’un sous-domaine.',
        'peut joindre ces domaines et leurs sous-domaines hors du VPN.',
        'certaines demandes DNS peuvent aussi passer en dehors.',
      ]) {
        expect(find.textContaining(text), findsOneWidget, reason: text);
      }
      expect(find.text(sharedAddresses), findsNothing);
      expect(find.textContaining(resets), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    });

    testWidgets('keep the texts of the Windows firewall on Windows', (
      tester,
    ) async {
      await open(tester, HostPlatform.windows, include);
      expect(find.textContaining(promises), findsNWidgets(3));
      expect(find.text(sharedAddresses), findsOneWidget);
      expect(find.textContaining('certaines demandes DNS'), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
      await open(tester, HostPlatform.windows, exclude);
      expect(find.textContaining(resets), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    });

    for (final host in [HostPlatform.macos, HostPlatform.windows]) {
      testWidgets('call the local network unreachable only where it is '
          '(${host.name})', (tester) async {
        final note = find.byKey(const ValueKey('settings-local-network-note'));
        for (final (split, unreachable, ipv4Only) in [
          (SplitTunnelSettings.disabled, true, false),
          (exclude, true, false),
          (exclude.copyWith(allowLocalNetwork: true), false, false),
          (exclude.copyWith(allowLocalNetwork: true), false, true),
          // A range typed there is reachable as well.
          for (final (range, local, ipv4Only) in [
            ('192.168.1.0/24', true, false),
            ('192.168.1.0/24', true, true),
            ('10.0.0.0/7', true, false),
            ('fd00:1234::/32', true, false),
            // All of IPv6 is blocked then.
            ('fd00:1234::/32', false, true),
            ('198.51.100.0/24', false, false),
            ('2001:db8::/32', false, false),
          ])
            (
              exclude.copyWith(
                excludedRanges: [SplitTunnelRange.tryParse(range)!],
              ),
              !local,
              ipv4Only,
            ),
          (include, false, false),
          // An empty inclusion list is not applied.
          (include.copyWith(includedDomains: const []), true, false),
        ]) {
          await open(tester, host, split, ipv4Only: ipv4Only);
          expect(
            note,
            unreachable ? findsOneWidget : findsNothing,
            reason: '${split.ranges}, IPv4 only: $ipv4Only',
          );
          // The way to allow it says nothing without what it is for.
          expect(
            find.descendant(
              of: note,
              matching: find.textContaining(
                host == HostPlatform.macos
                    ? 'est injoignable. Pour y accéder :\n'
                          'Tunnel fractionné › Exclure du VPN › '
                          'Accès au réseau local'
                    : 'est injoignable',
              ),
            ),
            unreachable ? findsOneWidget : findsNothing,
          );
          await tester.pumpWidget(const SizedBox.shrink());
        }
      });
    }
  });

  group('the menu bar icon the user hid', () {
    test('is never created, not even at launch', () async {
      withHostPlatform(HostPlatform.macos);
      const channel = MethodChannel('tray_manager');
      final calls = <String>[];
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call.method);
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      final window = _Window();
      final app = fixtures.makeController(
        store: _Store()..menuBarIconValue = 'false',
        window: window,
      );
      final trayIcon = TrayController(app, window: window);
      addTearDown(app.dispose);
      addTearDown(trayIcon.dispose);

      await app.loadMenuBarIcon();
      await trayIcon.initialize();
      expect(calls, isNot(contains('setIcon')));
    });

    test('keeps the notifications of the VPN', () async {
      withHostPlatform(HostPlatform.macos);
      final window = _Window();
      final app = _Shell(window)
        ..iconVisible = false
        ..windowsNotificationsEnabled = true;
      final trayIcon = TrayController(app, window: window);
      addTearDown(app.dispose);
      addTearDown(trayIcon.dispose);
      await trayIcon.initialize();

      app.show(VpnStatus.connected);
      app.show(VpnStatus.disconnected);
      app.show(VpnStatus.connecting);
      app.show(VpnStatus.blocked);
      expect(window.notifications, [
        'VPN connecté',
        'VPN déconnecté',
        'Connexion VPN impossible',
      ]);

      app
        ..windowsNotificationsEnabled = false
        ..show(VpnStatus.connecting)
        ..show(VpnStatus.blocked);
      expect(window.notifications, hasLength(3));
    });

    test('is read before main() creates the icon', () {
      final source = File('lib/main.dart').readAsStringSync();
      final read = source.indexOf('await controller.loadMenuBarIcon();');
      expect(read, greaterThan(0));
      expect(read, lessThan(source.indexOf('await TrayController(')));
    });
  });
}
