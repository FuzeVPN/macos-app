// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';
import 'package:fuzevpn_macos/windows_update_panel.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _SettingsController extends AppController {
  _SettingsController()
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
      ) {
    profile = fixtures.account;
    language = AppLanguage.french;
    section = AppSection.settings;
    isInitialized = true;
  }

  @override
  Future<void> initialize() async {}

  @override
  bool vpnConfigurationRequested = false;

  void rebuild() => notifyListeners();
}

Finder _category(String name) =>
    find.byKey(ValueKey('settings-category-$name'));

Future<void> _select(WidgetTester tester, String name) async {
  await tester.tap(_category(name));
  await tester.pumpAndSettle();
  expect(tester.widget<ChoiceChip>(_category(name)).selected, isTrue);
}

void main() {
  testWidgets('AUDIT-U06 - resizing preserves the settings category', (
    tester,
  ) async {
    final app = _SettingsController();
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(app.dispose);
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 420);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    await _select(tester, 'connection');
    final panel = find.byKey(const ValueKey('settings-content-connection'));
    expect(panel, findsOneWidget);
    final scroller = find
        .descendant(of: panel, matching: find.byType(Scrollable))
        .first;
    final scroll = tester.state<ScrollableState>(scroller);
    scroll.position.jumpTo(48);
    await tester.pumpAndSettle();
    expect(scroll.position.pixels, 48);
    tester.view.physicalSize = const Size(1024, 420);
    await tester.pumpAndSettle();
    expect(app.section, AppSection.settings);
    expect(panel, findsOneWidget);
    expect(tester.widget<ChoiceChip>(_category('connection')).selected, isTrue);
    expect(tester.state<ScrollableState>(scroller).position.pixels, 48);
    tester.view.physicalSize = const Size(1280, 420);
    await tester.pumpAndSettle();
    expect(tester.state<ScrollableState>(scroller).position.pixels, 48);
  });

  Future<void> mount(WidgetTester tester, _SettingsController app) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 720);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
  }

  testWidgets('settings categories give direct access to every existing option', (
    tester,
  ) async {
    final app = _SettingsController();
    await mount(tester, app);
    expect(find.byType(ChoiceChip), findsNWidgets(4));
    expect(find.byType(SegmentedButton<ThemeMode>), findsOneWidget);
    expect(find.byType(DropdownButtonFormField<AppLanguage>), findsOneWidget);
    expect(
      find.widgetWithText(SwitchListTile, 'Lancer avec Windows'),
      findsOneWidget,
    );
    expect(
      find.widgetWithText(SwitchListTile, 'Notifications Windows'),
      findsOneWidget,
    );
    expect(find.widgetWithText(SwitchListTile, 'Kill switch'), findsNothing);

    await _select(tester, 'connection');
    expect(
      find.widgetWithText(SwitchListTile, 'Connexion au démarrage'),
      findsOneWidget,
    );
    expect(
      find.widgetWithText(SwitchListTile, 'Reconnexion automatique'),
      findsOneWidget,
    );
    expect(find.byType(SegmentedButton<VpnProtocolPreference>), findsOneWidget);
    expect(find.byType(SegmentedButton<ThemeMode>), findsNothing);

    await _select(tester, 'privacy');
    for (final label in [
      'Kill switch',
      'Protection DNS',
      'Protection WebRTC',
    ]) {
      expect(find.widgetWithText(SwitchListTile, label), findsOneWidget);
    }
    // The diagnostic consent lives in the Diagnostics tab, not in Settings.
    expect(
      find.widgetWithText(
        SwitchListTile,
        'Envoyer automatiquement les rapports d’erreurs importants',
      ),
      findsNothing,
    );
    expect(
      find.text(
        'Codes d’erreur et contexte technique liés à votre compte. Conservation sur le serveur : 30 jours. Aucun journal brut ni historique de navigation.',
      ),
      findsNothing,
    );
    expect(find.text('Rapports techniques facultatifs.'), findsNothing);
    await _select(tester, 'updates');
    expect(find.byType(WindowsUpdatePanel), findsOneWidget);
    final content = find.byKey(const ValueKey('settings-content-updates'));
    expect(
      find.descendant(of: content, matching: find.text('Gérer mon compte')),
      findsNothing,
    );
    expect(
      find.descendant(of: content, matching: find.text('Se déconnecter')),
      findsNothing,
    );
    expect(app.vpnStatus, VpnStatus.disconnected);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets(
    'category access remains visible after scrolling a compact window',
    (tester) async {
      final app = _SettingsController();
      await mount(tester, app);
      tester.view.physicalSize = const Size(640, 360);
      await tester.pumpAndSettle();
      final before = tester.getTopLeft(_category('privacy'));
      await tester.drag(
        find.byKey(const ValueKey('settings-content-general')),
        const Offset(0, -600),
      );
      await tester.pumpAndSettle();
      expect(tester.getTopLeft(_category('privacy')), before);
      await _select(tester, 'privacy');
      expect(
        find.widgetWithText(SwitchListTile, 'Kill switch'),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('category navigation preserves connection protection guards', (
    tester,
  ) async {
    final app = _SettingsController()
      ..vpnStatus = VpnStatus.connected
      ..activeProtocol = VpnProtocol.wireGuard;
    await mount(tester, app);
    await _select(tester, 'privacy');
    for (final label in [
      'Kill switch',
      'Protection DNS',
      'Protection WebRTC',
    ]) {
      expect(
        tester
            .widget<SwitchListTile>(find.widgetWithText(SwitchListTile, label))
            .onChanged,
        isNull,
      );
    }
    expect(
      find.text('Déconnectez le VPN pour modifier ces protections.'),
      findsOneWidget,
    );
    await _select(tester, 'connection');
    expect(
      tester
          .widget<SegmentedButton<VpnProtocolPreference>>(
            find.byType(SegmentedButton<VpnProtocolPreference>),
          )
          .onSelectionChanged,
      isNull,
    );
    expect(
      tester
          .widget<SwitchListTile>(
            find.widgetWithText(SwitchListTile, 'Reconnexion automatique'),
          )
          .onChanged,
      isNotNull,
    );
    expect(app.vpnStatus, VpnStatus.connected);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets(
    'compact selector opens privacy and updates at 200 percent text in pt-BR',
    (tester) async {
      final app = _SettingsController()
        ..language = AppLanguage.brazilianPortuguese;
      final strings = AppStrings.forLanguage(AppLanguage.brazilianPortuguese);
      await mount(tester, app);
      tester.view.physicalSize = const Size(640, 360);
      tester.platformDispatcher.textScaleFactorTestValue = 2;
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      await tester.pumpAndSettle();

      final selector = find.byKey(const ValueKey('settings-category-selector'));
      expect(selector, findsOneWidget);
      expect(find.byType(ChoiceChip), findsNothing);
      expect(tester.takeException(), isNull);

      Future<void> selectCategory(String label) async {
        await tester.tap(selector);
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
        final option = find.text(strings.text(label)).last;
        await tester.ensureVisible(option);
        await tester.tap(option);
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
      }

      await selectCategory('Sécurité');
      final privacy = find.byKey(const ValueKey('settings-content-privacy'));
      expect(privacy, findsOneWidget);
      for (final label in [
        'Kill switch',
        'Protection DNS',
        'Protection WebRTC',
      ]) {
        expect(
          find.descendant(
            of: privacy,
            matching: find.widgetWithText(SwitchListTile, strings.text(label)),
          ),
          findsOneWidget,
        );
      }

      await selectCategory('Mises à jour');
      final updates = find.byKey(const ValueKey('settings-content-updates'));
      expect(updates, findsOneWidget);
      expect(find.byType(WindowsUpdatePanel), findsOneWidget);
      expect(
        find.descendant(
          of: updates,
          matching: find.text(strings.text('Rechercher une mise à jour')),
        ),
        findsOneWidget,
      );
      expect(privacy, findsNothing);
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'all settings categories fit narrow and desktop windows in ten languages',
    (tester) async {
      final app = _SettingsController();
      await mount(tester, app);
      for (final size in [const Size(640, 360), const Size(1440, 900)]) {
        tester.view.physicalSize = size;
        for (final language in AppLanguage.values.where(
          (value) => value != AppLanguage.system,
        )) {
          app.language = language;
          app.rebuild();
          await tester.pumpAndSettle();
          for (final category in [
            'general',
            'connection',
            'privacy',
            'updates',
          ]) {
            await _select(tester, category);
            expect(
              tester.takeException(),
              isNull,
              reason: '$size / $language / $category',
            );
          }
        }
      }
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('P07: macOS pending consent and extension outage', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final app = _SettingsController();
    await mount(tester, app);
    await _select(tester, 'privacy');
    final prompt = find.textContaining('macOS vous demande d’autoriser');
    expect(prompt, findsNothing);
    for (final waiting in [true, false]) {
      app
        ..vpnConfigurationRequested = waiting
        ..vpnStatus = waiting ? VpnStatus.preparing : VpnStatus.error
        ..rebuild();
      await tester.pumpAndSettle();
      expect(prompt, waiting ? findsOne : findsNothing);
      expect(find.textContaining('Avant son activation'), findsOneWidget);
      expect(find.textContaining('extension réseau s’arrête'), findsOneWidget);
      expect(find.textContaining('Protection garantie'), findsNothing);
      expect(find.textContaining('toujours dans le tunnel'), findsNothing);
      expect(find.textContaining('Protections appliquées'), findsNothing);
    }
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('macOS: the system panel, the menu bar and the extension', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final messenger = tester.binding.defaultBinaryMessenger;
    final writes = <String>[];
    final windowCalls = <String>[];
    const store = MethodChannel('com.fuzevpn/secure_store');
    const window = MethodChannel('fuzevpn/window');
    messenger.setMockMethodCallHandler(store, (call) async {
      final arguments = call.arguments as Map;
      writes.add('${call.method} ${arguments['key']}=${arguments['value']}');
      return null;
    });
    messenger.setMockMethodCallHandler(window, (call) async {
      windowCalls.add(call.method);
      return null;
    });
    addTearDown(() {
      messenger.setMockMethodCallHandler(store, null);
      messenger.setMockMethodCallHandler(window, null);
    });
    final app = _SettingsController();
    await mount(tester, app);
    // No in-app updater on macOS.
    expect(find.byType(ChoiceChip), findsNWidgets(3));
    expect(_category('updates'), findsNothing);
    for (final text in [
      'macOS',
      'Choisissez comment FuzeVPN fonctionne avec macOS.',
      'Apparence, langue et intégration à macOS.',
      'Lancer FuzeVPN à l’ouverture de session',
      'FuzeVPN démarre dans la barre des menus lorsque vous ouvrez votre session.',
      'Afficher l’icône dans la barre des menus',
      'Notifications macOS',
      'Désinstaller l’extension réseau',
    ]) {
      expect(find.text(text), findsOneWidget, reason: text);
    }
    expect(find.textContaining('Windows'), findsNothing);
    expect(find.byIcon(Icons.laptop_mac_outlined), findsOneWidget);

    // The menu bar extra preference is saved for the next launch.
    final menuBarSwitch = find.widgetWithText(
      SwitchListTile,
      'Afficher l’icône dans la barre des menus',
    );
    final menuBarLaunch = find.text(
      'FuzeVPN démarre dans la barre des menus lorsque vous ouvrez votre session.',
    );
    await tester.tap(menuBarSwitch);
    await tester.pumpAndSettle();
    expect(app.menuBarIconVisible, isFalse);
    expect(writes, ['write menu_bar_icon=false']);
    expect(menuBarLaunch, findsNothing);
    final login = find.widgetWithText(
      SwitchListTile,
      'Lancer FuzeVPN à l’ouverture de session',
    );
    await tester.tap(login);
    await tester.pumpAndSettle();
    expect(tester.widget<SwitchListTile>(login).value, isTrue);
    expect(tester.widget<SwitchListTile>(menuBarSwitch).value, isFalse);
    expect(menuBarLaunch, findsNothing);
    await tester.tap(menuBarSwitch);
    await tester.pumpAndSettle();
    expect(menuBarLaunch, findsOneWidget);

    // Disconnected: the extension can be removed, once confirmed.
    final uninstall = find.byKey(
      const ValueKey('settings-uninstall-network-extension'),
    );
    await tester.ensureVisible(uninstall);
    await tester.tap(uninstall);
    await tester.pumpAndSettle();
    expect(find.text('Désinstaller l’extension réseau ?'), findsOneWidget);
    await tester.tap(find.text('Annuler'));
    await tester.pumpAndSettle();
    expect(windowCalls, isNot(contains('uninstallNetworkExtension')));
    expect(app.networkExtensionMessage, isNull);

    app
      ..launchWithWindows = true
      ..rebuild();
    await tester.tap(uninstall);
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey('uninstall-network-extension-confirm')),
    );
    await tester.pumpAndSettle();
    expect(windowCalls, contains('uninstallNetworkExtension'));
    // Nor does FuzeVPN open at login any more.
    expect(windowCalls.last, 'setLaunchAtStartup');
    expect(app.launchWithWindows, isFalse);
    expect(
      find.text('L’extension réseau FuzeVPN a été désinstallée.'),
      findsOneWidget,
    );

    // Engaged: removing it would end the VPN without the explicit stop.
    app
      ..vpnStatus = VpnStatus.connected
      ..rebuild();
    await tester.pumpAndSettle();
    expect(
      find.text(
        'Le VPN est géré par l’extension réseau de macOS. Utilisez Déconnecter pour l’arrêter.',
      ),
      findsOneWidget,
    );
    expect(
      tester
          .widget<ListTile>(
            find.byKey(const ValueKey('settings-uninstall-network-extension')),
          )
          .enabled,
      isFalse,
    );
    app
      ..vpnStatus = VpnStatus.disconnected
      ..rebuild();
    await tester.pumpAndSettle();

    // macOS uses the routes of the extension in place of separate controls.
    await _select(tester, 'privacy');
    expect(find.byKey(const ValueKey('settings-vm-routing')), findsOneWidget);
    expect(find.textContaining('règles de routage'), findsOneWidget);
    expect(find.textContaining('Protection garantie'), findsNothing);
    for (final name in ['Protection DNS', 'Protection WebRTC']) {
      expect(find.widgetWithText(SwitchListTile, name), findsNothing);
    }
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('Windows: no macOS-only setting', (tester) async {
    final app = _SettingsController();
    await mount(tester, app);
    expect(find.text('Afficher l’icône dans la barre des menus'), findsNothing);
    expect(find.text('Désinstaller l’extension réseau'), findsNothing);
    await _select(tester, 'privacy');
    expect(find.byKey(const ValueKey('settings-vm-routing')), findsNothing);
    expect(find.textContaining('règles de routage'), findsNothing);
    for (final name in ['Protection DNS', 'Protection WebRTC']) {
      final tile = find.widgetWithText(SwitchListTile, name);
      expect(tester.widget<SwitchListTile>(tile).onChanged, isNotNull);
    }
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
