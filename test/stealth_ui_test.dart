// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';
import 'package:fuzevpn_macos/windows_update_panel.dart';

import 'automatic_protocol_test.dart' show AutomaticStore;
import 'support/audit_fixtures.dart' as fixtures;

class _Controller extends AppController {
  _Controller(AutomaticStore store) : super(store: store) {
    profile = fixtures.account;
    isInitialized = true;
    isLoadingLocations = false;
    language = AppLanguage.french;
    section = AppSection.settings;
    locations = const [fixtures.source];
    selectedLocation = fixtures.source;
  }

  @override
  Future<void> initialize() async {}

  @override
  bool get amneziaWgAvailable => true;
  @override
  bool stealthAvailable = true;
  @override
  bool stealthUpdateRequired = false;
  @override
  bool savedSessionVerificationPending = false;
  @override
  bool canResumeOffline = false;

  List<Location>? filteredLocations;
  @override
  List<Location> get orderedLocations =>
      filteredLocations ?? super.orderedLocations;
  @override
  Location? preferredLocation(List<Location> group) => filteredLocations == null
      ? super.preferredLocation(group)
      : group.firstOrNull;

  int connections = 0;
  int verifications = 0;

  @override
  Future<void> quickConnect() async => connections++;

  @override
  Future<void> retrySavedSessionVerification() async => verifications++;

  void refresh() => notifyListeners();
}

void main() {
  Future<void> mount(WidgetTester tester, _Controller app) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1280, 900);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    if (app.section == AppSection.settings) {
      await tester.tap(
        find.byKey(const ValueKey('settings-category-connection')),
      );
      await tester.pumpAndSettle();
    }
  }

  testWidgets(
    'the fifth option is explicit and survives loss of availability',
    (tester) async {
      final store = AutomaticStore();
      final app = _Controller(store);
      await mount(tester, app);
      SegmentedButton<VpnProtocolPreference> selector() =>
          tester.widget(find.byType(SegmentedButton<VpnProtocolPreference>));
      expect(selector().segments.map((option) => option.value), const [
        VpnProtocolPreference.automatic,
        VpnProtocolPreference.wireGuard,
        VpnProtocolPreference.openVpn,
        VpnProtocolPreference.amneziaWg,
        VpnProtocolPreference.stealth,
      ]);
      tester.view.physicalSize = const Size(640, 420);
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('Furtif'));
      await tester.tap(find.text('Furtif'));
      await tester.pumpAndSettle();
      expect(store.savedProtocol, 'stealth');
      expect(app.vpnProtocol, VpnProtocol.stealth);
      expect(find.textContaining('En dernier recours'), findsOneWidget);
      expect(find.text('Le mode furtif est indisponible.'), findsNothing);

      app
        ..stealthAvailable = false
        ..refresh();
      await tester.pumpAndSettle();
      // The choice stays offered: only a notice says it cannot connect.
      expect(find.text('Furtif'), findsOneWidget);
      expect(find.text('Le mode furtif est indisponible.'), findsOneWidget);
      expect(selector().selected, {VpnProtocolPreference.stealth});
      expect(app.protocolPreference, VpnProtocolPreference.stealth);
      app
        ..stealthAvailable = true
        ..language = AppLanguage.english
        ..refresh();
      await tester.pumpAndSettle();
      expect(find.text('Stealth'), findsOneWidget);
      expect(selector().selected, {VpnProtocolPreference.stealth});
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('an outdated engine offers the update dialog in settings', (
    tester,
  ) async {
    final app = _Controller(AutomaticStore())
      ..stealthAvailable = false
      ..stealthUpdateRequired = true;
    await mount(tester, app);
    expect(find.text('Furtif'), findsOneWidget);
    expect(find.text(stealthUpdateRequiredMessage), findsOneWidget);
    final updates = find.byKey(const ValueKey('stealth-show-updates'));
    await tester.ensureVisible(updates);
    await tester.tap(updates);
    await tester.pumpAndSettle();
    expect(find.byType(WindowsUpdatePanel), findsOneWidget);
  });

  testWidgets('each choice describes what it brings', (tester) async {
    final app = _Controller(AutomaticStore());
    await mount(tester, app);
    final seen = <String>{};
    for (final (preference, opening) in [
      (VpnProtocolPreference.automatic, 'FuzeVPN privilégie le dernier protocole'),
      (VpnProtocolPreference.wireGuard, 'Le plus rapide.'),
      (VpnProtocolPreference.openVpn, 'La valeur sûre.'),
      (VpnProtocolPreference.amneziaWg, 'Pour les réseaux qui bloquent WireGuard.'),
      (VpnProtocolPreference.stealth, 'En dernier recours'),
    ]) {
      await app.setProtocolPreference(preference);
      app.refresh();
      await tester.pumpAndSettle();
      final description = tester.widget<Text>(
        find.byKey(const ValueKey('protocol-description')),
      );
      expect(description.data, startsWith(opening));
      // Automatic does not promise a fixed fallback order or a speed test.
      expect(description.data, isNot(contains(', puis ')));
      if (preference == VpnProtocolPreference.automatic) {
        expect(description.data, contains('premier qui fonctionne'));
        expect(description.data, isNot(contains('rapide')));
      }
      seen.add(description.data!);
    }
    expect(seen, hasLength(5));
  });

  testWidgets('all five choices fit a compact window with enlarged text', (
    tester,
  ) async {
    final app = _Controller(AutomaticStore());
    await mount(tester, app);
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    tester.view.physicalSize = const Size(640, 360);
    tester.platformDispatcher.textScaleFactorTestValue = 2;
    for (final language in [AppLanguage.ukrainian, AppLanguage.arabic]) {
      app
        ..language = language
        ..refresh();
      await tester.pumpAndSettle();
      final label = find.text(AppStrings.forLanguage(language).text('Furtif'));
      await tester.ensureVisible(label);
      await tester.pumpAndSettle();
      expect(label.hitTestable(), findsOneWidget);
      expect(tester.takeException(), isNull);
    }
  });

  testWidgets('the connection summary reports the active stealth tunnel', (
    tester,
  ) async {
    final app = _Controller(AutomaticStore())
      ..section = AppSection.connection
      ..activeProtocol = VpnProtocol.stealth
      ..vpnStatus = VpnStatus.connected;
    await mount(tester, app);
    expect(find.text('Protocole VPN : Furtif'), findsOneWidget);
  });

  testWidgets('the connection summary shows Automatic after a failed attempt', (
    tester,
  ) async {
    final app = _Controller(AutomaticStore())
      ..section = AppSection.connection
      ..vpnProtocol = VpnProtocol.amneziaWg
      ..vpnStatus = VpnStatus.error;
    await mount(tester, app);
    expect(app.protocolPreference, VpnProtocolPreference.automatic);
    expect(find.text('Protocole VPN : Automatique'), findsOneWidget);

    // Blocked traffic is the same failure with the kill switch holding.
    app.vpnStatus = VpnStatus.blocked;
    app.refresh();
    await tester.pumpAndSettle();
    expect(find.text('Protocole VPN : Automatique'), findsOneWidget);
    expect(find.text('Protocole VPN : AmneziaWG'), findsNothing);
    app.vpnStatus = VpnStatus.error;
    app.refresh();
    await tester.pumpAndSettle();

    // A manual choice names its own protocol in the same state.
    await app.setProtocolPreference(VpnProtocolPreference.wireGuard);
    app.vpnStatus = VpnStatus.error;
    app.refresh();
    await tester.pumpAndSettle();
    expect(find.text('Protocole VPN : WireGuard'), findsOneWidget);

    // Back to Automatic from the error state: no stale WireGuard label.
    await app.setProtocolPreference(VpnProtocolPreference.automatic);
    app.refresh();
    await tester.pumpAndSettle();
    expect(app.vpnStatus, VpnStatus.error);
    expect(find.text('Protocole VPN : Automatique'), findsOneWidget);
  });

  testWidgets('a version refusal opens updates from the connection notice', (
    tester,
  ) async {
    final app = _Controller(AutomaticStore())
      ..section = AppSection.connection
      ..vpnProtocol = VpnProtocol.stealth
      ..protocolPreference = VpnProtocolPreference.stealth
      ..stealthAvailable = false
      ..stealthUpdateRequired = true
      ..vpnStatus = VpnStatus.error
      ..errorMessage = stealthUpdateRequiredMessage;
    await mount(tester, app);
    final action = find.widgetWithText(OutlinedButton, 'Mises à jour');
    await tester.ensureVisible(action);
    await tester.tap(action);
    await tester.pumpAndSettle();
    expect(find.byType(WindowsUpdatePanel), findsOneWidget);
  });

  testWidgets('Locations can show a cached node without an API catalogue', (
    tester,
  ) async {
    final app = _Controller(AutomaticStore())
      ..section = AppSection.locations
      ..vpnProtocol = VpnProtocol.stealth
      ..protocolPreference = VpnProtocolPreference.stealth
      ..apiReachable = false
      ..canResumeOffline = true
      ..locations = const []
      ..filteredLocations = const [fixtures.source];
    await mount(tester, app);
    final select = find.byKey(const ValueKey('location-select-country-DE'));
    expect(tester.widget<InkWell>(select).onTap, isNotNull);
    app
      ..apiReachable = true
      ..locations = const [fixtures.source]
      ..filteredLocations = const []
      ..refresh();
    await tester.pumpAndSettle();
    expect(select, findsNothing);
    expect(find.widgetWithText(OutlinedButton, 'Réglages'), findsOneWidget);
    expect(find.text('Aucun emplacement trouvé'), findsNothing);
  });

  testWidgets('Automatic can resume a cached tunnel while the API is offline', (
    tester,
  ) async {
    final app = _Controller(AutomaticStore())
      ..section = AppSection.connection
      ..profile = null
      ..protocolPreference = VpnProtocolPreference.automatic
      ..savedSessionVerificationPending = true
      ..canResumeOffline = true;
    await mount(tester, app);
    final button = find.byKey(const ValueKey('connection-primary-action'));
    expect(find.byType(AlertDialog), findsNothing);
    expect(
      find.descendant(of: button, matching: find.text('Connexion rapide')),
      findsOneWidget,
    );
    await tester.tap(button);
    await tester.pumpAndSettle();
    expect(app.connections, 1);
    expect(app.verifications, 0);

    app
      ..canResumeOffline = false
      ..refresh();
    await tester.pumpAndSettle();
    expect(
      find.descendant(of: button, matching: find.text('Réessayer')),
      findsOneWidget,
    );
    await tester.tap(button);
    await tester.pumpAndSettle();
    expect(app.connections, 1);
    expect(app.verifications, 1);

    app
      ..activeProtocol = VpnProtocol.stealth
      ..vpnStatus = VpnStatus.connected
      ..refresh();
    await tester.pumpAndSettle();
    final retry = find.descendant(
      of: find.byKey(const ValueKey('saved-session-verification-notice')),
      matching: find.widgetWithText(OutlinedButton, 'Réessayer'),
    );
    await tester.tap(retry);
    expect(app.verifications, 2);
    expect(app.connections, 1);
  });
}
