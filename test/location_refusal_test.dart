// SPDX-License-Identifier: MPL-2.0
// A connection that the chosen server refuses opens the Locations page,
// which says why until another choice can connect. Synthetic values only.

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

const _gone =
    'Le serveur choisi n’est plus disponible. Sélectionnez un autre emplacement.';
const _incompatible =
    'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.';

const _wireGuardOnly = Location(
  id: 'wireguard-only',
  city: 'Audit',
  countryCode: 'DE',
  displayName: 'Audit',
  supportedProtocols: {VpnProtocol.wireGuard},
);
const _both = Location(
  id: 'both',
  city: 'Audit',
  countryCode: 'NL',
  displayName: 'Audit 2',
  supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  desktopPlatforms(_tests);
}

void _tests() {
  for (final (message, selected, protocol) in const [
    (_gone, 'withdrawn', 'wireguard'),
    (_incompatible, 'wireguard-only', 'openvpn'),
  ]) {
    testWidgets('the Locations page says: $message', (tester) async {
      final app = await _launch(tester, selected, protocol);
      final notice = find.text(message);

      app.selectSection(AppSection.locations);
      await _settle(tester);
      expect(notice, findsNothing);

      app.selectSection(AppSection.connection);
      await app.quickConnect();
      await _settle(tester);
      expect(app.section, AppSection.locations);
      expect(app.vpnStatus, VpnStatus.error);
      expect(notice, findsOneWidget);
      expect(find.text('Connexion impossible'), findsOneWidget);

      await app.prepareLocationChange(_both);
      await _settle(tester);
      expect(app.selectedLocation, _both);
      expect(notice, findsNothing);
      expect(app.vpnStatus, VpnStatus.disconnected);
      app.selectSection(AppSection.connection);
      await _settle(tester);
      expect(notice, findsNothing);
      await _close(tester, app);
    });
  }

  testWidgets('the Locations page leaves other failures to their own page', (
    tester,
  ) async {
    final app = await _launch(tester, _wireGuardOnly.id, 'wireguard');
    const failure = 'Une connexion VPN n’a pas pu être établie.';
    app
      ..errorMessage = failure
      ..selectSection(AppSection.locations);
    await _settle(tester);
    expect(find.text(failure), findsNothing);
    app.selectSection(AppSection.connection);
    await _settle(tester);
    expect(find.text(failure), findsOneWidget);
    await _close(tester, app);
  });
}

Future<AppController> _launch(
  WidgetTester tester,
  String selected,
  String protocol,
) async {
  tester.view.physicalSize = const Size(1280, 1000);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  final app = AppController(
    api: _Api(),
    store: _Store(selected, protocol),
    wireguard: ProbeWireGuard(),
    openVpn: _OpenVpn(),
    window: ProbeWindow(),
    updates: _NoUpdates(),
  )..language = AppLanguage.french;
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await _settle(tester);
  expect(app.isInitialized, isTrue);
  return app;
}

Future<void> _settle(WidgetTester tester) async {
  for (var tick = 0; tick < 10; tick++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
}

Future<void> _close(WidgetTester tester, AppController app) async {
  await tester.pumpWidget(const SizedBox.shrink());
  app.dispose();
}

class _Api extends ProbeApi {
  @override
  Future<List<Location>> locations() async => const [_wireGuardOnly, _both];
  @override
  Future<DeviceList> devices(String token) async =>
      const DeviceList(limit: 2, devices: []);
}

class _Store extends ProbeStore {
  _Store(this.selected, this.protocol) {
    killSwitchSetting = false;
  }

  String selected;
  final String protocol;

  @override
  Future<String?> menuBarIcon() async => null;
  @override
  Future<String?> vpnProtocol() async => protocol;
  @override
  Future<String?> currentDeviceId() async => null;
  @override
  Future<String?> selectedLocation() async => selected;
  @override
  Future<void> saveSelectedLocation(String value) async => selected = value;
}

class _OpenVpn extends ProbeOpenVpn {
  @override
  Future<bool> isAvailable() async => true;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}
