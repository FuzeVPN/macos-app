// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/desktop_platforms.dart';

const preparationMessage =
    'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.';
const protectionInformation =
    'La préparation continue. Internet reste bloqué jusqu’à la connexion ou à l’arrêt des protections.';

class ConnectionUxController extends AppController {
  @override
  NetworkProtectionStatus? appliedTunnel;

  @override
  bool runtimeVerificationPending = false;

  void loseVerification() {
    runtimeVerificationPending = true;
    notifyListeners();
  }

  ConnectionUxController() {
    isInitialized = true;
    isLoadingLocations = false;
    language = AppLanguage.french;
    profile = const UserProfile(
      userId: 'synthetic-ux',
      email: 'ux@example.invalid',
      firstName: 'Test',
      emailVerified: true,
    );
    locations = const [
      Location(
        id: 'de-1',
        city: 'Frankfurt',
        countryCode: 'DE',
        displayName: 'Frankfurt 1',
      ),
      Location(
        id: 'de-2',
        city: 'Frankfurt',
        countryCode: 'DE',
        displayName: 'Frankfurt 2',
      ),
    ];
    selectedLocation = locations.last;
    activeProtocol = VpnProtocol.openVpn;
    vpnProtocol = VpnProtocol.openVpn;
  }

  @override
  Future<void> initialize() async {}

  void simulateMigration() {
    vpnStatus = VpnStatus.blocked;
    locationMigration = const LocationMigration(
      migrationId: 'synthetic-migration',
      deviceId: 'synthetic-device',
      sourceLocationId: 'de-1',
      targetLocationId: 'de-2',
      status: LocationMigrationStatus.draining,
      retryAfterSeconds: 2,
    );
    locationMigrationMessage = 'Retrait de l’accès à Frankfurt 1…';
    errorMessage = preparationMessage;
  }
}

void main() {
  testWidgets('AUDIT-U02 - migration warning is visible on Connection', (
    tester,
  ) async {
    const warning =
        'Le changement a bien démarré, mais sa reprise locale n’a pas pu être enregistrée. Laissez l’application ouverte jusqu’à la fin.';
    final app = ConnectionUxController()
      ..simulateMigration()
      ..locationMigrationError = warning
      ..errorMessage = warning;
    try {
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      expect(app.isLocationMigrationActive, isTrue);
      expect(app.locationMigrationMessage, isNotNull);
      expect(
        find.textContaining('Laissez l’application ouverte'),
        findsOneWidget,
      );
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  testWidgets('AUDIT-U03 - migration warning is visible on Locations', (
    tester,
  ) async {
    const warning =
        'Le changement a bien démarré, mais sa reprise locale n’a pas pu être enregistrée. Laissez l’application ouverte jusqu’à la fin.';
    final app = ConnectionUxController()
      ..simulateMigration()
      ..locationMigrationError = warning
      ..errorMessage = warning
      ..section = AppSection.locations;
    try {
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      expect(app.isLocationMigrationActive, isTrue);
      expect(app.locationMigrationMessage, isNotNull);
      expect(
        find.textContaining('Laissez l’application ouverte'),
        findsOneWidget,
      );
    } finally {
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  testWidgets('both progress notices fit the normal window without scrolling', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    for (final size in [
      const Size(1080, 640),
      const Size(1280, 720),
      const Size(1064, 640),
    ]) {
      tester.view.physicalSize = size;
      final app = ConnectionUxController()..simulateMigration();
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      for (final text in [
        'Retrait de l’accès à Frankfurt 1…',
        protectionInformation,
      ]) {
        final notice = find.text(text);
        expect(notice, findsOneWidget);
        final rect = tester.getRect(notice);
        expect(rect.top, greaterThanOrEqualTo(0), reason: '$size / $text');
        expect(
          rect.bottom,
          lessThanOrEqualTo(size.height),
          reason: '$size / $text',
        );
      }
      expect(find.text('Frankfurt 2'), findsOneWidget);
      expect(find.text('Action requise'), findsNothing);
      expect(find.text('Réessayer'), findsNothing);
      expect(find.text('Information'), findsOneWidget);
      expect(find.text('Trafic bloqué'), findsOneWidget);
      expect(
        find.widgetWithText(FilledButton, 'Déconnecter').hitTestable(),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  testWidgets('a real failure retaining protection still offers diagnostics', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1080, 640);
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    final app = ConnectionUxController()
      ..vpnStatus = VpnStatus.blocked
      ..errorMessage =
          'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.';
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    expect(find.text('À vérifier'), findsOneWidget);
    expect(find.text('Information'), findsNothing);
    expect(
      find.widgetWithText(OutlinedButton, 'Diagnostic').hitTestable(),
      findsOneWidget,
    );
    await tester.tap(find.widgetWithText(OutlinedButton, 'Diagnostic'));
    await tester.pumpAndSettle();
    expect(app.section, AppSection.help);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
  });

  testWidgets('inclusion mode never claims to protect everything', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final range = SplitTunnelRange.tryParse('198.51.100.0/24')!;
    final inclusion = SplitTunnelSettings.disabled.copyWith(
      enabled: true,
      mode: SplitTunnelMode.include,
      includedRanges: [range],
    );
    final exclusion = SplitTunnelSettings.disabled.copyWith(
      enabled: true,
      excludedRanges: [range],
    );
    final lan = SplitTunnelSettings.disabled.copyWith(
      enabled: true,
      allowLocalNetwork: true,
    );
    tester.view
      ..physicalSize = const Size(1200, 4000)
      ..devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    for (final (settings, mode) in [
      (inclusion, 'include'),
      (inclusion.copyWith(includedRanges: const []), 'off'),
      (inclusion.copyWith(enabled: false), 'off'),
      (exclusion, 'exclude'),
      (lan, 'exclude'),
      // Restored rules can differ from those for the next connection.
      (exclusion, 'include'),
      (inclusion, 'exclude'),
      (inclusion, 'off'),
    ]) {
      final partial = mode != 'off';
      final app = ConnectionUxController()
        ..splitTunnel = settings
        ..appliedTunnel = NetworkProtectionStatus(
          active: true,
          phase: 'tunnel',
          killSwitch: true,
          killSwitchVerified: true,
          sessionGeneration: 'session',
          appliedSplitMode: mode,
          hasRouteExceptions: partial,
        )
        ..vpnStatus = VpnStatus.connected;
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pump();
      expect(
        find.text('Protection partielle'),
        partial ? findsOneWidget : findsNothing,
      );
      final scope = switch (mode) {
        'include' => 'Seules certaines destinations passent par le VPN.',
        'exclude' => 'Certaines destinations passent hors du VPN.',
        _ => 'Votre connexion est protégée par FuzeVPN.',
      };
      expect(find.text(scope), findsOneWidget);
      expect(find.textContaining('votre liste'), findsNothing);
      expect(find.textContaining('sauf les adresses de la liste'), findsNothing);
      expect(find.text('Protégé'), partial ? findsNothing : findsOneWidget);
      expect(
        find.text('Votre connexion est protégée par FuzeVPN.'),
        partial ? findsNothing : findsOneWidget,
      );
      await tester.tap(find.byTooltip('Réglages'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('settings-category-privacy')));
      await tester.pumpAndSettle();
      final active = find.byKey(const ValueKey('settings-active-routing'));
      expect(active, findsOneWidget);
      expect(
        find.descendant(of: active, matching: find.textContaining(scope)),
        findsOneWidget,
      );
      expect(
        find.textContaining('Certaines demandes DNS peuvent passer hors du VPN.'),
        mode == 'include' ? findsOneWidget : findsNothing,
      );
      expect(find.textContaining('votre liste'), findsNothing);
      expect(find.text('Réglages de la prochaine connexion'), findsOneWidget);
      expect(
        find.byKey(const ValueKey('split-tunnel-range-198.51.100.0/24')),
        settings.enabled && settings.ranges.isNotEmpty ? findsOne : findsNothing,
      );
      app.loseVerification();
      await tester.pumpAndSettle();
      expect(find.text('Portée de la protection inconnue'), findsOne);
      expect(find.textContaining(scope), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    }
  });

  testWidgets('the same migration message is shown only once', (tester) async {
    final app = ConnectionUxController()..simulateMigration();
    app.errorMessage = app.locationMigrationMessage;
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    expect(find.text(app.locationMigrationMessage!), findsOneWidget);
    expect(find.text('Action requise'), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
  });
}
