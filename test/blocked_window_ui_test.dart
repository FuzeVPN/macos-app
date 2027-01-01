// SPDX-License-Identifier: MPL-2.0
// What the window offers while its kill switch blocks the traffic.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'support/desktop_platforms.dart';
import 'support/device_server.dart';

const _webBlocked =
    'Internet est bloqué par le kill switch. Déconnectez d’abord le VPN pour ouvrir la page Web.';
const _subscription = DeviceEnrollmentIssue(
  kind: DeviceEnrollmentIssueKind.subscriptionRequired,
  title: 'Abonnement requis',
  message: 'Un abonnement actif est nécessaire pour utiliser le VPN.',
);
const _deviceExists = DeviceEnrollmentIssue(
  kind: DeviceEnrollmentIssueKind.deviceExists,
  title: 'Identité VPN déjà utilisée',
  message: 'Cette identité VPN est déjà utilisée.',
);
const _emailRequired = DeviceEnrollmentIssue(
  kind: DeviceEnrollmentIssueKind.emailVerificationRequired,
  title: 'Adresse e-mail à confirmer',
  message: 'Confirmez votre adresse e-mail.',
);
const _emailBlocked =
    'Internet est bloqué par le kill switch. Déconnectez d’abord le VPN pour ouvrir l’e-mail.';
const _emailSent =
    'E-mail envoyé. Ouvrez le lien qu’il contient, puis réessayez de vous connecter.';
const _refusedChange =
    'Le serveur cible est momentanément indisponible. Votre appareil reste sur son emplacement actuel.';
const _followedChange = LocationMigration(
  migrationId: 'synthetic-migration',
  deviceId: 'synthetic-device',
  sourceLocationId: 'de-1',
  targetLocationId: 'de-2',
  status: LocationMigrationStatus.draining,
  retryAfterSeconds: 2,
);
final _primary = find.byKey(const ValueKey('connection-primary-action'));

class _BlockedController extends ConnectionUxController {
  _BlockedController(VpnStatus status) {
    activeProtocol = null;
    vpnStatus = status;
    errorMessage =
        'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.';
  }

  set followedChange(LocationMigration? value) => locationMigration = value;

  int retries = 0;
  final chosen = <String>[];

  @override
  bool get canRetryConnection => true;
  @override
  Future<void> retryConnection() async => retries++;
  @override
  Future<LocationChangePreparation> prepareLocationChange(
    Location target,
  ) async {
    chosen.add(target.id);
    selectedLocation = target;
    notifyListeners();
    return LocationChangePreparation.selectedLocally;
  }
}

Future<void> _mount(WidgetTester tester, AppController app) async {
  tester.view.physicalSize = const Size(1280, 1000);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
}

void main() {
  for (final blocked in [true, false]) {
    final status = blocked ? VpnStatus.blocked : VpnStatus.disconnected;

    testWidgets('a failed connection offers to try again only under the kill '
        'switch ($status)', (tester) async {
      final app = _BlockedController(status);
      await _mount(tester, app);
      await tester.pumpAndSettle();
      final retry = find.widgetWithText(OutlinedButton, 'Réessayer');
      expect(retry, blocked ? findsOneWidget : findsNothing);
      if (blocked) {
        await tester.tap(retry);
        await tester.pumpAndSettle();
        expect(app.retries, 1);
      }
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    });

    testWidgets('a server chosen under the kill switch is connected to '
        '($status)', (tester) async {
      final app = _BlockedController(status)
        ..selectSection(AppSection.locations);
      await _mount(tester, app);
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('location-search')),
        'Frankfurt 1',
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('location-server-de-1')));
      await tester.pumpAndSettle();
      expect(app.chosen, ['de-1']);
      expect(app.retries, blocked ? 1 : 0);
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    });

    testWidgets('a page of the website is announced as out of reach '
        '($status)', (tester) async {
      final app = _BlockedController(status)
        ..deviceEnrollmentIssue = _subscription;
      await _mount(tester, app);
      await tester.pumpAndSettle();
      final notice = find.text(_webBlocked);
      expect(notice, blocked ? findsOneWidget : findsNothing);

      await tester.tap(find.byTooltip('Mon compte'));
      await tester.pumpAndSettle();
      expect(
        find.descendant(of: find.byType(AlertDialog), matching: notice),
        blocked ? findsOneWidget : findsNothing,
      );
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    });

    desktopPlatforms(() {
      testWidgets('the Web support is announced as out of reach ($status)', (
        tester,
      ) async {
        final app = _BlockedController(status)..selectSection(AppSection.help);
        await _mount(tester, app);
        await tester.pumpAndSettle();
        expect(find.text('Ouvrir l’assistance Web'), findsOneWidget);
        expect(find.text(_webBlocked), blocked ? findsOneWidget : findsNothing);
        await tester.pumpWidget(const SizedBox.shrink());
        app.dispose();
      });
    });
  }

  for (final (name, change, error, retries) in [
    ('refused', null, _refusedChange, true),
    ('refused, with another error', null, 'Connexion impossible.', true),
    ('still followed', _followedChange, _refusedChange, false),
  ]) {
    testWidgets('a server change $name '
        '${retries ? 'offers' : 'does not offer'} to try again', (
      tester,
    ) async {
      final app = _BlockedController(VpnStatus.blocked)
        ..followedChange = change
        ..locationMigrationError = _refusedChange
        ..errorMessage = error;
      await _mount(tester, app);
      await tester.pumpAndSettle();
      expect(find.text(_refusedChange), findsOneWidget);
      final retry = find.widgetWithText(OutlinedButton, 'Réessayer');
      expect(retry, retries ? findsOneWidget : findsNothing);
      if (retries) {
        await tester.tap(retry);
        await tester.pumpAndSettle();
        expect(app.retries, 1);
      }
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    });
  }

  for (final blocked in [true, false]) {
    final status = blocked ? VpnStatus.blocked : VpnStatus.disconnected;
    for (final (issue, sent, detail) in [
      (_deviceExists, false, _webBlocked),
      (_emailRequired, false, _emailBlocked),
      (_emailRequired, true, _emailBlocked),
    ]) {
      testWidgets('a step out of reach asks for a Disconnect first '
          '(${issue.kind}, e-mail sent $sent, $status)', (tester) async {
        final app = _BlockedController(status)
          ..deviceEnrollmentIssue = issue
          ..verificationEmailNotice = sent ? _emailSent : null;
        await _mount(tester, app);
        await tester.pumpAndSettle();
        expect(find.text(issue.title), findsOneWidget);
        final expected = [if (sent) _emailSent, if (blocked) detail].join(' ');
        if (expected.isNotEmpty) {
          expect(find.text(expected), findsOneWidget);
        }
        expect(
          find.textContaining(detail),
          blocked ? findsOneWidget : findsNothing,
        );
        await tester.pumpWidget(const SizedBox.shrink());
        app.dispose();
      });
    }
  }

  desktopPlatforms(() {
    testWidgets('a blocked launch can be ended while the account does not '
        'answer', (tester) async {
      final lab = DeviceLab();
      lab.store
        ..preference = 'wireguard'
        ..automaticReconnectSetting = false;
      lab.bridge
        ..protectionActive = true
        ..resumesNothing = true;
      final silence = Completer<void>();
      lab.server.beforeRequest['me'] = () => silence.future;
      final app = lab.open()..language = AppLanguage.french;
      await _mount(tester, app);
      for (var tick = 0; tick < 20; tick++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(find.text('Trafic bloqué'), findsOneWidget);
      final stop = tester.widget<FilledButton>(_primary);
      expect(
        find.descendant(of: _primary, matching: find.text('Déconnecter')),
        findsOneWidget,
      );
      expect(stop.onPressed, isNotNull);

      await tester.tap(_primary);
      for (var tick = 0; tick < 20; tick++) {
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(lab.bridge.protectionActive, isFalse);
      await tester.pumpWidget(const SizedBox.shrink());
      lab.close();
    });
  });
}
