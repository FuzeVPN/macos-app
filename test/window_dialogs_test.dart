// SPDX-License-Identifier: MPL-2.0
// Dialogs and the side menu outlive the widget that opened them: the page
// changes, the menu closes or the session ends while they are on screen.

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/app_exit.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'support/desktop_platforms.dart';

class _Controller extends ConnectionUxController {
  void change(VoidCallback update) {
    update();
    notifyListeners();
  }
}

Future<_Controller> _pump(
  WidgetTester tester, {
  Size size = const Size(1080, 900),
  void Function(_Controller app)? setUp,
}) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = size;
  addTearDown(tester.view.reset);
  final app = _Controller();
  addTearDown(app.dispose);
  setUp?.call(app);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await tester.pumpAndSettle();
  return app;
}

DeviceEnrollmentIssue _issue(DeviceEnrollmentIssueKind kind) =>
    DeviceEnrollmentIssue(kind: kind, title: 'Titre', message: 'Message');

void main() {
  desktopPlatforms(() {
    for (final gap in const [50, 100]) {
      testWidgets('a second click $gap ms later on the closing side menu keeps '
          'the page', (tester) async {
        final app = await _pump(tester, size: const Size(900, 680));
        tester.state<ScaffoldState>(find.byType(Scaffold).first).openDrawer();
        await tester.pumpAndSettle();
        final entry = tester.getCenter(
          find.descendant(
            of: find.byType(Drawer),
            matching: find.byIcon(Icons.devices_other_outlined),
          ),
        );

        await tester.tapAt(entry);
        await tester.pump();
        await tester.pump(Duration(milliseconds: gap));
        await tester.tapAt(entry);
        await tester.pumpAndSettle();

        expect(find.byType(Scaffold), findsWidgets);
        expect(find.byType(Drawer), findsNothing);
        expect(app.section, AppSection.devices);
        expect(tester.takeException(), isNull);
      }, variant: TargetPlatformVariant.desktop());
    }

    final dialogs = <String, (void Function(_Controller), String, String)>{
      'new identity': (
        (app) => app.deviceEnrollmentIssue = _issue(
          DeviceEnrollmentIssueKind.deviceIdentityRevoked,
        ),
        'Créer une nouvelle identité',
        'Créer une nouvelle identité VPN ?',
      ),
      'unavailable location': (
        (app) => app.deviceEnrollmentIssue = _issue(
          DeviceEnrollmentIssueKind.nodeUnavailable,
        ),
        'Voir les options',
        'Emplacement indisponible',
      ),
      'protocol choice': (
        (app) => app
          ..protocolPreference = VpnProtocolPreference.amneziaWg
          ..errorMessage = 'Message',
        'Protocole VPN',
        'Protocole VPN',
      ),
    };
    for (final MapEntry(key: name, value: (show, action, title))
        in dialogs.entries) {
      testWidgets('the $name dialog survives the page that opened it', (
        tester,
      ) async {
        final app = await _pump(tester, setUp: show);
        await tester.ensureVisible(find.text(action).last);
        await tester.tap(find.text(action).last);
        await tester.pumpAndSettle();
        final shown = find.descendant(
          of: find.byWidgetPredicate(
            (widget) => widget is AlertDialog || widget is SimpleDialog,
          ),
          matching: find.text(title),
        );
        expect(shown, findsOneWidget);

        app.selectSection(AppSection.help);
        await tester.pumpAndSettle();
        app.change(() {});
        await tester.pumpAndSettle();

        expect(tester.takeException(), isNull);
        expect(find.byType(ErrorWidget), findsNothing);
        expect(shown, findsOneWidget);
      });
    }

    testWidgets('mandatory sign-in waits for the Quit dialog', (tester) async {
      final app = await _pump(tester);
      final calls = captureChannelCalls('fuzevpn/window');
      final quit = find.byKey(const ValueKey('exit-quit'));
      final page = tester.element(find.byType(Scaffold).first);

      unawaited(requestAppExit(page, app));
      await tester.pumpAndSettle();
      expect(quit.hitTestable(), findsOneWidget);
      app.change(
        () => app
          ..activeProtocol = null
          ..profile = null,
      );
      await tester.pumpAndSettle();
      expect(quit.hitTestable(), findsOneWidget);

      await tester.tap(find.widgetWithText(TextButton, 'Annuler'));
      await tester.pumpAndSettle();
      expect(quit, findsNothing);
      expect(find.byType(AlertDialog), findsOneWidget);

      unawaited(requestAppExit(page, app));
      await tester.pumpAndSettle();
      await tester.tap(quit.hitTestable());
      await tester.pumpAndSettle();
      expect(calls.map((call) => call.method), contains('quit'));
      await tester.pumpWidget(const SizedBox.shrink());
    });
  });
}
