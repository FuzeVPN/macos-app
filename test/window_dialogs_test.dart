// SPDX-License-Identifier: MPL-2.0
// Dialogs and the side menu outlive the widget that opened them: the page
// changes, the menu closes or the session ends while they are on screen.

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'package:fuzevpn_macos/app_controller.dart';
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
  });
}
