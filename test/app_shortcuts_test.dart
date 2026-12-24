// SPDX-License-Identifier: MPL-2.0
// The shortcuts of the window work whatever has the keyboard focus, even
// nothing, and never act behind a dialog. The Settings item of the macOS
// application menu opens the settings page.

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'support/desktop_platforms.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  desktopPlatforms(_tests);

  testWidgets('Settings in the macOS application menu opens the settings', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final app = await _pump(tester);
    await _sendOpenSettings(tester);
    expect(app.section, AppSection.settings);
    expect(tester.takeException(), isNull);

    // Cmd+, behind a dialog reaches this item too.
    app.selectSection(AppSection.connection);
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Mon compte'));
    await tester.pumpAndSettle();
    await _sendOpenSettings(tester);
    expect(app.section, AppSection.connection);
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    await _sendOpenSettings(tester);
    expect(app.section, AppSection.settings);

    // Nothing answers once the window content is gone.
    app.selectSection(AppSection.connection);
    await tester.pumpWidget(const SizedBox.shrink());
    await _sendOpenSettings(tester);
    expect(app.section, AppSection.connection);
  });
}

Future<void> _sendOpenSettings(WidgetTester tester) async {
  await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
    'fuzevpn/window',
    const StandardMethodCodec().encodeMethodCall(
      const MethodCall('openSettings'),
    ),
    (_) {},
  );
  await tester.pumpAndSettle();
}

Future<ConnectionUxController> _pump(
  WidgetTester tester, {
  Size size = const Size(1080, 680),
}) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = size;
  addTearDown(tester.view.reset);
  final app = ConnectionUxController();
  addTearDown(app.dispose);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await tester.pumpAndSettle();
  return app;
}

void _tests() {
  Future<void> press(WidgetTester tester, LogicalKeyboardKey key) async {
    final modifier = PlatformFeatures.commandShortcuts
        ? LogicalKeyboardKey.metaLeft
        : LogicalKeyboardKey.controlLeft;
    await tester.sendKeyDownEvent(modifier);
    await tester.sendKeyEvent(key);
    await tester.sendKeyUpEvent(modifier);
    await tester.pumpAndSettle();
  }

  testWidgets('every shortcut works before anything was focused', (
    tester,
  ) async {
    final app = await _pump(tester);
    for (final (key, section) in [
      (LogicalKeyboardKey.digit2, AppSection.locations),
      (LogicalKeyboardKey.comma, AppSection.settings),
      (LogicalKeyboardKey.digit1, AppSection.connection),
      (LogicalKeyboardKey.keyF, AppSection.locations),
    ]) {
      await press(tester, key);
      expect(app.section, section, reason: key.debugName);
    }
    expect(tester.takeException(), isNull);
  });

  testWidgets('a click in the sidebar does not stop the shortcuts', (
    tester,
  ) async {
    final app = await _pump(tester);
    await tester.tap(find.text('Appareils'));
    await tester.pumpAndSettle();
    expect(app.section, AppSection.devices);
    await press(tester, LogicalKeyboardKey.digit1);
    expect(app.section, AppSection.connection);
    await press(tester, LogicalKeyboardKey.keyF);
    expect(app.section, AppSection.locations);
    // The search field has the focus now and lets the shortcuts through.
    await press(tester, LogicalKeyboardKey.comma);
    expect(app.section, AppSection.settings);
  });

  testWidgets('no shortcut acts behind an open dialog', (tester) async {
    final app = await _pump(tester);
    await tester.tap(find.byTooltip('Mon compte'));
    await tester.pumpAndSettle();
    await press(tester, LogicalKeyboardKey.comma);
    expect(app.section, AppSection.connection);
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    await press(tester, LogicalKeyboardKey.comma);
    expect(app.section, AppSection.settings);
  });

  testWidgets('a shortcut closes the navigation drawer', (tester) async {
    final app = await _pump(tester, size: const Size(640, 480));
    await tester.tap(find.byType(DrawerButton));
    await tester.pumpAndSettle();
    expect(find.text('Diagnostic'), findsOneWidget);
    await press(tester, LogicalKeyboardKey.digit2);
    expect(app.section, AppSection.locations);
    expect(find.text('Diagnostic'), findsNothing);
  });
}
