// SPDX-License-Identifier: MPL-2.0
// On macOS the runner tells whether the window can be seen, and the display
// options of the accessibility settings that Flutter does not read there.

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/traffic_statistics.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'support/desktop_platforms.dart';

const _channel = MethodChannel('fuzevpn/window');

class _Controller extends ConnectionUxController {
  int trafficReads = 0;

  @override
  Future<TrafficStatistics?> trafficStatistics() async {
    trafficReads++;
    return const TrafficStatistics(received: 2048, sent: 1024);
  }
}

/// The runner: answers the first request with [state] and sends the changes.
class _Runner {
  _Runner(this.tester, this.state) {
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(_channel, (
      call,
    ) async {
      if (call.method != 'windowPresentation') return null;
      requests++;
      return state;
    });
    addTearDown(
      () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        _channel,
        null,
      ),
    );
  }

  final WidgetTester tester;
  final Object? state;
  int requests = 0;

  Future<void> send(Object? value) async {
    await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
      _channel.name,
      const StandardMethodCodec().encodeMethodCall(
        MethodCall('windowPresentation', value),
      ),
      (_) {},
    );
    await tester.pump();
  }
}

Map<String, Object> _state({
  bool visible = true,
  bool increaseContrast = false,
  bool reduceMotion = false,
}) => {
  'visible': visible,
  'increaseContrast': increaseContrast,
  'reduceMotion': reduceMotion,
};

Future<_Controller> _pump(WidgetTester tester) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1080, 680);
  addTearDown(tester.view.reset);
  final app = _Controller();
  addTearDown(app.dispose);
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  await tester.pump();
  return app;
}

/// The binding of the application, for tests.
class _Binding extends AutomatedTestWidgetsFlutterBinding
    with ReducedMotionBinding {}

void main() {
  _Binding();

  BuildContext page(WidgetTester tester) =>
      tester.element(find.byType(Scaffold).first);

  bool strongBoundaries(BuildContext context) {
    final theme = Theme.of(context);
    return theme.colorScheme.outline == theme.colorScheme.onSurface &&
        theme.dividerColor == theme.colorScheme.onSurface;
  }

  testWidgets('macOS display options reach the pages and the dialogs', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final runner = _Runner(tester, _state());
    await _pump(tester);
    await tester.pumpAndSettle();
    expect(runner.requests, 1);
    expect(MediaQuery.highContrastOf(page(tester)), isFalse);
    expect(MediaQuery.disableAnimationsOf(page(tester)), isFalse);
    expect(strongBoundaries(page(tester)), isFalse);

    await runner.send(_state(increaseContrast: true, reduceMotion: true));
    await tester.pumpAndSettle();
    expect(MediaQuery.highContrastOf(page(tester)), isTrue);
    expect(MediaQuery.disableAnimationsOf(page(tester)), isTrue);
    expect(strongBoundaries(page(tester)), isTrue);

    await tester.tap(find.byTooltip('Mon compte'));
    await tester.pumpAndSettle();
    final dialog = tester.element(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text('Mon compte'),
      ),
    );
    expect(strongBoundaries(dialog), isTrue);
    expect(MediaQuery.disableAnimationsOf(dialog), isTrue);

    await runner.send(_state());
    await tester.pumpAndSettle();
    expect(strongBoundaries(page(tester)), isFalse);
    await tester.pumpWidget(const SizedBox.shrink());
    expect(WindowBridge.presentation.value, const WindowPresentation());
  });

  for (final reduceMotion in [false, true]) {
    testWidgets('the side menu, menus and dialogs '
        '${reduceMotion ? 'appear at once' : 'are animated'}', (tester) async {
      withHostPlatform(HostPlatform.macos);
      _Runner(tester, _state(reduceMotion: reduceMotion));
      await _pump(tester);
      tester.view.physicalSize = const Size(900, 680);
      await tester.pumpAndSettle();

      tester.state<ScaffoldState>(find.byType(Scaffold).first).openDrawer();
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 20));
      final drawer = find.byType(Drawer);
      expect(tester.getTopLeft(drawer).dx, reduceMotion ? 0 : lessThan(0));
      await tester.pumpAndSettle();

      await tester.tap(
        find.descendant(of: drawer, matching: find.byTooltip('Mon compte')),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 20));
      final dialog = ModalRoute.of(tester.element(find.byType(AlertDialog)))!;
      expect(dialog.animation!.isCompleted, reduceMotion);
      await tester.pumpAndSettle();
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }

  testWidgets('the options set before the launch apply from the start', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    _Runner(tester, _state(increaseContrast: true));
    await _pump(tester);
    await tester.pumpAndSettle();
    expect(strongBoundaries(page(tester)), isTrue);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('an unreadable answer changes nothing', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final runner = _Runner(tester, 'unexpected');
    await _pump(tester);
    expect(WindowBridge.presentation.value, const WindowPresentation());
    await runner.send(null);
    await runner.send({'visible': 'no', 'increaseContrast': 1});
    expect(WindowBridge.presentation.value, const WindowPresentation());
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('Windows uses what Flutter reads and never asks the runner', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.windows);
    tester.platformDispatcher.accessibilityFeaturesTestValue =
        const FakeAccessibilityFeatures(highContrast: true);
    addTearDown(
      tester.platformDispatcher.clearAccessibilityFeaturesTestValue,
    );
    final runner = _Runner(tester, _state());
    await _pump(tester);
    await tester.pumpAndSettle();
    expect(runner.requests, 0);
    expect(strongBoundaries(page(tester)), isTrue);
    await runner.send(_state(visible: false));
    expect(WindowBridge.presentation.value.visible, isTrue);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('a window nobody can see refreshes nothing', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final runner = _Runner(tester, _state());
    final app = await _pump(tester);
    app
      ..vpnStatus = VpnStatus.connected
      ..connectedAt = DateTime.now().subtract(const Duration(seconds: 65))
      ..notifyListeners();
    await tester.pump(const Duration(seconds: 1));
    await tester.pump();
    expect(app.trafficReads, 1);
    expect(find.textContaining('Reçu'), findsOneWidget);

    await runner.send(_state(visible: false));
    await tester.pump();
    expect(tester.binding.hasScheduledFrame, isFalse);
    await tester.pump(const Duration(minutes: 5));
    expect(app.trafficReads, 1);
    expect(tester.binding.hasScheduledFrame, isFalse);

    // Up to date as soon as it can be seen again, then as before.
    await runner.send(_state());
    await tester.pump();
    expect(app.trafficReads, 2);
    expect(find.textContaining('Reçu'), findsOneWidget);
    await tester.pump(const Duration(seconds: 1));
    expect(app.trafficReads, 3);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('a window opened hidden starts refreshing once shown', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final runner = _Runner(tester, _state(visible: false));
    final app = await _pump(tester);
    app
      ..vpnStatus = VpnStatus.connected
      ..notifyListeners();
    await tester.pump(const Duration(seconds: 10));
    expect(app.trafficReads, 0);
    await runner.send(_state());
    await tester.pump();
    expect(app.trafficReads, 1);
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
