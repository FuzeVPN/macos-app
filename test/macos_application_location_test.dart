// SPDX-License-Identifier: MPL-2.0
// macOS: opened outside the Applications folder, FuzeVPN says so as soon as
// macOS has refused its network extension, and offers to quit.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _Store extends fixtures.ProbeStore {
  // An unmocked channel never answers in fake time.
  @override
  Future<String?> menuBarIcon() async => null;
}

class _Window extends fixtures.ProbeWindow {
  /// The launch activation, still under way until a test completes it.
  final extensionError = Completer<String?>();
  int extensionErrorReads = 0;

  @override
  Future<String?> networkExtensionError() {
    extensionErrorReads++;
    return extensionError.future;
  }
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

  void rebuild() => notifyListeners();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('the launch activation tells it before any connection', () async {
    withHostPlatform(HostPlatform.macos);
    final window = _Window();
    final app = fixtures.makeController(store: _Store(), window: window);
    addTearDown(app.dispose);
    // An activation still under way never holds up the launch.
    await app.initialize();
    expect(window.extensionErrorReads, 1);
    expect(app.applicationLocationRequired, isFalse);

    window.extensionError.complete('application_location_required');
    await pumpEventQueue();
    expect(app.applicationLocationRequired, isTrue);
    expect(app.errorMessage, isNull);

    // Another notice, or a running tunnel, comes first.
    app.errorMessage = 'La connexion VPN s’est interrompue.';
    expect(app.applicationLocationRequired, isFalse);
    app
      ..errorMessage = null
      ..vpnStatus = VpnStatus.connected;
    expect(app.applicationLocationRequired, isFalse);
  });

  test('an approval still missing says nothing at launch', () async {
    withHostPlatform(HostPlatform.macos);
    final window = _Window()
      ..extensionError.complete('extension_approval_required');
    final app = fixtures.makeController(store: _Store(), window: window);
    addTearDown(app.dispose);
    await app.initialize();
    await pumpEventQueue();
    expect(app.applicationLocationRequired, isFalse);
    expect(app.errorMessage, isNull);
  });

  test('Windows never asks', () async {
    withHostPlatform(HostPlatform.windows);
    final window = _Window();
    final app = fixtures.makeController(store: _Store(), window: window);
    addTearDown(app.dispose);
    await app.initialize();
    expect(window.extensionErrorReads, 0);
  });

  testWidgets('the notice says to quit first, and offers it', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final app = _Shell(_Window());
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    final quit = find.widgetWithText(OutlinedButton, 'Quitter FuzeVPN');
    expect(quit, findsNothing);

    app
      ..errorMessage = applicationLocationRequiredMessage
      ..vpnStatus = VpnStatus.error
      ..rebuild();
    await tester.pumpAndSettle();
    expect(find.text(applicationLocationRequiredMessage), findsOneWidget);
    await tester.ensureVisible(quit);
    await tester.tap(quit);
    await tester.pumpAndSettle();
    expect(find.text('Quitter FuzeVPN ?'), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('the updates say to disconnect and quit before the copy', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final app = _Shell(_Window())..profile = null;
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    final updates = find.text('Mises à jour');
    await tester.ensureVisible(updates);
    await tester.tap(updates);
    await tester.pumpAndSettle();
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('macos-releases-dialog')),
        matching: find.textContaining('déconnectez le VPN et quittez'),
      ),
      findsOneWidget,
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('without an account, the sign-in window that opens says it', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    tester.view
      ..physicalSize = const Size(1080, 1000)
      ..devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final app = _Shell(_Window())..profile = null;
    addTearDown(app.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pumpAndSettle();
    final notice = find.descendant(
      of: find.byType(AlertDialog),
      matching: find.text(applicationLocationRequiredMessage),
    );
    expect(find.byType(AlertDialog), findsOneWidget);
    expect(notice, findsNothing);

    app
      ..errorMessage = applicationLocationRequiredMessage
      ..rebuild();
    await tester.pumpAndSettle();
    expect(notice.hitTestable(), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
