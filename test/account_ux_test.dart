// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

const _firstProfile = UserProfile(
  userId: 'account-one',
  email: 'first@example.invalid',
  firstName: 'Premier',
  emailVerified: true,
);
const _secondProfile = UserProfile(
  userId: 'account-two',
  email: 'second@example.invalid',
  firstName: 'Second',
  emailVerified: true,
);

class _Controller extends AppController {
  _Controller({super.api, super.store}) {
    isInitialized = true;
    isLoadingLocations = false;
    language = AppLanguage.french;
    profile = _firstProfile;
    locations = const [
      Location(
        id: 'fr-1',
        city: 'Paris',
        countryCode: 'FR',
        displayName: 'Paris 1',
      ),
    ];
    selectedLocation = locations.first;
  }

  bool anotherAccountsVpn = false;
  @override
  bool get usesAnotherAccountsVpn => anotherAccountsVpn;

  int signOutCalls = 0;
  int forgetCalls = 0;
  @override
  Future<void> initialize() async {}
  @override
  Future<void> signOut() async {
    signOutCalls++;
  }

  @override
  Future<DeviceForgetResult> signOutAndForgetDevice() async {
    forgetCalls++;
    return DeviceForgetResult.forgotten;
  }
}

class _ExpiredSubscriptionApi extends fixtures.ProbeApi {
  _ExpiredSubscriptionApi([this.delay]);

  final Future<void>? delay;

  @override
  Future<Subscription> subscription(String token) async {
    if (delay != null) await delay;
    throw const ApiException(
      statusCode: 401,
      observedHttpStatus: 401,
      errorCode: 'unauthorized',
    );
  }
}

class _ExpiredController extends _Controller {
  _ExpiredController([Future<void>? delay])
    : super(api: _ExpiredSubscriptionApi(delay), store: fixtures.ProbeStore());

  int revocations = 0;

  @override
  Future<DeviceRevocationResult> revokeDevice(VpnDevice device) async {
    revocations++;
    return DeviceRevocationResult.revoked;
  }

  @override
  Future<bool> signIn({required String email, required String password}) async {
    profile = _secondProfile;
    notifyListeners();
    return true;
  }
}

class _PartialForgetController extends _Controller {
  _PartialForgetController(this.result);

  final DeviceForgetResult result;

  @override
  Future<DeviceForgetResult> signOutAndForgetDevice() async {
    forgetCalls++;
    profile = null;
    notifyListeners();
    return result;
  }
}

void _size(WidgetTester tester, Size size) {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = size;
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
}

Future<void> _tap(WidgetTester tester, Finder target) async {
  await tester.ensureVisible(target);
  await tester.tap(target);
  await tester.pumpAndSettle();
}

Future<void> _openAccount(WidgetTester tester) =>
    _tap(tester, find.byTooltip('Mon compte'));

Finder get _signOut =>
    find.widgetWithText(FilledButton, 'Se déconnecter du compte');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('fuzevpn/window');
  late int quitCalls;
  setUp(() {
    quitCalls = 0;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          if (call.method == 'quit') quitCalls++;
          return null;
        });
  });
  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  for (final size in [const Size(1080, 640), const Size(640, 360)]) {
    testWidgets('account sign-out is accessible and cancellable with an active VPN at $size', (tester) async {
      _size(tester, size);
      final controller = _Controller()..vpnStatus = VpnStatus.connected;
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();

      await _openAccount(tester);
      expect(find.text(_firstProfile.email), findsOneWidget);
      await _tap(tester, _signOut);
      expect(find.text('Se déconnecter du compte ?'), findsOneWidget);
      expect(
        find.text('Cette action ferme votre session et demande l’arrêt du VPN.'),
        findsOneWidget,
      );
      expect(controller.signOutCalls, 0);
      await _tap(tester, find.text('Annuler'));
      expect(find.byType(AlertDialog), findsNothing);
      expect(controller.signOutCalls, 0);
      expect(controller.profile, same(_firstProfile));
      expect(controller.vpnStatus, VpnStatus.connected);

      await _openAccount(tester);
      await _tap(tester, _signOut);
      await _tap(tester, _signOut);
      expect(controller.signOutCalls, 1);
      expect(quitCalls, 0);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      controller.dispose();
    });

    testWidgets('a signed-out blocked VPN can open exit and cancel it at $size', (tester) async {
      _size(tester, size);
      final controller = _Controller()
        ..profile = null
        ..vpnStatus = VpnStatus.blocked;
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);

      await _openAccount(tester);
      final signIn = find.widgetWithText(FilledButton, 'Se connecter');
      expect(tester.widget<FilledButton>(signIn).onPressed, isNull);
      expect(
        find.byKey(const ValueKey('sign-in-disconnect-first')),
        findsOneWidget,
      );
      final browser = find.byKey(const ValueKey('sign-in-browser'));
      expect(tester.widget<OutlinedButton>(browser).onPressed, isNull);
      expect(
        tester
            .widgetList<TextField>(find.byType(TextField))
            .map((field) => field.enabled),
        [false, false],
      );
      expect(find.text('Annuler'), findsOneWidget);
      await _tap(tester, find.widgetWithText(TextButton, 'Quitter FuzeVPN'));
      expect(find.text('Quitter FuzeVPN ?'), findsOneWidget);
      expect(quitCalls, 0);
      // The sign-in dialog remains underneath the exit confirmation.
      final confirmation = find.widgetWithText(AlertDialog, 'Quitter FuzeVPN ?');
      await _tap(tester, find.descendant(of: confirmation, matching: find.text('Annuler')));
      expect(find.text('Quitter FuzeVPN ?'), findsNothing);
      expect(tester.widget<FilledButton>(signIn).onPressed, isNull);
      expect(quitCalls, 0);
      await _tap(tester, find.text('Annuler'));
      expect(find.byType(AlertDialog), findsNothing);
      expect(controller.vpnStatus, VpnStatus.blocked);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      controller.dispose();
    });
  }

  testWidgets('a subscription 401 removes only the expired account route', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    _size(tester, const Size(1080, 640));
    final controller = _ExpiredController();
    addTearDown(controller.dispose);
    await tester.pumpWidget(FuzeVpnApp(controller: controller));
    await tester.pumpAndSettle();
    await _openAccount(tester);
    expect(controller.profile, isNull);
    expect(find.text(_firstProfile.email), findsNothing);
    await _tap(tester, find.widgetWithText(FilledButton, 'Se connecter'));
    expect(controller.profile, same(_secondProfile));
    expect(find.byType(AlertDialog), findsNothing);
    expect(find.text(_firstProfile.email), findsNothing);
    expect(find.byKey(const ValueKey('account-forget-device')), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  for (final forget in [false, true]) {
    testWidgets('a delayed 401 retires the device confirmation '
        '(forget: $forget) without closing sign-in', (tester) async {
      withHostPlatform(HostPlatform.macos);
      _size(tester, const Size(1080, 640));
      final response = Completer<void>();
      final controller = _ExpiredController(response.future)
        ..section = AppSection.devices
        ..deviceLimit = 3
        ..devices = [
          VpnDevice(
            deviceId: 'remote',
            name: 'Téléphone de A',
            location: null,
            createdAt: DateTime(2026, 1, 1),
          ),
        ];
      addTearDown(controller.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Mon compte'));
      await tester.pump();
      await tester.pump(const Duration(seconds: 1));
      expect(controller.isLoadingSubscription, isTrue);
      if (forget) {
        await _tap(tester, find.byKey(const ValueKey('account-forget-device')));
      } else {
        await _tap(tester, find.text('Fermer'));
        await _tap(tester, find.byKey(const ValueKey('device-remove-remote')));
      }
      final confirmation = forget
          ? find.byKey(const ValueKey('account-forget-device-confirm'))
          : find.textContaining('« Téléphone de A »');
      expect(confirmation, findsOneWidget);
      response.complete();
      await tester.pumpAndSettle();
      expect(controller.profile, isNull);
      expect(confirmation, findsNothing);
      await _tap(tester, find.widgetWithText(FilledButton, 'Se connecter'));
      expect(controller.profile, same(_secondProfile));
      expect(find.byType(AlertDialog), findsNothing);
      expect(controller.revocations, 0);
      expect(controller.forgetCalls, 0);
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }

  for (final (result, message) in [
    (DeviceForgetResult.forgottenLocallyOnly, 'retirez-le depuis un autre'),
    (DeviceForgetResult.forgottenWithLocalCleanupWarning, 'nettoyage local'),
  ]) {
    testWidgets('partial removal stays above sign-in for ${result.name}', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      _size(tester, const Size(1080, 640));
      final controller = _PartialForgetController(result);
      addTearDown(controller.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();
      await _openAccount(tester);
      await _tap(tester, find.byKey(const ValueKey('account-forget-device')));
      await _tap(
        tester,
        find.byKey(const ValueKey('account-forget-device-confirm')),
      );
      expect(controller.profile, isNull);
      expect(controller.forgetCalls, 1);
      await tester.pump(const Duration(seconds: 6));
      final notice = find.byKey(const ValueKey('account-forget-notice'));
      expect(
        find.descendant(of: notice, matching: find.textContaining(message)),
        findsOneWidget,
      );
      final close = find.descendant(of: notice, matching: find.text('Fermer'));
      expect(close.hitTestable(), findsOneWidget);
      await _tap(tester, close);
      expect(
        find.widgetWithText(FilledButton, 'Se connecter').hitTestable(),
        findsOneWidget,
      );
      await tester.pumpWidget(const SizedBox.shrink());
    });
  }

  testWidgets('an open account dialog survives losing its profile during resize', (tester) async {
    _size(tester, const Size(1080, 640));
    final controller = _Controller()..vpnStatus = VpnStatus.connected;
    await tester.pumpWidget(FuzeVpnApp(controller: controller));
    await tester.pumpAndSettle();
    await _openAccount(tester);

    // Deliberately avoid notifyListeners: resizing must rebuild the route
    // safely even when the controller has not triggered an application build.
    controller.profile = null;
    tester.view.physicalSize = const Size(640, 360);
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    expect(find.text(_firstProfile.email), findsOneWidget);
    await _tap(tester, _signOut);
    expect(find.byType(AlertDialog), findsNothing);
    expect(controller.signOutCalls, 0);
    expect(controller.profile, isNull);
    await tester.pumpWidget(const SizedBox.shrink());
    controller.dispose();
  });

  testWidgets('signing out beside the VPN of another account of the Mac '
      'announces no stop', (tester) async {
    withHostPlatform(HostPlatform.macos);
    _size(tester, const Size(1080, 640));
    final controller = _Controller()
      ..vpnStatus = VpnStatus.connected
      ..anotherAccountsVpn = true;
    await tester.pumpWidget(FuzeVpnApp(controller: controller));
    await tester.pumpAndSettle();
    await _openAccount(tester);
    await _tap(tester, _signOut);
    expect(find.text('Se déconnecter du compte ?'), findsNothing);
    expect(controller.signOutCalls, 1);
    await tester.pumpWidget(const SizedBox.shrink());
    controller.dispose();
  });

  // The account button moves between the sidebar and the drawer at 1040 points:
  // what the dialog asks for is done whichever of them is left.
  for (final (from, to) in [
    (const Size(1080, 640), const Size(800, 640)),
    (const Size(800, 640), const Size(1080, 640)),
  ]) {
    Future<_Controller> resizeUnderAccountDialog(WidgetTester tester) async {
      withHostPlatform(HostPlatform.macos);
      _size(tester, from);
      final controller = _Controller()..vpnStatus = VpnStatus.connected;
      addTearDown(controller.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();
      await _openAccount(tester);
      tester.view.physicalSize = to;
      await tester.pumpAndSettle();
      return controller;
    }

    testWidgets('signing out still works after a resize to ${to.width}', (
      tester,
    ) async {
      final controller = await resizeUnderAccountDialog(tester);
      await _tap(tester, _signOut);
      expect(find.text('Se déconnecter du compte ?'), findsOneWidget);
      await _tap(tester, _signOut);
      expect(controller.signOutCalls, 1);
      expect(quitCalls, 0);
      expect(tester.takeException(), isNull);
    });

    testWidgets('forgetting the device still works after a resize to '
        '${to.width}', (tester) async {
      final controller = await resizeUnderAccountDialog(tester);
      await _tap(tester, find.text('Se déconnecter et oublier cet appareil'));
      // The confirmation can lose its opener too.
      tester.view.physicalSize = from;
      await tester.pumpAndSettle();
      await _tap(
        tester,
        find.byKey(const ValueKey('account-forget-device-confirm')),
      );
      expect(controller.forgetCalls, 1);
      expect(
        find.textContaining('Cet appareil a été retiré de votre compte'),
        findsOneWidget,
      );
      expect(tester.takeException(), isNull);
    });

    testWidgets('quitting still asks after a resize to ${to.width}', (
      tester,
    ) async {
      await resizeUnderAccountDialog(tester);
      await _tap(tester, find.text('Quitter FuzeVPN'));
      expect(find.text('Quitter FuzeVPN ?'), findsOneWidget);
      expect(quitCalls, 0);
      expect(tester.takeException(), isNull);
    });
  }

  for (final atConfirmation in [false, true]) {
    testWidgets('a stale ${atConfirmation ? 'confirmation' : 'account action'} cannot sign out another account', (tester) async {
      _size(tester, const Size(1080, 640));
      final controller = _Controller()..vpnStatus = VpnStatus.connected;
      await tester.pumpWidget(FuzeVpnApp(controller: controller));
      await tester.pumpAndSettle();
      await _openAccount(tester);
      if (atConfirmation) {
        await _tap(tester, _signOut);
        expect(find.text('Se déconnecter du compte ?'), findsOneWidget);
      }

      controller.profile = _secondProfile;
      await _tap(tester, _signOut);
      expect(controller.signOutCalls, 0);
      expect(controller.profile, same(_secondProfile));
      expect(find.byType(AlertDialog), findsNothing);
      expect(quitCalls, 0);
      expect(tester.takeException(), isNull);
      await tester.pumpWidget(const SizedBox.shrink());
      controller.dispose();
    });
  }
}
