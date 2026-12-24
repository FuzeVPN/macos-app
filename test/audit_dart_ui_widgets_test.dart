// SPDX-License-Identifier: MPL-2.0
// Interface parts of audit 1.3.1 findings: "Sign out and forget this device"
// (L-ForgetDevice), the administrator release of another account's runtime
// (M6), the settings texts about what stays blocked while connected (M9 and
// the network protection changes), and Connect while a sign-in runs (M2).
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart'
    show otherAccountSessionMessage;
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/desktop_platforms.dart';

class _Updates extends WindowsUpdateController {
  _Updates({required this.installed});

  final bool installed;

  @override
  bool get canUseInstaller => installed;
  @override
  WindowsUpdateStatus get status => WindowsUpdateStatus.disabledForTesting;
}

class _Controller extends AppController {
  _Controller({bool installed = true})
    : super(updates: _Updates(installed: installed)) {
    isInitialized = true;
    isLoadingLocations = false;
    language = AppLanguage.french;
    profile = const UserProfile(
      userId: 'synthetic-audit',
      email: 'audit@example.invalid',
      firstName: 'Audit',
      emailVerified: true,
    );
    locations = const [
      Location(
        id: 'de-1',
        city: 'Frankfurt',
        countryCode: 'DE',
        displayName: 'Frankfurt 1',
      ),
    ];
    selectedLocation = locations.first;
  }

  bool ownedByAnotherUser = false;
  bool anotherAccountsVpn = false;
  bool lacksKillSwitch = false;
  bool signingIn = false;
  bool? busy;
  RuntimeReleaseStatus releaseStatus = RuntimeReleaseStatus.released;
  int releaseCalls = 0;
  DeviceForgetResult forgetResult = DeviceForgetResult.forgotten;
  int forgetCalls = 0;

  @override
  Future<void> initialize() async {}
  @override
  bool get runtimeOwnedByAnotherUser => ownedByAnotherUser;
  @override
  bool get usesAnotherAccountsVpn => anotherAccountsVpn;
  @override
  bool get anotherAccountsVpnLacksKillSwitch => lacksKillSwitch;
  @override
  bool get isSigningIn => signingIn;
  @override
  bool get isConnectionBusy => busy ?? super.isConnectionBusy;

  @override
  Future<RuntimeReleaseStatus> releaseRuntimeAsAdministrator({
    RuntimeReleaseBridge bridge = const RuntimeReleaseBridge(),
  }) async {
    releaseCalls++;
    return releaseStatus;
  }

  @override
  Future<DeviceForgetResult> signOutAndForgetDevice() async {
    forgetCalls++;
    return forgetResult;
  }
}

Future<void> _pump(WidgetTester tester, _Controller controller) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(1080, 760);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(controller.dispose);
  await tester.pumpWidget(FuzeVpnApp(controller: controller));
  await tester.pumpAndSettle();
}

Future<void> _tap(WidgetTester tester, Finder target) async {
  await tester.ensureVisible(target);
  await tester.pumpAndSettle();
  await tester.tap(target);
  await tester.pumpAndSettle();
}

const _forgetLabel = 'Se déconnecter et oublier cet appareil';

void main() {
  testWidgets(
    'AUDIT-U11 - a newly observed running VPN must remain stoppable',
    (tester) async {
      final controller = _Controller()..profile = null;
      await _pump(tester, controller);
      final submit = find.widgetWithText(FilledButton, 'Se connecter');
      expect(submit, findsOneWidget);
      // Same observed state as test/audit_v131_controller_test.dart:250-270.
      // No tunnel or service is started here.
      controller
        ..vpnStatus = VpnStatus.connected
        ..activeProtocol = VpnProtocol.wireGuard
        ..errorMessage =
            'Déconnectez le VPN avant de vous connecter à votre compte.'
        ..notifyListeners();
      await tester.pumpAndSettle();
      expect(controller.canDisconnectVpn, isTrue);
      if (submit.evaluate().isNotEmpty) {
        await tester.binding.handlePopRoute();
        await tester.pumpAndSettle();
      }
      expect(
        find.text('Déconnecter').hitTestable(),
        findsWidgets,
        reason: 'The controller now requires an explicit Disconnect.',
      );
    },
  );

  group('sign out and forget this device', () {
    for (final (result, message) in [
      (
        DeviceForgetResult.forgotten,
        'Cet appareil a été retiré de votre compte, son identité VPN locale est effacée et votre session est fermée.',
      ),
      (
        DeviceForgetResult.forgottenLocallyOnly,
        'L’identité VPN locale est effacée et votre session est fermée. Si ce PC figure encore dans la liste de vos appareils, retirez-le depuis un autre appareil.',
      ),
    ]) {
      testWidgets('is confirmed first, then reports ${result.name}', (
        tester,
      ) async {
        final controller = _Controller()..forgetResult = result;
        await _pump(tester, controller);
        await _tap(tester, find.byTooltip('Mon compte'));
        await _tap(tester, find.byKey(const ValueKey('account-forget-device')));
        expect(find.text('$_forgetLabel ?'), findsOneWidget);
        expect(
          find.text(
            'Cette action arrête le VPN, retire ce PC de votre compte, efface son identité VPN locale et ferme votre session. Une nouvelle connexion l’ajoutera comme nouvel appareil.',
          ),
          findsOneWidget,
        );
        expect(controller.forgetCalls, 0);
        await _tap(
          tester,
          find.byKey(const ValueKey('account-forget-device-confirm')),
        );
        expect(controller.forgetCalls, 1);
        expect(find.text(message), findsOneWidget);
      });
    }

    testWidgets('Cancel changes nothing', (tester) async {
      final controller = _Controller();
      await _pump(tester, controller);
      await _tap(tester, find.byTooltip('Mon compte'));
      await _tap(tester, find.byKey(const ValueKey('account-forget-device')));
      await _tap(tester, find.widgetWithText(TextButton, 'Annuler'));
      expect(controller.forgetCalls, 0);
    });

    testWidgets('a failure shows the device error and keeps the session', (
      tester,
    ) async {
      final controller = _Controller()
        ..forgetResult = DeviceForgetResult.failed
        ..deviceErrorMessage = 'Impossible de joindre FuzeVPN.';
      await _pump(tester, controller);
      await _tap(tester, find.byTooltip('Mon compte'));
      await _tap(tester, find.byKey(const ValueKey('account-forget-device')));
      await _tap(
        tester,
        find.byKey(const ValueKey('account-forget-device-confirm')),
      );
      expect(controller.forgetCalls, 1);
      expect(find.text('Impossible de joindre FuzeVPN.'), findsOneWidget);
    });

    testWidgets('a refusal without an error says what it waits for', (
      tester,
    ) async {
      final controller = _Controller()
        ..forgetResult = DeviceForgetResult.failed
        ..busy = true;
      await _pump(tester, controller);
      await _tap(tester, find.byTooltip('Mon compte'));
      await _tap(tester, find.byKey(const ValueKey('account-forget-device')));
      await _tap(
        tester,
        find.byKey(const ValueKey('account-forget-device-confirm')),
      );
      expect(
        find.text('Veuillez patienter pendant l’opération VPN en cours.'),
        findsOneWidget,
      );
    });

    testWidgets('is unavailable while another account holds the runtime', (
      tester,
    ) async {
      final controller = _Controller()..ownedByAnotherUser = true;
      await _pump(tester, controller);
      await _tap(tester, find.byTooltip('Mon compte'));
      final button = find.byKey(const ValueKey('account-forget-device'));
      await tester.ensureVisible(button);
      expect(tester.widget<ButtonStyleButton>(button).onPressed, isNull);
    });
  });

  testWidgets('macOS: the VPN of another account of the Mac is named', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    const exposed =
        'Votre kill switch ne le protège pas : si ce VPN s’interrompt, votre trafic passe en clair.';
    const advice =
        'Pour utiliser vos réglages, déconnectez-le, puis connectez-vous.';
    final controller = _Controller()
      ..anotherAccountsVpn = true
      ..vpnStatus = VpnStatus.connected
      ..activeProtocol = VpnProtocol.wireGuard;
    await _pump(tester, controller);
    // The settings of this account, whatever they are, tell nothing of it.
    for (final settings in [
      SplitTunnelSettings.disabled,
      SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        mode: SplitTunnelMode.include,
        includedRanges: [SplitTunnelRange.tryParse('198.51.100.0/24')!],
      ),
    ]) {
      controller
        ..splitTunnel = settings
        ..notifyListeners();
      await tester.pumpAndSettle();
      expect(find.text('VPN connecté'), findsOneWidget);
      expect(find.text('Protégé'), findsNothing);
      expect(find.text('Protection partielle'), findsNothing);
      expect(find.text(otherAccountSessionMessage), findsOneWidget);
    }
    expect(find.text(advice), findsOneWidget);
    expect(find.text('Déconnecter').hitTestable(), findsWidgets);

    // The refusal of an automatic request says the same: once is enough.
    controller
      ..lacksKillSwitch = true
      ..errorMessage = otherAccountSessionMessage
      ..notifyListeners();
    await tester.pumpAndSettle();
    expect(find.text(otherAccountSessionMessage), findsOneWidget);
    expect(find.text(exposed), findsOneWidget);
    expect(find.text(advice), findsOneWidget);

    // Once it blocks, the state says that, and the card whose VPN it is.
    controller
      ..vpnStatus = VpnStatus.blocked
      ..activeProtocol = null
      ..notifyListeners();
    await tester.pumpAndSettle();
    expect(find.text('Trafic bloqué'), findsOneWidget);
    expect(find.text(otherAccountSessionMessage), findsOneWidget);
    expect(find.text('$exposed $advice'), findsOneWidget);

    controller
      ..anotherAccountsVpn = false
      ..errorMessage = null
      ..notifyListeners();
    await tester.pumpAndSettle();
    expect(find.text(otherAccountSessionMessage), findsNothing);
  });

  group('administrator release of another account’s runtime', () {
    for (final (status, message) in [
      (
        RuntimeReleaseStatus.released,
        'Le VPN de l’autre compte Windows a été libéré.',
      ),
      (
        RuntimeReleaseStatus.cancelled,
        'La demande d’administrateur a été annulée. Rien n’a été modifié.',
      ),
      (
        RuntimeReleaseStatus.refused,
        'Ces identifiants ne sont pas ceux d’un administrateur de ce PC. Rien n’a été modifié.',
      ),
      (
        RuntimeReleaseStatus.unsupported,
        'La libération par un administrateur n’est pas disponible ici.',
      ),
      (
        RuntimeReleaseStatus.failed,
        'Le service VPN n’a pas pu libérer le VPN de l’autre compte. Réessayez.',
      ),
    ]) {
      testWidgets('reports ${status.name}', (tester) async {
        final controller = _Controller()
          ..ownedByAnotherUser = true
          ..releaseStatus = status;
        await _pump(tester, controller);
        final card = find.byKey(const ValueKey('administrator-release'));
        expect(card, findsOneWidget);
        await _tap(
          tester,
          find.descendant(
            of: card,
            matching: find.text('Libérer en tant qu’administrateur'),
          ),
        );
        expect(controller.releaseCalls, 1);
        expect(find.text(message), findsOneWidget);
      });
    }

    testWidgets('is never offered on macOS', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final controller = _Controller()..ownedByAnotherUser = true;
      await _pump(tester, controller);
      expect(find.byKey(const ValueKey('administrator-release')), findsNothing);
      expect(find.text('Libérer en tant qu’administrateur'), findsNothing);
    });

    testWidgets('is not offered by a portable copy', (tester) async {
      final controller = _Controller(installed: false)
        ..ownedByAnotherUser = true;
      await _pump(tester, controller);
      expect(find.byKey(const ValueKey('administrator-release')), findsNothing);
    });

    testWidgets('is not offered when no other account holds the runtime', (
      tester,
    ) async {
      final controller = _Controller();
      await _pump(tester, controller);
      expect(find.byKey(const ValueKey('administrator-release')), findsNothing);
    });
  });

  testWidgets('Connect waits for a running account sign-in', (tester) async {
    final controller = _Controller()..signingIn = true;
    await _pump(tester, controller);
    final action = find.byKey(const ValueKey('connection-primary-action'));
    expect(tester.widget<ButtonStyleButton>(action).onPressed, isNull);
    controller
      ..signingIn = false
      ..notifyListeners();
    await tester.pumpAndSettle();
    expect(tester.widget<ButtonStyleButton>(action).onPressed, isNotNull);
  });

  testWidgets('the settings say what stays blocked while connected', (
    tester,
  ) async {
    final controller = _Controller()..section = AppSection.settings;
    await _pump(tester, controller);
    await _tap(tester, find.text('Sécurité').first);
    for (final text in [
      'Connecté, votre trafic reste toujours dans le tunnel. Le kill switch bloque aussi Internet pendant la connexion, la reconnexion, après une coupure, un plantage ou un redémarrage. Sans lui, rien n’est bloqué hors connexion.',
      'Connecté, le DNS hors du tunnel est toujours bloqué. Ce réglage demande aussi aux serveurs OpenVPN de bloquer le DNS hors du tunnel.',
      'Connecté, tout le trafic UDP et TCP hors du tunnel est bloqué, WebRTC compris, que ce réglage soit activé ou non.',
      // The guarantees above never cover what split tunneling sends
      // outside the VPN.
      'Exception : le trafic que le tunnel fractionné fait passer hors du VPN utilise votre connexion habituelle, sans ces protections, WebRTC compris.',
      'Connecté, le réseau local (imprimantes, NAS, machines virtuelles) est injoignable et les nouvelles machines virtuelles ou appareils partagés n’obtiennent pas d’adresse. Pour y accéder, utilisez le tunnel fractionné en mode exclusion avec « Accès au réseau local ».',
    ]) {
      expect(find.text(text), findsOneWidget, reason: text);
    }
  });
}
