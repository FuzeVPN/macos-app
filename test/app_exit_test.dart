// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/app_exit.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/l10n/framework_localizations.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

const _installedText =
    'FuzeVPN will close. The VPN may remain active if the Windows service is installed.';
const _portableText =
    'FuzeVPN will close. In the portable version, the VPN will stop and its protections will be removed if cleanup succeeds.';
const _killSwitchText = 'Traffic blocked by the kill switch';
const _unconfirmedText =
    'This protection is not confirmed. Do not assume traffic is blocked. Check the settings and contact support if the problem persists.';
const _stoppingText = 'We are safely stopping the VPN tunnel.';
const _waitText = 'Please wait for the current VPN operation to finish.';
const _stillBlockedText =
    'The kill switch is still blocking network traffic. Try disconnecting again.';
const _interfaceQuit = 'Quit the FuzeVPN interface';
const _extensionFrench =
    'FuzeVPN va se fermer. Le VPN peut rester actif grâce à l’extension réseau.';

class _Updates extends WindowsUpdateController {
  _Updates(this.portable, {this.known = true});
  bool portable;
  // False models a startup update check whose environment read failed, and a
  // retry from the Quit dialog that fails too.
  bool known;
  int ensureCalls = 0;
  @override
  bool get isPortable => known && portable;
  @override
  bool get canUseInstaller => known && !portable;
  @override
  bool get installationModeKnown => known;
  @override
  Future<void> ensureInstallationMode() async => ensureCalls++;

  /// The installation mode arrives later, while the dialog is open.
  void learn({required bool portable}) {
    this.portable = portable;
    known = true;
    notifyListeners();
  }
}

/// Only what the Quit confirmation reads, set directly by each test. The
/// stop is recorded and held until the test settles it.
class _Controller extends AppController {
  _Controller({bool portable = false, bool modeKnown = true})
    : super(updates: _Updates(portable, known: modeKnown));

  bool busy = false;
  bool cancellable = false;
  bool stopping = false;
  bool retains = false;
  bool requiresDisconnect = false;
  bool unknown = false;
  int stopRequests = 0;
  Completer<void>? _stop;

  @override
  bool get isConnectionBusy => busy || stopping;
  @override
  bool get canCancelConnection => cancellable && !stopping;
  @override
  bool get canDisconnectVpn =>
      canCancelConnection ||
      (!isConnectionBusy && (requiresDisconnect || unknown));
  @override
  bool get isStoppingVpn => stopping;
  @override
  bool get retainsBlockingProtection => retains;
  @override
  bool get confirmedBlockingProtection =>
      retains && vpnStatus == VpnStatus.blocked;
  @override
  bool get requiresExplicitDisconnect => requiresDisconnect;
  @override
  bool get runtimeVerificationPending => unknown;

  void setBusy(bool value) {
    busy = value;
    notifyListeners();
  }

  /// A connection, reconnection or renewal in progress.
  void runOperation({required bool protectionArmed}) {
    busy = true;
    cancellable = true;
    retains = protectionArmed;
    requiresDisconnect = protectionArmed;
    vpnStatus = VpnStatus.preparing;
  }

  /// Internet blocked by a retained kill switch, with nothing running.
  void block() {
    retains = true;
    requiresDisconnect = true;
    vpnStatus = VpnStatus.blocked;
  }

  @override
  Future<void> disconnectVpn() {
    stopRequests++;
    final running = _stop ??= Completer<void>();
    busy = false;
    cancellable = false;
    stopping = true;
    vpnStatus = VpnStatus.disconnecting;
    notifyListeners();
    return running.future;
  }

  /// The stop ends with everything released and confirmed.
  void stopSucceeds() {
    stopping = false;
    retains = false;
    requiresDisconnect = false;
    unknown = false;
    errorMessage = null;
    vpnStatus = VpnStatus.disconnected;
    _settle();
  }

  /// The stop ends with the kill switch still in place.
  void stopFails() {
    stopping = false;
    retains = true;
    requiresDisconnect = true;
    errorMessage = 'Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.';
    vpnStatus = VpnStatus.blocked;
    _settle();
  }

  void _settle() {
    final running = _stop;
    _stop = null;
    notifyListeners();
    running?.complete();
  }
}

class _PreparedGuard extends ProbeWireGuard {
  _PreparedGuard(this.policy) {
    protectionActive = true;
  }

  final NetworkProtectionStatus policy;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      protectionActive ? policy : super.networkProtectionStatus();
}

/// A connection held at its preparation, then at its tunnel, as the runner
/// reports each step.
class _HeldConnection extends ProbeWireGuard {
  _HeldConnection({required this.killSwitch});

  final bool killSwitch;
  final prepared = Completer<void>();
  bool asksUser = false;

  @override
  Future<void> prepareNetworkProtection() async {
    await prepared.future;
    asksUser = false;
    await super.prepareNetworkProtection();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      NetworkProtectionStatus(
        active: protectionActive,
        phase: connected
            ? 'tunnel'
            : protectionActive
            ? 'prepared'
            : 'inactive',
        killSwitch: protectionActive && killSwitch,
        killSwitchVerified: protectionActive && killSwitch,
        sessionGeneration: 'first',
        appliedSplitMode: 'off',
        appliedIpv4Only: !killSwitch,
        hasRouteExceptions: false,
        configurationRequestOpen: asksUser,
      );
}

class _Revocation extends ProbeApi {
  final deleting = Completer<void>();
  final permitted = Completer<void>();

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    deleting.complete();
    await permitted.future;
    revoked = true;
  }
}

class _RemovalStore extends _ExitStore {
  int writes = 0;
  final confirmedRemoval = Completer<void>();
  final permit = Completer<void>();

  @override
  Future<void> saveRemovedDeviceAccount(String value) async {
    // The intent is saved before DELETE, its result once accepted.
    if (++writes == 2) {
      confirmedRemoval.complete();
      await permit.future;
    }
    await super.saveRemovedDeviceAccount(value);
  }
}

class _DelayedStop extends ProbeWireGuard {
  final reply = Completer<void>();
  bool failHealth = false;
  bool disconnectStarted = false;
  PlatformException? refusal;
  void Function()? afterRelease;
  bool armed = false;

  @override
  Future<bool> isConnected() async {
    if (failHealth) throw PlatformException(code: 'runtime_status_unavailable');
    return super.isConnected();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async => armed
      ? const NetworkProtectionStatus(
          active: false,
          phase: 'inactive',
          killSwitch: false,
          onDemandArmed: true,
        )
      : super.networkProtectionStatus();

  @override
  Future<void> disconnect() async {
    disconnectStarted = true;
    await reply.future;
    await super.disconnect();
    afterRelease?.call();
    if (refusal case final error?) throw error;
  }
}

AppController _stoppingApp(
  _DelayedStop guard,
  ProbeOpenVpn other, {
  ProbeApi? api,
  _ExitStore? store,
}) => AppController(
  api: api ?? ProbeApi(),
  store: store ?? _ExitStore(),
  window: ProbeWindow(),
  wireguard: guard,
  openVpn: other,
  updates: _Updates(false),
);

class _ExitStore extends ProbeStore {
  // Keep the prepared plan observable at launch instead of immediately
  // reconnecting the simulated service to its server.
  @override
  Future<SecuritySettings> securitySettings() async => SecuritySettings(
    killSwitch: killSwitchSetting,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: false,
  );

  @override
  Future<bool> ipv4Only() async => !killSwitchSetting;

  @override
  Future<String?> menuBarIcon() async => null;
}

Widget _host(AppController controller, {Locale locale = const Locale('en')}) =>
    MaterialApp(
      locale: locale,
      supportedLocales: AppStrings.supportedLocales,
      localizationsDelegates: [
        AppLocalizations.delegate,
        ...appFrameworkLocalizationsDelegates,
      ],
      home: Scaffold(
        body: Builder(
          builder: (context) => TextButton(
            onPressed: () => requestAppExit(context, controller),
            child: const Text('Open exit confirmation'),
          ),
        ),
      ),
    );

// The busy indicator is intentionally indeterminate: advance the dialog
// transition and the pending work without waiting for it to become idle.
Future<void> _advance(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 350));
}

Future<void> _open(WidgetTester tester, AppController controller) async {
  await tester.pumpWidget(_host(controller));
  await tester.pumpAndSettle();
  await tester.tap(find.text('Open exit confirmation'));
  await _advance(tester);
  expect(find.byType(AlertDialog), findsOneWidget);
}

Future<void> _close(WidgetTester tester, AppController controller) async {
  expect(tester.takeException(), isNull);
  await tester.pumpWidget(const SizedBox.shrink());
  controller.dispose();
}

final _quit = find.byKey(const ValueKey('exit-quit'));
final _disconnect = find.byKey(const ValueKey('exit-disconnect'));
const _persists = ValueKey('exit-protection-persists');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('fuzevpn/window');
  late int quitCalls;
  // Quit calls that only hide the window until the Disconnect ends.
  late int finishingCalls;
  late bool failQuit;
  Completer<void>? finishingReply;

  setUp(() {
    quitCalls = 0;
    finishingCalls = 0;
    failQuit = false;
    finishingReply = null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          if (call.method == 'quit') {
            final arguments = call.arguments;
            if (arguments is Map && arguments['finishingDisconnect'] == true) {
              finishingCalls++;
              await finishingReply?.future;
              return null;
            }
            quitCalls++;
            if (failQuit) throw PlatformException(code: 'window_quit_failed');
          }
          return null;
        });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  for (final armed in [false, true]) {
    for (final twice in [false, true]) {
      testWidgets('Quit waits for a ${armed ? 'rule' : 'tunnel'} discovered at '
          'sign-out (pressed again $twice)', (tester) async {
        withHostPlatform(HostPlatform.macos);
        final guard = _DelayedStop();
        final app = _stoppingApp(guard, ProbeOpenVpn());
        try {
          await app.initialize();
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(app.restartsOnDemand, isFalse);
          if (twice) await _open(tester, app);
          // The account check finds a VPN that appeared since the last
          // observation. Its native stop has not answered yet.
          guard
            ..connected = !armed
            ..armed = armed
            ..afterRelease = () => guard.armed = false;
          final leaving = app.signOut();
          await _advance(tester);
          expect(guard.disconnectStarted, isTrue);
          if (!twice) await _open(tester, app);
          expect(find.text(_stoppingText), findsOneWidget);
          expect(app.isConnectionBusy, isTrue);
          await tester.tap(_quit);
          await _advance(tester);
          expect(quitCalls, 0);
          expect(finishingCalls, 0);
          if (twice) {
            await tester.tap(_quit);
            await _advance(tester);
            expect(finishingCalls, 1);
            expect(quitCalls, 0);
          }
          guard.reply.complete();
          await leaving;
          await tester.pumpAndSettle();
          expect(app.vpnStatus, VpnStatus.disconnected);
          expect(app.restartsOnDemand, isFalse);
          expect(guard.disconnectCalls, 1);
          expect(quitCalls, 1);
        } finally {
          await _close(tester, app);
        }
      });
    }
  }

  testWidgets('Quit remains available before a device removal is accepted', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final guard = _DelayedStop()..connected = true;
    final api = _Revocation();
    final app = _stoppingApp(guard, ProbeOpenVpn(), api: api);
    try {
      await app.initialize();
      final removal = app.revokeDevice(device);
      await api.deleting.future;
      await _open(tester, app);
      expect(app.isStoppingVpn, isFalse);
      expect(find.text(_waitText), findsOneWidget);
      await tester.tap(_quit);
      await _advance(tester);
      expect(quitCalls, 1);
      expect(finishingCalls, 0);
      expect(guard.disconnectStarted, isFalse);
      api.permitted.complete();
      guard.reply.complete();
      await removal;
    } finally {
      await _close(tester, app);
    }
  });

  for (final twice in [false, true]) {
    testWidgets('Quit waits from the confirmation of a device removal '
        'through its journal and native stop (pressed again $twice)', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final guard = _DelayedStop()..connected = true;
      final api = _Revocation();
      final store = _RemovalStore();
      final app = _stoppingApp(guard, ProbeOpenVpn(), api: api, store: store);
      try {
        await app.initialize();
        final removal = app.revokeDevice(device);
        await api.deleting.future;
        if (twice) await _open(tester, app);
        api.permitted.complete();
        await store.confirmedRemoval.future;
        expect(app.devices, isEmpty);
        expect(app.isStoppingVpn, isTrue);
        if (!twice) await _open(tester, app);
        // Also exercise a click before the previous busy frame is replaced.
        await tester.tap(_quit);
        await _advance(tester);
        expect(find.text(_stoppingText), findsOneWidget);
        expect(quitCalls, 0);
        expect(finishingCalls, 0);
        if (twice) {
          await tester.tap(_quit);
          await _advance(tester);
          expect(finishingCalls, 1);
          expect(quitCalls, 0);
        }
        expect(guard.disconnectStarted, isFalse);
        store.permit.complete();
        await tester.pump();
        expect(guard.disconnectStarted, isTrue);
        expect(quitCalls, 0);
        guard.reply.complete();
        await removal;
        await tester.pumpAndSettle();
        expect(guard.disconnectCalls, 1);
        expect(quitCalls, 1);
      } finally {
        await _close(tester, app);
      }
    });
  }

  for (final armed in [false, true]) {
    for (final release in [false, true]) {
      testWidgets(
        'Quit offers Disconnect for ${armed ? 'a rule' : 'lost health'} '
        '(release $release)',
        (tester) async {
          withHostPlatform(HostPlatform.macos);
          final guard = _DelayedStop()
            ..armed = armed
            ..connected = !armed;
          final app = _stoppingApp(guard, ProbeOpenVpn());
          try {
            await app.initialize();
            if (!armed) {
              guard.failHealth = true;
              for (var i = 0; i < 3; i++) {
                await app.checkTunnelHealthNow();
              }
              expect(app.vpnStatus, VpnStatus.error);
            }
            expect(app.restartsOnDemand, armed);
            await _open(tester, app);
            expect(_disconnect, findsOneWidget);
            final context = tester.element(_quit);
            expect(
              find.text(
                armed ? context.tr(restartsOnDemandMessage) : _unconfirmedText,
              ),
              findsOneWidget,
            );
            if (release) {
              guard
                ..failHealth = false
                ..afterRelease = () => guard.armed = false;
              await tester.tap(_disconnect);
              guard.reply.complete();
              await tester.pumpAndSettle();
              expect(quitCalls, 0);
              expect(app.canDisconnectVpn, isFalse);
            }
            await tester.tap(_quit);
            await tester.pumpAndSettle();
            expect(quitCalls, 1);
            expect(guard.disconnectCalls, release ? 1 : 0);
            expect(guard.disconnectStarted, release);
          } finally {
            await _close(tester, app);
          }
        },
      );
    }
  }

  for (final portable in [true, false]) {
    testWidgets(
      'exit explains ${portable ? 'portable cleanup' : 'possible service persistence'} and cancellation keeps the app open',
      (tester) async {
        final controller = _Controller(portable: portable);
        await tester.pumpWidget(_host(controller));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Open exit confirmation'));
        await tester.pumpAndSettle();
        expect(find.text('Quit FuzeVPN?'), findsOneWidget);
        expect(
          find.text(portable ? _portableText : _installedText),
          findsOneWidget,
        );
        // With nothing engaged, the dialog is the plain confirmation.
        expect(find.widgetWithText(FilledButton, 'Quit FuzeVPN'), findsOne);
        expect(_disconnect, findsNothing);
        expect(find.byType(LinearProgressIndicator), findsNothing);
        expect(quitCalls, 0);
        await tester.tap(find.text('Cancel'));
        await tester.pumpAndSettle();
        expect(find.byType(AlertDialog), findsNothing);
        expect(find.text('Open exit confirmation'), findsOneWidget);
        expect(quitCalls, 0);
        expect(controller.stopRequests, 0);
        await tester.pumpWidget(const SizedBox.shrink());
        controller.dispose();
      },
    );
  }

  for (final portable in [true, false]) {
    testWidgets('macOS: Quit names the network extension and never stops first '
        '(${portable ? 'portable' : 'installed'} report)', (tester) async {
      withHostPlatform(HostPlatform.macos);
      // macOS is always installed, whatever the update module reports.
      final controller = _Controller(portable: portable)
        ..requiresDisconnect = true
        ..vpnStatus = VpnStatus.connected;
      await tester.pumpWidget(_host(controller, locale: const Locale('fr')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Open exit confirmation'));
      await tester.pumpAndSettle();
      expect(find.text(_extensionFrench), findsOneWidget);
      expect(find.textContaining('En version portable'), findsNothing);
      expect(find.textContaining('service Windows'), findsNothing);
      expect(_disconnect, findsNothing);
      await tester.tap(_quit);
      await tester.pumpAndSettle();
      expect(quitCalls, 1);
      expect(controller.stopRequests, 0);
      await _close(tester, controller);
    });
  }

  testWidgets('macOS: Quit during a Disconnect waits for its end, which the '
      'application itself carries out', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final controller = _Controller()..block();
    unawaited(controller.disconnectVpn());
    await _open(tester, controller);
    expect(find.text(_stoppingText), findsOneWidget);
    expect(find.byKey(_persists), findsNothing);

    await tester.tap(_quit);
    await _advance(tester);
    expect(quitCalls, 0);
    expect(find.byType(AlertDialog), findsOneWidget);
    // Quitting anyway is still possible, with its consequence.
    expect(find.byKey(_persists), findsOneWidget);
    expect(tester.widget<FilledButton>(_quit).onPressed, isNotNull);

    controller.stopSucceeds();
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(quitCalls, 1);
    expect(finishingCalls, 0);
    await _close(tester, controller);
  });

  testWidgets('macOS: Quit during a Disconnect that fails keeps the window '
      'with the reason', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final controller = _Controller()..block();
    unawaited(controller.disconnectVpn());
    await _open(tester, controller);
    await tester.tap(_quit);
    await _advance(tester);

    controller.stopFails();
    await tester.pumpAndSettle();
    expect(quitCalls, 0);
    expect(find.text(_stillBlockedText), findsOneWidget);
    expect(find.byKey(_persists), findsOneWidget);
    expect(tester.widget<OutlinedButton>(_disconnect).onPressed, isNotNull);

    await tester.tap(_quit);
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    expect(finishingCalls, 0);
    await _close(tester, controller);
  });

  testWidgets('macOS: Quit pressed again during a Disconnect hides the window '
      'and quits once the Disconnect ends', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final controller = _Controller()..block();
    unawaited(controller.disconnectVpn());
    await _open(tester, controller);
    await tester.tap(_quit);
    await _advance(tester);
    await tester.tap(_quit);
    await _advance(tester);
    expect(find.byType(AlertDialog), findsNothing);
    expect(finishingCalls, 1);
    expect(quitCalls, 0);

    controller.stopSucceeds();
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    expect(finishingCalls, 1);
    await _close(tester, controller);
  });

  for (final timing in [
    'pointer down',
    'before hide reply',
    'after hide reply',
  ]) {
    for (final refused in [false, true]) {
      testWidgets('macOS: Quit leaves a replacement alone ($timing, '
          'refused $refused)', (tester) async {
        withHostPlatform(HostPlatform.macos);
        final other = ProbeOpenVpn();
        final guard = _DelayedStop()
          ..connected = true
          ..afterRelease = () {
            other
              ..ownedByAnotherUser = true
              ..connected = true
              ..protectionActive = true;
          };
        if (refused) {
          guard.refusal = PlatformException(
            code: 'runtime_owned_by_another_user',
          );
        }
        final app = _stoppingApp(guard, other);
        try {
          await app.initialize();
          expect(app.activeProtocol, VpnProtocol.wireGuard);
          final stopping = app.disconnectVpn();
          await _open(tester, app);
          expect(find.text(_stoppingText), findsOneWidget);
          if (timing == 'pointer down') {
            // The one press started during the stop. Its handler still
            // belongs to that frame when the native reply arrives.
            final press = await tester.startGesture(tester.getCenter(_quit));
            guard.reply.complete();
            await stopping;
            expect(app.usesAnotherAccountsVpn, isTrue);
            await press.up();
            await tester.pumpAndSettle();
            expect(quitCalls, 0);
            expect(finishingCalls, 0);
            expect(find.byType(AlertDialog), findsOneWidget);
            await tester.tap(_quit);
          } else {
            if (timing == 'before hide reply') {
              finishingReply = Completer<void>();
            }
            await tester.tap(_quit);
            await _advance(tester);
            await tester.tap(_quit);
            await _advance(tester);
            expect(finishingCalls, 1);
            expect(quitCalls, 0);
            guard.reply.complete();
            await stopping;
            finishingReply?.complete();
          }
          await tester.pumpAndSettle();
          expect(quitCalls, 1);
          expect(guard.disconnectCalls, 1);
          expect(other.disconnectCalls, 0);
          expect(app.usesAnotherAccountsVpn, isTrue);
          expect(app.activeProtocol, VpnProtocol.openVpn);
          expect(app.vpnStatus, VpnStatus.connected);
        } finally {
          await _close(tester, app);
        }
      });
    }
  }

  for (final killSwitch in [true, false]) {
    testWidgets('macOS: Quit warns that the block of a connection that runs '
        'or failed outlives it (kill switch $killSwitch)', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final guard = _HeldConnection(killSwitch: killSwitch)
        ..connectGate = Completer<void>()
        ..failConnect = true;
      final app = AppController(
        api: ProbeApi(),
        store: _ExitStore()..killSwitchSetting = killSwitch,
        window: ProbeWindow(),
        wireguard: guard,
        openVpn: ProbeOpenVpn(),
        updates: _Updates(false),
      );
      final warns = killSwitch ? findsOneWidget : findsNothing;
      try {
        await app.initialize();
        await _open(tester, app);
        expect(find.byKey(_persists), findsNothing);

        unawaited(app.quickConnect());
        await _advance(tester);
        expect(app.vpnStatus, VpnStatus.preparing);
        expect(find.byKey(_persists), warns);

        guard.prepared.complete();
        await _advance(tester);
        expect(app.vpnStatus, VpnStatus.connecting);
        expect(find.byKey(_persists), warns);
        expect(
          find.text(_unconfirmedText),
          killSwitch ? findsNothing : findsOneWidget,
        );

        guard.connectGate!.complete();
        await tester.pump(const Duration(seconds: 2));
        await _advance(tester);
        expect(app.isConnectionBusy, isFalse);
        expect(app.vpnStatus, killSwitch ? VpnStatus.blocked : VpnStatus.error);
        expect(find.byKey(_persists), warns);
        expect(find.text(_killSwitchText), warns);
        final stops = guard.disconnectCalls;
        await tester.tap(_quit);
        await tester.pumpAndSettle();
        expect(quitCalls, 1);
        expect(guard.disconnectCalls, stops);
      } finally {
        await _close(tester, app);
      }
    });
  }

  testWidgets('macOS: Quit warns neither while macOS asks for the VPN '
      'configuration nor over a healthy tunnel', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final guard = _HeldConnection(killSwitch: true)
      ..asksUser = true
      ..connectGate = Completer<void>();
    final app = AppController(
      api: ProbeApi(),
      store: _ExitStore(),
      window: ProbeWindow(),
      wireguard: guard,
      openVpn: ProbeOpenVpn(),
      updates: _Updates(false),
    );
    try {
      await app.initialize();
      unawaited(app.quickConnect());
      await _open(tester, app);
      await tester.pump(const Duration(seconds: 4));
      await tester.pump();
      expect(app.vpnConfigurationRequested, isTrue);
      expect(find.byKey(_persists), findsNothing);

      // The answer of the user is only read at the next observation: the
      // block of the preparation counts before it.
      guard.prepared.complete();
      await _advance(tester);
      expect(app.vpnStatus, VpnStatus.connecting);
      expect(app.vpnConfigurationRequested, isTrue);
      expect(find.byKey(_persists), findsOneWidget);

      guard.connectGate!.complete();
      await tester.pump(const Duration(seconds: 2));
      await _advance(tester);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(find.byKey(_persists), findsNothing);
    } finally {
      await _close(tester, app);
    }
  });

  for (final timing in ['during Quit', 'before Quit', 'from dialog']) {
    testWidgets('macOS: Quit shows an unsaved release ($timing)', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final guard = _DelayedStop()
        ..protectionActive = true
        ..refusal = PlatformException(
          code: 'network_protection_failed',
          details: {'stage': 'on_demand_disable', 'os_error': 5},
        );
      final app = _stoppingApp(guard, ProbeOpenVpn());
      try {
        await app.initialize();
        if (timing == 'from dialog') {
          await _open(tester, app);
          await tester.tap(_disconnect);
        } else {
          unawaited(app.disconnectVpn());
          if (timing == 'during Quit') {
            await _open(tester, app);
            await tester.tap(_quit);
            await _advance(tester);
          }
        }
        guard.reply.complete();
        await tester.pumpAndSettle();
        if (timing == 'before Quit') await _open(tester, app);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.killSwitchReleaseNotice, isNotNull);
        expect(quitCalls, 0);
        expect(find.textContaining('System Settings > VPN'), findsOneWidget);
        expect(find.byKey(_persists), findsNothing);
        await tester.tap(_quit);
        await tester.pumpAndSettle();
        expect(guard.disconnectCalls, 1);
        expect(quitCalls, 1);
      } finally {
        await _close(tester, app);
      }
    });
  }

  testWidgets('macOS: Quit keeps an offline release warning when the '
      'retry cannot read preferences', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final guard = _DelayedStop()..armed = true;
    // The runner owes a release and does not report the rule as a new
    // on-demand start. The failed save is still part of the read error.
    guard.afterRelease = () => guard.armed = false;
    guard.refusal = PlatformException(
      code: 'runtime_status_unavailable',
      details: {'stage': 'on_demand_disable', 'os_error': 5},
    );
    final app = _stoppingApp(guard, ProbeOpenVpn());
    try {
      await app.initialize();
      expect(app.restartsOnDemand, isTrue);
      final stopping = app.disconnectVpn();
      await _open(tester, app);
      await tester.tap(_quit);
      await _advance(tester);
      guard.reply.complete();
      await stopping;
      await tester.pumpAndSettle();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(app.restartsOnDemand, isFalse);
      expect(app.killSwitchReleaseNotice, isNotNull);
      expect(find.textContaining('System Settings > VPN'), findsOneWidget);
      expect(quitCalls, 0);
      await tester.tap(_quit);
      await tester.pumpAndSettle();
      expect(guard.disconnectCalls, 1);
      expect(quitCalls, 1);
    } finally {
      await _close(tester, app);
    }
  });

  testWidgets('macOS: cancelling Quit while waiting never repeats a stop', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final controller = _Controller()..block();
    unawaited(controller.disconnectVpn());
    await _open(tester, controller);
    await tester.tap(_quit);
    await _advance(tester);
    await tester.tap(find.text('Cancel'));
    await _advance(tester);
    controller.stopSucceeds();
    await tester.pumpAndSettle();
    expect(controller.stopRequests, 1);
    expect(quitCalls, 0);
    expect(finishingCalls, 0);
    await _close(tester, controller);
  });

  testWidgets('macOS: Quit waits for confirmation when a rule is armed '
      'again during Disconnect', (tester) async {
    withHostPlatform(HostPlatform.macos);
    final guard = _DelayedStop()..connected = true;
    guard.afterRelease = () => guard.armed = true;
    final app = _stoppingApp(guard, ProbeOpenVpn());
    try {
      await app.initialize();
      final stopping = app.disconnectVpn();
      await _open(tester, app);
      await tester.tap(_quit);
      await _advance(tester);
      guard.reply.complete();
      await stopping;
      await tester.pumpAndSettle();
      expect(app.restartsOnDemand, isTrue);
      expect(quitCalls, 0);
      expect(tester.widget<OutlinedButton>(_disconnect).onPressed, isNotNull);
      await tester.tap(_quit);
      await tester.pumpAndSettle();
      expect(quitCalls, 1);
      expect(guard.disconnectCalls, 1);
    } finally {
      await _close(tester, app);
    }
  });

  for (final twice in [false, true]) {
    testWidgets('macOS: the dialog only starts its own Disconnect once '
        '(second Quit $twice)', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final controller = _Controller()..block();
      await _open(tester, controller);
      await tester.tap(_disconnect);
      await _advance(tester);
      await tester.tap(_quit);
      await _advance(tester);
      if (twice) {
        await tester.tap(_quit);
        await _advance(tester);
      }
      expect(quitCalls, 0);
      expect(finishingCalls, twice ? 1 : 0);
      expect(controller.stopRequests, 1);
      controller.stopSucceeds();
      await tester.pumpAndSettle();
      expect(quitCalls, 1);
      expect(controller.stopRequests, 1);
      await _close(tester, controller);
    });
  }

  testWidgets('installed: a healthy tunnel keeps the plain confirmation and '
      'quitting leaves it to the service', (tester) async {
    final controller = _Controller()
      ..requiresDisconnect = true
      ..vpnStatus = VpnStatus.connected;
    await _open(tester, controller);
    expect(find.text(_installedText), findsOneWidget);
    expect(_disconnect, findsNothing);
    await tester.tap(find.widgetWithText(FilledButton, 'Quit FuzeVPN'));
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    expect(controller.stopRequests, 0);
    await _close(tester, controller);
  });

  for (final (name, killSwitch, mode, exceptions, ipv4, confirmed) in [
    ('IPv4 only', false, 'off', false, true, false),
    ('IPv4 preference not applied', false, 'off', false, false, false),
    ('unknown routes', true, null, null, null, false),
    ('excluded addresses', true, 'exclude', true, false, false),
    ('full standby', true, 'off', false, false, true),
  ]) {
    testWidgets('P01: macOS reads the active routes at exit ($name)', (
      tester,
    ) async {
      withHostPlatform(HostPlatform.macos);
      final guard = _PreparedGuard(
        NetworkProtectionStatus(
          active: true,
          phase: 'prepared',
          killSwitch: killSwitch,
          killSwitchVerified: killSwitch && mode != null,
          sessionGeneration: 'prepared',
          appliedSplitMode: mode,
          appliedIpv4Only: ipv4,
          hasRouteExceptions: exceptions,
        ),
      );
      final app = AppController(
        api: ProbeApi(),
        store: _ExitStore()..killSwitchSetting = killSwitch,
        window: ProbeWindow(),
        wireguard: guard,
        openVpn: ProbeOpenVpn(),
        updates: _Updates(false),
      );
      try {
        await app.initialize();
        expect(app.ipv4OnlyEnabled, !killSwitch);
        expect(app.retainsBlockingProtection, isTrue);
        expect(app.confirmedBlockingProtection, confirmed);
        final partial = exceptions == true || ipv4 == true;
        expect(app.retainedProtectionIsPartial, partial);
        await _open(tester, app);
        expect(find.text(_killSwitchText), confirmed ? findsOne : findsNothing);
        // The extension keeps a kill switch, whatever its plan covers.
        expect(find.byKey(_persists), killSwitch ? findsOne : findsNothing);
        expect(
          find.text(_unconfirmedText),
          !confirmed && !partial ? findsOne : findsNothing,
        );
        expect(
          find.text('Partial protection'),
          partial ? findsOne : findsNothing,
        );
        expect(
          find.text(
            'FuzeVPN will close. The VPN may remain active through the network extension.',
          ),
          findsOneWidget,
        );
        expect(tester.widget<OutlinedButton>(_disconnect).onPressed, isNotNull);
        await tester.tap(_disconnect);
        await _advance(tester);
        expect(guard.protectionActive, isFalse);
        expect(
          find.byKey(const ValueKey('exit-protection-status')),
          findsNothing,
        );
      } finally {
        await _close(tester, app);
      }
    });
  }

  testWidgets('P01: Windows split exclusions qualify the blocking notice', (
    tester,
  ) async {
    final controller = _Controller()
      ..block()
      ..splitTunnel = SplitTunnelSettings.disabled.copyWith(
        enabled: true,
        allowLocalNetwork: true,
      );
    await _open(tester, controller);
    expect(find.text(_unconfirmedText), findsOne);
    expect(find.text(_killSwitchText), findsNothing);
    expect(tester.widget<OutlinedButton>(_disconnect).onPressed, isNotNull);
    await _close(tester, controller);
  });

  for (final protectionArmed in [false, true]) {
    testWidgets('installed: a running operation never disables exit, which '
        'closes the interface at once '
        '(${protectionArmed ? 'kill switch armed' : 'nothing armed'})', (
      tester,
    ) async {
      final controller = _Controller()
        ..runOperation(protectionArmed: protectionArmed);
      await _open(tester, controller);
      expect(
        find.text(_unconfirmedText),
        protectionArmed ? findsOneWidget : findsNothing,
      );
      expect(find.text(_installedText), findsOneWidget);
      expect(find.text(_killSwitchText), findsNothing);
      expect(find.text(_waitText), findsNothing);
      expect(find.byType(LinearProgressIndicator), findsNothing);
      // Disconnect is offered beside an exit that changes nothing else.
      expect(tester.widget<OutlinedButton>(_disconnect).onPressed, isNotNull);
      expect(find.widgetWithText(FilledButton, _interfaceQuit), findsOne);
      expect(find.widgetWithText(FilledButton, 'Quit FuzeVPN'), findsNothing);
      expect(tester.widget<FilledButton>(_quit).onPressed, isNotNull);

      await tester.tap(_quit);
      await tester.pumpAndSettle();

      // One tap, no wait, and no stop: the service keeps what it holds.
      expect(find.byType(AlertDialog), findsNothing);
      expect(quitCalls, 1);
      expect(controller.stopRequests, 0);
      await _close(tester, controller);
    });
  }

  testWidgets('installed: blocked Internet offers Disconnect, which stops '
      'with progress and then falls back to the plain confirmation', (
    tester,
  ) async {
    final controller = _Controller()..block();
    await _open(tester, controller);
    expect(find.text(_killSwitchText), findsOneWidget);
    expect(find.widgetWithText(FilledButton, _interfaceQuit), findsOne);

    await tester.tap(_disconnect);
    await _advance(tester);

    expect(controller.stopRequests, 1);
    expect(find.text(_stoppingText), findsOneWidget);
    expect(find.byType(LinearProgressIndicator), findsOneWidget);
    // The button just pressed stays in place, disabled, while it works.
    expect(tester.widget<OutlinedButton>(_disconnect).onPressed, isNull);
    await tester.tap(_disconnect, warnIfMissed: false);
    await _advance(tester);
    expect(controller.stopRequests, 1);
    // Exit stays available during the stop.
    expect(tester.widget<FilledButton>(_quit).onPressed, isNotNull);
    expect(quitCalls, 0);

    controller.stopSucceeds();
    await tester.pumpAndSettle();

    // Nothing closed the application: the user decides.
    expect(find.byType(AlertDialog), findsOneWidget);
    expect(quitCalls, 0);
    expect(find.text(_installedText), findsOneWidget);
    expect(find.byType(LinearProgressIndicator), findsNothing);
    expect(_disconnect, findsNothing);
    await tester.tap(find.widgetWithText(FilledButton, 'Quit FuzeVPN'));
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    expect(controller.stopRequests, 1);
    await _close(tester, controller);
  });

  testWidgets('installed: a failed Disconnect shows its reason, can be '
      'retried and never closes the application', (tester) async {
    final controller = _Controller()..block();
    await _open(tester, controller);
    await tester.tap(_disconnect);
    await _advance(tester);
    controller.stopFails();
    await tester.pumpAndSettle();

    expect(find.byType(AlertDialog), findsOneWidget);
    expect(quitCalls, 0);
    expect(find.text(_stillBlockedText), findsOneWidget);
    expect(find.text(_killSwitchText), findsNothing);
    expect(find.byType(LinearProgressIndicator), findsNothing);
    expect(tester.widget<OutlinedButton>(_disconnect).onPressed, isNotNull);
    expect(find.widgetWithText(FilledButton, _interfaceQuit), findsOne);

    await tester.tap(_disconnect);
    await _advance(tester);
    expect(controller.stopRequests, 2);
    controller.stopSucceeds();
    await tester.pumpAndSettle();
    expect(find.text(_installedText), findsOneWidget);
    expect(quitCalls, 0);
    await _close(tester, controller);
  });

  testWidgets('installed: the unknown state offers Disconnect beside an exit '
      'that stays the interface only', (tester) async {
    final controller = _Controller()
      ..unknown = true
      ..vpnStatus = VpnStatus.error;
    await _open(tester, controller);
    expect(find.text(_installedText), findsOneWidget);
    expect(find.text(_unconfirmedText), findsOneWidget);
    expect(tester.widget<OutlinedButton>(_disconnect).onPressed, isNotNull);
    expect(find.widgetWithText(FilledButton, _interfaceQuit), findsOne);
    await tester.tap(_quit);
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    expect(controller.stopRequests, 0);
    await _close(tester, controller);
  });

  for (final state in ['a tunnel', 'a running operation', 'blocked Internet']) {
    testWidgets('portable: Quit with $state stops first and closes only once '
        'the stop is confirmed', (tester) async {
      final controller = _Controller(portable: true);
      switch (state) {
        case 'a tunnel':
          controller
            ..requiresDisconnect = true
            ..vpnStatus = VpnStatus.connected;
        case 'a running operation':
          controller.runOperation(protectionArmed: true);
        default:
          controller.block();
      }
      await _open(tester, controller);
      expect(find.text(_portableText), findsOneWidget);
      // Quit is the stop: no separate Disconnect, no interface-only exit.
      expect(_disconnect, findsNothing);
      expect(find.widgetWithText(FilledButton, 'Quit FuzeVPN'), findsOne);
      expect(find.text(_interfaceQuit), findsNothing);

      await tester.tap(_quit);
      await _advance(tester);

      expect(controller.stopRequests, 1);
      expect(quitCalls, 0);
      expect(find.byType(AlertDialog), findsOneWidget);
      expect(find.text(_stoppingText), findsOneWidget);
      expect(find.byType(LinearProgressIndicator), findsOneWidget);

      controller.stopSucceeds();
      await tester.pumpAndSettle();

      expect(find.byType(AlertDialog), findsNothing);
      expect(quitCalls, 1);
      expect(controller.stopRequests, 1);
      await _close(tester, controller);
    });
  }

  testWidgets('portable: a failed stop keeps the application open with its '
      'reason; a second Quit closes at once', (tester) async {
    final controller = _Controller(portable: true)..block();
    await _open(tester, controller);
    await tester.tap(_quit);
    await _advance(tester);
    controller.stopFails();
    await tester.pumpAndSettle();

    // No automatic exit over a kill switch that could not be released.
    expect(find.byType(AlertDialog), findsOneWidget);
    expect(quitCalls, 0);
    expect(find.text(_stillBlockedText), findsOneWidget);
    expect(find.text(_portableText), findsNothing);
    expect(tester.widget<OutlinedButton>(_disconnect).onPressed, isNotNull);
    // Quit now closes without a confirmed stop: the dialog says that the
    // kill switch may outlive the application.
    expect(
      find.byKey(const ValueKey('exit-protection-persists')),
      findsOneWidget,
    );
    expect(
      find.text(
        'If you quit now, the kill switch may keep blocking the Internet after FuzeVPN closes. Restart FuzeVPN and choose Disconnect to remove it.',
      ),
      findsOneWidget,
    );

    await tester.tap(_quit);
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(quitCalls, 1);
    expect(controller.stopRequests, 1);
    await _close(tester, controller);
  });

  testWidgets('portable: no persistence warning while Quit still stops first', (
    tester,
  ) async {
    final controller = _Controller(portable: true)..block();
    await _open(tester, controller);
    expect(
      find.byKey(const ValueKey('exit-protection-persists')),
      findsNothing,
    );
    await _close(tester, controller);
  });

  testWidgets('portable: after a failed stop, Disconnect retries without '
      'closing the application', (tester) async {
    final controller = _Controller(portable: true)..block();
    await _open(tester, controller);
    await tester.tap(_quit);
    await _advance(tester);
    controller.stopFails();
    await tester.pumpAndSettle();

    await tester.tap(_disconnect);
    await _advance(tester);
    expect(controller.stopRequests, 2);
    expect(tester.widget<OutlinedButton>(_disconnect).onPressed, isNull);
    controller.stopSucceeds();
    await tester.pumpAndSettle();

    expect(find.byType(AlertDialog), findsOneWidget);
    expect(quitCalls, 0);
    expect(find.text(_portableText), findsOneWidget);
    expect(_disconnect, findsNothing);
    await tester.tap(_quit);
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    expect(controller.stopRequests, 2);
    await _close(tester, controller);
  });

  testWidgets('portable: a delayed stop only completes the exit dialog', (
    tester,
  ) async {
    final controller = _Controller(portable: true)..block();
    await _open(tester, controller);
    await tester.tap(_quit);
    await _advance(tester);
    final topDialog = showDialog<bool>(
      context: tester.element(find.byType(AlertDialog)),
      builder: (context) => AlertDialog(
        title: const Text('Other dialog'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Dismiss'),
          ),
        ],
      ),
    );
    await _advance(tester);
    controller.stopSucceeds();
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    expect(find.text('Other dialog'), findsOneWidget);
    expect(_quit, findsNothing);
    await tester.tap(find.text('Dismiss'));
    await tester.pumpAndSettle();
    expect(await topDialog, isFalse);
    await _close(tester, controller);
  });

  testWidgets('portable: pressing Quit again while the stop runs closes at '
      'once', (tester) async {
    final controller = _Controller(portable: true)..block();
    await _open(tester, controller);
    await tester.tap(_quit);
    await _advance(tester);
    expect(quitCalls, 0);

    await tester.tap(_quit);
    await _advance(tester);

    expect(find.byType(AlertDialog), findsNothing);
    expect(quitCalls, 1);
    expect(controller.stopRequests, 1);
    // The stop that was running ends later: nothing quits a second time.
    controller.stopSucceeds();
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    await _close(tester, controller);
  });

  testWidgets('portable: Cancel during the stop keeps the application open '
      'when the stop completes', (tester) async {
    final controller = _Controller(portable: true)..block();
    await _open(tester, controller);
    await tester.tap(_quit);
    await _advance(tester);
    expect(controller.stopRequests, 1);

    await tester.tap(find.text('Cancel'));
    await _advance(tester);
    expect(find.byType(AlertDialog), findsNothing);

    controller.stopSucceeds();
    await tester.pumpAndSettle();
    expect(quitCalls, 0);
    expect(find.text('Open exit confirmation'), findsOneWidget);

    // The next confirmation finds nothing engaged and closes at once.
    await tester.tap(find.text('Open exit confirmation'));
    await tester.pumpAndSettle();
    expect(_disconnect, findsNothing);
    await tester.tap(_quit);
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    expect(controller.stopRequests, 1);
    await _close(tester, controller);
  });

  testWidgets('an unknown installation is quit like a portable copy: the '
      'tunnel is stopped first, and the mode is read again', (tester) async {
    final controller = _Controller(modeKnown: false)
      ..requiresDisconnect = true
      ..vpnStatus = VpnStatus.connected;
    await _open(tester, controller);
    expect((controller.updates as _Updates).ensureCalls, 1);
    expect(find.text(_portableText), findsOneWidget);
    expect(find.text(_interfaceQuit), findsNothing);

    await tester.tap(_quit);
    await _advance(tester);
    expect(controller.stopRequests, 1);
    expect(quitCalls, 0);

    controller.stopSucceeds();
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(quitCalls, 1);
    await _close(tester, controller);
  });

  testWidgets('an installed mode read while the dialog is open restores the '
      'installed choices', (tester) async {
    final controller = _Controller(modeKnown: false)..block();
    await _open(tester, controller);
    expect(find.text(_portableText), findsOneWidget);
    expect(find.text(_interfaceQuit), findsNothing);

    (controller.updates as _Updates).learn(portable: false);
    await tester.pumpAndSettle();

    expect(find.text(_killSwitchText), findsOneWidget);
    expect(find.text(_interfaceQuit), findsOneWidget);
    expect(_disconnect, findsOneWidget);
    await tester.tap(_quit);
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    expect(controller.stopRequests, 0);
    await _close(tester, controller);
  });

  testWidgets('an unknown installation with nothing engaged closes at once', (
    tester,
  ) async {
    final controller = _Controller(modeKnown: false);
    await _open(tester, controller);
    await tester.tap(_quit);
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    expect(controller.stopRequests, 0);
    await _close(tester, controller);
  });

  testWidgets('portable: a tunnel is stopped before closing even while work '
      'that cannot be cancelled holds the stop back', (tester) async {
    final controller = _Controller(portable: true)
      ..busy = true
      ..requiresDisconnect = true
      ..vpnStatus = VpnStatus.connected;
    await _open(tester, controller);
    expect(find.text(_waitText), findsOneWidget);

    await tester.tap(_quit);
    await _advance(tester);
    expect(controller.stopRequests, 1);
    expect(quitCalls, 0);

    controller.stopSucceeds();
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(quitCalls, 1);
    await _close(tester, controller);
  });

  for (final portable in [false, true]) {
    testWidgets('work that cannot be cancelled shows the wait notice and '
        'still lets the user quit '
        '(${portable ? 'portable' : 'installed'})', (tester) async {
      final controller = _Controller(portable: portable)..busy = true;
      await _open(tester, controller);
      expect(find.text(_waitText), findsOneWidget);
      expect(find.byType(LinearProgressIndicator), findsOneWidget);
      expect(_disconnect, findsNothing);
      expect(tester.widget<FilledButton>(_quit).onPressed, isNotNull);
      expect(
        find.widgetWithText(
          FilledButton,
          portable ? 'Quit FuzeVPN' : _interfaceQuit,
        ),
        findsOne,
      );

      // The notice follows the controller.
      controller.setBusy(false);
      await tester.pumpAndSettle();
      expect(find.text(_waitText), findsNothing);
      expect(find.byType(LinearProgressIndicator), findsNothing);
      controller.setBusy(true);
      await _advance(tester);
      expect(find.text(_waitText), findsOneWidget);

      await tester.tap(_quit);
      await _advance(tester);
      expect(find.byType(AlertDialog), findsNothing);
      expect(quitCalls, 1);
      expect(controller.stopRequests, 0);
      await _close(tester, controller);
    });
  }

  testWidgets('an update whose installer left the window open cannot '
      'disable exit', (tester) async {
    // The real controller: once the installer is launched it stays in the
    // installing state, which used to disable the Quit button for good.
    final controller = AppController(updates: _InstallingUpdates());
    await tester.pumpWidget(
      MaterialApp(
        locale: const Locale('en'),
        supportedLocales: AppStrings.supportedLocales,
        localizationsDelegates: const [AppLocalizations.delegate],
        home: Scaffold(
          body: Builder(
            builder: (context) => TextButton(
              onPressed: () => requestAppExit(context, controller),
              child: const Text('Open exit confirmation'),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    controller.isInitialized = true;
    failQuit = true;
    await controller.installPreparedUpdate();
    expect(controller.isInstallingUpdate, isTrue);
    expect(controller.isConnectionBusy, isTrue);
    expect(quitCalls, 1);
    failQuit = false;

    await tester.tap(find.text('Open exit confirmation'));
    await _advance(tester);
    expect(find.text(_waitText), findsOneWidget);
    expect(tester.widget<FilledButton>(_quit).onPressed, isNotNull);
    await tester.tap(_quit);
    await _advance(tester);
    expect(find.byType(AlertDialog), findsNothing);
    expect(quitCalls, 2);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(const SizedBox.shrink());
    controller.dispose();
  });

  testWidgets('native exit failure stays visible and can be retried', (
    tester,
  ) async {
    final controller = _Controller(portable: true);
    await tester.pumpWidget(_host(controller));
    await tester.pumpAndSettle();
    failQuit = true;
    await tester.tap(find.text('Open exit confirmation'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(FilledButton, 'Quit FuzeVPN'));
    await tester.pumpAndSettle();
    expect(quitCalls, 1);
    expect(find.text('FuzeVPN could not close. Try again.'), findsOneWidget);
    expect(find.text('Open exit confirmation'), findsOneWidget);
    expect(tester.takeException(), isNull);

    failQuit = false;
    await tester.tap(find.text('Open exit confirmation'));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsOneWidget);
    await tester.tap(find.widgetWithText(FilledButton, 'Quit FuzeVPN'));
    await tester.pumpAndSettle();
    expect(quitCalls, 2);
    expect(find.byType(AlertDialog), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
    controller.dispose();
  });

  testWidgets('the three actions fit narrow windows and large text in every '
      'state', (tester) async {
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetDevicePixelRatio);
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    for (final size in [const Size(360, 520), const Size(1280, 720)]) {
      tester.view.physicalSize = size;
      for (final scale in [1.0, 2.0]) {
        tester.platformDispatcher.textScaleFactorTestValue = scale;
        for (final locale in const [Locale('fr'), Locale('de'), Locale('en')]) {
          for (final portable in [false, true]) {
            final reason = '$size / $scale / $locale / portable=$portable';
            final controller = _Controller(portable: portable)..block();
            await tester.pumpWidget(_host(controller, locale: locale));
            await tester.pumpAndSettle();
            await tester.tap(find.text('Open exit confirmation'));
            await _advance(tester);
            expect(tester.takeException(), isNull, reason: reason);
            // Stopping, then failed: the longest texts and all the buttons.
            await tester.ensureVisible(_quit);
            await tester.tap(portable ? _quit : _disconnect);
            await _advance(tester);
            expect(tester.takeException(), isNull, reason: reason);
            controller.stopFails();
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull, reason: reason);
            for (final action in [_disconnect, _quit]) {
              await tester.ensureVisible(action);
              await tester.pump();
              expect(action.hitTestable(), findsOneWidget, reason: reason);
              final rect = tester.getRect(action);
              expect(rect.left, greaterThanOrEqualTo(0), reason: reason);
              expect(rect.right, lessThanOrEqualTo(size.width), reason: reason);
            }
            await tester.tap(_quit);
            await tester.pumpAndSettle();
            expect(tester.takeException(), isNull, reason: reason);
            await tester.pumpWidget(const SizedBox.shrink());
            controller.dispose();
          }
        }
      }
    }
  });
}

/// An installer that starts, after which the controller asks the window to
/// close.
class _InstallingUpdates extends WindowsUpdateController {
  // An installed copy: only it updates through the installer.
  @override
  bool get canUseInstaller => true;

  @override
  Future<void> checkForUpdates() async {}

  @override
  Future<bool> installPreparedUpdate({
    Future<void> Function()? beforeInstall,
  }) async => true;
}
