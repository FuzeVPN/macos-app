// SPDX-License-Identifier: MPL-2.0
// macOS: the kill switch's on-demand rule may stay on while no session runs,
// after a restart of the Mac without network for example. macOS then starts
// the VPN by itself, with the settings of the last connection: the window
// offers Disconnect. Either channel can explicitly turn the rule off. Only
// account-scoped stops are family-specific. Without the kill switch, automatic
// reconnection attempts offer the same stop. Synthetic values only.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/tray_controller.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';
import 'support/tray_menus.dart';

const _notice = ValueKey('connection-restarts-on-demand');

/// The rule of the one VPN configuration, as the runner knows it.
class _Rule {
  VpnProtocol? owner;
  VpnProtocol? nextOwner;

  void release() {
    owner = nextOwner;
    nextOwner = null;
  }

  NetworkProtectionStatus status(VpnProtocol family, {required bool runs}) =>
      NetworkProtectionStatus(
        active: runs,
        killSwitch: runs,
        killSwitchVerified: runs,
        sessionGeneration: 'session',
        appliedSplitMode: 'off',
        hasRouteExceptions: false,
        phase: runs ? 'tunnel' : 'inactive',
        onDemandArmed: !runs && owner == family,
      );
}

class _WireGuard extends ProbeWireGuard {
  _WireGuard(this.rule);

  final _Rule rule;
  int stops = 0;
  int resets = 0;
  bool outage = false;

  @override
  Future<void> resetIdentity() {
    resets++;
    return super.resetIdentity();
  }

  @override
  Future<bool> reconnect() {
    if (outage) throw PlatformException(code: 'wireguard_connection_timeout');
    return super.reconnect();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      rule.status(VpnProtocol.wireGuard, runs: connected);

  @override
  Future<void> disconnectOwnSession() async {
    if (rule.owner == VpnProtocol.openVpn) return;
    await disconnect();
  }

  @override
  Future<void> disconnect() async {
    stops++;
    rule.release();
    await super.disconnect();
  }
}

class _OpenVpn extends ProbeOpenVpn {
  _OpenVpn(this.rule);

  final _Rule rule;
  int stops = 0;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      rule.status(VpnProtocol.openVpn, runs: connected);

  @override
  Future<void> disconnectOwnSession() async {
    if (rule.owner == VpnProtocol.wireGuard) return;
    await disconnect();
  }

  @override
  Future<void> disconnect() async {
    stops++;
    rule.release();
    await super.disconnect();
  }
}

class _Store extends ProbeStore {
  SecuritySettings? saved;

  @override
  Future<String?> menuBarIcon() async => null;
  @override
  Future<void> saveSecuritySettings(SecuritySettings value) async =>
      saved = value;
}

typedef _Harness = ({
  AppController app,
  _Rule rule,
  _WireGuard wireGuard,
  _OpenVpn openVpn,
  _Store store,
});

Future<_Harness> _launch({
  VpnProtocol? armed,
  bool connected = false,
  bool killSwitch = true,
}) async {
  final rule = _Rule()..owner = armed;
  final wireGuard = _WireGuard(rule)
    ..connected = connected
    ..protectionActive = connected;
  final openVpn = _OpenVpn(rule);
  final store = _Store()..killSwitchSetting = killSwitch;
  final app = AppController(
    api: ProbeApi(),
    store: store,
    window: ProbeWindow(),
    wireguard: wireGuard,
    openVpn: openVpn,
  );
  await app.initialize();
  return (
    app: app,
    rule: rule,
    wireGuard: wireGuard,
    openVpn: openVpn,
    store: store,
  );
}

Future<void> _elapse(WidgetTester tester, int seconds) async {
  for (var spent = 0; spent < seconds; spent++) {
    await tester.pump(const Duration(seconds: 1));
  }
}

Future<T> _run<T>(WidgetTester tester, Future<T> action) async {
  T? result;
  var done = false;
  unawaited(
    action.then((value) => result = value).whenComplete(() => done = true),
  );
  for (var tick = 0; tick < 60 && !done; tick++) {
    await tester.pump(const Duration(milliseconds: 500));
  }
  expect(done, isTrue);
  return result as T;
}

void main() {
  setUp(() => withHostPlatform(HostPlatform.macos));

  for (final owner in [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
    group('a rule of ${owner.name} left on without a session', () {
      testWidgets('can be turned off with Disconnect', (tester) async {
        final h = await _launch(armed: owner);
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        expect(h.app.requiresExplicitDisconnect, isFalse);
        expect(h.app.restartsOnDemand, isTrue);
        expect(h.app.canDisconnectVpn, isTrue);

        await _run(tester, h.app.disconnectVpn());

        expect(h.rule.owner, isNull);
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        expect(h.app.errorMessage, isNull);
        expect(h.app.restartsOnDemand, isFalse);
        expect(h.app.canDisconnectVpn, isFalse);
        h.app.dispose();
      });

      testWidgets('keeps the settings it would restart with', (tester) async {
        final h = await _launch(armed: owner);
        expect(h.app.canChangeNetworkProtection, isFalse);
        await _run(tester, h.app.setKillSwitch(false));
        expect(h.app.killSwitchEnabled, isTrue);
        expect(h.store.saved, isNull);

        await _run(tester, h.app.disconnectVpn());
        expect(h.app.canChangeNetworkProtection, isTrue);
        await _run(tester, h.app.setKillSwitch(false));
        expect(h.app.killSwitchEnabled, isFalse);
        expect(h.store.saved?.killSwitch, isFalse);
        h.app.dispose();
      });

      testWidgets('ends with the account session', (tester) async {
        final h = await _launch(armed: owner);
        await _run(tester, h.app.signOut());
        expect(h.app.profile, isNull);
        expect(h.rule.owner, isNull);
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        h.app.dispose();
      });

      testWidgets('ends with the account session, also when the window has not '
          'seen it yet', (tester) async {
        final h = await _launch();
        expect(h.app.restartsOnDemand, isFalse);
        h.rule.owner = owner;
        await _run(tester, h.app.signOut());
        expect(h.rule.owner, isNull);
        h.app.dispose();
      });

      testWidgets('ends when this device is forgotten', (tester) async {
        final h = await _launch(armed: owner);
        expect(
          await _run(tester, h.app.signOutAndForgetDevice()),
          DeviceForgetResult.forgotten,
        );
        expect(h.rule.owner, isNull);
        h.app.dispose();
      });

      testWidgets('ends when this device is removed', (tester) async {
        final h = await _launch();
        // The window has not learned which family owns the rule yet.
        h.rule.owner = owner;
        expect(
          await _run(tester, h.app.revokeDevice(device)),
          DeviceRevocationResult.revoked,
        );
        expect(h.wireGuard.stops + h.openVpn.stops, 1);
        expect(h.rule.owner, isNull);
        expect(h.app.restartsOnDemand, isFalse);
        h.app.dispose();
      });

      testWidgets('a replacement rule defers cleanup on removal', (
        tester,
      ) async {
        final h = await _launch(armed: owner);
        final next = owner == VpnProtocol.wireGuard
            ? VpnProtocol.openVpn
            : VpnProtocol.wireGuard;
        h.rule.nextOwner = next;
        expect(
          await _run(tester, h.app.revokeDevice(device)),
          DeviceRevocationResult.revokedWithLocalCleanupWarning,
        );
        expect(h.wireGuard.stops + h.openVpn.stops, 1);
        expect(h.rule.owner, next);
        expect(h.app.restartsOnDemand, isTrue);
        expect(h.wireGuard.resets, 0);

        await _run(tester, h.app.disconnectVpn());
        expect(h.rule.owner, isNull);
        expect(h.wireGuard.resets, 1);
        h.app.dispose();
      });
    });
  }

  testWidgets('without a rule, no stop is sent', (tester) async {
    final h = await _launch();
    expect(h.app.canDisconnectVpn, isFalse);
    expect(h.app.canChangeNetworkProtection, isTrue);
    await _run(tester, h.app.disconnectVpn());
    await _run(tester, h.app.signOut());
    expect(h.wireGuard.stops, 0);
    expect(h.openVpn.stops, 0);
    h.app.dispose();
  });

  testWidgets('the window follows the rule', (tester) async {
    final h = await _launch();
    var changes = 0;
    h.app.addListener(() => changes++);
    h.rule.owner = VpnProtocol.wireGuard;
    await _elapse(tester, 5);
    expect(h.app.restartsOnDemand, isTrue);
    expect(changes, greaterThan(0));

    // On-demand starts the session at last.
    h.wireGuard
      ..connected = true
      ..protectionActive = true;
    await _elapse(tester, 5);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.restartsOnDemand, isFalse);

    await _run(tester, h.app.disconnectVpn());
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    expect(h.app.restartsOnDemand, isFalse);
    expect(h.rule.owner, isNull);
    h.app.dispose();
  });

  testWidgets('Connect stays available, with the settings of now', (
    tester,
  ) async {
    final h = await _launch(armed: VpnProtocol.wireGuard);
    await _run(tester, h.app.quickConnect());
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.wireGuard.stops, 0);
    h.app.dispose();
  });

  testWidgets('the window and the menu bar offer the stop', (tester) async {
    final menus = recordTrayMenus(tester);
    tester.view.physicalSize = const Size(1280, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);

    final h = await _launch(armed: VpnProtocol.openVpn);
    final tray = TrayController(h.app, window: TrayTestWindow());
    await tray.initialize();
    await tester.pumpWidget(FuzeVpnApp(controller: h.app));
    await tester.pumpAndSettle();
    expect(find.text(restartsOnDemandMessage), findsOneWidget);
    expect(menus.last, containsAll(['connection', 'disconnect']));

    h.app.selectSection(AppSection.settings);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('settings-category-privacy')));
    await tester.pumpAndSettle();
    expect(find.textContaining(restartsOnDemandMessage), findsOneWidget);

    h.app.selectSection(AppSection.connection);
    await tester.pumpAndSettle();
    await tester.tap(
      find.descendant(
        of: find.byKey(_notice),
        matching: find.text('Déconnecter'),
      ),
    );
    await _elapse(tester, 5);
    expect(h.rule.owner, isNull);
    expect(find.byKey(_notice), findsNothing);
    expect(menus.last, isNot(contains('disconnect')));

    await tester.pumpWidget(const SizedBox.shrink());
    tray.dispose();
    h.app.dispose();
  });

  for (final attempts in ['a first', 'an unsuccessful']) {
    testWidgets('$attempts attempt to reconnect can be prevented from the '
        'window and the menu bar', (tester) async {
      final menus = recordTrayMenus(tester);
      tester.view.physicalSize = const Size(1280, 1000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final h = await _launch(connected: true, killSwitch: false);
      h.wireGuard.outage = true;
      final tray = TrayController(h.app, window: TrayTestWindow());
      await tray.initialize();
      await tester.pumpWidget(FuzeVpnApp(controller: h.app));
      await tester.pumpAndSettle();
      const notice = ValueKey('connection-reconnects');
      expect(find.byKey(notice), findsNothing);
      expect(menus.last, isNot(contains('disconnect')));

      h.wireGuard.connected = h.wireGuard.protectionActive = false;
      while (h.app.vpnStatus == VpnStatus.connected) {
        await tester.pump(const Duration(seconds: 1));
      }
      if (attempts == 'an unsuccessful') await _elapse(tester, 180);
      await tester.pump();
      expect(find.text(reconnectsByItselfMessage), findsOneWidget);
      expect(menus.last, containsAll(['connection', 'disconnect']));

      await tester.tap(
        find.descendant(
          of: find.byKey(notice),
          matching: find.text('Déconnecter'),
        ),
      );
      h.wireGuard.outage = false;
      await _elapse(tester, 400);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(find.byKey(notice), findsNothing);
      expect(menus.last, isNot(contains('disconnect')));

      await tester.pumpWidget(const SizedBox.shrink());
      tray.dispose();
      h.app.dispose();
    });
  }
}
