// SPDX-License-Identifier: MPL-2.0
// Included split-tunnel ranges that the running tunnel cannot route stay
// blocked for as long as it runs: the notice stays with them, through a
// reconnection and a reopened window. Synthetic values only.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _SplitWireGuard extends fixtures.ProbeWireGuard {
  /// The running configuration includes ranges the tunnel does not carry.
  bool rangesUnrouted = false;

  /// The session was connected from another account of this Mac.
  bool ofAnotherAccount = false;
  bool statusUnavailable = false;
  bool ipv4Only = false;
  String generation = 'session';
  VpnProtocol backend = VpnProtocol.wireGuard;

  @override
  Future<VpnProtocol?> activeProtocol() async => connected ? backend : null;

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    unroutedSplitTunnelRanges = const [];
    await super.connect(configuration);
    if (rangesUnrouted) unroutedSplitTunnelRanges = const ['2001:db8::/32'];
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (connected && statusUnavailable) throw StateError('unavailable');
    final split = backend != VpnProtocol.amneziaWg;
    return NetworkProtectionStatus(
      active: connected || protectionActive,
      killSwitch: true,
      killSwitchVerified: connected || protectionActive,
      sessionOwner: connected ? backend.name.toLowerCase() : null,
      sessionGeneration: generation,
      appliedSplitMode: split ? 'include' : 'off',
      appliedIpv4Only: ipv4Only,
      hasRouteExceptions: split && connected,
      phase: connected
          ? 'tunnel'
          : protectionActive
          ? 'prepared'
          : 'inactive',
      ownedByAnotherUser: ofAnotherAccount && connected,
      // Only the macOS runner sends it.
      splitTunnelRangesUnrouted:
          PlatformFeatures.isMacOS && connected && split && rangesUnrouted,
    );
  }
}

class _SplitOpenVpn extends fixtures.ProbeOpenVpn {
  bool statusUnavailable = false;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (statusUnavailable) throw StateError('unavailable');
    return super.networkProtectionStatus();
  }
}

class _Store extends fixtures.ProbeStore {
  // Read on macOS only. An unmocked channel never answers in fake time.
  @override
  Future<String?> menuBarIcon() async => null;
}

Future<void> _elapse(WidgetTester tester, int seconds) async {
  for (var second = 0; second < seconds; second++) {
    await tester.pump(const Duration(seconds: 1));
  }
}

void main() {
  desktopPlatforms(() {
    testWidgets('the notice outlasts a reconnection and ends with the ranges', (
      tester,
    ) async {
      final wireGuard = _SplitWireGuard()..rangesUnrouted = true;
      final app = fixtures.makeController(store: _Store(), wg: wireGuard);
      await app.initialize();
      expect(app.splitTunnelNotice, isNull);
      await app.toggleConnection();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.splitTunnelNotice, splitTunnelRangesUnroutedMessage);
      // Not an error, which any later message would replace.
      expect(app.errorMessage, isNull);

      // The tunnel drops, and the native side resumes it.
      wireGuard.connected = false;
      await _elapse(tester, 9);
      expect(app.vpnStatus, VpnStatus.blocked);
      expect(app.splitTunnelNotice, isNull);
      await _elapse(tester, 4);
      expect(wireGuard.reconnectCalls, 1);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.splitTunnelNotice, splitTunnelRangesUnroutedMessage);

      await app.toggleConnection();
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(app.splitTunnelNotice, isNull);
      wireGuard.rangesUnrouted = false;
      await app.toggleConnection();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.splitTunnelNotice, isNull);
      app.dispose();
    });

    testWidgets('a window opened over a tunnel shows its notice', (
      tester,
    ) async {
      final wireGuard = _SplitWireGuard()
        ..connected = true
        ..protectionActive = true
        ..rangesUnrouted = true;
      final app = fixtures.makeController(store: _Store(), wg: wireGuard);
      await app.initialize();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(
        app.splitTunnelNotice,
        PlatformFeatures.isMacOS ? splitTunnelRangesUnroutedMessage : isNull,
      );
      app.dispose();
    });

    testWidgets('a tunnel that another account put in place has its own', (
      tester,
    ) async {
      final wireGuard = _SplitWireGuard()..rangesUnrouted = true;
      final app = fixtures.makeController(store: _Store(), wg: wireGuard);
      await app.initialize();
      await app.toggleConnection();
      expect(app.splitTunnelNotice, splitTunnelRangesUnroutedMessage);
      if (PlatformFeatures.sharedVpnConfiguration) {
        // Replaced without a drop that this window could see.
        wireGuard
          ..ofAnotherAccount = true
          ..rangesUnrouted = false;
        await _elapse(tester, 20);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.usesAnotherAccountsVpn, isTrue);
        expect(app.splitTunnelNotice, isNull);
      }
      app.dispose();
    });

    testWidgets('the connection page shows the notice', (tester) async {
      tester.view.physicalSize = const Size(1200, 900);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final wireGuard = _SplitWireGuard()..rangesUnrouted = true;
      final app = fixtures.makeController(store: _Store(), wg: wireGuard);
      await app.initialize();
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pump(const Duration(seconds: 1));
      expect(find.text(splitTunnelRangesUnroutedMessage), findsNothing);
      await app.toggleConnection();
      await tester.pump(const Duration(seconds: 1));
      expect(find.text(splitTunnelRangesUnroutedMessage), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
      app.dispose();
    });
  });

  group('macOS split notice', () {
    setUp(() => withHostPlatform(HostPlatform.macos));

    for (final backend in [
      VpnProtocol.wireGuard,
      VpnProtocol.stealth,
      VpnProtocol.amneziaWg,
    ]) {
      test('a missed status after replacement by ${backend.name} cannot '
          'restore the previous WireGuard reply', () async {
        final engine = _SplitWireGuard()..rangesUnrouted = true;
        final app = fixtures.makeController(store: _Store(), wg: engine);
        addTearDown(app.dispose);
        await app.initialize();
        await app.toggleConnection();
        expect(app.splitTunnelNotice, splitTunnelRangesUnroutedMessage);

        engine
          ..generation = 'replacement'
          ..backend = backend
          ..rangesUnrouted = false;
        await app.checkTunnelHealthNow();
        expect(app.activeProtocol, backend);
        expect(app.appliedTunnel?.sessionGeneration, 'replacement');
        expect(app.splitTunnelNotice, isNull);
        expect(engine.unroutedSplitTunnelRanges, isNotEmpty);

        engine.statusUnavailable = true;
        await app.checkTunnelHealthNow();
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelScopeUnknown, isTrue);
        expect(app.splitTunnelNotice, isNull);

        engine.statusUnavailable = false;
        await app.checkTunnelHealthNow();
        expect(app.tunnelScopeUnknown, isFalse);
        expect(app.splitTunnelNotice, isNull);
      });
    }

    test('a restored OpenVPN tunnel ignores a previous import reply', () async {
      final engine = _SplitOpenVpn()
        ..connected = true
        ..protectionActive = true
        ..unroutedSplitTunnelRanges = const ['2001:db8::/32'];
      final app = AppController(
        api: fixtures.ProbeApi(),
        store: _Store(),
        window: fixtures.ProbeWindow(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: engine,
      );
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(app.splitTunnelNotice, isNull);
      engine.statusUnavailable = true;
      await app.checkTunnelHealthNow();
      expect(app.tunnelScopeUnknown, isTrue);
      expect(app.splitTunnelNotice, isNull);
    });

    test(
      'a fresh connect reply still counts if the first status is lost',
      () async {
        final engine = _SplitWireGuard()
          ..rangesUnrouted = true
          ..statusUnavailable = true;
        final app = fixtures.makeController(store: _Store(), wg: engine);
        addTearDown(app.dispose);
        await app.initialize();
        await app.toggleConnection();
        expect(app.tunnelScopeUnknown, isTrue);
        expect(app.splitTunnelNotice, splitTunnelRangesUnroutedMessage);

        // A later poll can no longer vouch for the original session.
        await app.checkTunnelHealthNow();
        expect(app.splitTunnelNotice, isNull);
        engine.statusUnavailable = false;
        await app.checkTunnelHealthNow();
        expect(app.splitTunnelNotice, splitTunnelRangesUnroutedMessage);
      },
    );

    testWidgets('a restored IPv4-only connection reports the blocked ranges '
        'without blaming the server', (tester) async {
      final engine = _SplitWireGuard()
        ..connected = true
        ..protectionActive = true
        ..ipv4Only = true
        ..rangesUnrouted = true;
      final app = fixtures.makeController(store: _Store(), wg: engine);
      await app.initialize();
      expect(app.appliedTunnel?.appliedIpv4Only, isTrue);
      expect(app.ipv4OnlyEnabled, isFalse);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pump();
      expect(
        find.text(
          'Les plages IPv6 de la liste restent bloquées tant que le VPN est connecté.',
        ),
        findsOneWidget,
      );
      await tester.pumpWidget(const SizedBox());
      app.dispose();
    });
  });

  test('the status key is optional and only read as a boolean', () {
    const status = {'active': true, 'killSwitch': true, 'phase': 'tunnel'};
    expect(
      NetworkProtectionStatus.fromMap(status).splitTunnelRangesUnrouted,
      isFalse,
    );
    expect(
      NetworkProtectionStatus.fromMap(const {
        ...status,
        'splitTunnelRangesUnrouted': true,
      }).splitTunnelRangesUnrouted,
      isTrue,
    );
    expect(
      () => NetworkProtectionStatus.fromMap(const {
        ...status,
        'splitTunnelRangesUnrouted': 'true',
      }),
      throwsFormatException,
    );
  });
}
