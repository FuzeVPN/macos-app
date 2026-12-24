// SPDX-License-Identifier: MPL-2.0
// Included split-tunnel ranges that the running tunnel cannot route stay
// blocked for as long as it runs: the notice stays with them, through a
// reconnection and a reopened window. Synthetic values only.
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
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

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    unroutedSplitTunnelRanges = const [];
    await super.connect(configuration);
    if (rangesUnrouted) unroutedSplitTunnelRanges = const ['2001:db8::/32'];
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      NetworkProtectionStatus(
        active: connected || protectionActive,
        killSwitch: true,
        phase: connected
            ? 'tunnel'
            : protectionActive
            ? 'prepared'
            : 'inactive',
        ownedByAnotherUser: ofAnotherAccount && connected,
        // Only the macOS runner sends it.
        splitTunnelRangesUnrouted:
            PlatformFeatures.isMacOS && connected && rangesUnrouted,
      );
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
