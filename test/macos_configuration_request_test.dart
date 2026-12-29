// SPDX-License-Identifier: MPL-2.0
// macOS: at the first connection, the system asks the user to allow the VPN
// configuration, and the connection waits for the answer. Another window may
// hide that request: this one says so, also once the connection is cancelled.
// Synthetic values only.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

class _Store extends ProbeStore {
  @override
  Future<String?> menuBarIcon() async => null;
}

/// The runner while its first save waits for the user.
class _WireGuard extends ProbeWireGuard {
  Completer<void>? request;
  int statusReads = 0;

  @override
  Future<void> prepareNetworkProtection() async {
    final asked = request = Completer<void>();
    try {
      await asked.future;
    } finally {
      request = null;
    }
    await super.prepareNetworkProtection();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    statusReads++;
    return NetworkProtectionStatus(
      active: protectionActive,
      killSwitch: protectionActive,
      killSwitchVerified: protectionActive,
      sessionGeneration: 'session',
      appliedSplitMode: 'off',
      hasRouteExceptions: false,
      phase: connected
          ? 'tunnel'
          : protectionActive
          ? 'prepared'
          : 'inactive',
      configurationRequestOpen:
          PlatformFeatures.systemVpnControls && request != null,
    );
  }
}

Future<(AppController, _WireGuard)> _connecting(WidgetTester tester) async {
  tester.view.physicalSize = const Size(1280, 1000);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  final wireGuard = _WireGuard();
  final app = AppController(
    api: ProbeApi(),
    store: _Store(),
    window: ProbeWindow(),
    wireguard: wireGuard,
    openVpn: ProbeOpenVpn(),
  );
  await app.initialize();
  await tester.pumpWidget(FuzeVpnApp(controller: app));
  unawaited(app.quickConnect());
  await _elapse(tester, 1);
  expect(wireGuard.request, isNotNull);
  return (app, wireGuard);
}

Future<void> _elapse(WidgetTester tester, int seconds) async {
  for (var spent = 0; spent < seconds; spent++) {
    await tester.pump(const Duration(seconds: 1));
  }
}

final _notice = find.text(vpnConfigurationRequestMessage);

void main() {
  desktopPlatforms(() {
    testWidgets('a cancelled first connection says what it waits for', (
      tester,
    ) async {
      final (app, wireGuard) = await _connecting(tester);
      final reads = wireGuard.statusReads;
      unawaited(app.disconnectVpn());
      await _elapse(tester, 10);
      expect(app.vpnStatus, VpnStatus.disconnecting);
      if (PlatformFeatures.systemVpnControls) {
        expect(_notice, findsOneWidget);
      } else {
        expect(_notice, findsNothing);
        expect(wireGuard.statusReads, reads);
      }

      wireGuard.request!.completeError(
        PlatformException(code: 'vpn_permission_denied'),
      );
      await _elapse(tester, 5);
      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(_notice, findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
      app.dispose();
    });
  });

  testWidgets('a first connection says it too, until the answer', (
    tester,
  ) async {
    withHostPlatform(HostPlatform.macos);
    final (app, wireGuard) = await _connecting(tester);
    await _elapse(tester, 5);
    expect(_notice, findsOneWidget);

    wireGuard.request!.complete();
    await _elapse(tester, 5);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.vpnConfigurationRequested, isFalse);
    expect(_notice, findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
    app.dispose();
  });
}
