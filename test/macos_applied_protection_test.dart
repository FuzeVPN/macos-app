// SPDX-License-Identifier: MPL-2.0
// Reopening a window must describe the settings acknowledged by the running
// provider, even if the user's next-connection settings differ or are gone.
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_theme.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/traffic_statistics.dart';
import 'package:fuzevpn_macos/main.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _Store extends fixtures.ProbeStore {
  _Store([this.saved = 'absent']);

  final String saved;

  @override
  Future<String?> menuBarIcon() async => null;

  @override
  Future<SecuritySettings> securitySettings() async => const SecuritySettings(
    killSwitch: true,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: false,
  );

  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async => switch (saved) {
    'absent' => SplitTunnelSettings.disabled,
    'invalid' => throw const FormatException(),
    _ => SplitTunnelSettings.disabled.copyWith(
      enabled: true,
      mode: SplitTunnelMode.exclude,
      excludedRanges: [SplitTunnelRange.tryParse('203.0.113.0/24')!],
    ),
  };
}

class _WireGuard extends fixtures.ProbeWireGuard {
  _WireGuard() {
    protectionActive = true;
  }

  String generation = 'first';
  String mode = 'off';
  bool exceptions = false;
  bool requested = true;
  bool confirmed = true;
  bool unavailable = false;
  int reads = 0;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    reads++;
    if (unavailable) throw StateError('unavailable');
    return NetworkProtectionStatus.fromMap({
      'active': true,
      'phase': connected ? 'tunnel' : 'prepared',
      'killSwitch': requested,
      'ownedByAnotherUser': ownedByAnotherUser,
      'sessionOwner': 'wireguard',
      'sessionGeneration': generation,
      'appliedIpv4Only': confirmed ? !requested : null,
      'appliedSplitMode': confirmed ? mode : null,
      'hasRouteExceptions': confirmed ? exceptions : null,
      'killSwitchVerified': confirmed && requested,
    });
  }
}

class _TrafficWireGuard extends _WireGuard {
  Completer<void>? firstRead;
  int trafficReads = 0;

  @override
  Future<TrafficStatistics?> trafficStatistics() async {
    if (++trafficReads == 1) {
      await firstRead?.future;
      return const TrafficStatistics(received: 191, sent: 192);
    }
    return const TrafficStatistics(received: 328, sent: 329);
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  for (final (change, delayed) in [
    ('owner', false),
    ('owner', true),
    ('generation', true),
    ('unconfirmed generation', false),
  ]) {
    testWidgets('a new $change discards old traffic, delayed=$delayed', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1240, 960);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final engine = _TrafficWireGuard()
        ..connected = true
        ..confirmed = change != 'unconfirmed generation'
        ..firstRead = delayed ? Completer<void>() : null;
      final app = fixtures.makeController(store: _Store(), wg: engine);
      try {
        await app.initialize();
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pump();
        await tester.pump(const Duration(seconds: 1));
        await tester.pump();
        expect(engine.trafficReads, 1);
        expect(app.connectedAt, isNull);
        expect(app.usesAnotherAccountsVpn, isFalse);
        expect(
          find.textContaining('191\u00a0o'),
          delayed ? findsNothing : findsOneWidget,
        );

        if (change == 'owner') {
          engine.ownedByAnotherUser = true;
        } else {
          engine.generation = 'replacement';
        }
        await app.checkTunnelHealthNow();
        engine.firstRead?.complete();
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 700));
        expect(app.connectedAt, isNull);
        expect(app.usesAnotherAccountsVpn, change == 'owner');
        expect(
          find.byKey(const ValueKey('connection-traffic-received')),
          findsNothing,
        );
        expect(
          find.byKey(const ValueKey('connection-traffic-sent')),
          findsNothing,
        );

        await tester.pump(const Duration(seconds: 2));
        await tester.pump();
        expect(find.textContaining('328\u00a0o'), findsOneWidget);
        expect(find.textContaining('329\u00a0o'), findsOneWidget);
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        app.dispose();
      }
    });
  }

  test('a legacy reply or incomplete proof never establishes a full block', () {
    const requested = {'active': true, 'phase': 'prepared', 'killSwitch': true};
    for (final fields in [
      requested,
      {...requested, 'killSwitchVerified': true},
      {
        ...requested,
        'killSwitchVerified': true,
        'sessionGeneration': 'first',
        'appliedSplitMode': 'exclude',
      },
    ]) {
      final status = NetworkProtectionStatus.fromMap(fields);
      expect(status.active, isTrue);
      expect(status.killSwitch, isTrue);
      expect(status.blocksTraffic, isFalse);
    }
    expect(
      () => NetworkProtectionStatus.fromMap({
        ...requested,
        'appliedSplitMode': 'undocumented',
      }),
      throwsFormatException,
    );
    final running = NetworkProtectionStatus.fromMap({
      ...requested,
      'phase': 'tunnel',
      'killSwitchVerified': true,
      'sessionGeneration': 'first',
      'appliedSplitMode': 'off',
      'hasRouteExceptions': false,
    });
    expect(running.confirmedKillSwitch, isTrue);
    expect(running.blocksTraffic, isTrue);
  });

  for (final saved in ['absent', 'invalid', 'different']) {
    testWidgets('restored inclusion with $saved preferences', (tester) async {
      final wireGuard = _WireGuard()
        ..connected = true
        ..mode = 'include'
        ..exceptions = true;
      final app = fixtures.makeController(store: _Store(saved), wg: wireGuard);
      await app.initialize();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.splitTunnel.effectiveMode, isNot('include'));
      expect(app.tunnelCoversListOnly, isTrue);
      expect(app.tunnelScopeUnknown, isFalse);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pump();
      expect(find.text('Protection partielle'), findsOneWidget);
      expect(find.text('Protégé'), findsNothing);
      await tester.pumpWidget(const SizedBox());
      app.dispose();
    });
  }

  testWidgets('unknown routes remain neutral over a connected engine', (
    tester,
  ) async {
    final wireGuard = _WireGuard()
      ..connected = true
      ..confirmed = false;
    final app = fixtures.makeController(store: _Store(), wg: wireGuard);
    await app.initialize();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelScopeUnknown, isTrue);
    await tester.pumpWidget(FuzeVpnApp(controller: app));
    await tester.pump();
    expect(find.text('Portée de la protection inconnue'), findsOneWidget);
    expect(find.text('Protégé'), findsNothing);
    // The green of the protected state would promise what the text does not.
    final label = tester.widget<Text>(
      find.descendant(
        of: find.byKey(const ValueKey('connection-control-panel')),
        matching: find.text('VPN connecté'),
      ),
    );
    expect(label.style?.color, AppTheme.ivory);
    await tester.pumpWidget(const SizedBox());
    app.dispose();
  });

  testWidgets('a filtered exclusion does not count as a direct route', (
    tester,
  ) async {
    final wireGuard = _WireGuard()
      ..connected = true
      ..mode = 'exclude';
    final app = fixtures.makeController(store: _Store(), wg: wireGuard);
    try {
      await app.initialize();
      expect(app.appliedTunnel?.appliedSplitMode, 'exclude');
      expect(app.tunnelHasExceptions, isFalse);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pump();
      expect(find.text('Protection partielle'), findsNothing);
      expect(find.text('Protégé'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    } finally {
      app.dispose();
    }
  });

  test(
    'an unreadable running snapshot cannot transfer a foreign VPN',
    () async {
      final wireGuard = _WireGuard()
        ..connected = true
        ..ownedByAnotherUser = true;
      final app = fixtures.makeController(store: _Store(), wg: wireGuard);
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.usesAnotherAccountsVpn, isTrue);
      expect(app.tunnelScopeUnknown, isFalse);
      wireGuard.unavailable = true;
      await app.checkTunnelHealthNow();
      expect(app.tunnelScopeUnknown, isTrue);
      expect(app.usesAnotherAccountsVpn, isTrue);
      wireGuard
        ..unavailable = false
        ..ownedByAnotherUser = false;
      await app.checkTunnelHealthNow();
      expect(app.usesAnotherAccountsVpn, isFalse);
      expect(app.tunnelScopeUnknown, isFalse);
    },
  );

  test('a running tunnel refreshes scope on the first observation', () async {
    final wireGuard = _WireGuard()..connected = true;
    final app = fixtures.makeController(store: _Store(), wg: wireGuard);
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.appliedTunnel?.confirmedKillSwitch, isTrue);
    expect(app.confirmedBlockingProtection, isFalse);
    expect(app.tunnelHasExceptions, isFalse);
    wireGuard
      ..generation = 'replacement'
      ..mode = 'include'
      ..exceptions = true;
    await app.checkTunnelHealthNow();
    expect(app.tunnelCoversListOnly, isTrue);
    expect(app.appliedTunnel?.sessionGeneration, 'replacement');
    wireGuard.confirmed = false;
    await app.checkTunnelHealthNow();
    expect(app.tunnelScopeUnknown, isTrue);
    expect(app.tunnelCoversListOnly, isFalse);
  });

  test(
    'the standby tracks acknowledgements, exceptions and ownership',
    () async {
      final wireGuard = _WireGuard()..confirmed = false;
      final app = fixtures.makeController(store: _Store(), wg: wireGuard);
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.retainsBlockingProtection, isTrue);
      expect(app.confirmedBlockingProtection, isFalse);
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, contains('ne peut pas être confirmé'));

      wireGuard.confirmed = true;
      await app.checkTunnelHealthNow();
      expect(app.confirmedBlockingProtection, isTrue);
      expect(app.vpnStatus, VpnStatus.blocked);
      final reads = wireGuard.reads;
      wireGuard.generation = 'second';
      await app.checkTunnelHealthNow();
      expect(wireGuard.reads, greaterThan(reads + 1));
      expect(app.confirmedBlockingProtection, isTrue);

      wireGuard
        ..mode = 'exclude'
        ..exceptions = true;
      await app.checkTunnelHealthNow();
      expect(app.confirmedBlockingProtection, isFalse);
      expect(app.retainsBlockingProtection, isTrue);
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.errorMessage, contains('pas entièrement bloqué'));
      wireGuard
        ..mode = 'off'
        ..exceptions = false;
      await app.checkTunnelHealthNow();
      expect(app.confirmedBlockingProtection, isTrue);

      wireGuard.requested = false;
      await app.checkTunnelHealthNow();
      expect(app.vpnStatus, VpnStatus.error);
      expect(app.confirmedBlockingProtection, isFalse);
      expect(app.retainsBlockingProtection, isTrue);
      expect(app.usesAnotherAccountsVpn, isFalse);
      wireGuard.ownedByAnotherUser = true;
      await app.checkTunnelHealthNow();
      expect(app.usesAnotherAccountsVpn, isTrue);
      expect(app.anotherAccountsVpnLacksKillSwitch, isTrue);
      expect(app.confirmedBlockingProtection, isFalse);
      expect(wireGuard.reconnectCalls, 0);
    },
  );
}
