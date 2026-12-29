// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

class _Store extends ProbeStore {
  bool protocolUnavailable = false;

  @override
  Future<String?> vpnProtocol() async {
    if (protocolUnavailable) {
      throw PlatformException(code: 'storage_access_denied');
    }
    return 'openvpn';
  }

  @override
  Future<String?> menuBarIcon() async => null;
}

enum _AfterReply {
  healthy,
  silent,
  standby,
  standbyAfterHealth,
  inactive,
  externalStop,
  missedHealth,
  missedSnapshot,
  unknownHealth,
  unknown,
  replacement,
}

class _Replay extends ProbeOpenVpn {
  _Replay(this.result, this.wireGuard) {
    protectionActive = true;
  }

  _AfterReply result;
  final ProbeWireGuard wireGuard;
  int attempts = 0;
  int healthReads = 0;
  int snapshots = 0;
  Completer<void>? holdHealth;
  Completer<void>? holdSnapshot;

  @override
  Future<bool> isAvailable() async => true;

  @override
  Future<bool> reconnect() async {
    attempts++;
    // The engine answered successfully, then its state changed before
    // Dart received the reply.
    stoppedOutsideApp = result == _AfterReply.externalStop;
    protectionActive =
        !stoppedOutsideApp &&
        result != _AfterReply.inactive &&
        result != _AfterReply.replacement;
    connected = protectionActive && result != _AfterReply.standby;
    if (result == _AfterReply.replacement) {
      wireGuard
        ..connected = true
        ..protectionActive = true
        ..ownedByAnotherUser = true;
    }
    return true;
  }

  @override
  Future<bool> isConnected() async {
    if (attempts == 0) return connected;
    healthReads++;
    final running = connected;
    await holdHealth?.future;
    if (result == _AfterReply.unknownHealth ||
        (healthReads == 1 && result == _AfterReply.missedHealth)) {
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    if (result == _AfterReply.standbyAfterHealth) connected = false;
    return running && result != _AfterReply.silent;
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (attempts > 0) {
      snapshots++;
      await holdSnapshot?.future;
      if (result == _AfterReply.unknown ||
          (snapshots == 1 && result == _AfterReply.missedSnapshot)) {
        return const NetworkProtectionStatus(
          active: true,
          phase: 'prepared',
          killSwitch: true,
        );
      }
    }
    return NetworkProtectionStatus(
      active: protectionActive,
      phase: !protectionActive
          ? 'inactive'
          : connected
          ? 'tunnel'
          : 'prepared',
      killSwitch: protectionActive,
      killSwitchVerified: protectionActive,
      sessionOwner: protectionActive ? 'openvpn' : null,
      sessionGeneration: protectionActive ? 'session' : null,
      appliedSplitMode: protectionActive ? 'off' : null,
      hasRouteExceptions: protectionActive ? false : null,
      stoppedOutsideApp: stoppedOutsideApp,
    );
  }
}

AppController _controller(_Replay engine, {_Store? store}) => AppController(
  api: ProbeApi(),
  store: store ?? _Store(),
  wireguard: engine.wireGuard,
  openVpn: engine,
  window: ProbeWindow(),
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  testWidgets('a native replay does not require the manual preference', (
    tester,
  ) async {
    final engine = _Replay(_AfterReply.healthy, ProbeWireGuard());
    final store = _Store()..protocolUnavailable = true;
    final app = _controller(engine, store: store);
    try {
      await app.initialize();
      expect(engine.attempts, 1);
      expect(app.activeProtocol, VpnProtocol.openVpn);
      expect(engine.wireGuard.connectCalls, 0);
      store.protocolUnavailable = false;
      await tester.pump(const Duration(seconds: 2));
      expect(app.protocolPreference, VpnProtocolPreference.openVpn);
      expect(app.activeProtocol, VpnProtocol.openVpn);
    } finally {
      app.dispose();
    }
  });

  for (final result in _AfterReply.values) {
    testWidgets('OpenVPN checks the resumed session before publication '
        '(${result.name})', (tester) async {
      final engine = _Replay(result, ProbeWireGuard());
      final app = _controller(engine);
      final announced = <VpnProtocol?>[];
      app.addListener(() {
        if (app.vpnStatus == VpnStatus.connected) {
          announced.add(app.activeProtocol);
        }
      });
      try {
        await app.initialize();
        expect(engine.attempts, 1);
        switch (result) {
          case _AfterReply.healthy:
          case _AfterReply.missedHealth:
          case _AfterReply.missedSnapshot:
            expect(app.vpnStatus, VpnStatus.connected);
            expect(announced, isNotEmpty);
            expect(announced, everyElement(VpnProtocol.openVpn));
            expect(
              engine.healthReads,
              greaterThanOrEqualTo(result == _AfterReply.missedHealth ? 2 : 1),
            );
            if (result == _AfterReply.missedSnapshot) {
              expect(engine.snapshots, greaterThanOrEqualTo(2));
            }
          case _AfterReply.replacement:
            expect(announced, isNotEmpty);
            expect(announced, everyElement(VpnProtocol.wireGuard));
            expect(app.usesAnotherAccountsVpn, isTrue);
            expect(app.tunnelLocationId, isNull);
          case _AfterReply.silent:
          case _AfterReply.standby:
          case _AfterReply.standbyAfterHealth:
            expect(announced, isEmpty);
            expect(app.vpnStatus, VpnStatus.blocked);
            expect(app.confirmedBlockingProtection, isTrue);
            expect(app.activeProtocol, isNull);
            expect(app.connectedAt, isNull);
            expect(app.canDisconnectVpn, isTrue);
            engine.result = _AfterReply.healthy;
            await tester.pump(const Duration(seconds: 4));
            // A silent peer that answers again needs no new engine.
            expect(engine.attempts, result == _AfterReply.silent ? 1 : 2);
            expect(app.activeProtocol, VpnProtocol.openVpn);
          case _AfterReply.inactive:
          case _AfterReply.externalStop:
            expect(announced, isEmpty);
            expect(app.vpnStatus, VpnStatus.disconnected);
            expect(app.activeProtocol, isNull);
            expect(app.stoppedOutsideApp, result == _AfterReply.externalStop);
            await tester.pump(const Duration(seconds: 5));
            expect(engine.attempts, 1);
          case _AfterReply.unknown:
          case _AfterReply.unknownHealth:
            expect(announced, isEmpty);
            expect(app.vpnStatus, VpnStatus.error);
            expect(app.canDisconnectVpn, isTrue);
            await tester.pump(const Duration(seconds: 3));
            expect(engine.attempts, 1);
            engine.result = _AfterReply.healthy;
            await app.checkTunnelHealthNow();
            expect(app.activeProtocol, VpnProtocol.openVpn);
            expect(engine.attempts, 1);
        }
        expect(engine.disconnectCalls, 0);
        expect(engine.wireGuard.disconnectCalls, 0);
      } finally {
        app.dispose();
      }
    });
  }

  for (final read in ['health', 'snapshot']) {
    testWidgets('a late OpenVPN $read reply cannot undo Disconnect', (
      tester,
    ) async {
      final engine = _Replay(_AfterReply.healthy, ProbeWireGuard())
        ..connected = true;
      final app = _controller(engine);
      try {
        await app.initialize();
        expect(app.activeProtocol, VpnProtocol.openVpn);
        engine.connected = false;
        await app.checkTunnelHealthNow();
        await app.checkTunnelHealthNow();
        expect(app.vpnStatus, VpnStatus.blocked);
        final held = Completer<void>();
        if (read == 'health') {
          engine.holdHealth = held;
        } else {
          engine.holdSnapshot = held;
        }
        await tester.pump(const Duration(seconds: 3));
        expect(engine.healthReads, 1);
        expect(engine.snapshots, read == 'health' ? 0 : 1);
        final stop = app.disconnectVpn();
        held.complete();
        await stop;
        await tester.pump(const Duration(seconds: 30));
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.activeProtocol, isNull);
        expect(engine.attempts, 1);
        expect(engine.disconnectCalls, 1);
      } finally {
        app.dispose();
      }
    });
  }
}
