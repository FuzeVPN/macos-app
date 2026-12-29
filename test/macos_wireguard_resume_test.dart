// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/traffic_statistics.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

class _Store extends ProbeStore {
  @override
  Future<String?> menuBarIcon() async => null;
}

class _ProtocolStore extends _Store {
  String saved = 'amneziawg';
  void Function()? afterWrite;

  @override
  Future<String?> vpnProtocol() async => saved;

  @override
  Future<void> saveVpnProtocol(String value) async {
    saved = value;
    afterWrite?.call();
  }
}

class _Api extends ProbeApi {
  @override
  Future<Never> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async => throw const SocketException('No remote profile');
}

class _DualSource extends _Api {
  static const dual = Location(
    id: 'source',
    city: 'Source',
    countryCode: 'DE',
    displayName: 'Source',
    supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.amneziaWg},
  );

  @override
  Future<List<Location>> locations() async => [dual, target];

  @override
  Future<DeviceList> devices(String token) async => const DeviceList(
    limit: 2,
    devices: [
      VpnDevice(
        deviceId: 'device-test',
        name: 'Audit',
        location: dual,
        createdAt: null,
      ),
    ],
  );
}

enum _AfterReply {
  standby,
  silentPeer,
  oneLostRead,
  oneLostHealthCheck,
  unreadable,
  externalStop,
}

class _Resume extends ProbeWireGuard {
  _Resume(this.attempted, this.actual, this.after) {
    protectionActive = true;
  }

  final VpnProtocol attempted;
  final VpnProtocol actual;
  final _AfterReply after;
  int snapshots = 0;
  bool lostHealthCheck = false;
  bool recovered = false;
  int counterReads = 0;

  @override
  Future<bool> isAmneziaWgAvailable() async => true;

  @override
  Future<void> prepareAmneziaWgConnection() => prepareNetworkProtection();

  @override
  Future<bool> reconnect() async {
    await super.reconnect();
    // The provider succeeded, then changed state before the next status read.
    stoppedOutsideApp = after == _AfterReply.externalStop;
    protectionActive = !stoppedOutsideApp;
    connected = protectionActive && after != _AfterReply.standby;
    reportDisconnected = after == _AfterReply.silentPeer;
    return true;
  }

  bool get _unknown =>
      connectCalls == 0 &&
      reconnectCalls > 0 &&
      (after == _AfterReply.unreadable && !recovered ||
          after == _AfterReply.oneLostRead && snapshots <= 1);

  // An explicit WireGuard connect supersedes the older native resume.
  VpnProtocol get _owner => connectCalls > 0
      ? VpnProtocol.wireGuard
      : reconnectCalls == 0
      ? attempted
      : actual;

  @override
  Future<bool> isConnected() async {
    if (reconnectCalls > 0 &&
        after == _AfterReply.oneLostHealthCheck &&
        !lostHealthCheck) {
      lostHealthCheck = true;
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    return super.isConnected();
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (reconnectCalls > 0) snapshots++;
    // The runner reports prepared without a verified owner when the
    // provider's status reply is lost while the session is running.
    if (_unknown) {
      return const NetworkProtectionStatus(
        active: true,
        killSwitch: true,
        phase: 'prepared',
      );
    }
    if (stoppedOutsideApp) return super.networkProtectionStatus();
    return NetworkProtectionStatus(
      active: protectionActive,
      killSwitch: true,
      phase: connected ? 'tunnel' : 'prepared',
      sessionOwner: _owner.name.toLowerCase(),
      sessionGeneration: 'session',
      appliedSplitMode: 'off',
      hasRouteExceptions: false,
      killSwitchVerified: true,
    );
  }

  @override
  Future<VpnProtocol?> activeProtocol() async {
    if (_unknown) throw PlatformException(code: 'runtime_status_unavailable');
    // Even a standby has an owner.
    return _owner;
  }

  @override
  Future<TrafficStatistics?> trafficStatistics() async {
    counterReads++;
    return const TrafficStatistics(received: 123, sent: 456);
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  for (final secondDrop in [false, true]) {
    testWidgets('a native AmneziaWG resume leaves the next manual choice '
        'on WireGuard (second loss $secondDrop)', (tester) async {
      final store = _ProtocolStore();
      final old = _Resume(
        VpnProtocol.amneziaWg,
        VpnProtocol.amneziaWg,
        _AfterReply.standby,
      );
      final first = makeController(wg: old, store: store, api: _DualSource());
      await first.initialize();
      expect(first.canSwitchFromBlockedAmneziaWg, isTrue);
      // The window closes after the choice is durable but before the
      // extension can replace the existing standby.
      store.afterWrite = first.dispose;
      await first.chooseAmneziaWgAlternative(VpnProtocolPreference.wireGuard);
      expect(store.saved, 'wireguard');
      expect(old.protectionActive, isTrue);
      store.afterWrite = null;

      final engine = _Resume(
        secondDrop ? VpnProtocol.wireGuard : VpnProtocol.amneziaWg,
        VpnProtocol.amneziaWg,
        _AfterReply.oneLostRead,
      );
      final app = makeController(wg: engine, store: store, api: _DualSource());
      try {
        await app.initialize();
        expect(app.activeProtocol, VpnProtocol.amneziaWg);
        if (secondDrop) {
          engine.connected = false;
          await app.checkTunnelHealthNow();
          await app.checkTunnelHealthNow();
          await tester.pump(const Duration(seconds: 4));
          expect(engine.reconnectCalls, 2);
          expect(app.activeProtocol, VpnProtocol.amneziaWg);
        }
        await app.disconnectVpn();
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(app.protocolPreference, VpnProtocolPreference.wireGuard);
        expect(app.vpnProtocol, VpnProtocol.wireGuard);
        await app.prepareLocationChange(target);
        expect(app.selectedLocation, target);
        await app.quickConnect();
        expect(engine.connectCalls, 1);
        expect(app.activeProtocol, VpnProtocol.wireGuard);
        expect(app.appliedTunnel?.sessionOwner, 'wireguard');
        await app.checkTunnelHealthNow();
        expect(app.activeProtocol, VpnProtocol.wireGuard);
        expect(app.tunnelLocationId, target.id);
        expect(store.saved, 'wireguard');
      } finally {
        app.dispose();
      }
    });
  }

  for (final (attempted, actual) in [
    (VpnProtocol.amneziaWg, VpnProtocol.wireGuard),
    (VpnProtocol.wireGuard, VpnProtocol.amneziaWg),
  ]) {
    testWidgets(
      'a late ${actual.name} owner is adopted without a new prepare',
      (tester) async {
        final engine = _Resume(attempted, actual, _AfterReply.unreadable);
        final app = makeController(wg: engine, store: _Store(), api: _Api());
        try {
          await app.initialize();
          final prepares = engine.prepareCalls;
          // Let both the first retry delay and a monitor tick pass.
          await tester.pump(const Duration(seconds: 5));
          expect(app.vpnStatus, VpnStatus.error);
          expect(app.activeProtocol, isNull);
          engine.recovered = true;
          await app.checkTunnelHealthNow();
          await tester.pump();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.activeProtocol, actual);
          expect(engine.reconnectCalls, 1);
          expect(engine.prepareCalls, prepares);
          expect(engine.disconnectCalls, 0);
        } finally {
          app.dispose();
        }
      },
    );

    for (final after in _AfterReply.values) {
      test('${attempted.name} resumes ${actual.name}, ${after.name}', () async {
        final engine = _Resume(attempted, actual, after);
        final app = makeController(wg: engine, store: _Store(), api: _Api());
        addTearDown(app.dispose);
        final announced = <VpnProtocol?>[];
        app.addListener(() {
          if (app.vpnStatus == VpnStatus.connected) {
            announced.add(app.activeProtocol);
          }
        });
        await app.initialize();
        expect(engine.reconnectCalls, 1);
        if (after == _AfterReply.oneLostRead ||
            after == _AfterReply.oneLostHealthCheck) {
          expect(app.activeProtocol, actual);
          final since = app.connectedAt;
          await app.checkTunnelHealthNow();
          await app.checkTunnelHealthNow();
          expect(app.vpnStatus, VpnStatus.connected);
          expect(app.connectedAt, since);
          expect(announced, isNotEmpty);
          expect(announced, everyElement(actual));
          expect(
            await app.trafficStatistics(),
            const TrafficStatistics(received: 123, sent: 456),
          );
          expect(engine.counterReads, 1);
        } else {
          expect(announced, isEmpty);
          expect(app.activeProtocol, isNull);
          expect(app.connectedAt, isNull);
          expect(await app.trafficStatistics(), isNull);
          expect(engine.counterReads, 0);
          if (after == _AfterReply.externalStop) {
            expect(app.vpnStatus, VpnStatus.disconnected);
            expect(app.reconnectsByItself, isFalse);
          } else {
            // Both the standby and the silent tunnel have a confirmed
            // kill switch with no route exceptions in this fixture.
            expect(
              app.vpnStatus,
              after == _AfterReply.unreadable
                  ? VpnStatus.error
                  : VpnStatus.blocked,
            );
            expect(app.canDisconnectVpn, isTrue);
          }
        }
        expect(engine.reconnectCalls, 1);
        expect(engine.disconnectCalls, 0);
      });
    }
  }
}
