// SPDX-License-Identifier: MPL-2.0
// Synthetic native observations and catalogue responses only.
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

class _Store extends ProbeStore {
  @override
  Future<String?> menuBarIcon() async => null;
}

class _NoStoredChoice extends _Store {
  @override
  Future<String?> selectedLocation() async => null;
}

enum _Handover { enrollment, nativeStop, otherFamily, none }

class _OwnedSession extends ProbeOpenVpn {
  _OwnedSession(this.handover, this.wireGuard);
  final _Handover handover;
  final ProbeWireGuard wireGuard;
  int restricted = 0;

  void replace() {
    connected = true;
    protectionActive = true;
    ownedByAnotherUser = true;
  }

  @override
  Future<void> disconnectOwnSession() async {
    restricted++;
    if (handover == _Handover.nativeStop) replace();
    if (handover == _Handover.otherFamily) {
      wireGuard
        ..connected = true
        ..protectionActive = true
        ..ownedByAnotherUser = true;
    }
    if (ownedByAnotherUser || wireGuard.ownedByAnotherUser) {
      throw PlatformException(code: 'runtime_owned_by_another_user');
    }
    await disconnect();
  }
}

class _LockedServer extends ProbeApi {
  _LockedServer(this.vpn);
  final _OwnedSession vpn;
  int revocations = 0;
  int requests = 0;

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    if (++requests == 1) {
      if (vpn.handover == _Handover.enrollment) vpn.replace();
      throw const ApiException(
        statusCode: 409,
        observedHttpStatus: 409,
        errorCode: 'device_location_locked',
      );
    }
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async {
    revocations++;
  }
}

class _UninstallWindow extends ProbeWindow {
  int removals = 0;
  @override
  Future<NetworkExtensionUninstallStatus> uninstallNetworkExtension() async {
    removals++;
    return NetworkExtensionUninstallStatus.uninstalled;
  }
}

class _UnavailableStatus extends ProbeWireGuard {
  bool fail = false;
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (fail) throw PlatformException(code: 'runtime_status_unavailable');
    return super.networkProtectionStatus();
  }
}

class _LateOpenVpn extends ProbeOpenVpn {
  bool observe = false;
  final recoveryStarted = Completer<void>();
  final recoveryReply = Completer<bool>();

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (!observe) return super.networkProtectionStatus();
    return const NetworkProtectionStatus(
      active: true,
      killSwitch: false,
      phase: 'tunnel',
      sessionOwner: 'openvpn',
      sessionGeneration: 'old',
    );
  }

  @override
  Future<bool> isConnected() async {
    if (!observe) return super.isConnected();
    observe = false;
    recoveryStarted.complete();
    return recoveryReply.future;
  }
}

class _DropDuringRead extends ProbeWireGuard {
  bool drop = false;
  bool keepStandby = false;
  bool externalStop = false;
  bool nextOwnerForeign = false;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (drop) {
      drop = false;
      connected = false;
      protectionActive = keepStandby;
      ownedByAnotherUser = nextOwnerForeign;
      stoppedOutsideApp = externalStop;
    }
    return super.networkProtectionStatus();
  }
}

class _LateReply extends ProbeWireGuard {
  final recoveryStarted = Completer<void>();
  final recoveryReply = Completer<bool>();
  bool observation = false;
  bool failure = false;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (observation && !failure) {
      return const NetworkProtectionStatus(
        active: true,
        killSwitch: false,
        phase: 'tunnel',
      );
    }
    return super.networkProtectionStatus();
  }

  @override
  Future<bool> isConnected() async {
    if (!observation) return super.isConnected();
    if (!failure) {
      failure = true;
      throw PlatformException(code: 'runtime_status_unavailable');
    }
    observation = false;
    recoveryStarted.complete();
    return recoveryReply.future;
  }
}

class _Resume extends ProbeWireGuard {
  _Resume(this.attempted, this.actual);
  final VpnProtocol attempted;
  final VpnProtocol actual;

  @override
  Future<bool> isAmneziaWgAvailable() async => true;

  @override
  Future<void> prepareAmneziaWgConnection() => prepareNetworkProtection();

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      NetworkProtectionStatus(
        active: protectionActive,
        killSwitch: true,
        phase: connected ? 'tunnel' : 'prepared',
        killSwitchVerified: true,
        sessionGeneration: 'session',
        appliedSplitMode: 'off',
        hasRouteExceptions: false,
        sessionOwner: (connected ? actual : attempted).name.toLowerCase(),
      );

  @override
  Future<VpnProtocol?> activeProtocol() async => connected ? actual : attempted;
}

class _UnavailableCatalogue extends ProbeApi {
  bool available = false;
  bool devicesAvailable = true;
  bool listsTarget = true;
  int reads = 0;
  final registrations = <String>[];

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) {
    registrations.add(locationId);
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<DeviceList> devices(String token) async {
    if (!devicesAvailable) throw const SocketException('No device binding');
    return super.devices(token);
  }

  @override
  Future<List<Location>> locations() async {
    reads++;
    if (!available) throw const SocketException('No catalogue');
    // The saved destination is not the first entry.
    return [if (listsTarget) target, source];
  }
}

class _NoNativeCache extends ProbeWireGuard {
  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    return false;
  }
}

Future<void> _elapse(WidgetTester tester, int seconds) async {
  for (var i = 0; i < seconds * 2; i++) {
    await tester.pump(const Duration(milliseconds: 500));
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  for (final (killSwitch, standby) in [
    (false, false),
    (true, true),
    (true, false),
  ]) {
    testWidgets('a drop after a positive health read resumes '
        '(kill switch $killSwitch, standby $standby)', (tester) async {
      final engine = _DropDuringRead()
        ..connected = true
        ..protectionActive = true
        ..appliedKillSwitch = killSwitch
        ..keepStandby = standby;
      final app = makeController(
        wg: engine,
        store: _Store()..killSwitchSetting = killSwitch,
      );
      try {
        await app.initialize();
        expect(app.vpnStatus, VpnStatus.connected);
        engine.drop = true;
        await app.checkTunnelHealthNow();
        expect(
          app.vpnStatus,
          standby ? VpnStatus.blocked : VpnStatus.disconnected,
        );
        expect(app.errorMessage, isNotNull);
        expect(app.canDisconnectVpn, isTrue);
        expect(app.reconnectsByItself, !standby);
        if (killSwitch && !standby) {
          await _elapse(tester, 5);
          expect(engine.reconnectCalls, 0);
        }
        await _elapse(tester, 120);
        expect(engine.reconnectCalls, 1);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.activeProtocol, VpnProtocol.wireGuard);
      } finally {
        app.dispose();
      }
    });
  }

  for (final reason in [
    'previous owner',
    'new owner',
    'external stop',
    'disabled',
  ]) {
    testWidgets('a drop during an owner read respects $reason', (tester) async {
      final engine = _DropDuringRead()
        ..connected = true
        ..protectionActive = true
        ..appliedKillSwitch = false
        ..ownedByAnotherUser = reason == 'previous owner'
        ..keepStandby = reason == 'new owner'
        ..nextOwnerForeign = reason == 'new owner'
        ..externalStop = reason == 'external stop';
      final app = makeController(
        wg: engine,
        store: _Store()..killSwitchSetting = false,
      );
      try {
        await app.initialize();
        if (reason == 'disabled') app.automaticReconnectEnabled = false;
        expect(app.vpnStatus, VpnStatus.connected);
        engine.drop = true;
        await app.checkTunnelHealthNow();
        await _elapse(tester, 120);
        expect(app.reconnectsByItself, isFalse);
        expect(engine.reconnectCalls, 0);
        expect(engine.connectCalls, 0);
        expect(engine.disconnectCalls, 0);
        if (reason == 'external stop') expect(app.errorMessage, isNull);
      } finally {
        app.dispose();
      }
    });
  }

  for (final handover in _Handover.values) {
    test('launch cannot release someone else’s profile ($handover)', () async {
      final engine = ProbeWireGuard();
      final vpn = _OwnedSession(handover, engine);
      final api = _LockedServer(vpn);
      final app = AppController(
        api: api,
        store: _Store()
          ..killSwitchSetting = false
          ..autoConnect = true,
        window: ProbeWindow(),
        wireguard: engine,
        openVpn: vpn,
      );
      addTearDown(app.dispose);
      await app.initialize();
      final replaced = handover != _Handover.none;
      expect(api.requests, replaced ? 1 : 2);
      expect(api.revocations, replaced ? 0 : 1);
      expect(vpn.restricted, handover == _Handover.enrollment ? 0 : 1);
      expect(vpn.disconnectCalls, replaced ? 0 : 1);
      expect(engine.disconnectCalls, 0);
      expect(app.usesAnotherAccountsVpn, replaced);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(
        app.activeProtocol,
        replaced && handover != _Handover.otherFamily
            ? VpnProtocol.openVpn
            : VpnProtocol.wireGuard,
      );
      if (replaced) {
        await app.disconnectVpn();
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(vpn.disconnectCalls + engine.disconnectCalls, 1);
      }
    });
  }

  test('an unreadable status prevents extension removal', () async {
    final window = _UninstallWindow();
    final engine = _UnavailableStatus();
    final app = makeController(wg: engine, store: _Store(), window: window);
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.canUninstallNetworkExtension, isTrue);
    engine
      ..connected = true
      ..protectionActive = true
      ..fail = true;
    await app.uninstallNetworkExtension();
    expect(window.removals, 0);
    expect(app.isUninstallingNetworkExtension, isFalse);
    expect(app.networkExtensionFailed, isTrue);
    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(engine.disconnectCalls, 0);
  });

  test('a late uninstall check cannot replace a newer tunnel', () async {
    final old = _LateOpenVpn();
    final window = _UninstallWindow();
    final engine = ProbeWireGuard();
    final app = AppController(
      api: ProbeApi(),
      store: _Store(),
      window: window,
      wireguard: engine,
      openVpn: old,
    );
    addTearDown(app.dispose);
    await app.initialize();
    expect(app.canUninstallNetworkExtension, isTrue);
    old.observe = true;
    final stale = app.uninstallNetworkExtension();
    await old.recoveryStarted.future;
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.wireGuard);
    final since = app.connectedAt;
    old.recoveryReply.complete(true);
    await stale;
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(engine.connected, isTrue);
    expect(app.connectedAt, since);
    expect(window.removals, 0);
  });

  test('a late recovery cannot overwrite a completed connection', () async {
    final engine = _LateReply();
    final app = makeController(wg: engine, store: _Store());
    addTearDown(app.dispose);
    await app.initialize();
    engine.observation = true;
    final stale = app.checkTunnelHealthNow();
    await engine.recoveryStarted.future;
    await app.quickConnect();
    expect(app.vpnStatus, VpnStatus.connected);
    final since = app.connectedAt;
    engine.recoveryReply.complete(false);
    await stale;
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.wireGuard);
    expect(app.connectedAt, since);
    expect(engine.disconnectCalls, 0);
  });

  for (final (attempted, actual) in [
    (VpnProtocol.amneziaWg, VpnProtocol.wireGuard),
    (VpnProtocol.wireGuard, VpnProtocol.amneziaWg),
  ]) {
    test('${attempted.name} standby resumes ${actual.name}', () async {
      final engine = _Resume(attempted, actual)..protectionActive = true;
      final app = makeController(wg: engine, store: _Store());
      addTearDown(app.dispose);
      await app.initialize();
      expect(engine.reconnectCalls, 1);
      expect(app.activeProtocol, actual);
      final since = app.connectedAt;
      await app.checkTunnelHealthNow();
      await app.checkTunnelHealthNow();
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, actual);
      expect(app.connectedAt, since);
      expect(engine.reconnectCalls, 1);
      expect(engine.disconnectCalls, 0);
    });
  }

  for (final (stop, refresh, saved) in [
    (false, true, true),
    (true, true, true),
    (false, false, true),
    (false, true, false),
    (false, false, false),
  ]) {
    testWidgets('catalogue recovery without a network hint '
        '(stop: $stop, refresh: $refresh, saved: $saved)', (tester) async {
      final api = _UnavailableCatalogue();
      final engine = ProbeWireGuard()
        ..connected = true
        ..appliedKillSwitch = false;
      final app = makeController(
        wg: engine,
        store: (saved ? _Store() : _NoStoredChoice())
          ..killSwitchSetting = false,
        api: api,
      );
      await app.initialize();
      await _elapse(tester, 7);
      expect(app.profile, account);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.selectedLocation, isNull);
      expect(api.reads, greaterThanOrEqualTo(4));
      engine.connected = false;
      await _elapse(tester, 10);
      expect(app.reconnectsByItself, isTrue);
      expect(app.canDisconnectVpn, isTrue);
      expect(engine.reconnectCalls, 0);
      if (!saved) expect(app.realDeviceLocation?.id, source.id);
      if (stop) await app.disconnectVpn();
      final readsBeforeRecovery = api.reads;
      api.available = true;
      if (refresh) await app.refreshLocations();
      await _elapse(tester, 120);
      expect(api.reads, greaterThan(readsBeforeRecovery));
      expect(app.selectedLocation?.id, source.id);
      expect(engine.reconnectCalls, stop ? 0 : 1);
      expect(
        app.vpnStatus,
        stop ? VpnStatus.disconnected : VpnStatus.connected,
      );
      app.dispose();
    });
  }

  for (final timing in [
    'startup',
    'before loss',
    'after loss',
    'new choice',
    'late native session',
    'withdrawn suggestion',
    'explicit choice before adoption',
  ]) {
    testWidgets('a full WireGuard reconnection uses the confirmed server '
        '($timing)', (tester) async {
      final api = _UnavailableCatalogue()
        ..available = timing != 'before loss' && timing != 'after loss';
      final lateSession =
          timing == 'late native session' ||
          timing == 'withdrawn suggestion' ||
          timing == 'explicit choice before adoption';
      final engine = _NoNativeCache()
        ..connected = !lateSession
        ..appliedKillSwitch = false;
      final app = makeController(
        wg: engine,
        store: _NoStoredChoice()..killSwitchSetting = false,
        api: api,
      );
      try {
        await app.initialize();
        final chosenBefore = timing == 'explicit choice before adoption';
        if (lateSession) {
          expect(app.selectedLocation, target);
          if (timing == 'withdrawn suggestion') {
            api.listsTarget = false;
            await app.refreshLocations();
            expect(app.selectedLocation, isNull);
          }
          if (chosenBefore) await app.prepareLocationChange(target);
          engine.connected = true;
          await app.checkTunnelHealthNow();
        }
        await _elapse(tester, 7);
        expect(app.realDeviceLocation?.id, source.id);
        expect(app.activeProtocol, VpnProtocol.wireGuard);
        if (timing == 'before loss') {
          api.available = true;
          await app.refreshLocations();
        }
        engine.connected = false;
        await _elapse(tester, 6);
        expect(app.reconnectsByItself, isTrue);
        if (timing == 'after loss') {
          api.available = true;
          await app.refreshLocations();
        }
        expect(app.selectedLocation?.id, chosenBefore ? target.id : source.id);
        if (timing == 'new choice') await app.prepareLocationChange(target);
        final expected = timing == 'new choice' || chosenBefore
            ? target.id
            : source.id;
        await _elapse(tester, 120);
        expect(api.registrations, [expected]);
        expect(app.selectedLocation?.id, expected);
        expect(app.tunnelLocationId, expected);
        expect(app.vpnStatus, VpnStatus.connected);
      } finally {
        app.dispose();
      }
    });
  }

  testWidgets('a catalogue alone cannot choose an unrelated server', (
    tester,
  ) async {
    final api = _UnavailableCatalogue()..devicesAvailable = false;
    final engine = ProbeWireGuard()
      ..connected = true
      ..appliedKillSwitch = false;
    final app = makeController(
      wg: engine,
      store: _NoStoredChoice()..killSwitchSetting = false,
      api: api,
    );
    await app.initialize();
    await _elapse(tester, 7);
    expect(app.realDeviceLocation, isNull);
    engine.connected = false;
    await _elapse(tester, 10);
    api.available = true;
    await app.refreshLocations();
    await _elapse(tester, 10);
    expect(app.selectedLocation, isNull);
    expect(engine.reconnectCalls, 0);
    expect(app.canDisconnectVpn, isTrue);
    api.devicesAvailable = true;
    await _elapse(tester, 120);
    expect(app.selectedLocation?.id, source.id);
    expect(engine.reconnectCalls, 1);
    expect(app.vpnStatus, VpnStatus.connected);
    app.dispose();
  });
}
