// SPDX-License-Identifier: MPL-2.0
// "Connect when FuzeVPN opens" waits for what an incomplete launch still
// misses, and runs once: the saved account, the list of locations, the end of
// an interrupted server change. Synthetic values only.

import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/tray_controller.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:tray_manager/tray_manager.dart' as tray;

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';
import 'support/device_server.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  desktopPlatforms(_tests);
}

void _tests() {
  group('after an offline launch', () {
    for (final autoConnect in [true, false]) {
      testWidgets('the first check that succeeds connects once '
          '(chosen: $autoConnect)', (tester) async {
        final h = await _launch(offline: true, autoConnect: autoConnect);
        expect(h.app.savedSessionVerificationPending, isTrue);
        h.api.offline = false;
        await _elapse(tester, const Duration(seconds: 90));
        expect(h.app.profile, account);
        expect(h.wireGuard.connectCalls, autoConnect ? 1 : 0);
        expect(
          h.app.vpnStatus,
          autoConnect ? VpnStatus.connected : VpnStatus.disconnected,
        );
        h.app.dispose();
      });
    }

    testWidgets('a network that returns during a check still connects', (
      tester,
    ) async {
      final h = await _launch(offline: true);
      h.api
        ..offline = false
        ..meGate = Completer<void>();
      await _elapse(tester, const Duration(seconds: 1));
      expect(h.app.isVerifyingSavedSession, isTrue);
      final event = h.window.listener!(WindowsConnectivityEvent.networkAvailable);
      await tester.pump();
      h.api.meGate!.complete();
      await event;
      await _elapse(tester, const Duration(seconds: 20));
      expect(h.wireGuard.connectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      h.app.dispose();
    });

    testWidgets('a network whose own check fails leaves the next ones', (
      tester,
    ) async {
      final h = await _launch(offline: true);
      await h.window.listener!(WindowsConnectivityEvent.networkAvailable);
      expect(h.app.profile, isNull);
      h.api.offline = false;
      await _elapse(tester, const Duration(seconds: 90));
      expect(h.wireGuard.connectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      h.app.dispose();
    });

    for (final action in ['Réessayer', 'Se connecter']) {
      testWidgets('"$action" keeps the connection of the launch', (
        tester,
      ) async {
        final h = await _launch(offline: true);
        h.api.offline = false;
        await (action == 'Réessayer'
            ? h.app.retrySavedSessionVerification()
            : h.app.quickConnect());
        await _elapse(tester, const Duration(seconds: 20));
        expect(h.app.profile, account);
        expect(h.wireGuard.connectCalls, 1);
        expect(h.app.vpnStatus, VpnStatus.connected);
        h.app.dispose();
      });
    }

    testWidgets('"Se connecter" resumes after a sign-in only when it met the '
        'refusal of the session', (tester) async {
      for (final later in [false, true]) {
        final h = await _launch(offline: true, autoConnect: false);
        if (!later) h.api.refused = true;
        await h.app.quickConnect();
        expect(h.app.savedSessionVerificationPending, later);
        if (later) {
          h.api.refused = true;
          await h.app.retrySavedSessionVerification();
        }
        expect(h.app.savedSessionVerificationPending, isFalse);
        expect(h.app.takeResumeConnectionAfterSignIn(), !later);
        expect(h.wireGuard.connectCalls, 0);
        h.app.dispose();
      }
    });

    testWidgets('a retry without that choice connects nothing', (
      tester,
    ) async {
      final h = await _launch(offline: true, autoConnect: false);
      h.api.offline = false;
      await h.app.retrySavedSessionVerification();
      await _elapse(tester, const Duration(seconds: 20));
      expect(h.app.profile, account);
      expect(h.wireGuard.connectCalls, 0);
      h.app.dispose();
    });
  });

  group('a stored activation used before the network is there', () {
    for (final preference in ['wireguard', 'auto', 'stealth']) {
      testWidgets('connects once it is, without the kill switch '
          '($preference)', (tester) async {
        final lab = await _openOffline(tester, preference: preference);
        expect(lab.app.vpnStatus, VpnStatus.error);
        await _elapse(tester, const Duration(minutes: 5));
        expect(lab.app.vpnStatus, isNot(VpnStatus.connected));

        await _networkBack(tester, lab);
        expect(
          lab.app.vpnStatus,
          VpnStatus.connected,
          reason: lab.app.errorMessage,
        );
        expect(lab.app.tunnelLocationId, serverA.id);
        expect(lab.app.profile, accountA);
        final attempts = lab.bridge.attempts.length;
        await _elapse(tester, const Duration(minutes: 11));
        expect(lab.bridge.attempts, hasLength(attempts));
        lab.close();
      });
    }

    testWidgets('is renewed when the network came back during an attempt', (
      tester,
    ) async {
      final lab = await _openOffline(tester);
      // The checks of the account that follow a launch are over.
      await _elapse(tester, const Duration(seconds: 30));
      // The only signal comes while the window is busy, and the server no
      // longer answers the stored activation: only the account replaces it.
      Future<void>? signal;
      lab.bridge.duringHandshake = () {
        lab.server
          ..offline = false
          ..silent.clear()
          ..generation += 1;
        signal = lab.window.listener!(WindowsConnectivityEvent.networkAvailable);
      };
      await _elapse(tester, const Duration(seconds: 90));
      expect(signal, isNotNull);
      expect(lab.app.profile, accountA);
      expect(
        lab.app.vpnStatus,
        VpnStatus.connected,
        reason: lab.app.errorMessage,
      );
      lab.close();
    });

    testWidgets('is tried once without the automatic reconnection', (
      tester,
    ) async {
      final lab = await _openOffline(tester, automaticReconnect: false);
      expect(lab.app.vpnStatus, VpnStatus.error);
      expect(lab.app.canDisconnectVpn, isFalse);
      final attempts = lab.bridge.attempts.length;
      await _networkBack(tester, lab);
      expect(lab.app.profile, accountA);
      expect(lab.bridge.attempts, hasLength(attempts));
      lab.close();
    });

    for (final during in [true, false]) {
      testWidgets('stays off after a Disconnect ${during ? 'during the first '
                'attempt' : 'between two attempts'}', (tester) async {
        final lab = await _enrolledOffline(tester);
        Future<void>? stop;
        if (during) {
          lab.bridge.duringHandshake = () {
            stop = lab.app.disconnectVpn();
          };
        }
        await _run(tester, lab.open().initialize());
        if (!during) {
          // Windows offers no stop between two attempts.
          if (!PlatformFeatures.endlessReconnect) return lab.close();
          expect(lab.app.reconnectsByItself, isTrue);
          stop = lab.app.disconnectVpn();
        }
        await _run(tester, stop!);
        expect(lab.app.vpnStatus, VpnStatus.disconnected);
        final attempts = lab.bridge.attempts.length;
        await _networkBack(tester, lab);
        await _elapse(tester, const Duration(minutes: 11));
        expect(lab.bridge.attempts, hasLength(attempts));
        expect(lab.app.vpnStatus, VpnStatus.disconnected);
        lab.close();
      });
    }

    for (final code in ['vpn_permission_denied', 'connection_cancelled']) {
      testWidgets('is not asked for again after $code', (tester) async {
        final lab = await _enrolledOffline(tester);
        lab.bridge.duringHandshake = () => throw PlatformException(code: code);
        await _run(tester, lab.open().initialize());
        final attempts = lab.bridge.attempts.length;
        await _networkBack(tester, lab);
        expect(lab.app.profile, accountA);
        expect(lab.bridge.attempts, hasLength(attempts));
        lab.close();
      });
    }

    testWidgets('is not announced again for a computer removed meanwhile', (
      tester,
    ) async {
      final lab = await _enrolledOffline(tester);
      // The account loads, but not the list of servers.
      lab.server.offline = false;
      void failLocations() => lab.server.beforeRequest['locations'] = () {
        failLocations();
        throw const SocketException('Simulated failure');
      };
      failLocations();
      lab.bridge.duringHandshake = () =>
          lab.server.removeDevice(lab.computers.single.id);
      await _run(tester, lab.open().initialize());
      expect(lab.app.profile, accountA);
      expect(lab.app.vpnStatus, VpnStatus.error);
      expect(lab.app.reconnectsByItself, isFalse);
      expect(lab.computers, isEmpty);
      lab.close();
    });
  });

  group('a server that does not answer a launch with the account loaded', () {
    // On Windows, the user tries again.
    bool goesOn() => PlatformFeatures.endlessReconnect;
    for (final preference in ['wireguard', 'auto', 'stealth', 'amneziawg']) {
      for (final killSwitch in [true, false]) {
        testWidgets('is connected to once it does ($preference, kill switch: '
            '$killSwitch)', (tester) async {
          final lab = await _enrolledOffline(
            tester,
            preference: preference,
            killSwitch: killSwitch,
          );
          lab.server.offline = false;
          await _run(tester, lab.open().initialize());
          expect(lab.app.profile, accountA);
          expect(
            lab.app.vpnStatus,
            killSwitch ? VpnStatus.blocked : VpnStatus.error,
          );
          expect(lab.app.reconnectsByItself, goesOn() && !killSwitch);

          lab.server.silent.clear();
          // Behind the kill switch, the next slow attempt.
          await _elapse(
            tester,
            killSwitch
                ? const Duration(minutes: 5, seconds: 10)
                : const Duration(seconds: 10),
          );
          expect(
            lab.app.vpnStatus,
            goesOn()
                ? VpnStatus.connected
                : killSwitch
                ? VpnStatus.blocked
                : VpnStatus.error,
            reason: lab.app.errorMessage,
          );
          if (goesOn()) expect(lab.app.tunnelLocationId, serverA.id);
          lab.close();
        });
      }
    }

    testWidgets('is tried once without the automatic reconnection', (
      tester,
    ) async {
      final lab = await _enrolledOffline(tester, automaticReconnect: false);
      lab.server.offline = false;
      await _run(tester, lab.open().initialize());
      expect(lab.app.reconnectsByItself, isFalse);
      final attempts = lab.bridge.attempts.length;
      await _networkBack(tester, lab);
      await _elapse(tester, const Duration(minutes: 11));
      expect(lab.bridge.attempts, hasLength(attempts));
      lab.close();
    });

    testWidgets('stays off after a Disconnect between two attempts', (
      tester,
    ) async {
      final lab = await _enrolledOffline(tester);
      lab.server.offline = false;
      await _run(tester, lab.open().initialize());
      await _run(tester, lab.app.disconnectVpn());
      final attempts = lab.bridge.attempts.length;
      await _networkBack(tester, lab);
      await _elapse(tester, const Duration(minutes: 11));
      expect(lab.bridge.attempts, hasLength(attempts));
      expect(lab.app.vpnStatus, isNot(VpnStatus.connected));
      lab.close();
    });

    for (final (cause, fail) in <(String, void Function(DeviceLab lab))>[
      (
        'the VPN configuration was refused',
        (lab) => lab.bridge.duringHandshake = () =>
            throw PlatformException(code: 'vpn_permission_denied'),
      ),
      ('the subscription ended', (lab) => lab.server.subscribed = false),
      (
        'the server saved lost the protocol chosen',
        (lab) => lab.server.catalogueOverrides[serverA.id] = const Location(
          id: 'source',
          city: 'Source',
          countryCode: 'DE',
          displayName: 'Source',
          supportedProtocols: {VpnProtocol.openVpn},
        ),
      ),
      ('the server saved is gone', (lab) => lab.store.location = 'withdrawn'),
      (
        'the split tunnel excludes the protocol chosen',
        (lab) => lab.store
          ..preference = 'amneziawg'
          ..splitTunnel = const SplitTunnelSettings(
            enabled: true,
            mode: SplitTunnelMode.exclude,
            excludedRanges: [],
            includedRanges: [],
            allowLocalNetwork: false,
          ),
      ),
      (
        'the protocol chosen needs an update',
        (lab) {
          lab.store
            ..preference = 'stealth'
            ..cache = null;
          lab.bridge.stealthVersion = '20.1.1';
        },
      ),
    ]) {
      testWidgets('is not asked for again when $cause', (tester) async {
        final lab = await _enrolledOffline(tester);
        lab.server.offline = false;
        fail(lab);
        await _run(tester, lab.open().initialize());
        expect(lab.app.profile, accountA);
        expect(lab.app.vpnStatus, VpnStatus.error);
        expect(lab.app.reconnectsByItself, isFalse);
        final attempts = lab.bridge.attempts.length;
        await _elapse(tester, const Duration(minutes: 11));
        expect(lab.bridge.attempts, hasLength(attempts));
        lab.close();
      });
    }
  });

  group('the menu item', () {
    testWidgets('waits for the end of the launch', (tester) async {
      final menus = _mockTray();
      final h = _harness();
      h.api.meGate = Completer<void>();
      final menu = TrayController(h.app, window: _TrayWindow());
      final launching = h.app.initialize();
      await menu.initialize();
      await tester.pump();
      expect(menus.last['disabled'], isTrue);
      _click(menu);
      await tester.pump();

      h.api.meGate!.complete();
      await launching;
      await _elapse(tester, const Duration(seconds: 5));
      expect(h.wireGuard.connectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      menu.dispose();
      h.app.dispose();
    });

    testWidgets('checks the account again after an offline launch', (
      tester,
    ) async {
      final menus = _mockTray();
      final h = await _launch(offline: true);
      final menu = TrayController(h.app, window: _TrayWindow());
      await menu.initialize();
      await tester.pump();
      expect(menus.last['label'], 'Réessayer');
      expect(menus.last['disabled'], isFalse);

      h.api.offline = false;
      _click(menu);
      await _elapse(tester, const Duration(seconds: 5));
      expect(h.app.profile, account);
      expect(h.wireGuard.connectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      menu.dispose();
      h.app.dispose();
    });
  });

  group('over an interrupted server change', () {
    for (final finished in [true, false]) {
      testWidgets('the launch connects at the end of it '
          '(finished meanwhile: $finished)', (tester) async {
        final h = _harness();
        h.store.marker = _marker;
        h.api.answers = [if (!finished) 'activating', 'ready'];
        await h.app.initialize();
        if (!finished) {
          expect(h.app.isLocationMigrationActive, isTrue);
          expect(h.wireGuard.connectCalls, 0);
        }
        await _elapse(tester, const Duration(seconds: 5));
        expect(h.app.isLocationMigrationActive, isFalse);
        expect(h.wireGuard.connectCalls, 1);
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.app.selectedLocation?.id, target.id);
        h.app.dispose();
      });
    }

    testWidgets('it still does once the account is checked late', (
      tester,
    ) async {
      final h = _harness();
      h.store.marker = _marker;
      h.api
        ..answers = ['activating', 'ready']
        ..offline = true;
      await h.app.initialize();
      h.api.offline = false;
      await _elapse(tester, const Duration(seconds: 90));
      expect(h.app.isLocationMigrationActive, isFalse);
      expect(h.wireGuard.connectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      h.app.dispose();
    });

    testWidgets('a Disconnect meanwhile cancels it', (tester) async {
      final h = _harness();
      h.store.marker = _marker;
      h.api.answers = ['activating', 'ready'];
      await h.app.initialize();
      expect(h.app.isLocationMigrationActive, isTrue);
      await h.app.disconnectVpn();
      await _elapse(tester, const Duration(seconds: 30));
      expect(h.wireGuard.connectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      h.app.dispose();
    });
  });
}

Future<void> _run(WidgetTester tester, Future<void> command) async {
  var done = false;
  unawaited(command.whenComplete(() => done = true));
  for (var tick = 0; tick < 200 && !done; tick++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
  expect(done, isTrue);
}

/// A computer that connected to [serverA] once, now without a network, nor a
/// kill switch unless [killSwitch] says so.
Future<DeviceLab> _enrolledOffline(
  WidgetTester tester, {
  String preference = 'wireguard',
  bool killSwitch = false,
  bool automaticReconnect = true,
}) async {
  final lab = DeviceLab();
  // Without a session, the runner has nothing to resume.
  lab.bridge
    ..appliedKillSwitch = killSwitch
    ..resumesNothing = true;
  lab.store
    ..preference = preference
    ..killSwitchSetting = killSwitch
    ..automaticReconnectSetting = automaticReconnect;
  await _run(tester, lab.open().initialize());
  await _run(tester, lab.app.selectLocation(serverA));
  await _run(tester, lab.app.quickConnect());
  expect(lab.app.vpnStatus, VpnStatus.connected, reason: lab.app.errorMessage);
  await _run(tester, lab.app.disconnectVpn());
  lab.close();
  lab.store.autoConnect = true;
  lab.server
    ..offline = true
    ..silent.add(serverA.id);
  return lab;
}

Future<DeviceLab> _openOffline(
  WidgetTester tester, {
  String preference = 'wireguard',
  bool automaticReconnect = true,
}) async {
  final lab = await _enrolledOffline(
    tester,
    preference: preference,
    automaticReconnect: automaticReconnect,
  );
  final before = lab.bridge.attempts.length;
  await _run(tester, lab.open().initialize());
  expect(lab.app.savedSessionVerificationPending, isTrue);
  expect(lab.bridge.attempts.length, greaterThan(before));
  return lab;
}

Future<void> _networkBack(WidgetTester tester, DeviceLab lab) async {
  lab.server
    ..offline = false
    ..silent.clear();
  await _run(
    tester,
    lab.window.listener!(WindowsConnectivityEvent.networkAvailable),
  );
  await _elapse(tester, const Duration(seconds: 10));
}

const _marker = StoredLocationMigration(
  migrationId: 'migration-1',
  deviceId: 'device-test',
  targetLocationId: 'target',
  userId: 'audit-user',
);

typedef _Harness = ({
  AppController app,
  _Api api,
  _Store store,
  ProbeWireGuard wireGuard,
  ProbeWindow window,
});

_Harness _harness({bool autoConnect = true}) {
  final api = _Api();
  final store = _Store()..autoConnect = autoConnect;
  final wireGuard = ProbeWireGuard();
  final window = ProbeWindow();
  final app = AppController(
    api: api,
    store: store,
    wireguard: wireGuard,
    openVpn: ProbeOpenVpn(),
    window: window,
    updates: _NoUpdates(),
  );
  return (
    app: app,
    api: api,
    store: store,
    wireGuard: wireGuard,
    window: window,
  );
}

Future<_Harness> _launch({
  required bool offline,
  bool autoConnect = true,
}) async {
  final h = _harness(autoConnect: autoConnect);
  h.api.offline = offline;
  await h.app.initialize();
  return h;
}

Future<void> _elapse(WidgetTester tester, Duration total) async {
  const step = Duration(milliseconds: 500);
  for (var spent = Duration.zero; spent < total; spent += step) {
    await tester.pump(step);
  }
}

void _click(TrayController menu) => menu.onTrayMenuItemClick(
  tray.MenuItem(key: 'connection', label: 'connection'),
);

/// Every connection item that the menu showed, in order.
List<Map<Object?, Object?>> _mockTray() {
  final items = <Map<Object?, Object?>>[];
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const channel = MethodChannel('tray_manager');
  messenger.setMockMethodCallHandler(channel, (call) async {
    if (call.method != 'setContextMenu') return null;
    final menu = (call.arguments as Map)['menu'] as Map;
    items.addAll([
      for (final item in menu['items'] as List)
        if ((item as Map)['key'] == 'connection') item,
    ]);
    return null;
  });
  addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  return items;
}

class _Api extends ProbeApi {
  Completer<void>? meGate;
  bool refused = false;

  /// What the service answers about the change, in order.
  List<String> answers = [];

  @override
  Future<UserProfile> me(String token) async {
    if (refused) {
      throw const ApiException(
        statusCode: 401,
        errorCode: 'unauthorized',
        observedHttpStatus: 401,
      );
    }
    final profile = await super.me(token);
    await meGate?.future;
    return profile;
  }

  @override
  Future<DeviceList> devices(String token) async => DeviceList(
    limit: 2,
    devices: [
      VpnDevice(
        deviceId: 'device-test',
        name: 'Audit',
        location: answers.isEmpty ? target : source,
        createdAt: null,
      ),
    ],
  );

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    if (answers.isEmpty) {
      throw const ApiException(
        statusCode: 404,
        errorCode: 'not_found',
        observedHttpStatus: 404,
      );
    }
    return LocationMigration.fromJson({
      'migration_id': 'migration-1',
      'device_id': 'device-test',
      'source_location_id': source.id,
      'target_location_id': target.id,
      'status': answers.removeAt(0),
      'retry_after_seconds': 2,
    }, expectedDeviceId: 'device-test');
  }
}

class _Store extends ProbeStore {
  StoredLocationMigration? marker;
  String selected = source.id;

  @override
  Future<String?> menuBarIcon() async => null;
  @override
  Future<String?> selectedLocation() async => selected;
  @override
  Future<void> saveSelectedLocation(String value) async => selected = value;
  @override
  Future<StoredLocationMigration?> locationMigration() async => marker;
  @override
  Future<void> saveLocationMigration(StoredLocationMigration value) async =>
      marker = value;
  @override
  Future<void> clearLocationMigration() async => marker = null;
}

class _TrayWindow extends WindowBridge {
  @override
  Future<void> show() async {}
  @override
  Future<void> setTrayAvailable(bool available) async {}
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}
