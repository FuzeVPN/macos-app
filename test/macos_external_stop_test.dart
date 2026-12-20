// SPDX-License-Identifier: MPL-2.0
// macOS: FuzeVPN turned off outside the application (System Settings, the
// VPN menu, scutil) stays off like after an explicit Disconnect; the window
// follows a session that on-demand or System Settings starts or restores
// without it; a blocked window loads the account through the extension's
// relay and replaces a missing resume by a full connect. Every scenario
// also runs in Windows mode, whose behaviour stays as it was.
// Synthetic values only; the native runner has its own tests.

import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/openvpn_bridge.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/tray_controller.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/core/wireguard_bridge.dart';

import 'location_migration_test.dart'
    show
        MigrationApi,
        MigrationOpenVpn,
        MigrationStore,
        MigrationWireGuard,
        frankfurt1,
        frankfurt2,
        testProfile;
import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

/// The WireGuard side of the runner. [protectionActive] without [connected]
/// is a session with no tunnel yet (a kill-switch standby, or a stop in
/// progress); [latched] is the runner's record of a stop made outside the
/// application, which only a request of the user clears.
class _SystemWireGuard extends fixtures.ProbeWireGuard {
  bool latched = false;
  bool cacheAvailable = true;

  /// Status reads left that report a standby which is already gone again:
  /// an on-demand start that ends at once.
  int standbyFlashes = 0;

  /// The `automaticResume` flag of every prepare, in order.
  final prepares = <bool>[];

  /// The `automaticResume` flag of every connect, in order.
  final connects = <bool>[];

  /// FuzeVPN is turned off outside the application just before the next
  /// connect reaches the runner.
  bool stopBeforeConnect = false;

  bool get reportsLatch => latched && !connected && !protectionActive;

  /// System Settings, the VPN menu or scutil turned FuzeVPN off.
  void stopOutsideApp() {
    connected = false;
    protectionActive = false;
    latched = true;
  }

  @override
  void configureNetworkProtection({
    required bool killSwitch,
    required bool dnsProtection,
    required bool webRtcProtection,
    bool ipv4Only = false,
  }) {
    super.configureNetworkProtection(
      killSwitch: killSwitch,
      dnsProtection: dnsProtection,
      webRtcProtection: webRtcProtection,
      ipv4Only: ipv4Only,
    );
    appliedKillSwitch = killSwitch;
  }

  @override
  Future<void> prepareNetworkProtection() async {
    prepares.add(automaticResume);
    if (automaticResume && latched) {
      // The runner refuses to undo the stop, and the system's restart of
      // the session ends with it.
      protectionActive = false;
      throw PlatformException(code: connectionCancelledCode);
    }
    latched = false;
    prepareCalls++;
    protectionActive = true;
  }

  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    if (!cacheAvailable) return false;
    latched = false;
    connected = true;
    protectionActive = true;
    return true;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connects.add(automaticResume);
    if (stopBeforeConnect) {
      stopBeforeConnect = false;
      stopOutsideApp();
    }
    if (automaticResume && latched) {
      // The runner refuses to undo the stop.
      throw PlatformException(code: connectionCancelledCode);
    }
    latched = false;
    await super.connect(configuration);
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (standbyFlashes > 0) {
      standbyFlashes--;
      return NetworkProtectionStatus(
        active: true,
        killSwitch: appliedKillSwitch,
        phase: 'prepared',
      );
    }
    final active = connected || protectionActive;
    return NetworkProtectionStatus(
      active: active,
      killSwitch: appliedKillSwitch,
      phase: connected
          ? 'tunnel'
          : active
          ? 'prepared'
          : 'inactive',
      stoppedOutsideApp: reportsLatch,
    );
  }
}

/// No OpenVPN session runs; with no session at all, the runner reports the
/// same stop for both families.
class _SystemOpenVpn extends fixtures.ProbeOpenVpn {
  _SystemOpenVpn(this.peer);

  final _SystemWireGuard peer;
  final prepares = <bool>[];

  @override
  Future<void> prepareNetworkProtection() async {
    prepares.add(automaticResume);
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      NetworkProtectionStatus(
        active: protectionActive,
        killSwitch: appliedKillSwitch,
        phase: protectionActive ? 'prepared' : 'inactive',
        stoppedOutsideApp: peer.reportsLatch && !protectionActive,
      );
}

/// The OpenVPN side of the runner during a server-side location change.
/// With no session, both families report the same stop made outside the
/// application, which only a request of the user clears.
class _MigrationOpenVpn extends MigrationOpenVpn {
  _MigrationOpenVpn(this.wireGuard);

  final MigrationWireGuard wireGuard;

  /// The `automaticResume` flag of every prepare and import, in order.
  final prepares = <bool>[];
  final imports = <bool>[];

  bool get latched => stoppedOutsideApp;
  set latched(bool value) {
    stoppedOutsideApp = value;
    wireGuard.stoppedOutsideApp = value;
  }

  /// System Settings, the VPN menu or scutil turned FuzeVPN off.
  void stopOutsideApp() {
    connected = false;
    protectionActive = false;
    latched = true;
  }

  @override
  Future<void> prepareNetworkProtection() async {
    prepares.add(automaticResume);
    if (automaticResume && latched) {
      throw PlatformException(code: connectionCancelledCode);
    }
    latched = false;
    await super.prepareNetworkProtection();
  }

  @override
  Future<void> importAndConnect(OpenVpnActivation activation) async {
    imports.add(automaticResume);
    if (automaticResume && latched) {
      throw PlatformException(code: connectionCancelledCode);
    }
    latched = false;
    await super.importAndConnect(activation);
  }
}

typedef _Migrating = ({
  AppController app,
  MigrationApi api,
  _MigrationOpenVpn openVpn,
});

LocationMigration _locationMigration(String status) =>
    LocationMigration.fromJson({
      'migration_id': 'migration-1',
      'device_id': 'device-1',
      'source_location_id': frankfurt1.id,
      'target_location_id': frankfurt2.id,
      'status': status,
      'retry_after_seconds': 2,
    }, expectedDeviceId: 'device-1');

VpnDevice _deviceAt(Location location) => VpnDevice(
  deviceId: 'device-1',
  name: 'FuzeVPN',
  location: location,
  createdAt: DateTime.utc(2026, 8, 20),
);

/// An OpenVPN device on [frankfurt1], disconnected, whose move to
/// [frankfurt2] the server accepts and then reports ready.
_Migrating _migrating({required bool killSwitch}) {
  final api = MigrationApi(device: _deviceAt(frankfurt1))
    ..startResult = _locationMigration('draining')
    ..pollResults = [_locationMigration('ready')];
  final wireGuard = MigrationWireGuard();
  final openVpn = _MigrationOpenVpn(wireGuard);
  final app =
      AppController(
          api: api,
          store: MigrationStore(),
          wireguard: wireGuard,
          openVpn: openVpn,
        )
        ..profile = testProfile
        ..locations = const [frankfurt1, frankfurt2]
        ..selectedLocation = frankfurt1
        ..currentDeviceId = 'device-1'
        ..devices = [_deviceAt(frankfurt1)]
        ..realDeviceLocation = frankfurt1
        ..isLoadingLocations = false
        ..openVpnRuntimeAvailable = true
        ..protocolPreference = VpnProtocolPreference.openVpn
        ..vpnProtocol = VpnProtocol.openVpn
        ..killSwitchEnabled = killSwitch;
  return (app: app, api: api, openVpn: openVpn);
}

class _Store extends fixtures.ProbeStore {
  _Store({required this.automaticReconnectSetting, required bool killSwitch}) {
    killSwitchSetting = killSwitch;
  }

  final bool automaticReconnectSetting;

  @override
  Future<SecuritySettings> securitySettings() async => SecuritySettings(
    killSwitch: killSwitchSetting,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: automaticReconnectSetting,
  );

  @override
  Future<String?> windowsNotifications() async => 'true';

  // Read on macOS only. An unmocked channel never answers in fake time.
  @override
  Future<String?> menuBarIcon() async => null;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _TrayWindow extends WindowBridge {
  final notifications = <String>[];
  @override
  Future<void> show() async {}
  @override
  Future<void> setTrayAvailable(bool available) async {}
  @override
  Future<void> showNotification({
    required String title,
    required String message,
  }) async => notifications.add('$title|$message');
}

typedef _Harness = ({
  AppController app,
  _SystemWireGuard wireGuard,
  _SystemOpenVpn openVpn,
  fixtures.ProbeApi api,
});

Future<_Harness> _start({
  bool connected = false,
  bool standby = false,
  bool killSwitch = true,
  bool automaticReconnect = true,
  bool cacheAvailable = true,
  bool latched = false,
  bool autoConnect = false,
  bool stopBeforeConnect = false,
}) async {
  final wireGuard = _SystemWireGuard()
    ..connected = connected
    ..protectionActive = connected || standby
    ..cacheAvailable = cacheAvailable
    ..latched = latched
    ..stopBeforeConnect = stopBeforeConnect;
  final openVpn = _SystemOpenVpn(wireGuard);
  final api = fixtures.ProbeApi();
  final app = AppController(
    api: api,
    store: _Store(
      automaticReconnectSetting: automaticReconnect,
      killSwitch: killSwitch,
    )..autoConnect = autoConnect,
    window: fixtures.ProbeWindow(),
    wireguard: wireGuard,
    openVpn: openVpn,
    updates: _NoUpdates(),
  );
  await app.initialize();
  return (app: app, wireGuard: wireGuard, openVpn: openVpn, api: api);
}

/// Lets fake time pass one second at a time: monitor ticks and automatic
/// reconnect timers fire in order, and the work each starts completes.
Future<void> _elapse(WidgetTester tester, Duration total) async {
  for (var spent = Duration.zero; spent < total; spent += _second) {
    await tester.pump(_second);
  }
}

const _second = Duration(seconds: 1);
// Two monitor ticks confirm that a tunnel is gone.
const _dropConfirmed = Duration(seconds: 9);
// Longer than every automatic reconnect delay put together.
const _allReconnectDelays = Duration(minutes: 3);

Future<void> _runCommand(WidgetTester tester, Future<void> command) async {
  var done = false;
  unawaited(command.whenComplete(() => done = true));
  for (var tick = 0; tick < 60 && !done; tick++) {
    await tester.pump(const Duration(milliseconds: 500));
  }
  expect(done, isTrue);
}

void main() {
  desktopPlatforms(_tests);
}

void _tests() {
  testWidgets('a stop outside the application is settled as a Disconnect', (
    tester,
  ) async {
    final h = await _start(connected: true);
    expect(h.app.vpnStatus, VpnStatus.connected);

    h.wireGuard.stopOutsideApp();
    await _elapse(tester, _dropConfirmed);

    if (PlatformFeatures.systemVpnControls) {
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
      expect(h.app.errorMessage, isNull);
      expect(h.app.activeProtocol, isNull);
      expect(h.app.connectedAt, isNull);
      expect(h.app.requiresExplicitDisconnect, isFalse);
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.openVpn.prepares, isEmpty);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
    } else {
      // Windows has no such stop: the interruption is reconnected.
      expect(h.app.stoppedOutsideApp, isFalse);
      await _elapse(tester, const Duration(seconds: 4));
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.wireGuard.prepares, [false]);
      expect(h.app.vpnStatus, VpnStatus.connected);
    }
    h.app.dispose();
  });

  testWidgets('without the kill switch, a lost session is reconnected', (
    tester,
  ) async {
    final h = await _start(connected: true, killSwitch: false);
    h.wireGuard
      ..connected = false
      ..protectionActive = false;
    await _elapse(tester, _dropConfirmed);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    expect(h.app.errorMessage, contains('Sans kill switch'));

    await _elapse(tester, const Duration(seconds: 4));
    expect(h.wireGuard.reconnectCalls, 1);
    expect(h.wireGuard.prepares, isEmpty);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.stoppedOutsideApp, isFalse);
    h.app.dispose();
  });

  testWidgets('a kill-switch session that vanished is left to on-demand for '
      'a few ticks, then reconnected', (tester) async {
    final h = await _start(connected: true);
    h.wireGuard
      ..connected = false
      ..protectionActive = false;
    await _elapse(tester, _dropConfirmed);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    expect(h.app.errorMessage, 'La connexion VPN s’est interrompue.');

    if (PlatformFeatures.systemVpnControls) {
      await _elapse(tester, const Duration(seconds: 8));
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.prepares, isEmpty);
      await _elapse(tester, const Duration(seconds: 10));
    } else {
      await _elapse(tester, const Duration(seconds: 4));
    }
    expect(h.wireGuard.reconnectCalls, 1);
    expect(h.wireGuard.prepares, [PlatformFeatures.systemVpnControls]);
    expect(h.app.vpnStatus, VpnStatus.connected);
    h.app.dispose();
  });

  testWidgets('on-demand restoring the session meanwhile needs no command', (
    tester,
  ) async {
    final h = await _start(connected: true);
    h.wireGuard
      ..connected = false
      ..protectionActive = false;
    await _elapse(tester, _dropConfirmed);
    h.wireGuard
      ..connected = true
      ..protectionActive = true;
    await _elapse(tester, const Duration(seconds: 4));

    if (PlatformFeatures.systemVpnControls) {
      expect(h.app.vpnStatus, VpnStatus.connected);
      // The interruption notice ends with the interruption.
      expect(h.app.errorMessage, isNull);
      expect(h.app.isConnectionBusy, isFalse);
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.app.vpnStatus, VpnStatus.connected);
    } else {
      // Windows reconnects by itself.
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
    }
    expect(h.app.errorMessage, isNull);
    h.app.dispose();
  });

  testWidgets('an on-demand start that ends at once does not cancel the '
      'wait for on-demand', (tester) async {
    final h = await _start(connected: true);
    h.wireGuard
      ..connected = false
      ..protectionActive = false;
    await _elapse(tester, _dropConfirmed);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    // The next read sees a standby that is gone when the state is loaded.
    h.wireGuard.standbyFlashes = 1;

    if (PlatformFeatures.systemVpnControls) {
      await _elapse(tester, const Duration(seconds: 8));
      expect(h.wireGuard.standbyFlashes, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.prepares, isEmpty);
      await _elapse(tester, const Duration(seconds: 10));
    } else {
      await _elapse(tester, const Duration(seconds: 4));
    }
    expect(h.wireGuard.reconnectCalls, 1);
    expect(h.wireGuard.prepares, [PlatformFeatures.systemVpnControls]);
    expect(h.app.vpnStatus, VpnStatus.connected);
    h.app.dispose();
  });

  testWidgets('a blocked window shows a session resumed without it, with no '
      'notice left', (tester) async {
    final h = await _start(standby: true, automaticReconnect: false);
    expect(h.app.vpnStatus, VpnStatus.blocked);
    final blockedNotice = h.app.errorMessage;
    expect(blockedNotice, contains('Le kill switch bloque toujours'));
    final reconnects = h.wireGuard.reconnectCalls;
    // The extension resumes the session from its restore record.
    h.wireGuard.connected = true;
    await _elapse(tester, const Duration(seconds: 5));

    if (PlatformFeatures.systemVpnControls) {
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.errorMessage, isNull);
    } else {
      // The idle observer is macOS only.
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.errorMessage, blockedNotice);
    }
    expect(h.wireGuard.prepares, isEmpty);
    expect(h.wireGuard.reconnectCalls, reconnects);
    expect(h.wireGuard.connectCalls, 0);
    h.app.dispose();
  });

  testWidgets('a block that ends with no stop reported is shown as an '
      'interruption', (tester) async {
    final h = await _start(standby: true, automaticReconnect: false);
    expect(h.app.vpnStatus, VpnStatus.blocked);
    final blockedNotice = h.app.errorMessage;
    final reconnects = h.wireGuard.reconnectCalls;
    // The standby ends, and the runner reports no stop outside the
    // application.
    h.wireGuard.protectionActive = false;
    await _elapse(tester, const Duration(seconds: 5));

    if (PlatformFeatures.systemVpnControls) {
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      // Nothing blocks traffic any more.
      expect(h.app.errorMessage, 'La connexion VPN s’est interrompue.');
      expect(h.app.stoppedOutsideApp, isFalse);
      expect(h.app.requiresExplicitDisconnect, isFalse);
    } else {
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.errorMessage, blockedNotice);
    }
    await _elapse(tester, _allReconnectDelays);
    expect(h.wireGuard.prepares, isEmpty);
    expect(h.wireGuard.reconnectCalls, reconnects);
    expect(h.wireGuard.connectCalls, 0);
    h.app.dispose();
  });

  testWidgets('a standby read just after a stop outside the application is '
      'its refused restart', (tester) async {
    final h = await _start(connected: true);
    h.wireGuard.stopOutsideApp();
    await _elapse(tester, _dropConfirmed);
    // On-demand starts the session again at once. The runner reports the
    // standby before the extension's refusal ends it.
    h.wireGuard.protectionActive = true;
    await _elapse(tester, const Duration(seconds: 4));

    if (PlatformFeatures.systemVpnControls) {
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
      expect(h.app.errorMessage, isNull);
      expect(h.app.requiresExplicitDisconnect, isFalse);
      h.wireGuard.protectionActive = false;
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
    } else {
      // Windows has no such stop: the interruption is reconnected.
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
    }
    h.app.dispose();
  });

  testWidgets('a stop outside the application cancels a pending reconnect', (
    tester,
  ) async {
    final h = await _start(connected: true);
    // The tunnel drops; the kill-switch standby remains.
    h.wireGuard.connected = false;
    await _elapse(tester, _dropConfirmed);
    expect(h.app.vpnStatus, VpnStatus.blocked);

    // Turned off before the automatic reconnect runs.
    h.wireGuard.stopOutsideApp();
    await _elapse(tester, const Duration(seconds: 4));

    if (PlatformFeatures.systemVpnControls) {
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
      expect(h.app.errorMessage, isNull);
      expect(h.app.requiresExplicitDisconnect, isFalse);
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
    } else {
      expect(h.wireGuard.prepares, [false]);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
    }
    h.app.dispose();
  });

  testWidgets('an automatic reconnect never starts a session while the stop '
      'outside the application holds', (tester) async {
    final h = await _start(connected: true);
    // The stop is in progress: the runner still reports the session, not
    // the stop, but already refuses an automatic resume.
    h.wireGuard
      ..connected = false
      ..latched = true;
    await _elapse(tester, _dropConfirmed);
    expect(h.app.vpnStatus, VpnStatus.blocked);
    await _elapse(tester, const Duration(seconds: 4));

    if (PlatformFeatures.systemVpnControls) {
      expect(h.wireGuard.prepares, [true]);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
      expect(h.app.errorMessage, isNull);
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.prepares, [true]);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
    } else {
      // Windows never sends the flag; its runner has no such stop.
      expect(h.wireGuard.prepares, [false]);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
    }
    h.app.dispose();
  });

  testWidgets('a session started outside the window is shown at the next '
      'tick, with no command', (tester) async {
    final h = await _start();
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    h.wireGuard
      ..connected = true
      ..protectionActive = true;
    await _elapse(tester, const Duration(seconds: 5));

    expect(h.wireGuard.prepares, isEmpty);
    expect(h.wireGuard.connectCalls, 0);
    expect(h.wireGuard.reconnectCalls, 0);
    expect(
      h.app.vpnStatus,
      PlatformFeatures.systemVpnControls
          ? VpnStatus.connected
          : VpnStatus.disconnected,
    );
    h.app.dispose();
  });

  testWidgets('a standby started outside the window is shown blocked and '
      'reconnected', (tester) async {
    final h = await _start();
    h.wireGuard.protectionActive = true;
    await _elapse(tester, const Duration(seconds: 5));

    if (PlatformFeatures.systemVpnControls) {
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.requiresExplicitDisconnect, isTrue);
      await _elapse(tester, const Duration(seconds: 4));
      expect(h.wireGuard.prepares, [true]);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
    } else {
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      await _elapse(tester, const Duration(seconds: 4));
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.wireGuard.reconnectCalls, 0);
    }
    h.app.dispose();
  });

  testWidgets('a missing resume under a blocking kill switch becomes a full '
      'connect through the relay', (tester) async {
    final h = await _start(standby: true, cacheAvailable: false);
    expect(h.wireGuard.reconnectCalls, 1);

    if (PlatformFeatures.apiUnderKillSwitch) {
      expect(h.app.profile, isNotNull);
      expect(h.app.locations, isNotEmpty);
      expect(h.wireGuard.prepares, [true, true]);
      expect(h.wireGuard.connectCalls, 1);
      // The block was never released for it.
      expect(h.wireGuard.disconnectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.errorMessage, isNull);
    } else {
      expect(h.wireGuard.prepares, [false]);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.app.profile, isNull);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(
        h.app.errorMessage,
        contains('Déconnectez-vous avant de réessayer'),
      );
    }
    h.app.dispose();
  });

  testWidgets('the full connect of an automatic reconnect never undoes a '
      'stop made after its prepare', (tester) async {
    final h = await _start(
      standby: true,
      cacheAvailable: false,
      stopBeforeConnect: true,
    );
    expect(h.wireGuard.reconnectCalls, 1);

    if (PlatformFeatures.apiUnderKillSwitch) {
      expect(h.wireGuard.prepares, [true, true]);
      // Marked as automatic, so the runner refused it.
      expect(h.wireGuard.connects, [true]);
      expect(h.wireGuard.connectCalls, 0);
      await _elapse(tester, const Duration(seconds: 5));
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.prepares, [true, true]);
      expect(h.wireGuard.connects, [true]);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
    } else {
      expect(h.wireGuard.connects, isEmpty);
      expect(h.app.vpnStatus, VpnStatus.blocked);
    }
    h.app.dispose();
  });

  testWidgets('without the kill switch, the connect of an automatic '
      'reconnect never undoes a stop made before it', (tester) async {
    final h = await _start(
      connected: true,
      killSwitch: false,
      cacheAvailable: false,
      stopBeforeConnect: true,
    );
    h.wireGuard
      ..connected = false
      ..protectionActive = false;
    await _elapse(tester, _dropConfirmed);
    await _elapse(tester, const Duration(seconds: 4));
    expect(h.wireGuard.reconnectCalls, 1);
    // Nothing is prepared without the kill switch: the connect itself is
    // marked as automatic.
    expect(h.wireGuard.prepares, isEmpty);
    expect(h.wireGuard.connects, [PlatformFeatures.systemVpnControls]);

    if (PlatformFeatures.systemVpnControls) {
      expect(h.wireGuard.connectCalls, 0);
      await _elapse(tester, const Duration(seconds: 5));
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.connects, [true]);
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
    } else {
      expect(h.wireGuard.connectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
    }
    h.app.dispose();
  });

  testWidgets('a blocked window loads the account when the relay reaches it', (
    tester,
  ) async {
    final h = await _start(standby: true, automaticReconnect: false);
    expect(h.app.vpnStatus, VpnStatus.blocked);
    if (PlatformFeatures.apiUnderKillSwitch) {
      expect(h.app.profile, isNotNull);
      expect(h.app.canRetryConnection, isTrue);
      expect(h.app.savedSessionVerificationPending, isFalse);
    } else {
      expect(h.app.profile, isNull);
      expect(h.app.canRetryConnection, isFalse);
    }
    expect(h.wireGuard.disconnectCalls, 0);
    h.app.dispose();
  });

  testWidgets('connecting again ends a stop outside the application', (
    tester,
  ) async {
    final h = await _start(connected: true);
    h.wireGuard.stopOutsideApp();
    await _elapse(tester, _dropConfirmed);

    if (PlatformFeatures.systemVpnControls) {
      expect(h.app.stoppedOutsideApp, isTrue);
      await _runCommand(tester, h.app.toggleConnection());
      // A request of the user: the runner clears its record of the stop.
      expect(h.wireGuard.prepares, [false]);
      expect(h.wireGuard.connectCalls, 1);
      expect(h.app.stoppedOutsideApp, isFalse);
    } else {
      await _elapse(tester, const Duration(seconds: 4));
    }
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.wireGuard.latched, isFalse);

    // A later interruption is reconnected again.
    final reconnects = h.wireGuard.reconnectCalls;
    h.wireGuard.connected = false;
    await _elapse(tester, _dropConfirmed);
    expect(h.app.vpnStatus, VpnStatus.blocked);
    await _elapse(tester, const Duration(seconds: 4));
    expect(h.wireGuard.reconnectCalls, reconnects + 1);
    expect(h.wireGuard.prepares.last, PlatformFeatures.systemVpnControls);
    expect(h.app.vpnStatus, VpnStatus.connected);
    h.app.dispose();
  });

  testWidgets('the launch connection never undoes a stop outside the '
      'application', (tester) async {
    final h = await _start(killSwitch: false, latched: true, autoConnect: true);
    if (PlatformFeatures.systemVpnControls) {
      expect(h.wireGuard.connectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.connectCalls, 0);
      expect(h.wireGuard.reconnectCalls, 0);
    } else {
      expect(h.wireGuard.connectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
    }
    h.app.dispose();
  });

  testWidgets('the menu bar reports no interruption for a stop outside the '
      'application', (tester) async {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      const MethodChannel('tray_manager'),
      (_) async => null,
    );
    addTearDown(
      () => messenger.setMockMethodCallHandler(
        const MethodChannel('tray_manager'),
        null,
      ),
    );
    final h = await _start(connected: true);
    final window = _TrayWindow();
    final tray = TrayController(h.app, window: window);
    await tray.initialize();
    await tester.pump();
    window.notifications.clear();

    h.wireGuard.stopOutsideApp();
    await _elapse(tester, _dropConfirmed);

    final interruptions = window.notifications.where(
      (notification) => notification.startsWith('VPN déconnecté|'),
    );
    expect(interruptions, hasLength(PlatformFeatures.isMacOS ? 0 : 1));
    tray.dispose();
    h.app.dispose();
  });

  test('a Connect that starts a location change ends a stop outside the '
      'application', () async {
    final h = _migrating(killSwitch: false);
    addTearDown(h.app.dispose);
    h.openVpn.latched = PlatformFeatures.systemVpnControls;
    await h.app.prepareLocationChange(frankfurt2);
    await h.app.toggleConnection();
    expect(h.app.isLocationMigrationActive, isTrue);
    // Without the kill switch, nothing of that Connect reached the runner.
    expect(h.openVpn.prepares, isEmpty);
    expect(h.openVpn.imports, isEmpty);

    h.api.device = _deviceAt(frankfurt2);
    await h.app.pollLocationMigrationNow();
    // The reconnection is the user's Connect.
    expect(h.openVpn.imports, [false]);
    expect(h.openVpn.latched, isFalse);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.stoppedOutsideApp, isFalse);
  });

  test('a Connect while a location change runs ends a stop outside the '
      'application', () async {
    final h = _migrating(killSwitch: true);
    addTearDown(h.app.dispose);
    await h.app.prepareLocationChange(frankfurt2);
    // The change starts with no reconnection.
    await h.app.startPreparedLocationMigration();
    expect(h.app.isLocationMigrationActive, isTrue);
    if (PlatformFeatures.systemVpnControls) h.openVpn.stopOutsideApp();
    await h.app.toggleConnection();
    // The Connect waits for the change: nothing reached the runner.
    expect(h.openVpn.prepares, isEmpty);

    h.api.device = _deviceAt(frankfurt2);
    await h.app.pollLocationMigrationNow();
    expect(h.openVpn.prepares, [false]);
    expect(h.openVpn.imports, [false]);
    expect(h.openVpn.latched, isFalse);
    expect(h.app.vpnStatus, VpnStatus.connected);
  });

  test('a stop outside the application during a location change the user '
      'asked for still holds', () async {
    final h = _migrating(killSwitch: true);
    addTearDown(h.app.dispose);
    await h.app.prepareLocationChange(frankfurt2);
    await h.app.toggleConnection();
    expect(h.app.isLocationMigrationActive, isTrue);
    // Under the kill switch, the user's prepare reached the runner.
    expect(h.openVpn.prepares, isNotEmpty);
    expect(h.openVpn.prepares, everyElement(isFalse));
    final prepared = h.openVpn.prepares.length;
    if (PlatformFeatures.systemVpnControls) h.openVpn.stopOutsideApp();

    h.api.device = _deviceAt(frankfurt2);
    await h.app.pollLocationMigrationNow();
    expect(h.openVpn.prepares, hasLength(prepared + 1));
    if (PlatformFeatures.systemVpnControls) {
      // Automatic, so the runner refused it.
      expect(h.openVpn.prepares.last, isTrue);
      expect(h.openVpn.imports, isEmpty);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
      expect(h.app.errorMessage, isNull);
    } else {
      expect(h.openVpn.prepares.last, isFalse);
      expect(h.openVpn.imports, [false]);
      expect(h.app.vpnStatus, VpnStatus.connected);
    }
  });

  group('the automaticResume argument', () {
    Future<List<Object?>> sentFlags(
      Future<void> Function(WireGuardBridge, OpenVpnBridge) calls,
    ) async {
      final arguments = <Object?>[];
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final channels = [
        MethodChannel(PlatformFeatures.nativeChannel('wireguard')),
        MethodChannel(PlatformFeatures.nativeChannel('openvpn')),
      ];
      for (final channel in channels) {
        messenger.setMockMethodCallHandler(channel, (call) async {
          arguments.add((call.arguments as Map)['automaticResume']);
          return null;
        });
        addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      }
      await calls(WireGuardBridge(), OpenVpnBridge());
      return arguments;
    }

    test('is sent only for an automatic prepare', () async {
      final automatic = await sentFlags((wireGuard, openVpn) async {
        wireGuard.automaticResume = true;
        openVpn.automaticResume = true;
        await wireGuard.prepareNetworkProtection();
        await wireGuard.prepareStealthConnection();
        await wireGuard.prepareAmneziaWgConnection();
        await openVpn.prepareNetworkProtection();
      });
      expect(automatic, [true, true, true, true]);
      final requested = await sentFlags((wireGuard, openVpn) async {
        await wireGuard.prepareNetworkProtection();
        await wireGuard.prepareStealthConnection();
        await wireGuard.prepareAmneziaWgConnection();
        await openVpn.prepareNetworkProtection();
      });
      expect(requested, [null, null, null, null]);
    });

    test('is sent only for an automatic connect', () async {
      const configuration = DeviceConfiguration(
        deviceId: 'device-synthetic',
        address: '10.0.0.2/32',
        dns: ['10.0.0.1'],
        serverPublicKey: 'synthetic-wireguard-server-key',
        endpoint: '192.0.2.1:51820',
        allowedIps: ['0.0.0.0/0'],
      );
      final activation = OpenVpnActivation(
        deviceId: 'device-synthetic',
        protocol: 'openvpn',
        certificatePem: 'certificate-synthetic',
        caCertificatePem: 'ca-synthetic',
        tlsCryptV2ClientKey: 'key-synthetic',
        endpoint: '198.51.100.10',
        dns: const ['10.8.0.1'],
        address: '10.8.0.2/24',
        serverName: 'server.openvpn.internal',
        remoteCertTlsServer: true,
        ciphers: const ['AES-256-GCM'],
        notAfter: DateTime.utc(2099),
      );
      final automatic = await sentFlags((wireGuard, openVpn) async {
        wireGuard.automaticResume = true;
        openVpn.automaticResume = true;
        await wireGuard.connect(configuration);
        await openVpn.importAndConnect(activation);
      });
      expect(automatic, [true, true]);
      final requested = await sentFlags((wireGuard, openVpn) async {
        await wireGuard.connect(configuration);
        await openVpn.importAndConnect(activation);
      });
      expect(requested, [null, null]);
    });
  });
}
