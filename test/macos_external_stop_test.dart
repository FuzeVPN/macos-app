// SPDX-License-Identifier: MPL-2.0
// macOS: FuzeVPN turned off outside the application (System Settings, the
// VPN menu, scutil) stays off like after an explicit Disconnect; the window
// follows a session that on-demand or System Settings starts or restores
// without it; a blocked window loads the account through the extension's
// relay and replaces a missing resume by a full connect; the automatic
// reconnect outlasts an outage and leaves the extension its own work. The
// scenarios shared with Windows also run in Windows mode.
// Synthetic values only; the native runner has its own tests.

import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/diagnostic_log.dart';
import 'package:fuzevpn_macos/core/diagnostics_controller.dart';
import 'package:fuzevpn_macos/core/diagnostics_models.dart';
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
  bool excludesRange = false;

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

  /// What the next disconnect answers once the session has stopped.
  PlatformException? disconnectError;

  @override
  Future<void> disconnect() async {
    await super.disconnect();
    final error = disconnectError;
    disconnectError = null;
    if (error != null) throw error;
  }

  /// The runner erases no identity under a session that it did not stop.
  @override
  Future<void> resetIdentity() async {
    if (failDisconnect) throw PlatformException(code: 'permission_denied');
    await super.resetIdentity();
  }

  /// The network leads nowhere: every resume and every connection fails.
  bool outage = false;

  /// The resumes and the connections asked for.
  int get attempts => reconnectCalls + connects.length;

  /// What a resume or a connection answers during the [outage].
  String outageCode = 'wireguard_connection_timeout';

  /// The extension ends during the next connect, and its session with it.
  bool crashDuringConnect = false;

  /// Every prepare fails.
  bool prepareFails = false;

  /// The extension answers nothing.
  bool hung = false;
  String sessionGeneration = 'session';

  /// What the runner reports of a kill-switch rule without a tunnel, as it
  /// sends it: no plan and no generation. `true` once no session answers the
  /// rule, `false` for a session whose extension is silent.
  bool? blockedWithoutSession;

  @override
  Future<bool> isConnected() async {
    if (hung) throw PlatformException(code: 'runtime_unresponsive');
    return super.isConnected();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    if (hung) throw PlatformException(code: 'runtime_unresponsive');
    return super.isNetworkProtectionActive();
  }

  /// Holds the running resume until it completes.
  Completer<void>? reconnectGate;

  bool get reportsLatch => latched && !connected && !protectionActive;

  /// Another macOS account disconnected the session that this window showed:
  /// the runner refuses to resume it, and reports no stop.
  bool endedByAnotherAccount = false;

  /// The runner's answer to an automatic request about the session of
  /// another account ([ownedByAnotherUser]). One of the user takes it over.
  void _admit({required bool automatic}) {
    if (automatic && ownedByAnotherUser && (connected || protectionActive)) {
      throw PlatformException(code: 'runtime_owned_by_another_user');
    }
    if (automatic && endedByAnotherAccount) {
      throw PlatformException(code: connectionCancelledCode);
    }
    ownedByAnotherUser = false;
    endedByAnotherAccount = false;
  }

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

  /// The kill switch of the session of another account.
  bool sessionKillSwitch = true;

  @override
  Future<void> prepareNetworkProtection() async {
    prepares.add(automaticResume);
    _admit(automatic: automaticResume);
    if (automaticResume && latched) {
      // The runner refuses to undo the stop, and the system's restart of
      // the session ends with it.
      protectionActive = false;
      throw PlatformException(code: connectionCancelledCode);
    }
    if (prepareFails) {
      onPrepare?.call();
      throw PlatformException(code: 'tunnel_start_failed');
    }
    latched = false;
    prepareCalls++;
    protectionActive = true;
    onPrepare?.call();
  }

  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    // The macOS runner reconnects into a session only. The Windows service
    // resumes from the configuration it kept.
    if (endedByAnotherAccount ||
        (PlatformFeatures.isMacOS && !connected && !protectionActive)) {
      return false;
    }
    _admit(automatic: true);
    await reconnectGate?.future;
    if (outage) throw PlatformException(code: outageCode);
    if (!cacheAvailable) return false;
    latched = false;
    connected = true;
    protectionActive = true;
    return true;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    connects.add(automaticResume);
    _admit(automatic: automaticResume);
    if (stopBeforeConnect) {
      stopBeforeConnect = false;
      stopOutsideApp();
    }
    if (automaticResume && latched) {
      // The runner refuses to undo the stop.
      throw PlatformException(code: connectionCancelledCode);
    }
    latched = false;
    if (crashDuringConnect) {
      crashDuringConnect = false;
      connected = false;
      protectionActive = false;
      throw PlatformException(code: 'tunnel_start_failed');
    }
    if (outage) throw PlatformException(code: outageCode);
    await super.connect(configuration);
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    if (hung) throw PlatformException(code: 'runtime_unresponsive');
    if (standbyFlashes > 0) {
      standbyFlashes--;
      return NetworkProtectionStatus(
        active: true,
        killSwitch: appliedKillSwitch,
        killSwitchVerified: appliedKillSwitch,
        appliedIpv4Only: !appliedKillSwitch,
        sessionGeneration: sessionGeneration,
        appliedSplitMode: 'off',
        hasRouteExceptions: false,
        phase: 'prepared',
      );
    }
    final active = connected || protectionActive;
    if (blockedWithoutSession case final absent? when !active) {
      return NetworkProtectionStatus.fromMap({
        'active': true,
        'killSwitch': true,
        'phase': 'prepared',
        'ownedByAnotherUser': ownedByAnotherUser,
        'blockedWithoutSession': absent,
      });
    }
    final requested = ownedByAnotherUser ? sessionKillSwitch : appliedKillSwitch;
    return NetworkProtectionStatus(
      active: active,
      killSwitch: requested,
      killSwitchVerified: active && requested,
      appliedIpv4Only: !requested,
      sessionGeneration: sessionGeneration,
      appliedSplitMode: excludesRange ? 'exclude' : 'off',
      hasRouteExceptions: excludesRange,
      phase: connected
          ? 'tunnel'
          : active
          ? 'prepared'
          : 'inactive',
      ownedByAnotherUser: active && ownedByAnotherUser,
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

  /// The extension answers nothing to this family.
  bool hung = false;

  void _answer() {
    if (hung) throw PlatformException(code: 'runtime_unresponsive');
  }

  @override
  Future<bool> isConnected() async {
    _answer();
    return super.isConnected();
  }

  @override
  Future<bool> isNetworkProtectionActive() async {
    _answer();
    return super.isNetworkProtectionActive();
  }

  @override
  Future<void> prepareNetworkProtection() async {
    prepares.add(automaticResume);
  }

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async {
    _answer();
    return NetworkProtectionStatus(
      active: protectionActive,
      killSwitch: appliedKillSwitch,
      killSwitchVerified: protectionActive && appliedKillSwitch,
      appliedIpv4Only: !appliedKillSwitch,
      sessionGeneration: 'session',
      appliedSplitMode: 'off',
      hasRouteExceptions: false,
      phase: protectionActive ? 'prepared' : 'inactive',
      stoppedOutsideApp: peer.reportsLatch && !protectionActive,
    );
  }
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

  /// The saved session cannot be erased.
  bool failClearToken = false;

  @override
  Future<void> clearToken() async {
    if (failClearToken) throw PlatformException(code: 'secure_store_error');
  }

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

/// Answers what macOS said of the network extension at launch.
class _ExtensionWindow extends fixtures.ProbeWindow {
  _ExtensionWindow(this.extensionError);

  final String? extensionError;

  @override
  Future<String?> networkExtensionError() async =>
      PlatformFeatures.networkExtension ? extensionError : null;
}

/// Counts the failures that would each become an automatic report.
class _Diagnostics extends DiagnosticsController {
  _Diagnostics({super.now});

  int reports = 0;

  @override
  void recordTerminalError(
    DiagnosticError error, {
    String protocol = 'unknown',
    String state = 'error',
    bool terminal = true,
  }) {
    if (terminal) reports++;
    super.recordTerminalError(
      error,
      protocol: protocol,
      state: state,
      terminal: terminal,
    );
  }
}

/// Nobody is signed in to FuzeVPN.
class _SignedOutStore extends _Store {
  _SignedOutStore() : super(automaticReconnectSetting: true, killSwitch: true);

  @override
  Future<String?> token() async => null;
}

typedef _Harness = ({
  AppController app,
  _Store store,
  _SystemWireGuard wireGuard,
  _SystemOpenVpn openVpn,
  fixtures.ProbeApi api,
  fixtures.ProbeWindow window,
});

Future<_Harness> _start({
  bool connected = false,
  bool standby = false,
  bool killSwitch = true,
  bool automaticReconnect = true,
  bool cacheAvailable = true,
  bool excludesRange = false,
  bool latched = false,
  bool autoConnect = false,
  bool stopBeforeConnect = false,
  bool ofAnotherAccount = false,
  bool sessionKillSwitch = true,
  bool signedIn = true,
  bool hung = false,
  bool offline = false,
  String? extensionError,
  DiagnosticsController? diagnostics,
  DateTime Function()? now,
}) async {
  final wireGuard = _SystemWireGuard()
    ..connected = connected
    ..protectionActive = connected || standby
    ..cacheAvailable = cacheAvailable
    ..excludesRange = excludesRange
    ..latched = latched
    ..stopBeforeConnect = stopBeforeConnect
    ..hung = hung
    ..ownedByAnotherUser = ofAnotherAccount;
  final openVpn = _SystemOpenVpn(wireGuard)..hung = hung;
  final api = fixtures.ProbeApi()..offline = offline;
  final window = _ExtensionWindow(extensionError);
  final store = signedIn
      ? (_Store(
          automaticReconnectSetting: automaticReconnect,
          killSwitch: killSwitch,
        )..autoConnect = autoConnect)
      : _SignedOutStore();
  final app = AppController(
    api: api,
    store: store,
    window: window,
    wireguard: wireGuard,
    openVpn: openVpn,
    updates: _NoUpdates(),
    diagnostics: diagnostics,
    now: now,
  );
  if (ofAnotherAccount) wireGuard.sessionKillSwitch = sessionKillSwitch;
  await app.initialize();
  return (
    app: app,
    store: store,
    wireGuard: wireGuard,
    openVpn: openVpn,
    api: api,
    window: window,
  );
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

/// Answers the menu bar plugin for the current test only.
void _mockTray() {
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const channel = MethodChannel('tray_manager');
  messenger.setMockMethodCallHandler(channel, (_) async => null);
  addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
}

void main() {
  desktopPlatforms(() {
    _tests();
    _reconnectTests();
  });
}

void _reconnectTests() {
  // The monitor ticks every 4 seconds: the loss falls anywhere between two.
  for (final shift in [0, 1, 2, 3]) {
    testWidgets('the window starts a kill-switch session that macOS does not '
        'bring back ($shift s after a tick)', (tester) async {
      if (!PlatformFeatures.isMacOS) {
        markTestSkipped('Only macOS keeps a rule without a session.');
        return;
      }
      final h = await _start(connected: true);
      await _elapse(tester, Duration(seconds: shift));
      h.wireGuard
        ..connected = false
        ..protectionActive = false;
      await _elapse(tester, const Duration(seconds: 15));
      expect(h.wireGuard.prepares, isEmpty);
      h.wireGuard.blockedWithoutSession = true;
      await _elapse(tester, const Duration(seconds: 9));
      expect(h.wireGuard.prepares, [true]);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.wireGuard.disconnectCalls, 0);
      h.app.dispose();
    });
  }

  for (final absent in [true, false]) {
    testWidgets('only a rule without a session can be retried without a '
        'Disconnect (${absent ? 'no session' : 'silent extension'})', (
      tester,
    ) async {
      if (!PlatformFeatures.isMacOS) {
        markTestSkipped('Only macOS keeps a rule without a session.');
        return;
      }
      final h = await _start(connected: true, automaticReconnect: false);
      h.wireGuard
        ..connected = false
        ..protectionActive = false
        ..blockedWithoutSession = absent;
      await _elapse(tester, const Duration(minutes: 1));
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.confirmedBlockingProtection, isFalse);
      expect(h.app.canDisconnectVpn, isTrue);
      expect(h.app.canRetryWhileBlocked, absent);
      expect(
        h.app.errorMessage,
        absent
            ? isNot(contains('Déconnectez-vous'))
            : contains('Déconnectez-vous avant de réessayer'),
      );
      expect(h.wireGuard.prepares, isEmpty);
      // The silent session ends in turn, and macOS leaves it down.
      h.wireGuard.blockedWithoutSession = true;
      await _elapse(tester, const Duration(seconds: 5));
      expect(h.app.canRetryWhileBlocked, isTrue);
      await _runCommand(tester, h.app.retryConnection());
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.wireGuard.disconnectCalls, 0);
      h.app.dispose();
    });
  }

  for (final (what, killSwitch, other) in [
    ('of another macOS account', true, true),
    ('that this window would not keep', false, false),
  ]) {
    testWidgets('a rule without a session $what waits for the user', (
      tester,
    ) async {
      if (!PlatformFeatures.isMacOS) {
        markTestSkipped('Only macOS keeps a rule without a session.');
        return;
      }
      final h = await _start(killSwitch: killSwitch, ofAnotherAccount: other);
      h.wireGuard.blockedWithoutSession = true;
      await _elapse(tester, const Duration(minutes: 6));
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.canRetryWhileBlocked, isFalse);
      expect(h.app.canDisconnectVpn, isTrue);
      expect(
        h.app.errorMessage,
        contains('Déconnectez-vous avant de réessayer'),
      );
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.wireGuard.connects, isEmpty);
      expect(h.wireGuard.reconnectCalls, 0);
      h.app.dispose();
    });
  }

  for (final automatic in [true, false]) {
    testWidgets('a rule without a session asks to try again only where that is '
        'possible (automatic reconnection: $automatic)', (tester) async {
      if (!PlatformFeatures.isMacOS) {
        markTestSkipped('Only macOS keeps a rule without a session.');
        return;
      }
      final h = await _start(automaticReconnect: automatic);
      // The block held up the loading of the account.
      h.app.profile = null;
      h.wireGuard
        ..blockedWithoutSession = true
        ..prepareFails = true;
      await _elapse(tester, const Duration(seconds: 10));
      expect(h.app.canRetryWhileBlocked, isFalse);
      expect(h.wireGuard.prepares, automatic ? [true] : isEmpty);
      expect(
        h.app.errorMessage,
        contains(
          automatic
              ? 'Réessayez dans quelques instants'
              : 'Déconnectez-vous avant de réessayer',
        ),
      );
      h.app.dispose();
    });
  }

  for (final during in [false, true]) {
    testWidgets('a rule turned off from another macOS account '
        '${during ? 'during' : 'between'} the attempts ends them', (
      tester,
    ) async {
      if (!PlatformFeatures.isMacOS) {
        markTestSkipped('Only macOS keeps a rule without a session.');
        return;
      }
      final h = await _start();
      void release() => h.wireGuard
        ..blockedWithoutSession = null
        ..prepareFails = false;
      h.wireGuard
        ..blockedWithoutSession = true
        ..prepareFails = true
        ..onPrepare = during ? release : null;
      await _elapse(tester, const Duration(seconds: 10));
      expect(h.wireGuard.prepares, [true]);
      if (!during) release();
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.prepares, [true]);
      expect(h.wireGuard.connected, isFalse);
      expect(h.app.canDisconnectVpn, isFalse);
      h.app.dispose();
    });
  }

  testWidgets('a failed retry over a rule without a session leaves the '
      'automatic attempts', (tester) async {
    if (!PlatformFeatures.isMacOS) {
      markTestSkipped('Only macOS keeps a rule without a session.');
      return;
    }
    final h = await _start();
    h.wireGuard
      ..blockedWithoutSession = true
      ..prepareFails = true;
    await _elapse(tester, const Duration(seconds: 5));
    await _runCommand(tester, h.app.retryConnection());
    expect(h.wireGuard.prepares, [false]);
    expect(h.app.vpnStatus, VpnStatus.error);
    h.wireGuard.prepareFails = false;
    await _elapse(tester, const Duration(seconds: 10));
    expect(h.wireGuard.prepares, [false, true]);
    expect(h.app.vpnStatus, VpnStatus.connected);
    h.app.dispose();
  });

  for (final killSwitch in [true, false]) {
    final mode = 'kill switch ${killSwitch ? 'on' : 'off'}';

    testWidgets('an outage longer than the quick attempts ends without the '
        'user ($mode)', (tester) async {
      final h = await _start(connected: true, killSwitch: killSwitch);
      h.wireGuard
        ..outage = true
        ..connected = false
        ..protectionActive = killSwitch;
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.reconnectCalls, 5);
      final resting = killSwitch ? VpnStatus.blocked : VpnStatus.error;
      expect(h.app.vpnStatus, resting);

      // Two more attempts, five minutes apart, during the outage.
      await _elapse(tester, const Duration(minutes: 9));
      expect(h.app.vpnStatus, resting);
      if (PlatformFeatures.isMacOS) {
        expect(h.wireGuard.reconnectCalls, 7);
        h.wireGuard.outage = false;
        await _elapse(tester, const Duration(minutes: 5));
        expect(h.wireGuard.reconnectCalls, 8);
        expect(h.app.vpnStatus, VpnStatus.connected);
        expect(h.app.errorMessage, isNull);
        await _elapse(tester, const Duration(minutes: 11));
        expect(h.wireGuard.reconnectCalls, 8);
      } else {
        // Windows waits for a connectivity hint or the user.
        expect(h.wireGuard.reconnectCalls, 5);
      }
      h.app.dispose();
    });
  }

  for (final killSwitch in [true, false]) {
    testWidgets('a diagnostic names the failure for as long as the outage '
        'lasts (kill switch ${killSwitch ? 'on' : 'off'})', (tester) async {
      final diagnostics = _Diagnostics(now: tester.binding.clock.now);
      final h = await _start(
        connected: true,
        killSwitch: killSwitch,
        diagnostics: diagnostics,
        now: tester.binding.clock.now,
      );
      Object? error() => diagnostics.prepareManualReport()!.json['error'];
      h.wireGuard
        ..outage = true
        ..connected = false
        ..protectionActive = killSwitch;
      await _elapse(tester, _allReconnectDelays);
      final reported = error();
      expect(reported, isNotNull);

      await _elapse(tester, const Duration(minutes: 70));
      expect(h.app.vpnStatus, killSwitch ? VpnStatus.blocked : VpnStatus.error);
      expect(diagnostics.reports, 1);
      if (PlatformFeatures.isMacOS) {
        expect(error(), reported);
        h.wireGuard.outage = false;
        await _elapse(tester, const Duration(minutes: 5));
        expect(h.app.vpnStatus, VpnStatus.connected);
        await _elapse(tester, const Duration(minutes: 61));
      }
      // No attempt failed within the last hour.
      expect(error(), isNull);
      h.app.dispose();
    });
  }

  testWidgets('Disconnect ends the attempts of a long outage between two of '
      'them, without the kill switch too', (tester) async {
    if (PlatformFeatures.isWindows) {
      markTestSkipped('On Windows the attempts end by themselves.');
      return;
    }
    for (final wait in [const Duration(seconds: 10), _allReconnectDelays]) {
      final h = await _start(connected: true, killSwitch: false);
      h.wireGuard
        ..outage = true
        ..connected = false
        ..protectionActive = false;
      await _elapse(tester, wait);
      expect(h.app.isConnectionBusy, isFalse);
      expect(h.app.requiresExplicitDisconnect, isFalse);
      expect(h.app.canDisconnectVpn, isTrue);
      expect(h.app.reconnectsByItself, isTrue);

      await _runCommand(tester, h.app.disconnectVpn());
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.errorMessage, isNull);
      expect(h.app.canDisconnectVpn, isFalse);
      expect(h.app.reconnectsByItself, isFalse);
      final connects = h.wireGuard.connects.length;
      final reconnects = h.wireGuard.reconnectCalls;
      h.wireGuard.outage = false;
      await _elapse(tester, const Duration(seconds: 15));
      await h.window.listener!(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, const Duration(minutes: 11));
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.wireGuard.connects, hasLength(connects));
      expect(h.wireGuard.reconnectCalls, reconnects);
      h.app.dispose();
    }
  });

  testWidgets('Disconnect ends the attempts of a long outage', (tester) async {
    final h = await _start(connected: true);
    h.wireGuard
      ..outage = true
      ..connected = false;
    await _elapse(tester, _allReconnectDelays);
    expect(h.app.vpnStatus, VpnStatus.blocked);

    await _runCommand(tester, h.app.toggleConnection());
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    final reconnects = h.wireGuard.reconnectCalls;
    final prepares = h.wireGuard.prepares.length;
    await _elapse(tester, const Duration(minutes: 11));
    expect(h.wireGuard.reconnectCalls, reconnects);
    expect(h.wireGuard.prepares, hasLength(prepares));
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    h.app.dispose();
  });

  testWidgets('the attempts of a long outage repeat no notification', (
    tester,
  ) async {
    _mockTray();
    final h = await _start(connected: true);
    final window = _TrayWindow();
    final tray = TrayController(h.app, window: window);
    await tray.initialize();
    await tester.pump();
    h.wireGuard
      ..outage = true
      ..connected = false;
    await _elapse(tester, _allReconnectDelays);
    expect(h.wireGuard.reconnectCalls, 5);
    // Each quick attempt that fails is told, after the interruption itself.
    expect(window.notifications, hasLength(6));
    expect(window.notifications.skip(1).toSet(), hasLength(1));
    window.notifications.clear();

    await _elapse(tester, const Duration(minutes: 11));
    expect(h.wireGuard.reconnectCalls, PlatformFeatures.isMacOS ? 7 : 5);
    expect(window.notifications, isEmpty);

    if (PlatformFeatures.isMacOS) {
      h.wireGuard.outage = false;
      await _elapse(tester, const Duration(minutes: 5));
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(window.notifications, hasLength(1));
    }
    tray.dispose();
    h.app.dispose();
  });

  testWidgets('the attempts that follow a first connection that failed repeat '
      'no notification', (tester) async {
    _mockTray();
    final h = await _start();
    final window = _TrayWindow();
    final tray = TrayController(h.app, window: window);
    await tray.initialize();
    h.wireGuard.outage = true;
    await _runCommand(tester, h.app.quickConnect());
    expect(h.app.vpnStatus, VpnStatus.blocked);
    expect(window.notifications, hasLength(1));
    window.notifications.clear();
    final attempts = h.wireGuard.attempts;

    await _elapse(tester, const Duration(minutes: 11));
    expect(
      h.wireGuard.attempts - attempts,
      PlatformFeatures.isMacOS ? 2 : 0,
    );
    expect(window.notifications, isEmpty);

    if (PlatformFeatures.isMacOS) {
      h.wireGuard.outage = false;
      await _elapse(tester, const Duration(minutes: 5));
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(window.notifications, hasLength(1));
    }
    tray.dispose();
    h.app.dispose();
  });

  testWidgets('an attempt that gives up each time keeps the slow pace, without '
      'a notification', (tester) async {
    _mockTray();
    final h = await _start(now: tester.binding.clock.now);
    final window = _TrayWindow();
    final tray = TrayController(h.app, window: window);
    await tray.initialize();
    h.wireGuard.outage = true;
    await _runCommand(tester, h.app.quickConnect());
    expect(h.app.vpnStatus, VpnStatus.blocked);
    window.notifications.clear();
    final attempts = h.wireGuard.attempts;

    // Every attempt also causes a network event once it has ended.
    h.wireGuard.outageCode = connectionCancelledCode;
    for (var minute = 0; minute < 16; minute++) {
      await _elapse(tester, const Duration(seconds: 54));
      await h.window.listener!(WindowsConnectivityEvent.networkAvailable);
      await _elapse(tester, const Duration(seconds: 6));
    }
    expect(
      h.wireGuard.attempts - attempts,
      PlatformFeatures.isMacOS ? 3 : 0,
    );
    expect(h.app.vpnStatus, VpnStatus.blocked);
    expect(window.notifications, isEmpty);
    tray.dispose();
    h.app.dispose();
  });

  testWidgets('a stop outside the application after a first connection that '
      'failed is final', (tester) async {
    final h = await _start();
    h.wireGuard.outage = true;
    await _runCommand(tester, h.app.quickConnect());
    expect(h.app.vpnStatus, VpnStatus.blocked);
    final connects = h.wireGuard.connectCalls;

    h.wireGuard
      ..outage = false
      ..stopOutsideApp();
    await _elapse(tester, _dropConfirmed);
    // On-demand starts the session again at once, and is refused.
    h.wireGuard.protectionActive = true;
    await _elapse(tester, const Duration(seconds: 4));
    h.wireGuard.protectionActive = false;
    await _elapse(tester, const Duration(minutes: 11));
    expect(h.wireGuard.reconnectCalls, 0);
    expect(h.wireGuard.connectCalls, connects);
    if (PlatformFeatures.isMacOS) {
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
    }
    h.app.dispose();
  });

  testWidgets('a window opened under the kill switch goes on once its engine '
      'and the service answer late', (tester) async {
    final h = await _start(standby: true, hung: true, offline: true);
    expect(h.app.vpnStatus, VpnStatus.error);
    await _elapse(tester, _second);
    h.wireGuard.hung = false;
    h.openVpn.hung = false;
    await _elapse(tester, const Duration(minutes: 6));
    if (PlatformFeatures.isMacOS) {
      // The engine resumes its tunnel without the account.
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.profile, isNull);
      expect(h.app.errorMessage, isNull);
    } else {
      expect(h.app.vpnStatus, VpnStatus.blocked);
    }
    expect(h.wireGuard.disconnectCalls, 0);
    h.app.dispose();
  });

  testWidgets('a wake leaves alone a tunnel that still runs', (tester) async {
    final h = await _start(connected: true, now: tester.binding.clock.now);
    await _elapse(tester, const Duration(seconds: 15));
    await h.window.listener!(WindowsConnectivityEvent.systemResumed);
    await _elapse(tester, const Duration(seconds: 4));

    // On Windows a tunnel is always rebuilt after a sleep.
    expect(h.wireGuard.reconnectCalls, PlatformFeatures.isMacOS ? 0 : 1);
    expect(h.app.vpnStatus, VpnStatus.connected);
    h.app.dispose();
  });

  testWidgets('a wake reconnects a tunnel that is down', (tester) async {
    final h = await _start(
      connected: true,
      killSwitch: false,
      now: tester.binding.clock.now,
    );
    await _elapse(tester, const Duration(seconds: 13));
    h.wireGuard
      ..connected = false
      ..protectionActive = false;
    await h.window.listener!(WindowsConnectivityEvent.systemResumed);
    // Sooner than the two reads of the health monitor.
    await _elapse(tester, const Duration(seconds: 2));
    expect(h.wireGuard.reconnectCalls, 1);
    expect(h.app.vpnStatus, VpnStatus.connected);
    h.app.dispose();
  });

  testWidgets('a network hint just after a stop outside the application does '
      'not undo it', (tester) async {
    final h = await _start(connected: true, now: tester.binding.clock.now);
    await _elapse(tester, const Duration(seconds: 13));
    // The session ended. The runner has not reported the stop yet.
    h.wireGuard
      ..connected = false
      ..protectionActive = false;
    await tester.pump(const Duration(milliseconds: 500));
    await h.window.listener!(WindowsConnectivityEvent.networkAvailable);
    await _elapse(tester, const Duration(seconds: 4));

    if (PlatformFeatures.systemVpnControls) {
      expect(h.wireGuard.prepares, isEmpty);
      h.wireGuard.latched = true;
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.stoppedOutsideApp, isTrue);
      expect(h.app.errorMessage, isNull);
    } else {
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
    }
    h.app.dispose();
  });

  for (final reported in [true, false]) {
    testWidgets('an attempt that finds its kill-switch session gone waits '
        '${reported ? 'for the stop to be reported' : 'for on-demand, then '
                  'reconnects'}', (tester) async {
      final h = await _start(connected: true);
      h.wireGuard.connected = false;
      await _elapse(tester, _dropConfirmed);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      // The standby ends between the last read of the monitor and the
      // attempt.
      await _elapse(tester, _second);
      h.wireGuard.protectionActive = false;
      await _elapse(tester, _second);

      if (!PlatformFeatures.systemVpnControls) {
        expect(h.wireGuard.reconnectCalls, 1);
        expect(h.app.vpnStatus, VpnStatus.connected);
        h.app.dispose();
        return;
      }
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.errorMessage, 'La connexion VPN s’est interrompue.');
      expect(h.app.requiresExplicitDisconnect, isFalse);
      h.wireGuard.latched = reported;
      await _elapse(tester, const Duration(seconds: 20));
      if (reported) {
        await _elapse(tester, _allReconnectDelays);
        expect(h.wireGuard.prepares, isEmpty);
        expect(h.wireGuard.reconnectCalls, 0);
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        expect(h.app.stoppedOutsideApp, isTrue);
      } else {
        expect(h.wireGuard.prepares, [true]);
        expect(h.wireGuard.reconnectCalls, 1);
        expect(h.app.vpnStatus, VpnStatus.connected);
      }
      h.app.dispose();
    });
  }

  testWidgets('a session the extension resumed before the attempt is kept', (
    tester,
  ) async {
    final h = await _start(connected: true);
    h.wireGuard.connected = false;
    await _elapse(tester, _dropConfirmed);
    expect(h.app.vpnStatus, VpnStatus.blocked);
    await _elapse(tester, _second);
    h.wireGuard.connected = true;
    await _elapse(tester, _second);

    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.errorMessage, isNull);
    if (PlatformFeatures.systemVpnControls) {
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.wireGuard.reconnectCalls, 0);
    } else {
      expect(h.wireGuard.reconnectCalls, 1);
    }
    await _elapse(tester, _allReconnectDelays);
    expect(h.wireGuard.reconnectCalls, PlatformFeatures.isMacOS ? 0 : 1);
    h.app.dispose();
  });

  testWidgets('a session the extension resumes during the prepare of the '
      'attempt is kept', (tester) async {
    final h = await _start(connected: true);
    h.wireGuard
      ..connected = false
      ..onPrepare = () => h.wireGuard.connected = true;
    await _elapse(tester, _dropConfirmed);
    await _elapse(tester, const Duration(seconds: 3));

    expect(h.wireGuard.prepares, [PlatformFeatures.systemVpnControls]);
    expect(h.wireGuard.reconnectCalls, PlatformFeatures.isMacOS ? 0 : 1);
    expect(h.app.vpnStatus, VpnStatus.connected);
    expect(h.app.activeProtocol, VpnProtocol.wireGuard);
    expect(h.app.isConnectionBusy, isFalse);
    h.app.dispose();
  });

  for (final event in WindowsConnectivityEvent.values) {
    testWidgets('a hint during the last quick attempt is not lost '
        '(${event.name})', (tester) async {
      final h = await _start(connected: true, now: tester.binding.clock.now);
      h.wireGuard
        ..outage = true
        ..connected = false;
      while (h.wireGuard.reconnectCalls < 4) {
        await _elapse(tester, _second);
      }
      final gate = h.wireGuard.reconnectGate = Completer<void>();
      while (h.wireGuard.reconnectCalls < 5) {
        await _elapse(tester, _second);
      }
      await h.window.listener!(event);
      await _elapse(tester, _second);
      gate.complete();
      await tester.pump();
      expect(h.app.vpnStatus, VpnStatus.blocked);

      h.wireGuard
        ..reconnectGate = null
        ..outage = false;
      await _elapse(tester, const Duration(seconds: 3));
      expect(h.wireGuard.reconnectCalls, 6);
      expect(h.app.vpnStatus, VpnStatus.connected);
      h.app.dispose();
    });
  }

  testWidgets('a network hint during an earlier attempt keeps the pace', (
    tester,
  ) async {
    final h = await _start(connected: true, now: tester.binding.clock.now);
    final gate = Completer<void>();
    h.wireGuard
      ..outage = true
      ..connected = false
      ..reconnectGate = gate;
    while (h.wireGuard.reconnectCalls < 1) {
      await _elapse(tester, _second);
    }
    await h.window.listener!(WindowsConnectivityEvent.networkAvailable);
    gate.complete();
    await tester.pump();
    await _elapse(tester, const Duration(seconds: 5));
    expect(h.wireGuard.reconnectCalls, 1);
    await _elapse(tester, _second);
    expect(h.wireGuard.reconnectCalls, 2);
    h.app.dispose();
  });
}

void _tests() {
  testWidgets('a stop outside the application is settled as a Disconnect', (
    tester,
  ) async {
    final h = await _start(connected: true);
    expect(h.app.vpnStatus, VpnStatus.connected);
    int traced() => DiagnosticLog.recentLines
        .where((line) => line.contains(' event=stopped_outside_app'))
        .length;
    final before = traced();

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
      expect(traced(), before + 1);
    } else {
      // Windows has no such stop: the interruption is reconnected.
      expect(traced(), before);
      expect(h.app.stoppedOutsideApp, isFalse);
      await _elapse(tester, const Duration(seconds: 4));
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.wireGuard.prepares, [false]);
      expect(h.app.vpnStatus, VpnStatus.connected);
    }
    h.app.dispose();
  });

  testWidgets('a Disconnect that macOS did not save says how to get the '
      'network back', (tester) async {
    for (final saved in [true, false]) {
      final h = await _start(connected: true);
      if (!saved) {
        h.wireGuard.disconnectError = PlatformException(
          code: 'network_protection_failed',
          details: {'stage': 'on_demand_disable', 'os_error': 5},
        );
      }
      await _runCommand(tester, h.app.disconnectVpn());

      expect(h.wireGuard.connected, isFalse);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(
        h.app.errorMessage,
        !saved && PlatformFeatures.systemVpnControls
            ? allOf(contains('kill switch'), contains('Réglages Système > VPN'))
            : isNull,
      );
      h.app.dispose();
    }
  });

  testWidgets('a sign-out or a removal that macOS did not save says it too', (
    tester,
  ) async {
    for (final removal in [null, false, true]) {
      final h = await _start(connected: true);
      h.wireGuard.disconnectError = PlatformException(
        code: 'network_protection_failed',
        details: {'stage': 'on_demand_disable', 'os_error': 5},
      );
      await _runCommand(tester, switch (removal) {
        null => h.app.signOut(),
        false => h.app.revokeDevice(h.app.devices.single),
        true => h.app.signOutAndForgetDevice(),
      });

      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.profile, removal == false ? isNotNull : isNull);
      final notice = PlatformFeatures.systemVpnControls
          ? contains('Réglages Système > VPN')
          : isNull;
      expect(h.app.errorMessage, notice);
      expect(h.app.killSwitchReleaseNotice, notice);
      h.app.dispose();
    }
  });

  testWidgets('a kill switch saved off by a later stop is not mentioned any '
      'more', (tester) async {
    final h = await _start(connected: true);
    h.wireGuard.disconnectError = PlatformException(
      code: 'network_protection_failed',
      details: {'stage': 'on_demand_disable', 'os_error': 5},
    );
    await _runCommand(tester, h.app.disconnectVpn());
    await _runCommand(tester, h.app.quickConnect());
    expect(h.app.vpnStatus, VpnStatus.connected);
    await _runCommand(tester, h.app.signOut());
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    expect(h.app.errorMessage, isNull);
    expect(h.app.killSwitchReleaseNotice, isNull);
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
    // No session is left on macOS: a full connection follows, marked as not
    // asked by the user.
    expect(h.wireGuard.connects, PlatformFeatures.isMacOS ? [true] : isEmpty);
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

  // Behind each state, what the extension reports if it answers: any change
  // seen here would come from a read without an answer.
  for (final (state, killSwitch, latched, status, message) in [
    (
      'a blocked window',
      true,
      false,
      VpnStatus.blocked,
      contains('Le kill switch bloque toujours'),
    ),
    (
      'a partial protection',
      false,
      false,
      VpnStatus.error,
      contains('Des protections partielles restent actives'),
    ),
    (
      'a failed connection over a stop made outside the application',
      true,
      true,
      VpnStatus.error,
      startsWith('Une erreur WireGuard'),
    ),
  ]) {
    testWidgets('an unanswered read retains control without stale proof in $state', (
      tester,
    ) async {
      final h = await _start(
        standby: !latched,
        killSwitch: killSwitch,
        latched: latched,
        automaticReconnect: false,
      );
      if (latched) {
        // Refused before the runner forgets the stop.
        h.wireGuard.prepareFails = true;
        await _runCommand(tester, h.app.quickConnect());
      }
      final shown = h.app.errorMessage;
      final outside = h.app.stoppedOutsideApp;
      final prepares = h.wireGuard.prepares.length;
      void expectUnchanged() {
        expect(h.app.vpnStatus, status);
        expect(h.app.errorMessage, shown);
        expect(h.app.stoppedOutsideApp, outside);
        expect(h.app.requiresExplicitDisconnect, !latched);
        expect(h.app.isConnectionBusy, isFalse);
      }

      expect(shown, message);
      expectUnchanged();
      await _elapse(tester, const Duration(seconds: 9));
      expectUnchanged();
      for (final (wireGuard, openVpn) in [
        (true, false),
        (false, true),
        (true, true),
      ]) {
        h.wireGuard.hung = wireGuard;
        h.openVpn.hung = openVpn;
        await _elapse(tester, const Duration(minutes: 1));
        if (PlatformFeatures.isMacOS && !latched) {
          expect(h.app.vpnStatus, VpnStatus.error);
          expect(h.app.errorMessage, contains('ne peut pas être confirmé'));
          expect(h.app.confirmedBlockingProtection, isFalse);
          expect(h.app.retainedProtectionIsPartial, isFalse);
          expect(h.app.stoppedOutsideApp, outside);
          expect(h.app.requiresExplicitDisconnect, isTrue);
          expect(h.app.isConnectionBusy, isFalse);
        } else {
          expectUnchanged();
        }
        // A complete read restores the same confirmed state and message.
        h.wireGuard.hung = false;
        h.openVpn.hung = false;
        await _elapse(tester, const Duration(seconds: 9));
        expectUnchanged();
      }
      expect(h.wireGuard.prepares, hasLength(prepares));
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connects, isEmpty);
      expect(h.wireGuard.disconnectCalls, 0);
      h.app.dispose();
    });
  }

  testWidgets('a partial protection that ended is not shown any more', (
    tester,
  ) async {
    final h = await _start(
      standby: true,
      killSwitch: false,
      automaticReconnect: false,
    );
    expect(h.app.vpnStatus, VpnStatus.error);
    h.wireGuard.protectionActive = false;
    await _elapse(tester, const Duration(seconds: 5));

    // The idle observer is macOS only.
    final followed = PlatformFeatures.systemVpnControls;
    expect(
      h.app.vpnStatus,
      followed ? VpnStatus.disconnected : VpnStatus.error,
    );
    expect(h.app.requiresExplicitDisconnect, !followed);
    expect(h.wireGuard.connects, isEmpty);
    expect(h.wireGuard.disconnectCalls, 0);
    h.app.dispose();
  });

  testWidgets('a retained protection that does not block starts no full '
      'connection', (tester) async {
    final h = await _start(
      standby: true,
      killSwitch: false,
      cacheAvailable: false,
    );
    await _elapse(tester, _allReconnectDelays);
    // On macOS, each attempt finds nothing to resume from. Windows leaves
    // this protection to the user.
    expect(
      h.wireGuard.reconnectCalls,
      PlatformFeatures.isMacOS ? greaterThanOrEqualTo(5) : 0,
    );
    expect(h.wireGuard.connects, isEmpty);
    expect(h.wireGuard.disconnectCalls, 0);
    expect(h.app.vpnStatus, VpnStatus.error);
    expect(h.app.errorMessage, contains('Des protections partielles'));
    // The window says so and offers the way out.
    expect(h.app.canDisconnectVpn, isTrue);
    await _runCommand(tester, h.app.disconnectVpn());
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    h.app.dispose();
  });

  // FuzeVPN put in the Trash with its kill switch on, then installed again:
  // the rule is still on, and macOS has not allowed the extension again. The
  // runner reports the block once no session answered for a while.
  testWidgets('a rule left on with no extension is released by its OpenVPN '
      'owner, signed out too', (tester) async {
    for (final signedIn in [true, false]) {
      final h = await _start(
        signedIn: signedIn,
        automaticReconnect: false,
        extensionError: 'extension_approval_required',
      );
      expect(h.app.profile, signedIn ? isNotNull : isNull);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.errorMessage, isNull);
      h.openVpn.protectionActive = true;
      await _elapse(tester, const Duration(seconds: 5));

      if (PlatformFeatures.systemVpnControls) {
        expect(h.app.vpnStatus, VpnStatus.blocked);
        // What to do, and a way out: the sign-in window closes for it.
        expect(h.app.errorMessage, extensionApprovalRequiredMessage);
        expect(h.app.requiresExplicitDisconnect, isTrue);
        await _runCommand(tester, h.app.disconnectVpn());
        expect(h.openVpn.disconnectCalls, 1);
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        expect(h.app.errorMessage, isNull);
      } else {
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        expect(h.app.errorMessage, isNull);
      }
      h.app.dispose();
    }
  });

  testWidgets('a block with its extension in place keeps the usual notice', (
    tester,
  ) async {
    final h = await _start(automaticReconnect: false);
    h.wireGuard.protectionActive = true;
    await _elapse(tester, const Duration(seconds: 5));
    expect(
      h.app.errorMessage,
      PlatformFeatures.systemVpnControls
          ? contains('Le kill switch bloque toujours')
          : isNull,
    );
    h.app.dispose();
  });

  testWidgets('the diagnostic names a block without a session on Windows only', (
    tester,
  ) async {
    final h = await _start(standby: true, automaticReconnect: false);
    final macOS = PlatformFeatures.isMacOS;
    if (macOS) {
      // A start that failed under the kill switch: no session answers its
      // rule, and nothing confirms that macOS blocks.
      h.wireGuard
        ..protectionActive = false
        ..blockedWithoutSession = true;
      await _elapse(tester, const Duration(seconds: 5));
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.requiresExplicitDisconnect, isTrue);
    }
    // The runner then sends an empty snapshot: only the setting of the
    // window is added to it, under its own name on macOS.
    h.app.diagnosticResults = {
      'runtime': {'presence': 'absent'},
      'snapshot': {
        if (macOS)
          'local_kill_switch_requested': true
        else
          'kill_switch_requested': true,
      },
      'checks': [
        {'id': 'kill_switch', 'result': 'skipped'},
      ],
    };
    expect(
      h.app.diagnosticChecks.single.note,
      macOS ? isNull : 'Trafic bloqué par le kill switch',
    );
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

  for (final automaticReconnect in [true, false]) {
    final setting =
        'automatic reconnection ${automaticReconnect ? 'on' : 'off'}';

    testWidgets('a standby restored after a connection that failed is shown '
        'blocked ($setting)', (tester) async {
      final h = await _start(automaticReconnect: automaticReconnect);
      h.wireGuard.crashDuringConnect = true;
      await _runCommand(tester, h.app.quickConnect());
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.requiresExplicitDisconnect, isFalse);
      // On-demand starts the extension again, with its kill switch.
      h.wireGuard
        ..protectionActive = true
        ..outage = true;
      await _elapse(tester, const Duration(seconds: 5));

      if (!PlatformFeatures.systemVpnControls) {
        expect(h.app.vpnStatus, VpnStatus.error);
        h.app.dispose();
        return;
      }
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.requiresExplicitDisconnect, isTrue);
      expect(h.app.canDisconnectVpn, isTrue);
      expect(
        h.app.errorMessage,
        'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.',
      );
      final reconnects = h.wireGuard.reconnectCalls;
      h.wireGuard.outage = false;
      await _elapse(tester, const Duration(seconds: 10));
      expect(
        h.wireGuard.reconnectCalls,
        automaticReconnect ? greaterThan(reconnects) : reconnects,
      );
      expect(
        h.app.vpnStatus,
        automaticReconnect ? VpnStatus.connected : VpnStatus.blocked,
      );
      h.app.dispose();
    });
  }

  testWidgets('a standby restored after an attempt that could not prepare is '
      'shown blocked', (tester) async {
    final h = await _start(connected: true);
    h.wireGuard
      ..connected = false
      ..protectionActive = false
      ..prepareFails = true;
    // The next attempt is far enough to see the state between two of them.
    while (h.wireGuard.prepares.length < 4) {
      await tester.pump(_second);
    }
    await _elapse(tester, _second);
    expect(h.app.vpnStatus, VpnStatus.error);
    h.wireGuard.protectionActive = true;
    await _elapse(tester, const Duration(seconds: 5));

    expect(h.wireGuard.prepares, hasLength(4));
    expect(
      h.app.vpnStatus,
      PlatformFeatures.systemVpnControls ? VpnStatus.blocked : VpnStatus.error,
    );
    h.app.dispose();
  });

  testWidgets('a partial protection after an error starts no session', (
    tester,
  ) async {
    final h = await _start(killSwitch: false);
    h.wireGuard.crashDuringConnect = true;
    await _runCommand(tester, h.app.quickConnect());
    expect(h.app.vpnStatus, VpnStatus.error);
    final prepares = h.wireGuard.prepares.length;
    h.wireGuard.protectionActive = true;
    await _elapse(tester, _allReconnectDelays);
    expect(h.app.vpnStatus, VpnStatus.error);
    expect(h.wireGuard.prepares, hasLength(prepares));
    expect(h.wireGuard.reconnectCalls, 0);
    h.app.dispose();
  });

  testWidgets('a session that ends after a Disconnect that failed ends it', (
    tester,
  ) async {
    final h = await _start(standby: true, automaticReconnect: false);
    expect(h.app.vpnStatus, VpnStatus.blocked);
    h.wireGuard.failDisconnect = true;
    await _runCommand(tester, h.app.disconnectVpn());
    expect(h.app.vpnStatus, VpnStatus.blocked);
    expect(h.app.errorMessage, contains('Réessayez la déconnexion.'));
    // The session ends all the same, a little later.
    h.wireGuard
      ..failDisconnect = false
      ..protectionActive = false;
    final prepares = h.wireGuard.prepares.length;
    await _elapse(tester, const Duration(seconds: 5));

    if (PlatformFeatures.systemVpnControls) {
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.errorMessage, isNull);
    } else {
      expect(h.app.vpnStatus, VpnStatus.blocked);
    }
    await _elapse(tester, _allReconnectDelays);
    expect(h.wireGuard.prepares, hasLength(prepares));
    expect(h.wireGuard.connectCalls, 0);
    h.app.dispose();
  });

  final accountStops = <String, Future<void> Function(_Harness)>{
    'the removal of this computer': (h) =>
        h.app.revokeDevice(h.app.devices.single),
    'a sign-out': (h) => h.app.signOut(),
    'a sign-out that keeps the saved session': (h) {
      h.store.failClearToken = true;
      return h.app.signOut();
    },
    'a sign-out that forgets this computer': (h) =>
        h.app.signOutAndForgetDevice(),
  };
  for (final MapEntry(key: way, value: stop) in accountStops.entries) {
    for (final tunnel in [true, false]) {
      testWidgets('a ${tunnel ? 'tunnel' : 'standby'} that ends after $way '
          'failed to stop it ends it', (tester) async {
        final h = await _start(connected: true);
        h.wireGuard
          ..failDisconnect = true
          ..connected = tunnel;
        await _runCommand(tester, stop(h));
        expect(
          h.app.vpnStatus,
          tunnel ? VpnStatus.connected : VpnStatus.blocked,
        );
        h.wireGuard
          ..failDisconnect = false
          ..connected = false
          ..protectionActive = false;
        await _elapse(tester, _dropConfirmed);

        if (tunnel || PlatformFeatures.systemVpnControls) {
          expect(h.app.vpnStatus, VpnStatus.disconnected);
          expect(h.app.errorMessage, isNull);
        } else {
          expect(h.app.vpnStatus, VpnStatus.blocked);
        }
        await _elapse(tester, _allReconnectDelays);
        expect(h.wireGuard.prepares, isEmpty);
        expect(h.wireGuard.reconnectCalls, 0);
        expect(h.wireGuard.connectCalls, 0);
        h.app.dispose();
      });
    }
  }

  for (final outcome in [
    'the session ends',
    'the tunnel comes back',
    'a replacement tunnel starts',
  ]) {
    testWidgets('after an extension that hung and a Disconnect that failed, '
        '$outcome is seen', (tester) async {
      final h = await _start(connected: true);
      h.wireGuard.hung = true;
      await _elapse(tester, const Duration(seconds: 17));
      expect(h.app.vpnStatus, VpnStatus.error);
      // It answers again, without its tunnel, but refuses to stop.
      h.wireGuard
        ..hung = false
        ..connected = false
        ..failDisconnect = true;
      await _runCommand(tester, h.app.disconnectVpn());
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.canDisconnectVpn, isTrue);

      final ends = outcome == 'the session ends';
      final replacement = outcome == 'a replacement tunnel starts';
      h.wireGuard
        ..sessionGeneration = replacement ? 'next' : 'session'
        ..connected = !ends
        ..protectionActive = !ends;
      await _elapse(tester, const Duration(seconds: 5));
      if (PlatformFeatures.systemVpnControls) {
        expect(
          h.app.vpnStatus,
          ends ? VpnStatus.disconnected : VpnStatus.connected,
        );
        expect(
          h.app.errorMessage,
          ends || replacement ? isNull : contains('Réessayez la déconnexion.'),
        );
        if (!ends) {
          expect(
            h.app.trafficSampleKey.generation,
            h.wireGuard.sessionGeneration,
          );
        }
      }
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.wireGuard.reconnectCalls, 0);
      h.app.dispose();
    });
  }

  for (final outcome in ['the session ends', 'the tunnel comes back']) {
    testWidgets('a Disconnect whose outcome nothing confirmed is settled once '
        '$outcome', (tester) async {
      final h = await _start(standby: true, automaticReconnect: false);
      h.wireGuard
        ..hung = true
        ..failDisconnect = true;
      await _runCommand(tester, h.app.disconnectVpn());
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.canDisconnectVpn, isTrue);

      final ends = outcome == 'the session ends';
      h.wireGuard
        ..hung = false
        ..connected = !ends
        ..protectionActive = !ends;
      await _elapse(tester, const Duration(seconds: 9));
      if (PlatformFeatures.systemVpnControls) {
        expect(
          h.app.vpnStatus,
          ends ? VpnStatus.disconnected : VpnStatus.connected,
        );
        expect(
          h.app.errorMessage,
          ends ? isNull : contains('Réessayez la déconnexion.'),
        );
      }
      await _elapse(tester, _allReconnectDelays);
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.wireGuard.reconnectCalls, 0);
      h.app.dispose();
    });
  }

  testWidgets('an unavailable standby loses its proof on the first observation',
      (tester) async {
    if (!PlatformFeatures.isMacOS) {
      markTestSkipped('Only macOS reports the standby protection state.');
      return;
    }
    final h = await _start(standby: true, automaticReconnect: false);
    try {
      expect(h.app.confirmedBlockingProtection, isTrue);
      h.wireGuard
        ..protectionActive = false
        ..hung = true;
      await h.app.checkTunnelHealthNow();
      expect(h.app.confirmedBlockingProtection, isFalse);
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.errorMessage, contains('ne peut pas être confirmé'));
      await _elapse(tester, const Duration(minutes: 2));
      expect(h.app.confirmedBlockingProtection, isFalse);
      expect(h.app.requiresExplicitDisconnect, isTrue);
      expect(h.app.canDisconnectVpn, isTrue);
      h.wireGuard.hung = false;
      await h.app.checkTunnelHealthNow();
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.requiresExplicitDisconnect, isFalse);
    } finally {
      h.app.dispose();
    }
  });

  testWidgets('a scoped standby can replace a missing cached profile', (
    tester,
  ) async {
    if (!PlatformFeatures.isMacOS) {
      markTestSkipped('Only macOS restores a scoped standby.');
      return;
    }
    final h = await _start(
      standby: true,
      cacheAvailable: false,
      excludesRange: true,
    );
    try {
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.wireGuard.connectCalls, 1);
      expect(h.wireGuard.disconnectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.tunnelHasExceptions, isTrue);
      await _elapse(tester, const Duration(minutes: 6));
      expect(h.wireGuard.reconnectCalls, 1);
      expect(h.wireGuard.connectCalls, 1);
    } finally {
      h.app.dispose();
    }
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

  testWidgets('a blocking session of a Disconnect that an earlier launch did '
      'not finish is never resumed', (tester) async {
    if (PlatformFeatures.isWindows) {
      markTestSkipped('Only the macOS runner finishes an earlier Disconnect.');
      return;
    }
    final h = await _start(standby: true, latched: true, autoConnect: true);

    expect(h.wireGuard.prepares, everyElement(isTrue));
    expect(h.wireGuard.reconnectCalls, 0);
    expect(h.wireGuard.connects, isEmpty);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    expect(h.app.requiresExplicitDisconnect, isFalse);
    expect(h.app.errorMessage, isNull);
    await _elapse(tester, _allReconnectDelays);
    expect(h.wireGuard.reconnectCalls, 0);
    expect(h.wireGuard.connects, isEmpty);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    h.app.dispose();
  });

  testWidgets('the menu bar reports no interruption for a stop outside the '
      'application', (tester) async {
    _mockTray();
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

  group('the session of another macOS account', () {
    testWidgets('is shown as such, and only the user stops it', (tester) async {
      final h = await _start(
        connected: true,
        ofAnotherAccount: true,
        sessionKillSwitch: false,
      );
      expect(h.app.vpnStatus, VpnStatus.connected);
      if (!PlatformFeatures.sharedVpnConfiguration) {
        // The Windows service keeps it to the other user session.
        expect(h.app.runtimeOwnedByAnotherUser, isTrue);
        expect(h.app.usesAnotherAccountsVpn, isFalse);
        expect(h.app.canDisconnectVpn, isFalse);
        h.app.dispose();
        return;
      }
      expect(h.app.usesAnotherAccountsVpn, isTrue);
      expect(h.app.runtimeOwnedByAnotherUser, isFalse);
      expect(h.app.errorMessage, isNull);
      // This account's kill switch is on, that of the session is not.
      expect(h.app.anotherAccountsVpnLacksKillSwitch, isTrue);
      expect(h.app.canDisconnectVpn, isTrue);

      await _runCommand(tester, h.app.disconnectVpn());
      expect(h.wireGuard.disconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.usesAnotherAccountsVpn, isFalse);

      await _runCommand(tester, h.app.quickConnect());
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.usesAnotherAccountsVpn, isFalse);
      h.app.dispose();
    });

    testWidgets('is not replaced after a wake, nor resumed once it is gone', (
      tester,
    ) async {
      final h = await _start();
      await _runCommand(tester, h.app.quickConnect());
      expect(h.app.vpnStatus, VpnStatus.connected);
      final location = h.app.tunnelLocationId;
      expect(location, isNotNull);
      h.wireGuard
        ..prepares.clear()
        ..connects.clear();
      // This window stays open behind the desktop of the other account.
      h.wireGuard.ownedByAnotherUser = true;
      await _elapse(tester, const Duration(seconds: 17));
      if (!PlatformFeatures.sharedVpnConfiguration) {
        expect(h.app.tunnelLocationId, location);
        h.app.dispose();
        return;
      }
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.usesAnotherAccountsVpn, isTrue);
      // Never the location of this account's own tunnel.
      expect(h.app.tunnelLocationId, isNull);

      await h.window.listener!(WindowsConnectivityEvent.systemResumed);
      await _elapse(tester, _allReconnectDelays);
      expect(h.app.vpnStatus, VpnStatus.connected);
      h.wireGuard
        ..connected = false
        ..protectionActive = false;
      await _elapse(tester, _allReconnectDelays);
      expect(h.app.vpnStatus, VpnStatus.disconnected);
      expect(h.app.usesAnotherAccountsVpn, isFalse);
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connects, isEmpty);
      h.app.dispose();
    });

    testWidgets('that came up unseen ends the attempt that finds it', (
      tester,
    ) async {
      final h = await _start(connected: true);
      // A wake arms an attempt, and the other account connects before it.
      await h.window.listener!(WindowsConnectivityEvent.systemResumed);
      h.wireGuard.ownedByAnotherUser = true;
      await _elapse(tester, _allReconnectDelays);
      expect(h.app.vpnStatus, VpnStatus.connected);
      if (PlatformFeatures.sharedVpnConfiguration) {
        expect(h.app.usesAnotherAccountsVpn, isTrue);
        expect(h.app.errorMessage, isNull);
        expect(h.wireGuard.prepares, isEmpty);
        expect(h.wireGuard.reconnectCalls, 0);
      }
      h.app.dispose();
    });

    testWidgets('waiting behind its kill switch is replaced only on request', (
      tester,
    ) async {
      final h = await _start(standby: true, ofAnotherAccount: true);
      if (!PlatformFeatures.sharedVpnConfiguration) {
        expect(h.app.runtimeOwnedByAnotherUser, isTrue);
        h.app.dispose();
        return;
      }
      await _elapse(tester, _allReconnectDelays);
      expect(h.app.vpnStatus, VpnStatus.blocked);
      expect(h.app.usesAnotherAccountsVpn, isTrue);
      expect(h.wireGuard.prepares, isEmpty);
      expect(h.wireGuard.reconnectCalls, 0);
      expect(h.wireGuard.connects, isEmpty);
      expect(h.app.canRetryConnection, isTrue);
      expect(h.app.canDisconnectVpn, isTrue);

      await _runCommand(tester, h.app.retryConnection());
      expect(h.wireGuard.prepares, isNotEmpty);
      expect(h.wireGuard.prepares, isNot(contains(true)));
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.usesAnotherAccountsVpn, isFalse);
      h.app.dispose();
    });

    testWidgets('survives the sign-out of this one', (tester) async {
      for (final ofAnotherAccount in [true, false]) {
        final h = await _start(
          connected: true,
          ofAnotherAccount: ofAnotherAccount,
        );
        await _runCommand(tester, h.app.signOut());
        expect(h.app.profile, isNull);
        if (PlatformFeatures.sharedVpnConfiguration && ofAnotherAccount) {
          expect(h.wireGuard.disconnectCalls, 0);
          expect(h.app.vpnStatus, VpnStatus.connected);
          expect(h.app.usesAnotherAccountsVpn, isTrue);
          expect(h.app.canDisconnectVpn, isTrue);
          expect(h.app.errorMessage, isNull);
          // Nobody here stopped it: its end is still told.
          h.wireGuard
            ..connected = false
            ..protectionActive = false;
          await _elapse(tester, _dropConfirmed);
          expect(h.app.vpnStatus, VpnStatus.disconnected);
          expect(h.app.errorMessage, contains('s’est interrompue'));
        } else {
          expect(h.wireGuard.disconnectCalls, 1);
        }
        h.app.dispose();
      }
    });

    testWidgets('a Disconnect made from another account holds', (tester) async {
      if (PlatformFeatures.isWindows) {
        markTestSkipped('Only macOS shares the VPN configuration.');
        return;
      }
      for (final killSwitch in [true, false]) {
        final h = await _start(connected: true, killSwitch: killSwitch);
        h.wireGuard
          ..connected = false
          ..protectionActive = false
          ..endedByAnotherAccount = true;
        await _elapse(tester, _allReconnectDelays);
        expect(h.app.vpnStatus, VpnStatus.disconnected);
        expect(h.wireGuard.connected, isFalse);
        expect(h.app.errorMessage, isNull);
        // One attempt, which the runner refused.
        expect(h.wireGuard.prepares, killSwitch ? [true] : isEmpty);
        expect(h.wireGuard.connects, killSwitch ? isEmpty : [true]);
        h.app.dispose();
      }
    });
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
