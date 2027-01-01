// SPDX-License-Identifier: MPL-2.0
// macOS: the engine of a tunnel whose server no longer answers goes on, and
// its routes take the requests to the FuzeVPN service with the rest of the
// traffic. Another server chosen meanwhile must be reached all the same.
// Synthetic values only.
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/amneziawg_models.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/desktop_platforms.dart';
import 'support/device_server.dart';

const _preferences = [
  VpnProtocolPreference.openVpn,
  VpnProtocolPreference.wireGuard,
  VpnProtocolPreference.amneziaWg,
  VpnProtocolPreference.stealth,
  VpnProtocolPreference.automatic,
];

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  for (final preference in _preferences) {
    group('${preference.name}:', () {
      testWidgets('a server chosen in the blocked window is connected to '
          'without the automatic reconnection', (tester) async {
        final lab = await _connected(tester, preference, automatic: false);
        lab.server.silent.add(serverA.id);
        await _untilLost(tester, lab, VpnStatus.blocked);

        await _choose(tester, lab.app);
        await _elapse(tester, const Duration(seconds: 10));
        _expectOnB(lab);
        // Nothing lifted the kill switch on the way.
        expect(lab.session.releases, 0);
        lab.close();
      });

      for (final (wait, moment) in [
        (Duration.zero, 'at once'),
        (const Duration(seconds: 40), 'later'),
      ]) {
        testWidgets('without the kill switch, the attempts reach a server '
            'chosen $moment', (tester) async {
          final lab = await _connected(tester, preference, killSwitch: false);
          lab.server.silent.add(serverA.id);
          await _untilLost(tester, lab, VpnStatus.error);
          await _elapse(tester, wait);

          await _choose(tester, lab.app);
          await _elapse(tester, const Duration(seconds: 70));
          _expectOnB(lab);
          lab.close();
        });
      }

      for (final (another, atOnce, retry) in [
        (false, false, 'a retry of the same server'),
        (true, false, 'a retry of another server'),
        // It stops the engine of the lost tunnel first.
        (true, true, 'an immediate retry of another server'),
      ]) {
        testWidgets('$retry that meets the end of the account session leaves '
            'the native attempts', (tester) async {
          if (preference == VpnProtocolPreference.stealth) {
            markTestSkipped('Stealth needs a signed-in account to retry.');
            return;
          }
          final lab = await _refusedAtRetry(
            tester,
            preference,
            another,
            atOnce: atOnce,
          );
          await _elapse(tester, const Duration(minutes: 1));
          expect(lab.app.vpnStatus, VpnStatus.blocked);

          lab.server.silent.clear();
          await _elapse(tester, const Duration(minutes: 6));
          expect(lab.app.vpnStatus, VpnStatus.connected);
          expect(lab.app.tunnelLocationId, isNot(serverB.id));
          expect(
            lab.app.errorMessage,
            another
                ? 'Le changement de serveur n’a pas pu être effectué.'
                : isNull,
          );
          expect(lab.session.releases, 0);
          lab.close();
        });
      }

      for (final (command, connect) in [
        ('Connect', (AppController app) => app.quickConnect()),
        ('Try again', (AppController app) => app.retryConnection()),
      ]) {
        testWidgets('without the kill switch, a $command that fails in an '
            'outage does not end the attempts', (tester) async {
          final lab = await _connected(tester, preference, killSwitch: false);
          await _loseSession(tester, lab);
          await _run(tester, connect(lab.app));
          expect(lab.app.vpnStatus, isNot(VpnStatus.connected));
          expect(lab.app.reconnectsByItself, isTrue);

          await _elapse(tester, const Duration(minutes: 3));
          lab.session.outage = false;
          await _elapse(tester, const Duration(minutes: 5, seconds: 10));
          expect(lab.app.vpnStatus, VpnStatus.connected);
          expect(lab.app.tunnelLocationId, serverA.id);
          lab.close();
        });
      }

      for (final (name, stop) in [
        ('a Disconnect', (AppController app) => app.disconnectVpn()),
        (
          'the option turned off',
          (AppController app) => app.setAutomaticReconnect(false),
        ),
      ]) {
        testWidgets('without the kill switch, $name during a Connect between '
            'two attempts ends them', (tester) async {
          final lab = await _connected(tester, preference, killSwitch: false);
          await _loseSession(tester, lab);
          final connecting = lab.app.quickConnect();
          expect(lab.app.isConnectionCommandRunning, isTrue);
          await _run(tester, stop(lab.app));
          await _run(tester, connecting);
          expect(lab.app.vpnStatus, isNot(VpnStatus.connected));
          expect(lab.app.canDisconnectVpn, isFalse);

          lab.session.outage = false;
          await _elapse(tester, const Duration(minutes: 6));
          expect(lab.app.vpnStatus, isNot(VpnStatus.connected));
          expect(lab.session.up, isFalse);
          lab.close();
        });
      }

      testWidgets('signed in again after such a retry, the attempts reach the '
          'server chosen', (tester) async {
        final lab = await _refusedAtRetry(tester, preference, true);
        await _run(
          tester,
          lab.app.signIn(email: accountA.email, password: 'synthetic'),
        );
        expect(lab.app.profile, accountA);
        // As the window does. The service cannot be reached for a moment.
        lab.server.offline = true;
        await _run(tester, lab.app.retryConnection());
        expect(lab.app.vpnStatus, VpnStatus.blocked);
        lab.server.offline = false;
        await _elapse(tester, const Duration(minutes: 5));
        _expectOnB(lab);
        expect(lab.session.releases, 0);
        lab.close();
      });

      for (final killSwitch in [true, false]) {
        testWidgets('the attempts go on after one that failed on the server '
            'chosen (kill switch: $killSwitch)', (tester) async {
          final lab = await _connected(
            tester,
            preference,
            killSwitch: killSwitch,
          );
          await _failOnB(tester, lab);

          lab.server.silent.remove(serverB.id);
          await _elapse(tester, const Duration(minutes: 11));
          _expectOnB(lab);
          if (killSwitch) expect(lab.session.releases, 0);
          lab.close();
        });

        testWidgets('a change confirmed during an outage that ends meanwhile '
            'is carried out (kill switch: $killSwitch)', (tester) async {
          final lab = await _connected(
            tester,
            preference,
            killSwitch: killSwitch,
            automatic: false,
          );
          expect(
            await lab.app.prepareLocationChange(serverB),
            LocationChangePreparation.confirmationRequired,
          );
          lab.session.outage = true;
          await _untilLost(
            tester,
            lab,
            killSwitch ? VpnStatus.blocked : VpnStatus.error,
          );
          // The first request that needs the service waits for the network.
          lab.server.network = Completer();
          final confirmed = _confirm(lab.app);
          await _elapse(tester, const Duration(seconds: 3));
          lab.session.outage = false;
          lab.server.network!.complete();
          await _run(tester, confirmed);
          await _elapse(tester, const Duration(seconds: 30));

          _expectOnB(lab);
          if (killSwitch) expect(lab.session.releases, 0);
          lab.close();
        });

        testWidgets('a Disconnect during a change confirmed after the loss '
            'keeps the server confirmed (kill switch: $killSwitch)', (
          tester,
        ) async {
          final lab = await _connected(
            tester,
            preference,
            killSwitch: killSwitch,
            automatic: false,
          );
          await lab.app.prepareLocationChange(serverB);
          lab.server.silent.add(serverA.id);
          await _untilLost(
            tester,
            lab,
            killSwitch ? VpnStatus.blocked : VpnStatus.error,
          );
          lab.server.network = Completer();
          final confirmed = _confirm(lab.app);
          await _elapse(tester, const Duration(seconds: 1));
          expect(lab.app.isConnectionCommandRunning, isTrue);
          final stopped = lab.app.disconnectVpn();
          lab.server.network!.complete();
          await _run(tester, stopped);
          await _run(tester, confirmed);
          await _elapse(tester, const Duration(minutes: 6));

          expect(lab.app.vpnStatus, VpnStatus.disconnected);
          expect(lab.app.selectedLocation?.id, serverB.id);
          expect(lab.store.location, serverB.id);
          expect(lab.session.up, isFalse);
          lab.close();
        });

        for (final quiet in const [
          Duration(seconds: 20),
          Duration(minutes: 20),
        ]) {
          testWidgets('a confirmed change to a server silent for '
              '${quiet.inSeconds} s ends there (kill switch: $killSwitch)', (
            tester,
          ) async {
            final lab = await _connected(
              tester,
              preference,
              killSwitch: killSwitch,
            );
            lab.server.silent.add(serverB.id);
            expect(
              await lab.app.prepareLocationChange(serverB),
              LocationChangePreparation.confirmationRequired,
            );
            await _run(tester, _confirm(lab.app));
            await _elapse(tester, quiet);
            expect(
              lab.app.vpnStatus,
              killSwitch ? VpnStatus.blocked : VpnStatus.error,
            );

            lab.server.silent.clear();
            // The next quick attempt, or the next slow one.
            await _elapse(
              tester,
              quiet < const Duration(minutes: 2)
                  ? const Duration(seconds: 50)
                  : const Duration(minutes: 5, seconds: 10),
            );
            _expectOnB(lab);
            if (killSwitch) expect(lab.session.releases, 0);
            lab.close();
          });
        }

        testWidgets('a Disconnect after a change to a silent server ends the '
            'attempts (kill switch: $killSwitch)', (tester) async {
          final lab = await _connected(
            tester,
            preference,
            killSwitch: killSwitch,
          );
          lab.server.silent.add(serverB.id);
          await lab.app.prepareLocationChange(serverB);
          await _run(tester, _confirm(lab.app));
          await _elapse(tester, const Duration(seconds: 5));
          await _run(tester, lab.app.disconnectVpn());
          lab.server.silent.clear();
          await _elapse(tester, const Duration(minutes: 6));
          expect(lab.app.vpnStatus, VpnStatus.disconnected);
          expect(lab.session.up, isFalse);
          lab.close();
        });
      }
    });
  }

  for (final killSwitch in [true, false]) {
    testWidgets('so do those of Automatic where WireGuard is blocked '
        '(kill switch: $killSwitch)', (tester) async {
      final lab = await _connected(
        tester,
        VpnProtocolPreference.automatic,
        killSwitch: killSwitch,
        wireGuardBlocked: true,
      );
      expect(lab.app.activeProtocol, VpnProtocol.amneziaWg);
      await _failOnB(tester, lab);

      lab.server.silent.remove(serverB.id);
      await _elapse(tester, const Duration(minutes: 11));
      _expectOnB(lab);
      lab.close();
    });
  }

  // The attempts of Automatic end with Stealth, which the extension names
  // from then on. It still resumes the WireGuard connection.
  for (final ended in [false, true]) {
    testWidgets('a window opened again ${ended ? 'after' : 'before'} the end '
        'of the account session leaves the native attempts', (tester) async {
      final lab = await _connected(tester, VpnProtocolPreference.automatic);
      lab.server.silent.add(serverA.id);
      await _untilLost(tester, lab, VpnStatus.blocked);
      await _elapse(tester, const Duration(minutes: 1));
      expect(await lab.bridge.activeProtocol(), VpnProtocol.stealth);

      Never refuse() => throw refusal(401, 'unauthorized');
      if (ended) lab.server.beforeRequest['me'] = refuse;
      await _run(tester, lab.open().initialize());
      expect(lab.app.vpnStatus, VpnStatus.blocked);
      if (!ended) {
        expect(lab.app.profile, accountA);
        lab.server.beforeRequest['devices'] = refuse;
        await _run(tester, lab.app.refreshDevices());
      }
      expect(lab.app.accountSessionExpired, isTrue);
      await _elapse(tester, const Duration(minutes: 3));
      expect(lab.app.vpnStatus, VpnStatus.blocked);

      lab.server.silent.clear();
      await _elapse(tester, const Duration(minutes: 6));
      expect(lab.app.vpnStatus, VpnStatus.connected);
      expect(lab.app.activeProtocol, VpnProtocol.wireGuard);
      expect(lab.session.releases, 0);
      lab.close();
    });
  }

  for (final preference in [
    VpnProtocolPreference.wireGuard,
    VpnProtocolPreference.openVpn,
  ]) {
    for (final another in [false, true]) {
      testWidgets('the attempts go on with ${preference.name}, chosen instead '
          'of a blocked AmneziaWG (another server: $another)', (tester) async {
        final lab = await _connected(tester, VpnProtocolPreference.amneziaWg);
        lab.server.silent.add(serverA.id);
        await _untilLost(tester, lab, VpnStatus.blocked);
        await _elapse(tester, const Duration(minutes: 1));
        lab.session.outage = true;
        if (another) await _choose(tester, lab.app);
        expect(lab.app.canSwitchFromBlockedAmneziaWg, isTrue);

        await _run(tester, lab.app.chooseAmneziaWgAlternative(preference));
        expect(lab.app.vpnStatus, VpnStatus.blocked);
        await _elapse(tester, const Duration(minutes: 3));
        expect(lab.app.vpnStatus, VpnStatus.blocked);

        lab.session.outage = false;
        lab.server.silent.clear();
        await _elapse(tester, const Duration(minutes: 6));
        expect(lab.app.vpnStatus, VpnStatus.connected);
        expect(lab.app.activeProtocol?.name, preference.name);
        expect(lab.app.tunnelLocationId, (another ? serverB : serverA).id);
        expect(lab.app.errorMessage, isNull);
        expect(lab.session.releases, 0);
        lab.close();
      });
    }
  }

  testWidgets('a window opened again over a rule without a session keeps the '
      'protocol chosen', (tester) async {
    final lab = await _connected(tester, VpnProtocolPreference.amneziaWg);
    lab.close();
    lab.session
      ..suspend()
      ..end();
    lab.bridge.resumesNothing = true;
    await _run(tester, lab.open().initialize());
    lab.bridge.ruleUnanswered = true;
    await _elapse(tester, const Duration(seconds: 15));
    expect(lab.app.vpnStatus, VpnStatus.connected);
    expect(lab.app.activeProtocol, VpnProtocol.amneziaWg);
    lab.close();
  });

  testWidgets('the engine is left to its retries while the same server is '
      'wanted', (tester) async {
    final lab = await _connected(
      tester,
      VpnProtocolPreference.openVpn,
      automatic: false,
    );
    lab.server.silent.add(serverA.id);
    await _untilLost(tester, lab, VpnStatus.blocked);
    await _run(tester, lab.app.retryConnection());
    expect(lab.app.vpnStatus, VpnStatus.blocked);

    lab.server.silent.clear();
    await _elapse(tester, const Duration(seconds: 10));
    expect(lab.app.vpnStatus, VpnStatus.connected);
    expect(lab.app.tunnelLocationId, serverA.id);
    expect(lab.openVpn.importCalls, 1);
    lab.close();
  });
}

/// The tunnel to [serverA] is lost in an outage, and [serverB], chosen then,
/// does not answer the attempts that follow it.
Future<void> _failOnB(WidgetTester tester, _Lab lab) async {
  lab.server.offline = true;
  lab.server.silent.addAll({serverA.id, serverB.id});
  await _untilLost(
    tester,
    lab,
    lab.session.killSwitch ? VpnStatus.blocked : VpnStatus.error,
  );
  await _choose(tester, lab.app);
  lab.server.offline = false;
  await _elapse(tester, const Duration(minutes: 1));
  expect(lab.app.vpnStatus, isNot(VpnStatus.connected));
}

/// The tunnel is lost in an outage, and its session has ended.
Future<void> _loseSession(WidgetTester tester, _Lab lab) async {
  lab.session.outage = true;
  await _untilLost(tester, lab, VpnStatus.error);
  lab.session.end();
  for (var tick = 0; tick < 100 && !lab.app.reconnectsByItself; tick++) {
    await tester.pump(const Duration(milliseconds: 500));
  }
  expect(lab.app.reconnectsByItself, isTrue);
}

/// The tunnel to [serverA] is lost, and the retry of the user, of [another]
/// server or not, is the request that the service refuses: [atOnce], or after
/// a first automatic attempt, whose failure stops the engine of the tunnel.
Future<_Lab> _refusedAtRetry(
  WidgetTester tester,
  VpnProtocolPreference preference,
  bool another, {
  bool atOnce = false,
}) async {
  final lab = await _connected(tester, preference);
  lab.server.silent.add(serverA.id);
  await _untilLost(tester, lab, VpnStatus.blocked);
  if (!atOnce) await _elapse(tester, const Duration(seconds: 5));
  expect(lab.session.engine, atOnce ? isNotNull : isNull);
  expect(lab.app.vpnStatus, VpnStatus.blocked);
  if (another) await lab.app.prepareLocationChange(serverB);
  lab.server.beforeRequest['subscription'] = () =>
      throw refusal(401, 'unauthorized');
  await _run(tester, lab.app.retryConnection());
  await _elapse(tester, const Duration(seconds: 1));
  expect(lab.app.profile, isNull);
  expect(lab.app.accountSessionExpired, isTrue);
  expect(lab.app.vpnStatus, VpnStatus.blocked);
  return lab;
}

void _expectOnB(_Lab lab) {
  final app = lab.app;
  expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
  expect(app.tunnelLocationId, serverB.id);
  expect(app.selectedLocation?.id, serverB.id);
  expect(lab.store.location, serverB.id);
  expect(lab.computers.single.location, serverB.id);
  expect(app.errorMessage, isNull);
}

/// Chooses [serverB] in the window that lost its tunnel.
Future<void> _choose(WidgetTester tester, AppController app) async {
  expect(
    await app.prepareLocationChange(serverB),
    LocationChangePreparation.selectedLocally,
  );
  await _run(tester, app.retrySelectedLocationWhileBlocked(serverB));
}

/// Confirms the change to [serverB], as the window does.
Future<void> _confirm(AppController app) async {
  final outcome = await app.confirmLocationChange(serverB);
  if (outcome == LocationChangePreparation.selectedLocally) {
    await app.retrySelectedLocationWhileBlocked(serverB);
  }
}

Future<void> _elapse(WidgetTester tester, Duration total) async {
  const step = Duration(milliseconds: 500);
  for (var spent = Duration.zero; spent < total; spent += step) {
    await tester.pump(step);
  }
}

Future<void> _run(WidgetTester tester, Future<void> command) async {
  var done = false;
  unawaited(command.whenComplete(() => done = true));
  for (var tick = 0; tick < 300 && !done; tick++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
  expect(done, isTrue);
}

Future<void> _untilLost(WidgetTester tester, _Lab lab, VpnStatus lost) async {
  for (var tick = 0; tick < 100 && lab.app.activeProtocol != null; tick++) {
    await tester.pump(const Duration(milliseconds: 500));
  }
  expect(lab.app.vpnStatus, lost, reason: lab.app.errorMessage);
  expect(lab.session.engine, isNotNull);
}

Future<_Lab> _connected(
  WidgetTester tester,
  VpnProtocolPreference preference, {
  bool killSwitch = true,
  bool automatic = true,
  bool wireGuardBlocked = false,
}) async {
  final lab = _Lab()..session.killSwitch = killSwitch;
  lab.bridge.wireGuardBlocked = wireGuardBlocked;
  lab.openVpn.available = true;
  lab.store
    ..preference = preference == VpnProtocolPreference.automatic
        ? 'auto'
        : preference.name.toLowerCase()
    ..killSwitchSetting = killSwitch
    ..automaticReconnectSetting = automatic;
  final app = lab.open();
  await _run(tester, app.initialize());
  await _run(tester, app.selectLocation(serverA));
  await _run(tester, app.quickConnect());
  expect(app.vpnStatus, VpnStatus.connected, reason: app.errorMessage);
  expect(app.tunnelLocationId, serverA.id);
  // The 12 seconds after a connection in which network hints are ignored.
  await _elapse(tester, const Duration(seconds: 13));
  return lab;
}

/// The one session of the extension, and the engine that runs in it.
class _Session {
  _Session(this.server);

  final _Service server;
  bool killSwitch = true;

  /// No packet leaves this Mac.
  bool outage = false;

  /// The session exists, with a tunnel or a standby, for this family.
  VpnProtocol? owner;

  /// The family whose engine runs, and the server it was connected to.
  VpnProtocol? engine;
  String? _at;

  /// The extension has the last connection in memory, until its engine is
  /// stopped on request. Its restore record, or the saved profile of
  /// AmneziaWG, stays until a Disconnect.
  bool _cached = false;

  /// How often the session was ended.
  int releases = 0;

  bool get up => owner != null;

  String? get _deviceAt => server.accounts.firstOrNull?.location;

  bool get answers =>
      engine != null &&
      !outage &&
      !server.silent.contains(_at) &&
      _deviceAt == _at;

  /// The routes of a silent tunnel take the requests to the service. The
  /// relay, or the system without the kill switch, carries them otherwise.
  bool get holdsRequests => outage || engine != null && !answers;

  void prepare(VpnProtocol family) {
    if (killSwitch && engine == null) owner = family;
  }

  /// A connection stops the engine that runs. One that fails leaves the
  /// standby of the kill switch, or ends the session.
  Future<T> connect<T>(VpnProtocol family, Future<T> Function() attempt) async {
    engine = null;
    owner = family;
    try {
      if (outage || server.silent.contains(_deviceAt)) {
        throw PlatformException(
          code: family == VpnProtocol.openVpn
              ? 'openvpn_no_server_response'
              : 'tunnel_handshake_timeout',
        );
      }
      final result = await attempt();
      if (result == false) {
        if (!killSwitch) owner = null;
      } else {
        engine = family;
        _at = _deviceAt;
        _cached = true;
      }
      return result;
    } catch (_) {
      if (!killSwitch) owner = null;
      rethrow;
    }
  }

  /// Resumes the last connection. When the restore record fails, the
  /// extension answers as when it has none.
  Future<bool> resume(VpnProtocol last, Future<bool> Function() attempt) async {
    final fromRecord = !_cached && last != VpnProtocol.amneziaWg;
    try {
      return await connect(last.nativeOwner, attempt);
    } on PlatformException {
      if (fromRecord) return false;
      rethrow;
    }
  }

  void suspend() {
    engine = null;
    _cached = false;
  }

  void end() {
    if (owner != null) releases++;
    engine = owner = null;
  }

  NetworkProtectionStatus statusOf(VpnProtocol family) => owner != family
      ? const NetworkProtectionStatus(
          active: false,
          killSwitch: false,
          phase: 'inactive',
        )
      : NetworkProtectionStatus(
          active: true,
          killSwitch: killSwitch,
          killSwitchVerified: killSwitch,
          sessionGeneration: 'session',
          appliedSplitMode: 'off',
          hasRouteExceptions: false,
          phase: engine == null ? 'prepared' : 'tunnel',
        );
}

class _Service extends DeviceServer {
  late final _Session session = _Session(this);

  /// Holds the next request about the subscription until it completes.
  Completer<void>? network;

  @override
  bool get offline => super.offline || session.holdsRequests;

  @override
  Future<Subscription> subscription(String token) async {
    await network?.future;
    return super.subscription(token);
  }

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async => _change(
    await super.startLocationMigration(
      token: token,
      deviceId: deviceId,
      locationId: locationId,
    ),
    LocationMigrationStatus.draining,
  );

  LocationMigration? _followed;

  LocationMigration _change(
    LocationMigration from,
    LocationMigrationStatus status,
  ) => _followed = LocationMigration(
    migrationId: from.migrationId,
    deviceId: from.deviceId,
    sourceLocationId: from.sourceLocationId,
    targetLocationId: from.targetLocationId,
    status: status,
    retryAfterSeconds: 2,
  );

  @override
  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    if (offline) throw const SocketException('Simulated offline');
    return _change(_followed!, LocationMigrationStatus.ready);
  }
}

class _Lab extends DeviceLab {
  @override
  // ignore: overridden_fields
  final _Service server = _Service();
  @override
  // ignore: overridden_fields
  late final _Bridge bridge = _Bridge(server);
  @override
  // ignore: overridden_fields
  late final _OpenVpn openVpn = _OpenVpn(server);
  _Session get session => server.session;
}

class _Bridge extends DeviceBridge {
  _Bridge(_Service super.server) : _session = server.session;

  static const _family = VpnProtocol.wireGuard;
  final _Session _session;
  VpnProtocol _backend = VpnProtocol.wireGuard;

  /// The protocol of the last preparation or connection, also of one that
  /// failed: the extension names it, not that of the connection it resumes.
  VpnProtocol _named = VpnProtocol.wireGuard;

  /// The rule of the kill switch is on, and no session answers it: the runner
  /// names no protocol.
  bool ruleUnanswered = false;

  void _prepare(VpnProtocol backend) {
    if (_session.engine == null) _named = backend;
    _session.prepare(_family);
  }

  @override
  Future<bool> isConnected() async =>
      _session.engine == _family && _session.answers;
  @override
  Future<bool> isNetworkProtectionActive() async =>
      (await networkProtectionStatus()).active;
  @override
  Future<VpnProtocol?> activeProtocol() async =>
      _session.owner == _family ? _named : null;
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      ruleUnanswered && _session.owner == null
      ? const NetworkProtectionStatus(
          active: true,
          killSwitch: true,
          phase: 'prepared',
          blockedWithoutSession: true,
        )
      : _session.statusOf(_family);
  @override
  Future<void> prepareNetworkProtection() async =>
      _prepare(VpnProtocol.wireGuard);
  @override
  Future<void> prepareStealthConnection() async =>
      _prepare(VpnProtocol.stealth);
  @override
  Future<void> prepareAmneziaWgConnection() async =>
      _prepare(VpnProtocol.amneziaWg);

  @override
  Future<void> suspendForMigration() async {
    await super.suspendForMigration();
    _session.suspend();
  }

  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async {
    await super.resetAmneziaWgIdentity(accountId: accountId);
    if (_backend == VpnProtocol.amneziaWg) resumesNothing = true;
  }

  @override
  Future<void> disconnect() async {
    await super.disconnect();
    resumesNothing = true;
    _session.end();
  }

  Future<void> _start(VpnProtocol backend, Future<void> Function() connect) {
    _named = backend;
    return _session.connect(_family, () async {
      await connect();
      _backend = backend;
      resumesNothing = backend == VpnProtocol.stealth;
    });
  }

  /// With nothing to resume, the engine that runs is left alone.
  @override
  Future<bool> reconnect() async {
    if (resumesNothing) return super.reconnect();
    final resumed = await _session.resume(_backend, super.reconnect);
    if (resumed) _named = _backend;
    return resumed;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) =>
      _start(VpnProtocol.wireGuard, () => super.connect(configuration));
  @override
  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) => _start(
    VpnProtocol.stealth,
    () => super.connectStealth(
      configuration,
      accountId: accountId,
      clientPublicKey: clientPublicKey,
      attempt: attempt,
    ),
  );
  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) => _start(
    VpnProtocol.amneziaWg,
    () => super.connectAmneziaWg(configuration, accountId: accountId),
  );
}

class _OpenVpn extends DeviceOpenVpn {
  _OpenVpn(_Service server) : _session = server.session;

  static const _family = VpnProtocol.openVpn;
  final _Session _session;
  bool _resumable = false;

  @override
  Future<bool> isConnected() async =>
      _session.engine == _family && _session.answers;
  @override
  Future<bool> isNetworkProtectionActive() async => _session.owner == _family;
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      _session.statusOf(_family);
  @override
  Future<void> prepareNetworkProtection() async => _session.prepare(_family);

  @override
  Future<void> suspendForMigration() async => _session.suspend();

  @override
  Future<void> disconnect() async {
    await super.disconnect();
    _resumable = false;
    _session.end();
  }

  @override
  Future<bool> reconnect() => _session.resume(_family, () async => _resumable);
  @override
  Future<void> importAndConnect(OpenVpnActivation activation) =>
      _session.connect(_family, () async {
        await super.importAndConnect(activation);
        _resumable = true;
      });
}
