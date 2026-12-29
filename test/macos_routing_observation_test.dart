// SPDX-License-Identifier: MPL-2.0
// The two native channels sample one macOS VPN. All channel replies and
// storage below are synthetic. The controller and both bridges are real.
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/openvpn_bridge.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/wireguard_bridge.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';

class _Api extends ProbeApi {
  static const dual = Location(
    id: 'source',
    city: 'Source',
    countryCode: 'DE',
    displayName: 'Source',
    supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
  );

  static const destination = Location(
    id: 'target',
    city: 'Target',
    countryCode: 'DE',
    displayName: 'Target',
    supportedProtocols: {VpnProtocol.wireGuard, VpnProtocol.openVpn},
  );
  Completer<void>? holdDevices;
  bool readingDevices = false;

  @override
  Future<List<Location>> locations() async => [dual, destination];

  @override
  Future<Never> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async => throw UnsupportedError('No AmneziaWG profile in this fixture');

  @override
  Future<DeviceList> devices(String token) async {
    if (holdDevices != null) {
      readingDevices = true;
      await holdDevices!.future;
    }
    return const DeviceList(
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
}

class _Store extends ProbeStore {
  _Store([this.protocol = VpnProtocol.wireGuard]);
  final VpnProtocol protocol;

  @override
  Future<String?> vpnProtocol() async => protocol.name.toLowerCase();

  final writing = Completer<void>();
  final finish = Completer<void>();
  final choices = <String>[];
  bool refuseChoice = false;
  bool ipv4 = false;
  String split = SplitTunnelSettings.disabled.toStorageValue();

  @override
  Future<String?> menuBarIcon() async => null;
  @override
  Future<void> saveSelectedLocation(String value) async {
    await super.saveSelectedLocation(value);
    if (refuseChoice) throw PlatformException(code: 'storage_error');
    choices.add(value);
  }

  @override
  Future<bool> ipv4Only() async => ipv4;
  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async =>
      SplitTunnelSettings.tryParse(split)!;

  Future<void> _write() {
    writing.complete();
    return finish.future;
  }

  @override
  Future<void> saveSecuritySettings(SecuritySettings value) async {
    await _write();
    killSwitchSetting = value.killSwitch;
  }

  @override
  Future<void> saveIpv4Only(bool value) async {
    await _write();
    ipv4 = value;
  }

  @override
  Future<void> saveSplitTunnelSettings(SplitTunnelSettings value) async {
    await _write();
    split = value.toStorageValue();
  }
}

class _Session {
  final api = _Api();
  final stops = <MethodCall>[];
  VpnProtocol? owner;
  bool foreign = false;
  bool unrouted = false;
  bool failFirstRead = false;
  bool failRuntimeProbe = false;
  bool refuseStop = false;
  bool standby = false;
  bool silent = false;
  bool loseReply = false;
  bool confirmed = true;
  bool statusUnavailable = false;
  bool refuseHeldRead = false;
  final presenceReads = <bool>[];
  final reading = Completer<void>();
  Completer<void>? statusGate;
  void Function()? afterHealth;
  String generation = 'first';
  String? displayedGeneration;
  void Function()? afterWireGuardStatus;
  void Function()? afterDisconnect;
  void Function()? afterReconnect;
  VpnProtocol? afterConnect;
  final checking = Completer<void>();
  Completer<void>? health;
  final commands = <MethodCall>[];

  void install(VpnProtocol family) {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final channel = MethodChannel(
      PlatformFeatures.nativeChannel(family.name.toLowerCase()),
    );
    messenger.setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'isAvailable':
          return true;
        case 'isAmneziaWgAvailable':
          if (failRuntimeProbe) {
            throw PlatformException(code: 'runtime_status_unavailable');
          }
          return true;
        case 'getOrCreatePublicKey':
        case 'getOrCreateCsr':
          return 'synthetic';
        case 'isConnected':
          if (failFirstRead) {
            failFirstRead = false;
            throw PlatformException(code: 'runtime_status_unavailable');
          }
          if (health != null) {
            if (!checking.isCompleted) checking.complete();
            await health!.future;
          }
          final healthy = owner?.nativeOwner == family && !standby && !silent;
          if (healthy) afterHealth?.call();
          return healthy;
        case 'isNetworkProtectionActive':
          final present = owner?.nativeOwner == family;
          presenceReads.add(present);
          return present;
        case 'activeProtocol':
          return owner?.name.toLowerCase();
        case 'networkProtectionStatus':
          if (owner?.nativeOwner == family && statusGate != null) {
            if (!reading.isCompleted) reading.complete();
            await statusGate!.future;
            if (refuseHeldRead) {
              statusGate = null;
              throw PlatformException(code: 'runtime_status_unavailable');
            }
          }
          if (statusUnavailable) {
            throw PlatformException(code: 'runtime_status_unavailable');
          }
          final status = owner?.nativeOwner == family
              ? {
                  'active': true,
                  'phase': standby ? 'prepared' : 'tunnel',
                  'ownedByAnotherUser': foreign,
                  'killSwitch': !foreign,
                  'killSwitchVerified': confirmed && !foreign,
                  'sessionOwner': owner!.name.toLowerCase(),
                  'sessionGeneration':
                      displayedGeneration ?? '${owner!.name}-$generation',
                  if (confirmed) ...{
                    'appliedSplitMode': unrouted ? 'include' : 'off',
                    'appliedIpv4Only': unrouted,
                    'hasRouteExceptions': unrouted && !standby,
                  },
                  'splitTunnelRangesUnrouted': unrouted && !standby,
                }
              : {'active': false, 'phase': 'inactive', 'killSwitch': false};
          if (family == VpnProtocol.wireGuard) {
            afterWireGuardStatus?.call();
            afterWireGuardStatus = null;
          }
          return status;
        case 'disconnect':
          stops.add(call);
          if (!refuseStop) owner = null;
          afterDisconnect?.call();
          if (refuseStop) {
            throw PlatformException(code: 'runtime_status_unavailable');
          }
          return null;
        case 'reconnect':
          commands.add(call);
          owner = family;
          standby = false;
          afterReconnect?.call();
          return true;
        case 'prepareConnection':
        case 'suspendForMigration':
        case 'connect':
        case 'importAndConnect':
          commands.add(call);
          if (call.method != 'prepareConnection') {
            owner = afterConnect ?? family;
            if (loseReply) {
              throw PlatformException(code: 'broker_response_timeout');
            }
          }
          return null;
        default:
          return null;
      }
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
  }

  AppController create([_Store? store]) {
    install(VpnProtocol.wireGuard);
    install(VpnProtocol.openVpn);
    return AppController(
      api: api,
      store: store ?? _Store(),
      window: ProbeWindow(),
      wireguard: WireGuardBridge(),
      openVpn: OpenVpnBridge(),
    );
  }

  Future<AppController> launch([_Store? store]) async {
    final app = create(store);
    addTearDown(app.dispose);
    await app.initialize();
    return app;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  for (final setting in ['split', 'ipv4', 'kill']) {
    for (final saveFirst in [false, true]) {
      test(
        'a restored VPN and a $setting write (save first: $saveFirst)',
        () async {
          final store = _Store()..killSwitchSetting = false;
          final session = _Session();
          final app = await session.launch(store);
          final gate = Completer<void>();
          session
            ..owner = VpnProtocol.wireGuard
            ..health = gate;
          final observation = app.checkTunnelHealthNow();
          await session.checking.future;
          expect(app.canChangeNetworkProtection, isTrue);
          final save = switch (setting) {
            'split' => app.setSplitTunnel(
              SplitTunnelSettings.disabled.copyWith(
                enabled: true,
                mode: SplitTunnelMode.include,
                includedRanges: [SplitTunnelRange.tryParse('192.0.2.0/24')!],
              ),
            ),
            'ipv4' => app.setIpv4Only(true),
            _ => app.setKillSwitch(true),
          };
          await store.writing.future;
          expect(app.isConnectionBusy, isTrue);
          if (saveFirst) {
            store.finish.complete();
            await save;
          }
          gate.complete();
          await observation;
          if (!saveFirst) {
            store.finish.complete();
            await save;
          }
          expect(app.activeProtocol, VpnProtocol.wireGuard);
          expect(app.appliedTunnel?.appliedSplitMode, 'off');
          expect(app.appliedTunnel?.appliedIpv4Only, false);
          expect(
            app.splitTunnel.toStorageValue(),
            (await store.splitTunnelSettings()).toStorageValue(),
          );
          expect(app.ipv4OnlyEnabled, await store.ipv4Only());
          expect(
            app.killSwitchEnabled,
            (await store.securitySettings()).killSwitch,
          );
          expect(session.commands, isEmpty);
          await app.disconnectVpn();
          expect(app.vpnStatus, VpnStatus.disconnected);
          await app.toggleConnection();
          expect(app.vpnStatus, VpnStatus.connected);
          final connect = session.commands.lastWhere(
            (c) => c.method == 'connect',
          );
          final arguments = connect.arguments as Map;
          expect(arguments['killSwitch'], setting == 'kill');
          expect(arguments['ipv4Only'], setting == 'ipv4');
          expect(
            arguments['splitTunnelMode'],
            setting == 'split' ? 'include' : null,
          );
          if (setting == 'split') {
            expect(arguments['splitTunnelRoutes'], ['192.0.2.0/24']);
          }
        },
      );
    }
  }

  for (final foreign in [true, false]) {
    test(
      'a switch between status reads adopts only OpenVPN (foreign: $foreign)',
      () async {
        final session = _Session()
          ..owner = VpnProtocol.wireGuard
          ..foreign = !foreign;
        session.afterWireGuardStatus = () {
          session
            ..owner = VpnProtocol.openVpn
            ..foreign = foreign;
        };
        final app = await session.launch();
        for (var tick = 0; tick < 3; tick++) {
          expect(app.activeProtocol, VpnProtocol.openVpn);
          expect(app.appliedTunnel?.ownedByAnotherUser, foreign);
          expect(app.usesAnotherAccountsVpn, foreign);
          expect(app.anotherAccountsVpnLacksKillSwitch, foreign);
          await app.checkTunnelHealthNow();
        }
      },
    );
  }

  for (final family in [VpnProtocol.wireGuard, VpnProtocol.openVpn]) {
    for (final trigger in [
      'launch',
      'observe',
      'connect',
      'lost reply',
      'replay',
    ]) {
      Future<AppController> afterHealthyRead(
        _Session session,
        void Function() change,
      ) async {
        final connecting = trigger == 'connect' || trigger == 'lost reply';
        session
          ..owner = connecting ? null : family
          ..loseReply = trigger == 'lost reply'
          ..standby = trigger == 'replay';
        void once() {
          session.afterHealth = null;
          change();
        }

        if (trigger == 'launch' || trigger == 'replay') {
          session.afterHealth = once;
        }
        final app = session.create(_Store(family));
        addTearDown(app.dispose);
        final announced = <String?>[];
        app.addListener(() {
          // A listener can still see the previous session before the
          // controller has received any evidence of the change.
          if (app.vpnStatus == VpnStatus.connected &&
              (session.presenceReads.contains(false) ||
                  app.usesAnotherAccountsVpn)) {
            announced.add(app.appliedTunnel?.sessionGeneration);
          }
        });
        await app.initialize();
        if (trigger == 'observe') {
          session.afterHealth = once;
          await app.checkTunnelHealthNow();
        } else if (connecting) {
          session.afterHealth = once;
          await app.toggleConnection();
        }
        if (session.owner == null || session.silent) {
          expect(announced, isEmpty);
        } else {
          expect(announced, isNotEmpty);
          expect(announced, everyElement('${family.name}-replacement'));
        }
        return app;
      }

      test(
        '${family.name} rejects stale health after a negative presence read ($trigger)',
        () async {
          final session = _Session();
          final app = await afterHealthyRead(session, () {
            session
              ..owner = null
              ..statusUnavailable = true;
          });
          expect(session.presenceReads, isNotEmpty);
          expect(session.presenceReads, everyElement(false));
          expect(
            app.vpnStatus,
            trigger == 'lost reply' ? VpnStatus.error : VpnStatus.disconnected,
          );
          expect(app.activeProtocol, isNull);
          expect(app.tunnelLocationId, isNull);
        },
      );

      for (final silent in [true, false]) {
        test(
          '${family.name} checks the new account on $trigger (silent: $silent)',
          () async {
            final session = _Session();
            final app = await afterHealthyRead(session, () {
              session
                ..generation = 'replacement'
                ..foreign = true
                ..unrouted = true
                ..silent = silent;
            });
            for (var tick = 0; tick < 3; tick++) {
              expect(app.usesAnotherAccountsVpn, isTrue);
              expect(app.tunnelLocationId, isNull);
              expect(app.connectedAt, isNull);
              expect(
                app.vpnStatus,
                silent ? VpnStatus.error : VpnStatus.connected,
              );
              expect(app.activeProtocol, silent ? null : family);
              if (!silent) {
                expect(
                  app.appliedTunnel?.sessionGeneration,
                  '${family.name}-replacement',
                );
                expect(app.splitTunnelNotice, splitTunnelRangesUnroutedMessage);
              }
              await app.checkTunnelHealthNow();
            }
            expect(
              session.commands.where((c) => c.method == 'reconnect'),
              hasLength(trigger == 'replay' ? 1 : 0),
            );
          },
        );
      }
    }

    test('${family.name} checks health after a local plan change', () async {
      final session = _Session()..owner = family;
      final app = await session.launch(_Store(family));
      session.afterHealth = () {
        session
          ..afterHealth = null
          ..generation = 'replacement'
          ..silent = true;
      };
      await app.checkTunnelHealthNow();
      expect(app.activeProtocol, isNull);
      expect(app.confirmedBlockingProtection, isTrue);
    });

    test(
      '${family.name} settles a confirmed loss during a preference write',
      () async {
        final session = _Session()..owner = family;
        final store = _Store(family);
        final app = await session.launch(store);
        session.standby = true;
        await app.checkTunnelHealthNow();
        expect(app.vpnStatus, VpnStatus.connected);
        session.statusGate = Completer<void>();
        final observation = app.checkTunnelHealthNow();
        await Future.any([session.reading.future, observation]);
        expect(session.reading.isCompleted, isTrue);
        final save = app.setAutomaticReconnect(false);
        await Future.any([store.writing.future, save]);
        expect(store.writing.isCompleted, isTrue);
        session.statusGate!.complete();
        await observation;
        expect(app.confirmedBlockingProtection, isTrue);
        store.finish.complete();
        await save;
        expect(app.automaticReconnectEnabled, isFalse);
        expect(app.confirmedBlockingProtection, isTrue);
      },
    );

    for (final (standby, disable) in [
      (true, false),
      (false, false),
      (true, true),
    ]) {
      testWidgets(
        '${family.name} restores during a write (standby: $standby, disable: $disable)',
        (tester) async {
          final session = _Session()..owner = standby ? null : family;
          final store = _Store(family);
          final app = session.create(store);
          try {
            await app.initialize();
            if (!standby) await app.disconnectVpn();
            expect(app.vpnStatus, VpnStatus.disconnected);
            session
              ..owner = family
              ..standby = standby
              ..generation = 'replacement'
              ..health = Completer<void>();
            final observation = app.checkTunnelHealthNow();
            // A skipped observation or write must fail here, without waiting
            // indefinitely for a gate that nobody will reach.
            await tester.pump();
            expect(session.checking.isCompleted, isTrue);
            expect(app.canChangeNetworkProtection, isTrue);
            final save = disable
                ? app.setAutomaticReconnect(false)
                : app.setIpv4Only(true);
            await tester.pump();
            expect(store.writing.isCompleted, isTrue);
            session.health!.complete();
            await observation;
            expect(app.isConnectionBusy, isTrue);
            store.finish.complete();
            await save;
            expect(app.automaticReconnectEnabled, !disable);
            if (standby) {
              expect(app.confirmedBlockingProtection, isTrue);
            } else {
              expect(app.vpnStatus, VpnStatus.connected);
              session.owner = null;
              // Confirm the loss and give on-demand its three checks.
              for (var tick = 0; tick < 5; tick++) {
                await app.checkTunnelHealthNow();
              }
              expect(app.reconnectsByItself, isTrue);
            }
            await tester.pump(const Duration(seconds: 3));
            if (disable) {
              expect(session.commands, isEmpty);
              expect(app.confirmedBlockingProtection, isTrue);
              return;
            }
            expect(session.commands.map((call) => call.method), [
              'prepareConnection',
              'reconnect',
            ]);
            expect(
              (session.commands.last.arguments as Map)['ipv4Only'],
              isTrue,
            );
            expect(app.activeProtocol, family);
          } finally {
            app.dispose();
          }
        },
      );
    }

    for (final stage in ['devices', 'choice']) {
      for (final outcome in [
        'same',
        'ended',
        'replacement',
        'stopped',
        'missing snapshot',
        'standby',
        'early replacement',
        'healthy replacement',
        'replacement after missing snapshot',
      ]) {
        testWidgets(
          'Disconnect cancels a ${family.name} move during $stage ($outcome)',
          (tester) async {
            final store = _Store(family);
            final session = _Session()..owner = family;
            final app = session.create(store);
            try {
              await app.initialize();
              final original = app.trafficSampleKey.generation;
              expect(original, isNotNull);
              expect(
                await app.prepareLocationChange(_Api.destination),
                LocationChangePreparation.confirmationRequired,
              );
              final gate = Completer<void>();
              if (stage == 'devices') {
                session.api.holdDevices = gate;
              } else {
                store.selectionGate = gate;
              }
              final changing = app.confirmLocationChange(_Api.destination);
              await tester.pump();
              expect(
                stage == 'devices'
                    ? session.api.readingDevices
                    : store.selectionWriteStarted,
                isTrue,
              );
              expect(app.canCancelConnection, isTrue);
              expect(app.trafficSampleKey.generation, original);
              final replacement = outcome.contains('replacement');
              final healthy =
                  outcome == 'early replacement' ||
                  outcome == 'healthy replacement';
              final missing = outcome.contains('missing snapshot');
              session
                ..silent = !healthy
                ..statusUnavailable = missing
                ..refuseStop = outcome != 'stopped';
              if (outcome == 'early replacement') {
                session.afterDisconnect = () => session.generation = 'next';
              }
              final stop = app.disconnectVpn();
              gate.complete();
              await changing;
              await stop;
              // Cancellation follows the command. The displayed generation
              // identifies a returning peer only for the passive checks.
              expect(session.stops.single.arguments, {
                'sharedSession': true,
                'onlyCurrentUser': true,
              });
              expect(session.commands, isEmpty);
              if (outcome != 'stopped') {
                expect(
                  app.vpnStatus,
                  healthy
                      ? VpnStatus.connected
                      : missing
                      ? VpnStatus.error
                      : VpnStatus.blocked,
                );
                if (outcome == 'standby') {
                  session.standby = true;
                  await app.checkTunnelHealthNow();
                  expect(app.vpnStatus, VpnStatus.blocked);
                  session.standby = false;
                }
                session.statusUnavailable = false;
                if (replacement) session.generation = 'next';
                session.silent = false;
                await app.checkTunnelHealthNow();
                expect(app.activeProtocol, family);
                if (replacement) {
                  expect(
                    app.trafficSampleKey.generation,
                    '${family.name}-next',
                  );
                } else {
                  expect(app.trafficSampleKey.generation, original);
                  expect(
                    app.errorMessage,
                    contains('Réessayez la déconnexion'),
                  );
                }
                expect(session.commands, isEmpty);
                if (outcome == 'ended') session.owner = null;
                session.silent = true;
                // Confirm loss and exhaust the three checks for on-demand.
                for (var tick = 0; tick < 5; tick++) {
                  await app.checkTunnelHealthNow();
                }
              }
              await tester.pump(const Duration(seconds: 3));
              expect(
                session.commands.map((call) => call.method),
                replacement ? ['prepareConnection', 'reconnect'] : isEmpty,
              );
              if (outcome == 'stopped' || outcome == 'ended') {
                expect(app.vpnStatus, VpnStatus.disconnected);
                expect(app.errorMessage, isNull);
                expect(app.reconnectsByItself, isFalse);
              }
            } finally {
              app.dispose();
            }
          },
        );
      }
    }

    for (final duringRecovery in [true, false]) {
      testWidgets(
        'Disconnect remembers an adopted ${family.name} session even after '
        'a missed read (adopted in recovery: $duringRecovery)',
        (tester) async {
          final session = _Session()..refuseStop = true;
          final app = session.create(_Store(family));
          try {
            await app.initialize();
            await app.toggleConnection();
            session.commands.clear();
            if (duringRecovery) {
              session.afterDisconnect = () => session.generation = 'next';
              await app.disconnectVpn();
              session.afterDisconnect = null;
            } else {
              // Observe a change of activation without an associated server.
              session.foreign = true;
              await app.checkTunnelHealthNow();
              session
                ..foreign = false
                ..generation = 'next';
              await app.checkTunnelHealthNow();
            }
            expect(app.trafficSampleKey.generation, '${family.name}-next');
            expect(app.tunnelLocationId, isNull);
            session.statusUnavailable = true;
            await app.checkTunnelHealthNow();
            expect(app.trafficSampleKey.generation, isNull);
            session
              ..statusUnavailable = false
              ..silent = true;
            await app.disconnectVpn();
            expect(session.stops.last.arguments, {
              'sharedSession': true,
              'onlyCurrentUser': true,
            });
            session.silent = false;
            await app.checkTunnelHealthNow();
            expect(app.activeProtocol, family);
            expect(app.errorMessage, contains('Réessayez la déconnexion'));
            session.silent = true;
            await app.checkTunnelHealthNow();
            await app.checkTunnelHealthNow();
            await tester.pump(const Duration(seconds: 3));
            expect(session.commands, isEmpty);
          } finally {
            app.dispose();
          }
        },
      );
    }

    for (final (newPlan, newActivation) in [
      (false, false),
      (true, false),
      (false, true),
      (true, true),
    ]) {
      // SessionMutation.displayedGeneration uses two compact UUIDs.
      const plan = '32F65702EDF44898B3252EA88C90D099';
      const nextPlan = '76EBF097D559482A9684E4C0DB197511';
      const activation = 'ED1BDC69A61D4E54ACB38623608310D4';
      const nextActivation = 'CE641228813C4885B70C73125838080A';
      const original = plan + activation;
      final current =
          (newPlan ? nextPlan : plan) +
          (newActivation ? nextActivation : activation);

      for (final gap in [
        'none',
        'missing snapshot',
        'session ended',
        'standby',
        'adopted during retry',
        'local replay',
      ]) {
        testWidgets('the ${family.name} server follows its activation ($gap, '
            'new plan: $newPlan, new activation: $newActivation)', (
          tester,
        ) async {
          final session = _Session()..displayedGeneration = original;
          final app = session.create(_Store(family));
          try {
            await app.initialize();
            await app.toggleConnection();
            expect(app.tunnelLocationId, source.id);
            expect(app.trafficSampleKey.generation, original);
            session.commands.clear();
            final replay = gap == 'local replay';
            final retry = gap == 'adopted during retry' || replay;
            if (gap == 'missing snapshot') {
              session.statusUnavailable = true;
              await app.checkTunnelHealthNow();
              expect(app.appliedTunnel, isNull);
              expect(session.presenceReads, contains(true));
              session.statusUnavailable = false;
            } else if (gap != 'none') {
              if (gap == 'session ended') session.owner = null;
              if (gap == 'standby') session.standby = true;
              session.silent = true;
              await app.checkTunnelHealthNow();
              await app.checkTunnelHealthNow();
              expect(
                app.vpnStatus,
                gap == 'session ended'
                    ? VpnStatus.disconnected
                    : VpnStatus.blocked,
              );
            }
            void restore() {
              session
                ..owner = family
                ..standby = false
                ..silent = false
                ..displayedGeneration = current;
            }

            if (replay) {
              session.afterReconnect = restore;
            } else {
              restore();
            }
            if (retry) {
              await tester.pump(const Duration(seconds: 3));
            } else {
              await app.checkTunnelHealthNow();
            }
            expect(app.activeProtocol, family);
            expect(app.trafficSampleKey.generation, current);
            final known = !newActivation || replay;
            expect(app.tunnelLocationId, known ? source.id : null);
            if (!known) expect(app.connectedAt, isNull);
            expect(
              await app.prepareLocationChange(_Api.dual),
              known
                  ? LocationChangePreparation.alreadyOnTarget
                  : LocationChangePreparation.confirmationRequired,
            );
            expect(session.stops, isEmpty);
            expect(
              session.commands.map((call) => call.method),
              replay ? ['prepareConnection', 'reconnect'] : isEmpty,
            );
          } finally {
            app.dispose();
          }
        });
      }

      for (var mask = 0; mask < 16; mask++) {
        final before = mask & 1 != 0;
        final late = mask & 2 != 0;
        final refusal = mask & 4 != 0;
        final reply = mask & 8 != 0;
        final missed = [
          if (before) 'before',
          if (late) 'after click',
          if (refusal) 'refusal',
          if (reply) 'reply',
        ];
        for (final silent in [false, true]) {
          testWidgets(
            '${family.name} Disconnect with missing reads $missed '
            '(silent: $silent, new plan: $newPlan, new activation: $newActivation)',
            (tester) async {
              final session = _Session()
                ..displayedGeneration = original
                ..refuseStop = true;
              final app = session.create(_Store(family));
              try {
                await app.initialize();
                await app.toggleConnection();
                expect(app.tunnelLocationId, source.id);
                session.commands.clear();
                if (before) {
                  session.statusUnavailable = true;
                  await app.checkTunnelHealthNow();
                  expect(app.trafficSampleKey.generation, isNull);
                  expect(app.appliedTunnel, isNull);
                  session.statusUnavailable = false;
                }
                Future<void>? checking;
                if (late) {
                  // A read already in flight answers after the click.
                  session
                    ..statusGate = Completer<void>()
                    ..refuseHeldRead = true;
                  checking = app.checkTunnelHealthNow();
                  await tester.pump();
                  expect(session.reading.isCompleted, isTrue);
                }
                session
                  ..silent = silent
                  ..statusUnavailable = refusal;
                final stopping = app.disconnectVpn();
                if (late) {
                  session.statusGate!.complete();
                  await checking;
                }
                await stopping;
                expect(session.stops.single.arguments, {
                  'sharedSession': true,
                  'onlyCurrentUser': true,
                  if (!before) 'expectedSessionGeneration': original,
                });
                session
                  ..silent = false
                  ..displayedGeneration = current
                  ..statusUnavailable = reply;
                if (reply) {
                  await app.checkTunnelHealthNow();
                  expect(app.appliedTunnel, isNull);
                  session.statusUnavailable = false;
                }
                await app.checkTunnelHealthNow();
                expect(app.activeProtocol, family);
                expect(app.trafficSampleKey.generation, current);
                expect(app.tunnelLocationId, newActivation ? null : source.id);
                if (!newActivation) {
                  expect(
                    app.errorMessage,
                    contains('Réessayez la déconnexion'),
                  );
                }
                expect(session.commands, isEmpty);
                session.silent = true;
                await app.checkTunnelHealthNow();
                await app.checkTunnelHealthNow();
                await tester.pump(const Duration(seconds: 3));
                expect(
                  session.commands.map((call) => call.method),
                  newActivation ? ['prepareConnection', 'reconnect'] : isEmpty,
                );
              } finally {
                app.dispose();
              }
            },
          );
        }
      }

      for (final observed in [
        'early',
        'early silent',
        'later',
        'later silent',
        'standby',
      ]) {
        for (final dialog in [true, false]) {
          testWidgets(
            'Disconnect tracks the ${family.name} activation ($observed, '
            'new plan: $newPlan, new activation: $newActivation, dialog: $dialog)',
            (tester) async {
              final store = _Store(family);
              final session = _Session()
                ..displayedGeneration = original
                ..refuseStop = true;
              final app = session.create(store);
              try {
                await app.initialize();
                await app.toggleConnection();
                expect(app.tunnelLocationId, source.id);
                final since = app.connectedAt;
                expect(since, isNotNull);
                store.choices.clear();
                session.commands.clear();
                if (dialog) {
                  expect(
                    await app.prepareLocationChange(_Api.destination),
                    LocationChangePreparation.confirmationRequired,
                  );
                }
                final silent =
                    observed.endsWith('silent') || observed == 'standby';
                session.silent = silent;
                if (observed.startsWith('early')) {
                  session.afterDisconnect = () =>
                      session.displayedGeneration = current;
                }
                await app.disconnectVpn();
                expect(session.stops.single.arguments, {
                  'sharedSession': true,
                  'onlyCurrentUser': true,
                  'expectedSessionGeneration': original,
                });
                expect(
                  app.vpnStatus,
                  silent ? VpnStatus.blocked : VpnStatus.connected,
                );
                if (observed == 'standby') {
                  session
                    ..standby = true
                    ..displayedGeneration = nextPlan + activation;
                  await app.checkTunnelHealthNow();
                  expect(app.vpnStatus, VpnStatus.blocked);
                }
                session
                  ..standby = false
                  ..silent = false
                  ..displayedGeneration = current;
                await app.checkTunnelHealthNow();
                expect(app.activeProtocol, family);
                expect(app.trafficSampleKey.generation, current);
                expect(app.tunnelLocationId, newActivation ? null : source.id);
                if (newActivation || !silent) {
                  expect(app.connectedAt, newActivation ? null : since);
                }
                if (!newActivation) {
                  expect(
                    app.errorMessage,
                    contains('Réessayez la déconnexion'),
                  );
                }
                if (dialog) {
                  final notice = app.errorMessage;
                  expect(
                    await app.confirmLocationChange(_Api.destination),
                    LocationChangePreparation.selectedForLater,
                  );
                  expect(store.choices, [_Api.destination.id]);
                  expect(
                    app.tunnelLocationId,
                    newActivation ? null : source.id,
                  );
                  expect(app.errorMessage, notice);
                }
                expect(
                  await app.prepareLocationChange(_Api.dual),
                  newActivation
                      ? LocationChangePreparation.confirmationRequired
                      : LocationChangePreparation.alreadyOnTarget,
                );
                app.dismissLocationDialog(_Api.dual);
                expect(session.commands, isEmpty);
                session.silent = true;
                await app.checkTunnelHealthNow();
                await app.checkTunnelHealthNow();
                await tester.pump(const Duration(seconds: 3));
                expect(
                  session.commands.map((call) => call.method),
                  newActivation ? ['prepareConnection', 'reconnect'] : isEmpty,
                );
              } finally {
                app.dispose();
              }
            },
          );
        }
      }
    }

    for (final outcome in [
      'reply',
      'healthy',
      'stopped',
      'replacement',
      'save refused',
      'account changed',
      'declined',
      'new dialog',
    ]) {
      test(
        'Disconnect under a ${family.name} server dialog ($outcome)',
        () async {
          final store = _Store(family);
          final session = _Session()..owner = family;
          final app = await session.launch(store);
          const destination = _Api.destination;
          expect(
            await app.prepareLocationChange(destination),
            LocationChangePreparation.confirmationRequired,
          );
          if (outcome == 'reply' || outcome == 'replacement') {
            session.silent = true;
            await app.checkTunnelHealthNow();
            await app.checkTunnelHealthNow();
            expect(app.vpnStatus, VpnStatus.blocked);
          }
          session.refuseStop = outcome != 'stopped';
          await app.disconnectVpn();
          expect(session.stops, hasLength(1));
          if (session.silent) {
            session.silent = false;
            if (outcome == 'replacement') session.generation = 'next';
            await app.checkTunnelHealthNow();
          }
          final active = app.activeProtocol;
          final generation = app.trafficSampleKey.generation;
          final notice = app.errorMessage;
          expect(active, outcome == 'stopped' ? isNull : family);
          if (outcome == 'account changed') app.profile = null;
          if (outcome == 'new dialog' || outcome == 'declined') {
            app.dismissLocationDialog(destination);
            expect(app.pendingTargetLocation, isNull);
            expect(store.choices, isEmpty);
            expect(session.commands, isEmpty);
            expect(app.selectedLocation?.id, source.id);
            expect(app.errorMessage, notice);
            if (outcome == 'declined') return;
            // A new choice after a refused stop is an explicit request.
            expect(
              await app.prepareLocationChange(destination),
              LocationChangePreparation.confirmationRequired,
            );
            session.api.holdDevices = Completer<void>();
            final fresh = app.confirmLocationChange(destination);
            await Future<void>.delayed(Duration.zero);
            expect(session.api.readingDevices, isTrue);
            final stop = app.disconnectVpn();
            session.api.holdDevices!.complete();
            await fresh;
            await stop;
            return;
          }
          store.refuseChoice = outcome == 'save refused';
          final result = await app.confirmLocationChange(destination);
          if (outcome == 'save refused' || outcome == 'account changed') {
            expect(
              result,
              store.refuseChoice
                  ? LocationChangePreparation.saveFailed
                  : LocationChangePreparation.unavailable,
            );
            if (store.refuseChoice) {
              expect(app.locationSettingsError, isNotNull);
            }
            expect(store.choices, isEmpty);
            expect(app.selectedLocation?.id, source.id);
          } else {
            expect(result, LocationChangePreparation.selectedForLater);
            expect(store.choices, [destination.id]);
            expect(app.selectedLocation?.id, destination.id);
            expect(app.pendingTargetLocation, isNull);
          }
          expect(session.commands, isEmpty);
          expect(session.stops, hasLength(1));
          expect(app.activeProtocol, active);
          expect(app.trafficSampleKey.generation, generation);
          expect(app.errorMessage, notice);
        },
      );
    }

    for (final outcome in ['same', 'replacement', 'stopped']) {
      testWidgets(
        'a brief reply after Disconnect on a silent ${family.name} tunnel ($outcome)',
        (tester) async {
          final session = _Session()..owner = family;
          final app = session.create(_Store(family));
          try {
            await app.initialize();
            expect(app.activeProtocol, family);
            session
              ..silent = true
              ..refuseStop = outcome != 'stopped';
            await app.disconnectVpn();
            expect(
              app.vpnStatus,
              outcome == 'stopped' ? VpnStatus.disconnected : VpnStatus.blocked,
            );
            session.commands.clear();
            if (outcome != 'stopped') {
              // A reply from the same engine does not undo the stop. A
              // new activation on this desktop has its own recovery policy.
              if (outcome == 'replacement') session.generation = 'next';
              session.silent = false;
              await app.checkTunnelHealthNow();
              expect(app.activeProtocol, family);
              expect(
                app.trafficSampleKey.generation,
                '${family.name}-${session.generation}',
              );
              session.silent = true;
              await app.checkTunnelHealthNow();
              await app.checkTunnelHealthNow();
            }
            await tester.pump(const Duration(seconds: 3));
            expect(
              session.commands.map((call) => call.method),
              outcome == 'replacement'
                  ? ['prepareConnection', 'reconnect']
                  : isEmpty,
            );
            session.owner = null;
            if (outcome != 'replacement') {
              await app.checkTunnelHealthNow();
              expect(app.vpnStatus, VpnStatus.disconnected);
              expect(app.errorMessage, isNull);
              expect(app.reconnectsByItself, isFalse);
            }
          } finally {
            app.dispose();
          }
        },
      );
    }

    for (final silent in [true, false]) {
      test(
        'a refused stop rechecks the replacement ${family.name} plan (silent: $silent)',
        () async {
          final session = _Session()..refuseStop = true;
          final app = await session.launch(_Store(family));
          await app.toggleConnection();
          expect(app.tunnelLocationId, source.id);
          session.afterDisconnect = () {
            session.afterHealth = () {
              session
                ..generation = 'replacement'
                ..silent = silent
                ..afterHealth = null;
            };
          };
          await app.disconnectVpn();
          expect(app.tunnelLocationId, isNull);
          expect(app.connectedAt, isNull);
          expect(app.activeProtocol, silent ? null : family);
          expect(
            app.vpnStatus,
            silent ? VpnStatus.blocked : VpnStatus.connected,
          );
        },
      );
    }

    for (final result in [
      'healthy',
      'standby',
      'standby after health',
      'silent peer',
      'lost reply then standby',
      'lost reply then healthy',
    ]) {
      test(
        '${family.name} checks the first plan before publishing $result',
        () async {
          final session = _Session();
          final app = await session.launch(_Store(family));
          final announced = <String?>[];
          app.addListener(() {
            if (app.vpnStatus == VpnStatus.connected) {
              announced.add(app.appliedTunnel?.sessionGeneration);
            }
          });
          session
            ..standby = result == 'standby'
            ..silent = result == 'silent peer'
            ..loseReply = result.startsWith('lost reply')
            ..statusGate = Completer<void>();
          if (result == 'standby after health' ||
              result == 'lost reply then standby') {
            session.afterHealth = () => session.standby = true;
          }
          final connecting = app.toggleConnection();
          await Future.any([session.reading.future, connecting]);
          expect(session.reading.isCompleted, isTrue, reason: app.errorMessage);
          expect(session.owner, family);
          expect(app.vpnStatus, isNot(VpnStatus.connected));
          expect(announced, isEmpty);
          session.statusGate!.complete();
          await connecting;
          if (result.endsWith('healthy')) {
            expect(app.vpnStatus, VpnStatus.connected);
            expect(announced, isNotEmpty);
            expect(announced, everyElement('${family.name}-first'));
          } else {
            expect(announced, isEmpty);
            expect(app.vpnStatus, VpnStatus.blocked);
            expect(app.confirmedBlockingProtection, isTrue);
            expect(app.tunnelLocationId, isNull);
            expect(app.connectedAt, isNull);
            expect(app.activeProtocol, isNull);
          }
        },
      );
    }

    for (final foreign in [true, false]) {
      test(
        '${family.name} finishes a status read across a preference write (foreign: $foreign)',
        () async {
          final session = _Session()
            ..owner = family
            ..foreign = foreign;
          final store = _Store(family);
          final app = await session.launch(store);
          expect(app.usesAnotherAccountsVpn, foreign);
          expect(app.splitTunnelNotice, isNull);
          session
            ..generation = 'replacement'
            ..unrouted = true
            ..statusUnavailable = foreign
            ..statusGate = Completer<void>();
          final observation = app.checkTunnelHealthNow();
          await session.reading.future;
          final save = app.setAutomaticReconnect(false);
          await store.writing.future;
          expect(app.isConnectionBusy, isTrue);
          session.statusGate!.complete();
          await observation;
          store.finish.complete();
          await save;
          for (var tick = 0; tick < 3; tick++) {
            expect(app.usesAnotherAccountsVpn, foreign);
            expect(app.anotherAccountsVpnLacksKillSwitch, foreign);
            expect(app.tunnelScopeUnknown, foreign);
            if (!foreign) {
              expect(app.appliedTunnel?.splitTunnelRangesUnrouted, isTrue);
              expect(app.splitTunnelNotice, splitTunnelRangesUnroutedMessage);
            }
            await app.checkTunnelHealthNow();
          }
        },
      );
    }

    for (final missed in ['before', 'after', 'both', 'missing generation']) {
      test(
        '${family.name} compares plan generations with incomplete routes $missed stop',
        () async {
          final session = _Session()
            ..confirmed = missed == 'after'
            ..statusUnavailable = missed == 'missing generation';
          final app = await session.launch(_Store(family));
          await app.toggleConnection();
          expect(app.tunnelLocationId, source.id);
          expect(app.connectedAt, isNotNull);
          session.afterDisconnect = () {
            session
              ..owner = family
              ..statusUnavailable = false
              ..generation = 'replacement'
              ..confirmed = missed == 'before';
          };
          await app.disconnectVpn();
          expect(app.activeProtocol, family);
          expect(app.tunnelLocationId, isNull);
          expect(app.connectedAt, isNull);
          session.confirmed = true;
          await app.checkTunnelHealthNow();
          expect(
            app.appliedTunnel?.sessionGeneration,
            '${family.name}-replacement',
          );
          expect(app.tunnelLocationId, isNull);
          expect(app.connectedAt, isNull);
          expect(
            await app.prepareLocationChange(source),
            LocationChangePreparation.confirmationRequired,
          );
        },
      );
    }

    test(
      'a missed startup read recovers the notice of ${family.name}',
      () async {
        final app =
            await (_Session()
                  ..owner = family
                  ..failFirstRead = true
                  ..unrouted = true)
                .launch();
        expect(app.activeProtocol, family);
        expect(app.splitTunnelNotice, splitTunnelRangesUnroutedMessage);
        await app.checkTunnelHealthNow();
        expect(app.splitTunnelNotice, splitTunnelRangesUnroutedMessage);
      },
    );

    test('a refused stop follows a new ${family.name} session', () async {
      final session = _Session()
        ..owner = family == VpnProtocol.openVpn
            ? VpnProtocol.wireGuard
            : VpnProtocol.openVpn
        ..unrouted = family == VpnProtocol.openVpn
        ..refuseStop = true;
      final app = await session.launch();
      session.afterDisconnect = () {
        session
          ..owner = family
          ..unrouted = !session.unrouted;
      };
      await app.disconnectVpn();
      expect(app.activeProtocol, family);
      expect(
        app.splitTunnelNotice,
        session.unrouted ? splitTunnelRangesUnroutedMessage : null,
      );
    });
  }

  for (final replacement in ['none', 'protocol', 'plan']) {
    test(
      'a refused stop preserves only the same tunnel’s location ($replacement)',
      () async {
        final replaced = replacement != 'none';
        final switchProtocol = replacement == 'protocol';
        final session = _Session()..refuseStop = replacement != 'plan';
        final app = await session.launch();
        await app.toggleConnection();
        expect(app.tunnelLocationId, source.id);
        final since = app.connectedAt;
        expect(since, isNotNull);
        if (switchProtocol) {
          session.afterDisconnect = () => session.owner = VpnProtocol.openVpn;
        } else if (replaced) {
          // Acknowledged stop followed by a new session before confirmation.
          session.afterDisconnect = () {
            session
              ..owner = VpnProtocol.wireGuard
              ..generation = 'replacement';
          };
        }
        await app.disconnectVpn();
        await app.checkTunnelHealthNow();
        expect(
          app.activeProtocol,
          switchProtocol ? VpnProtocol.openVpn : VpnProtocol.wireGuard,
        );
        expect(app.tunnelLocationId, replaced ? null : source.id);
        expect(app.connectedAt, replaced ? null : since);
        expect(
          await app.prepareLocationChange(source),
          replaced
              ? LocationChangePreparation.confirmationRequired
              : LocationChangePreparation.alreadyOnTarget,
        );
      },
    );
  }

  test('a route update alone preserves the connected location', () async {
    final session = _Session();
    final app = await session.launch();
    await app.toggleConnection();
    final since = app.connectedAt;
    session
      ..generation = 'routes'
      ..unrouted = true;
    await app.checkTunnelHealthNow();
    expect(app.appliedTunnel?.sessionGeneration, 'wireGuard-routes');
    expect(app.splitTunnelNotice, splitTunnelRangesUnroutedMessage);
    expect(app.tunnelLocationId, source.id);
    expect(app.connectedAt, since);
  });

  test('the first WireGuard status already belongs to OpenVPN', () async {
    final session = _Session()..afterConnect = VpnProtocol.openVpn;
    final app = await session.launch();
    await app.toggleConnection();
    expect(app.activeProtocol, VpnProtocol.openVpn);
    expect(app.appliedTunnel?.sessionOwner, 'openvpn');
    expect(app.tunnelLocationId, isNull);
  });

  for (final replacement in [VpnProtocol.stealth, VpnProtocol.amneziaWg]) {
    for (final silent in [true, false]) {
      test(
        'a new ${replacement.name} after the health check needs its own proof (silent: $silent)',
        () async {
          final session = _Session();
          final app = await session.launch();
          final announced = <VpnProtocol?>[];
          app.addListener(() {
            if (app.vpnStatus == VpnStatus.connected) {
              announced.add(app.activeProtocol);
            }
          });
          session.afterHealth = () {
            session
              ..owner = replacement
              ..silent = silent
              ..afterHealth = null;
          };
          await app.toggleConnection();
          expect(app.tunnelLocationId, isNull);
          if (silent) {
            expect(announced, isEmpty);
            expect(app.confirmedBlockingProtection, isTrue);
          } else {
            expect(announced, isNotEmpty);
            expect(announced, everyElement(replacement));
            expect(app.activeProtocol, replacement);
          }
        },
      );
    }
  }

  for (final probeFails in [false, true]) {
    test(
      'first status already belongs to Stealth (missing probe: $probeFails)',
      () async {
        final session = _Session()
          ..afterConnect = VpnProtocol.stealth
          ..failRuntimeProbe = probeFails;
        final app = await session.launch();
        await app.toggleConnection();
        expect(app.activeProtocol, VpnProtocol.stealth);
        expect(app.appliedTunnel?.sessionOwner, 'stealth');
        await app.checkTunnelHealthNow();
        expect(app.activeProtocol, VpnProtocol.stealth);
      },
    );
  }
}
