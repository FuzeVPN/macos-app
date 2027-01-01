// SPDX-License-Identifier: MPL-2.0
// macOS, without the kill switch: OpenVPN goes on retrying the server it
// lost and its routes hold the traffic. The scripted engine follows the
// extension: a reconnection stops the engine that runs, and the runner ends
// the session of one that fails. Synthetic values only.

import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/app_exit.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/stealth_cache.dart';
import 'package:fuzevpn_macos/core/window_bridge.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/l10n/framework_localizations.dart';

import 'support/audit_fixtures.dart';
import 'support/desktop_platforms.dart';
import 'support/device_server.dart' show serverA, serverB;

const _silentServer =
    'Le serveur VPN ne répond plus. Le trafic du VPN reste bloqué jusqu’à ce que le serveur réponde ou que vous vous déconnectiez.';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  testWidgets(
    'audit exit - silent OpenVPN must not claim an inactive kill switch',
    (tester) async {
      final h = await _open(killSwitch: false);
      try {
        h.engine.goSilent();
        await _elapse(tester, const Duration(seconds: 30));
        expect(h.engine.session, isTrue);
        expect(h.engine.appliedKillSwitch, isFalse);
        expect(h.app.killSwitchEnabled, isFalse);
        expect(h.app.vpnStatus, VpnStatus.error);
        expect(h.app.errorMessage, _silentServer);
        expect(h.app.canDisconnectVpn, isTrue);
        expect(h.app.confirmedBlockingProtection, isFalse);
        await tester.pumpWidget(
          MaterialApp(
            locale: const Locale('fr'),
            supportedLocales: AppStrings.supportedLocales,
            localizationsDelegates: [
              AppLocalizations.delegate,
              ...appFrameworkLocalizationsDelegates,
            ],
            home: const Scaffold(body: Text('Exit fixture')),
          ),
        );
        await tester.pumpAndSettle();
        final ctx = tester.element(find.text('Exit fixture'));
        unawaited(requestAppExit(ctx, h.app));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 350));
        expect(find.byType(AlertDialog), findsOneWidget);
        final disconnect = find.byKey(const ValueKey('exit-disconnect'));
        expect(tester.widget<OutlinedButton>(disconnect).onPressed, isNotNull);
        expect(
          find.text(
            'FuzeVPN va se fermer. Le VPN peut rester actif grâce à l’extension réseau.',
          ),
          findsOneWidget,
        );
        final status = find.byKey(const ValueKey('exit-protection-status'));
        expect(
          tester.widget<Text>(status).data,
          'Cette protection n’est pas confirmée. Ne supposez pas que le trafic est bloqué. Vérifiez les réglages et contactez l’assistance si le problème persiste.',
        );
        expect(find.textContaining('kill switch'), findsNothing);
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        h.app.dispose();
      }
    },
  );

  for (final opened in [false, true]) {
    final when = opened ? 'before FuzeVPN opened' : 'while FuzeVPN runs';

    testWidgets('an OpenVPN session outlives an outage that began $when', (
      tester,
    ) async {
      final h = await _open(silent: opened);
      if (!opened) h.engine.goSilent();
      await _elapse(tester, const Duration(minutes: 3));

      expect(h.engine.reconnectCalls, 0);
      expect(h.engine.session, isTrue);
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.errorMessage, _silentServer);
      expect(h.app.canDisconnectVpn, isTrue);
      expect(h.app.profile, opened ? isNull : isNotNull);

      h.engine.answer();
      await _elapse(tester, const Duration(seconds: 6));
      expect(h.app.vpnStatus, VpnStatus.connected);
      expect(h.app.errorMessage, isNull);
      expect(h.engine.reconnectCalls, 0);
      // The silent tunnel held the verification of the account too.
      expect(h.app.profile, isNotNull);
      expect(h.app.savedSessionVerificationPending, isFalse);
      expect(h.app.locations, isNotEmpty);
      h.app.dispose();
    });
  }

  for (final event in [
    WindowsConnectivityEvent.systemResumed,
    WindowsConnectivityEvent.networkAvailable,
  ]) {
    testWidgets('a silent OpenVPN session outlives ${event.name}', (
      tester,
    ) async {
      final h = await _open();
      await _elapse(tester, const Duration(seconds: 30));
      expect(h.app.vpnStatus, VpnStatus.connected);

      // The monitor has not confirmed the loss yet.
      h.engine.goSilent();
      await h.window.listener!(event);
      await _elapse(tester, const Duration(seconds: 30));
      expect(h.engine.reconnectCalls, 0);
      expect(h.engine.session, isTrue);
      expect(h.app.vpnStatus, VpnStatus.error);
      expect(h.app.errorMessage, _silentServer);

      h.engine.answer();
      await _elapse(tester, const Duration(seconds: 6));
      expect(h.engine.reconnectCalls, 0);
      expect(h.app.vpnStatus, VpnStatus.connected);
      h.app.dispose();
    });

    testWidgets('${event.name} reconnects an OpenVPN session that ended', (
      tester,
    ) async {
      final h = await _open();
      await _elapse(tester, const Duration(seconds: 30));

      h.engine.end();
      await h.window.listener!(event);
      await _elapse(tester, const Duration(seconds: 4));
      expect(h.engine.reconnectCalls, 1);
      expect(h.app.vpnStatus, VpnStatus.connected);
      h.app.dispose();
    });
  }

  testWidgets('an engine that ends by itself is reconnected', (tester) async {
    final h = await _open();
    h.engine.goSilent();
    await _elapse(tester, const Duration(seconds: 30));
    expect(h.engine.reconnectCalls, 0);

    h.engine.end();
    await _elapse(tester, const Duration(seconds: 5));
    expect(h.app.vpnStatus, isNot(VpnStatus.error));
    h.engine.outage = false;
    await _elapse(tester, const Duration(seconds: 20));
    expect(h.engine.reconnectCalls, 1);
    expect(h.app.vpnStatus, VpnStatus.connected);
    h.app.dispose();
  });

  testWidgets('Disconnect ends a session that still retries', (tester) async {
    final h = await _open();
    h.engine.goSilent();
    await _elapse(tester, const Duration(seconds: 30));

    await h.app.disconnectVpn();
    await _elapse(tester, const Duration(minutes: 1));
    expect(h.engine.session, isFalse);
    expect(h.engine.reconnectCalls, 0);
    expect(h.app.vpnStatus, VpnStatus.disconnected);
    h.app.dispose();
  });

  testWidgets('another server chosen meanwhile replaces the session', (
    tester,
  ) async {
    final h = await _open();
    h.engine.goSilent();
    await _elapse(tester, const Duration(seconds: 30));
    unawaited(h.app.prepareLocationChange(serverB));
    await _elapse(tester, const Duration(seconds: 10));
    expect(h.api.requestedServers, contains(serverB.id));
    h.app.dispose();
  });

  testWidgets('the kill switch keeps the attempts: they let nothing out', (
    tester,
  ) async {
    final h = await _open(killSwitch: true);
    h.engine.goSilent();
    await _elapse(tester, const Duration(seconds: 30));
    expect(h.engine.reconnectCalls, greaterThan(0));
    h.app.dispose();
  });

  testWidgets('Automatic goes on looking for a protocol that works', (
    tester,
  ) async {
    final h = await _open(preference: 'automatic');
    h.engine.goSilent();
    await _elapse(tester, const Duration(seconds: 30));
    expect(h.wireguard.connectCalls, greaterThan(0));
    h.app.dispose();
  });

  for (final choice in ['auto', 'openvpn', 'unreadable', 'stop']) {
    testWidgets(
      'a silent OpenVPN at launch retries the local choice ($choice)',
      (tester) async {
        final store = _CachedStore(choice == 'openvpn' ? choice : 'auto')
          ..failures = choice == 'unreadable' ? 100 : 1
          ..gate = choice == 'stop' ? Completer<void>() : null;
        final h = await _open(silent: true, cached: store);
        try {
          expect(h.app.protocolPreferenceUnreadable, isTrue);
          expect(h.wireguard.connectCalls, 0);
          final accountReads = h.api.meCalls;
          await _elapse(tester, const Duration(seconds: 6));
          expect(store.reads, greaterThan(1));
          if (choice == 'stop') {
            await h.app.disconnectVpn();
            store.gate!.complete();
          }
          await _elapse(tester, const Duration(seconds: 30));
          expect(h.engine.reconnectCalls, 0);
          expect(h.api.requestedServers, isEmpty);
          expect(h.app.protocolPreferenceUnreadable, choice == 'unreadable');
          if (choice == 'auto') {
            expect(h.wireguard.connectCalls, 1);
            expect(h.app.activeProtocol, VpnProtocol.wireGuard);
            expect(h.app.tunnelLocationId, source.id);
          } else {
            expect(h.wireguard.connectCalls, 0);
            expect(h.engine.session, choice != 'stop');
            if (choice == 'stop') {
              expect(h.app.vpnStatus, VpnStatus.disconnected);
            } else {
              expect(h.api.meCalls, accountReads);
              expect(h.app.errorMessage, _silentServer);
            }
          }
        } finally {
          if (store.gate?.isCompleted == false) store.gate!.complete();
          h.app.dispose();
        }
      },
    );
  }
}

typedef _Harness = ({
  AppController app,
  _Api api,
  _OpenVpn engine,
  ProbeWireGuard wireguard,
  ProbeWindow window,
});

Future<_Harness> _open({
  bool killSwitch = false,
  bool silent = false,
  String preference = 'openvpn',
  _CachedStore? cached,
}) async {
  final engine = _OpenVpn()
    ..appliedKillSwitch = killSwitch
    ..session = true
    ..connected = !silent
    ..outage = silent;
  final wireguard = (cached == null ? ProbeWireGuard() : _Fallback(engine))
    ..appliedKillSwitch = killSwitch;
  final api = _Api(engine);
  final window = ProbeWindow();
  final app = AppController(
    api: api,
    store: (cached ?? _Store(preference))..killSwitchSetting = killSwitch,
    wireguard: wireguard,
    openVpn: engine,
    window: window,
    updates: _NoUpdates(),
    now: TestWidgetsFlutterBinding.instance.clock.now,
  );
  await app.initialize();
  return (
    app: app,
    api: api,
    engine: engine,
    wireguard: wireguard,
    window: window,
  );
}

Future<void> _elapse(WidgetTester tester, Duration total) async {
  const step = Duration(milliseconds: 500);
  for (var spent = Duration.zero; spent < total; spent += step) {
    await tester.pump(step);
  }
}

class _OpenVpn extends ProbeOpenVpn {
  /// The session and its routes, whether its server answers or not.
  bool session = false;
  bool outage = false;
  int reconnectCalls = 0;

  void goSilent() {
    outage = true;
    connected = false;
  }

  void answer() {
    outage = false;
    connected = session;
  }

  void end() {
    connected = false;
    session = false;
  }

  @override
  Future<bool> isAvailable() async => true;

  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    if (outage) {
      connected = false;
      session = appliedKillSwitch;
      throw PlatformException(code: 'openvpn_connection_timeout');
    }
    session = connected = true;
    return true;
  }

  @override
  Future<void> disconnect() async {
    await super.disconnect();
    session = false;
  }

  @override
  Future<bool> isNetworkProtectionActive() async => session;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      NetworkProtectionStatus(
        active: session,
        killSwitch: appliedKillSwitch,
        killSwitchVerified: session && appliedKillSwitch,
        sessionGeneration: 'session',
        appliedSplitMode: 'off',
        hasRouteExceptions: false,
        phase: session ? 'tunnel' : 'inactive',
      );
}

class _Api extends ProbeApi {
  _Api(this.engine);

  final _OpenVpn engine;
  final requestedServers = <String>[];

  @override
  Future<Never> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async => throw const SocketException('No remote profile');

  /// The routes of the silent session hold the requests as well.
  @override
  bool get offline => super.offline || engine.session && !engine.connected;

  void _request(String locationId) {
    if (offline) throw const SocketException('Simulated offline');
    requestedServers.add(locationId);
  }

  @override
  Future<List<Location>> locations() async {
    await super.locations();
    return [serverA, serverB];
  }

  @override
  Future<DeviceList> devices(String token) async {
    if (offline) throw const SocketException('Simulated offline');
    return super.devices(token);
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    _request(locationId);
    return super.registerDevice(
      token: token,
      name: name,
      publicKey: publicKey,
      locationId: locationId,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    _request(locationId);
    throw const SocketException('Simulated');
  }
}

class _Store extends ProbeStore {
  _Store(this.preference);

  final String preference;

  @override
  Future<String?> vpnProtocol() async => preference;
  @override
  Future<String?> menuBarIcon() async => null;
}

// Automatic can switch engines without contacting the account service.
class _Fallback extends ProbeWireGuard {
  _Fallback(this.engine);
  final _OpenVpn engine;

  @override
  Future<bool> isAmneziaWgAvailable() async => true;

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    engine.end();
    await super.connect(configuration);
  }
}

class _CachedStore extends _Store {
  _CachedStore(super.preference) {
    owner = (accountId: account.userId, deviceId: device.deviceId);
  }

  int reads = 0;
  int failures = 0;
  Completer<void>? gate;

  @override
  Future<String?> vpnProtocol() async {
    if (++reads <= failures) {
      throw PlatformException(code: 'storage_access_denied');
    }
    await gate?.future;
    return preference;
  }

  @override
  Future<StealthCache?> stealthCache() async => StealthCache(
    accountId: account.userId,
    publicKey: 'public-key-not-logged',
    location: serverA,
    configuration: const DeviceConfiguration(
      deviceId: 'device-test',
      address: '10.0.0.1/32',
      dns: ['1.1.1.1'],
      serverPublicKey: 'server-material',
      endpoint: '198.51.100.10:51820',
      allowedIps: ['0.0.0.0/0'],
    ),
  );
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}
