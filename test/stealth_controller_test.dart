// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/amneziawg_models.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/stealth_cache.dart';
import 'package:fuzevpn_macos/core/stealth_models.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';
import 'package:fuzevpn_macos/core/wireguard_bridge.dart';

import 'amneziawg_api_test.dart' show amneziaWgProfileJson;
import 'support/audit_fixtures.dart' as audit;
import 'support/desktop_platforms.dart';

const _version = '26.11.9';
const _raw = 'vless-reality-raw';
const _xhttp = 'vless-reality-xhttp';
const _notFound = ApiException(
  statusCode: HttpStatus.notFound,
  observedHttpStatus: HttpStatus.notFound,
  errorCode: 'not_found',
);
const _busy = ApiException(
  statusCode: HttpStatus.serviceUnavailable,
  observedHttpStatus: HttpStatus.serviceUnavailable,
  errorCode: 'server_error',
);
final _clientKey = base64.encode(List.filled(32, 1));
final _amneziaKey = base64.encode(List.filled(32, 4));
const _allProtocols = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: {
    VpnProtocol.wireGuard,
    VpnProtocol.amneziaWg,
    VpnProtocol.openVpn,
  },
);
final _activation = DeviceConfiguration(
  deviceId: audit.device.deviceId,
  address: '10.0.0.2/32',
  dns: const ['10.0.0.1'],
  serverPublicKey: base64.encode(List.filled(32, 2)),
  endpoint: '198.51.100.10:51820',
  allowedIps: const ['0.0.0.0/0'],
);

StealthGrant _grant({
  String shortId = 'cafe',
  String refreshAfter = '2030-01-03T00:00:00Z',
}) => StealthGrant.fromJson({
  'device_id': audit.device.deviceId,
  'wireguard': {'persistent_keepalive': 19},
  'entries': [
    for (final i in [1, 2])
      {
        'entry_id': 'ent_$i',
        'address': '203.0.113.$i',
        if (i == 1) 'address_ipv6': '2001:db8::1',
        'port': 443,
        'transports': [
          for (final type in [_raw, if (i == 1) _xhttp])
            {
              'type': type,
              'uuid': 'e62a1d9a-3afb-4d15-b3d4-0dd48541a1b$i',
              'server_name': 'relay.example.test',
              'public_key': base64Url
                  .encode(List.filled(32, 3))
                  .replaceAll('=', ''),
              'short_id': shortId,
              'fingerprint': 'chrome',
              if (type == _xhttp) ...{'path': '/test', 'mode': 'auto'},
            },
        ],
      },
  ],
  'policy': {'max_parallel_connections': 2, 'order': 'as_listed'},
  'refresh_after': refreshAfter,
  'valid_until': '2030-01-15T00:00:00Z',
});

class _Api extends audit.ProbeApi {
  bool enabled = true;
  bool advertiseAll = false;
  bool hasWireGuard = false;
  bool hasAmnezia = false;
  // Where a registration moved the device; the server refuses the move
  // while an AmneziaWG profile holds the device on its server.
  String? movedTo;
  List<String> locationsOffered = [audit.source.id];
  String minimum = _version;
  ApiException? getError;
  ApiException? postError;
  ApiException? amneziaError;
  ApiException? wireGuardAttachError;
  DeviceConfiguration wireGuardProfile = _activation;
  int requests = 0;
  int availabilityReads = 0;
  int subscriptionReads = 0;
  int newAmneziaDevices = 0;
  Completer<void>? registerGate;
  Completer<void>? grantGate;
  Completer<void>? amneziaGate;
  int amneziaRetrySeconds = 20;
  Map<String, Object>? grantResponse;
  Completer<void>? availabilityGate;
  final amneziaAttachments = <String>[];
  final wireGuardAttachments = <String>[];
  final registrations = <String>[];
  StealthGrant grant = _grant();

  @override
  Future<List<Location>> locations() async {
    if (offline) throw const SocketException('offline');
    return [advertiseAll ? _allProtocols : audit.source, audit.target];
  }

  @override
  Future<DeviceList> devices(String token) async {
    if (offline) throw const SocketException('offline');
    if (!advertiseAll) return super.devices(token);
    return DeviceList(
      limit: 1,
      devices: [
        if (hasWireGuard || hasAmnezia)
          VpnDevice(
            deviceId: audit.device.deviceId,
            name: audit.device.name,
            location: movedTo == audit.target.id
                ? audit.target
                : _allProtocols,
            hasWireGuardProfile: hasWireGuard,
            hasAmneziaWgProfile: hasAmnezia,
            createdAt: null,
          ),
      ],
    );
  }

  @override
  Future<Subscription> subscription(String token) async {
    subscriptionReads++;
    if (offline) throw const SocketException('offline');
    return super.subscription(token);
  }

  @override
  Future<StealthAvailability> getStealth(String token) async {
    availabilityReads++;
    await availabilityGate?.future;
    if (getError case final error?) throw error;
    if (offline) throw const SocketException('offline');
    if (!enabled) return const StealthAvailability.unavailable();
    return StealthAvailability.fromJson({
      'available': true,
      'location_ids': locationsOffered,
      'transports': [_raw, _xhttp],
      'engine': {'name': 'xray-core', 'min_version': minimum},
    });
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    registrations.add(locationId);
    await registerGate?.future;
    if (offline) throw const SocketException('offline');
    expectSync(publicKey, _clientKey);
    if (advertiseAll && locationId != (movedTo ?? _allProtocols.id)) {
      if (hasAmnezia) {
        throw const ApiException(
          statusCode: HttpStatus.conflict,
          observedHttpStatus: HttpStatus.conflict,
          errorCode: 'device_location_locked',
        );
      }
      movedTo = locationId;
    }
    hasWireGuard = true;
    return wireGuardProfile;
  }

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    await super.revokeDevice(token: token, deviceId: deviceId);
    hasWireGuard = false;
    hasAmnezia = false;
  }

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    wireGuardAttachments.add(deviceId);
    if (offline) throw const SocketException('offline');
    if (wireGuardAttachError case final error?) throw error;
    expectSync(publicKey, _clientKey);
    hasWireGuard = true;
    return wireGuardProfile;
  }

  AmneziaWgProfile get _amnezia => AmneziaWgProfile.fromJson({
    ...amneziaWgProfileJson(),
    'device_id': audit.device.deviceId,
    'location_id': _allProtocols.id,
  });

  @override
  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    newAmneziaDevices++;
    throw StateError('AmneziaWG must attach to this PC’s existing device.');
  }

  @override
  Future<AmneziaWgProfile> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) async {
    amneziaAttachments.add(deviceId);
    final gate = amneziaGate;
    if (gate != null) await gate.future;
    if (offline) throw const SocketException('offline');
    if (amneziaError case final error?) throw error;
    expectSync(publicKey, _amneziaKey);
    expectSync(locationId, _allProtocols.id);
    hasAmnezia = true;
    if (gate != null && amneziaRetrySeconds > 0) {
      return AmneziaWgProfile.fromJson({
        ...amneziaWgProfileJson(ready: false),
        'device_id': deviceId,
        'location_id': locationId,
      }, retryAfterSeconds: amneziaRetrySeconds);
    }
    return _amnezia;
  }

  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async {
    if (offline) throw const SocketException('offline');
    if (!hasAmnezia) throw _notFound;
    return _amnezia;
  }

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    hasAmnezia = false;
  }

  // expectSync: these doubles also answer during a pump.
  @override
  Future<StealthGrant> requestStealth(
    String token, {
    required String deviceId,
    required String engineVersion,
  }) async {
    requests++;
    await grantGate?.future;
    expectSync(deviceId, audit.device.deviceId);
    expectSync(engineVersion, _version);
    if (offline) throw const SocketException('offline');
    if (postError case final error?) throw error;
    if (grantResponse case final json?) return StealthGrant.fromJson(json);
    return grant;
  }
}

class _Store extends audit.ProbeStore {
  String? deviceId;
  String preference = 'wireguard';
  StealthCache? cache;
  bool signedIn = true;
  bool failTokenDelete = false;
  bool onlyIpv4 = false;
  String? networkMemory;
  SplitTunnelSettings splitTunnel = SplitTunnelSettings.disabled;

  @override
  Future<String?> token() async => signedIn ? super.token() : null;
  @override
  Future<void> clearToken() async {
    if (failTokenDelete) throw PlatformException(code: 'storage_error');
    await super.clearToken();
  }

  @override
  Future<bool> ipv4Only() async => onlyIpv4;
  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async => splitTunnel;
  @override
  Future<String?> automaticNetworkMemory() async => networkMemory;
  @override
  Future<void> saveAutomaticNetworkMemory(String? value) async =>
      networkMemory = value;

  @override
  Future<String?> currentDeviceId() async => deviceId;
  @override
  Future<void> saveCurrentDeviceId(String value) async => deviceId = value;
  @override
  Future<void> clearCurrentDeviceId() async => deviceId = null;
  @override
  Future<String?> vpnProtocol() async => preference;
  @override
  Future<void> saveVpnProtocol(String value) async => preference = value;
  @override
  Future<StealthCache?> stealthCache() async => cache;
  @override
  Future<void> saveStealthCache(StealthCache value) async => cache = value;
  @override
  Future<void> clearStealthCache() async => cache = null;
}

class _Network extends audit.ProbeWindow {
  String? network = 'physical-1';

  @override
  Future<String?> physicalNetworkId() async => network;
}

class _OpenVpn extends audit.ProbeOpenVpn {
  @override
  Future<bool> isAvailable() async => true;
}

class _Bridge extends audit.ProbeWireGuard {
  final attempts = <Map<String, Object>>[];
  final sequence = <VpnProtocol>[];
  final directProfiles = <DeviceConfiguration>[];
  final directFailures = <String>[];
  DeviceConfiguration expectedStealthProfile = _activation;
  bool amneziaAvailable = false;
  String localKey = _clientKey;
  String? version = _version;
  bool failDirect = false;
  bool failAmnezia = false;
  PlatformException? amneziaFailure;
  PlatformException? stealthFailure;
  int identityCalls = 0;
  int failures = 0;
  final started = Completer<void>();
  VpnProtocol _backend = VpnProtocol.wireGuard;

  @override
  Future<String?> stealthEngineVersion() async => version;
  @override
  Future<void> prepareStealthConnection() => prepareNetworkProtection();
  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    identityCalls++;
    return localKey;
  }

  @override
  Future<bool> isAmneziaWgAvailable() async => amneziaAvailable;
  @override
  Future<String> getOrCreateAmneziaWgPublicKey(String accountId) async {
    identityCalls++;
    return _amneziaKey;
  }

  final renewals = <List<Map<String, Object>>>[];
  @override
  Future<void> renewStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required List<Map<String, Object>> entries,
  }) async {
    expect(configuration.deviceId, audit.device.deviceId);
    expect(accountId, audit.account.userId);
    expect(clientPublicKey, _clientKey);
    renewals.add(entries);
  }

  int amneziaResets = 0;
  void Function()? onAmneziaReset;
  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async {
    amneziaResets++;
    onAmneziaReset?.call();
  }

  @override
  Future<void> prepareAmneziaWgConnection() => prepareNetworkProtection();
  @override
  Future<VpnProtocol?> activeProtocol() async => connected ? _backend : null;

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    sequence.add(VpnProtocol.wireGuard);
    directProfiles.add(configuration);
    if (directFailures.isNotEmpty) {
      throw PlatformException(code: directFailures.removeAt(0));
    }
    if (failDirect) throw PlatformException(code: 'tunnel_handshake_timeout');
    await super.connect(configuration);
    _backend = VpnProtocol.wireGuard;
  }

  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    sequence.add(VpnProtocol.amneziaWg);
    expectSync(configuration.deviceId, audit.device.deviceId);
    expectSync(accountId, audit.account.userId);
    if (amneziaFailure case final failure?) throw failure;
    if (failAmnezia) throw PlatformException(code: 'tunnel_handshake_timeout');
    if (!started.isCompleted) started.complete();
    await connectGate?.future;
    _backend = VpnProtocol.amneziaWg;
    connected = true;
  }

  @override
  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) async {
    sequence.add(VpnProtocol.stealth);
    expectSync(configuration.endpoint, expectedStealthProfile.endpoint);
    expectSync(configuration.allowedIps, expectedStealthProfile.allowedIps);
    expectSync(
      configuration.serverPublicKey,
      expectedStealthProfile.serverPublicKey,
    );
    expectSync(accountId, audit.account.userId);
    expectSync(clientPublicKey, _clientKey);
    attempts.add(attempt);
    if (!started.isCompleted) started.complete();
    await connectGate?.future;
    if (stealthFailure case final failure?) throw failure;
    if (failures > 0) {
      failures--;
      throw PlatformException(code: 'tunnel_handshake_timeout');
    }
    _backend = VpnProtocol.stealth;
    connected = true;
  }
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

class _DelayedLists extends _Api {
  bool catalogueReady = false;
  bool devicesReady = false;

  @override
  Future<List<Location>> locations() async {
    if (!catalogueReady) throw const SocketException('No catalogue');
    return [audit.target, audit.source];
  }

  @override
  Future<DeviceList> devices(String token) async {
    if (!devicesReady) throw const SocketException('No devices');
    return super.devices(token);
  }
}

class _NoSelection extends _Store {
  @override
  Future<String?> selectedLocation() async => null;
  @override
  Future<String?> menuBarIcon() async => null;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late _Api api;
  late _Bridge bridge;
  late _Store store;
  late DateTime now;
  late _Network window;
  late _OpenVpn openVpn;
  AppController? running;

  setUp(() {
    api = _Api();
    bridge = _Bridge();
    store = _Store();
    window = _Network();
    openVpn = _OpenVpn();
    now = DateTime.utc(2030);
  });

  tearDown(() {
    running?.dispose();
    running = null;
  });

  AppController createController() {
    running?.dispose();
    final started = now;
    final app = AppController(
      api: api,
      wireguard: bridge,
      store: store,
      window: window,
      openVpn: openVpn,
      updates: _NoUpdates(),
      now: () => now,
      elapsed: () => now.difference(started),
    );
    running = app;
    return app;
  }

  Future<AppController> initialize() async {
    final app = createController();
    await app.initialize();
    await pumpEventQueue();
    return app;
  }

  Future<AppController> selectStealth() async {
    final app = await initialize();
    expect(app.stealthAvailable, isTrue);
    await app.setProtocolPreference(VpnProtocolPreference.stealth);
    expect(store.preference, 'stealth');
    return app;
  }

  for (final (busy, standby, timing) in [
    for (final busy in [false, true])
      for (final standby in [false, true])
        for (final timing in [
          'startup',
          'before loss',
          'after loss',
          'stale cache',
        ])
          (busy, standby, timing),
  ]) {
    testWidgets('a recovered catalogue cannot redirect Stealth '
        '(busy $busy, standby $standby, $timing)', (tester) async {
      withHostPlatform(HostPlatform.macos);
      final ready = timing == 'startup' || timing == 'stale cache';
      final net = _DelayedLists()
        ..catalogueReady = ready
        ..devicesReady = ready
        ..wireGuardAttachError = busy ? _busy : null
        ..advertiseAll = true
        ..hasWireGuard = true
        ..locationsOffered = [audit.target.id, audit.source.id];
      store = _NoSelection()
        ..deviceId = audit.device.deviceId
        ..preference = 'stealth'
        ..killSwitchSetting = standby;
      if (timing == 'stale cache') {
        store.cache = StealthCache(
          accountId: audit.account.userId,
          publicKey: _clientKey,
          location: audit.target,
          configuration: _activation,
          grant: net.grant,
        );
      }
      bridge
        ..appliedKillSwitch = standby
        ..protectionActive = standby
        ..connected = true
        .._backend = VpnProtocol.stealth;
      final app = AppController(
        api: net,
        store: store,
        wireguard: bridge,
        openVpn: openVpn,
        window: window,
        updates: _NoUpdates(),
        now: () => now,
      );
      Future<void> elapse(int seconds) async {
        for (var i = 0; i < seconds * 2; i++) {
          await tester.pump(const Duration(milliseconds: 500));
        }
      }

      try {
        await app.initialize();
        await elapse(7);
        final initial = ready ? audit.source.id : null;
        expect(app.selectedLocation?.id, initial);
        expect(app.realDeviceLocation?.id, initial);
        expect(app.activeProtocol, VpnProtocol.stealth);
        if (timing == 'before loss') {
          net.catalogueReady = true;
          await app.refreshLocations();
          expect(app.selectedLocation, isNull);
        }
        bridge.connected = false;
        await elapse(10);
        if (timing == 'after loss') {
          expect(app.canDisconnectVpn, isTrue);
          expect(app.reconnectsByItself, !standby);
          net.catalogueReady = true;
          await app.refreshLocations();
          expect(app.selectedLocation, isNull);
        }
        if (!net.devicesReady) {
          net.devicesReady = true;
          await app.refreshDevices();
        }
        await elapse(120);
        expect(net.movedTo, isNull);
        expect(net.registrations, isNot(contains(audit.target.id)));
        expect(app.selectedLocation?.id, audit.source.id);
        expect(app.realDeviceLocation?.id, audit.source.id);
        if (busy) {
          expect(net.wireGuardAttachments, isNotEmpty);
          net.wireGuardAttachError = null;
          await elapse(360);
        }
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.tunnelLocationId, audit.source.id);
        expect(app.selectedLocation?.id, audit.source.id);
        expect(net.movedTo, isNull);
        expect(net.registrations, isNot(contains(audit.target.id)));
      } finally {
        app.dispose();
      }
    });
  }

  void seedCache({String? accountId}) {
    store
      ..deviceId = audit.device.deviceId
      ..preference = 'stealth'
      ..cache = StealthCache(
        accountId: accountId ?? audit.account.userId,
        publicKey: _clientKey,
        location: audit.source,
        configuration: _activation,
        grant: api.grant,
      );
  }

  test('audit stealth - device refresh coalesces an in-flight renewal', () async {
    withHostPlatform(HostPlatform.macos);
    seedCache();
    now = api.grant.refreshAfter.add(const Duration(hours: 1));
    api.grant = _grant(shortId: 'dd22', refreshAfter: '2030-01-06T00:00:00Z');
    final gate = api.grantGate = Completer<void>();
    final app = await initialize();
    await app.quickConnect();
    await pumpEventQueue();
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(api.requests, 1);
    expect(bridge.renewals, isEmpty);
    await app.refreshDevices();
    await pumpEventQueue();
    final pending = api.requests;
    gate.complete();
    await pumpEventQueue();
    expect(pending, 1, reason: 'One grant request is already in flight.');
    expect(bridge.renewals, hasLength(1));
  });

  test('audit stealth - retry the new relay IP on the same connection', () async {
    withHostPlatform(HostPlatform.macos);
    seedCache();
    final oldGrant = api.grant;
    bridge.failures = oldGrant.attempts.length;
    final changed = oldGrant.toJson();
    final entries = changed['entries'] as List;
    (entries.first as Map)['address'] = '203.0.113.99';
    api.grant = StealthGrant.fromJson(changed);
    final app = await initialize();
    await app.quickConnect();
    expect(api.requests, 1);
    expect(store.cache?.grant?.attempts.first['address'], '203.0.113.99');
    expect(
      bridge.attempts.last['address'],
      '203.0.113.99',
      reason: 'A new endpoint with the same credentials was never tried.',
    );
    expect(app.activeProtocol, VpnProtocol.stealth);
  });

  for (final changed in [true, false]) {
    test(
      'renewal during a replay uses ${changed ? 'the new IP' : 'the next untried relay'}',
      () async {
        withHostPlatform(HostPlatform.macos);
        seedCache();
        final original = api.grant;
        now = original.refreshAfter.add(const Duration(hours: 1));
        final reply = _grant(refreshAfter: '2030-01-06T00:00:00Z').toJson();
        if (changed) {
          final entries = reply['entries'] as List;
          (entries.first as Map)['address'] = '203.0.113.99';
        }
        api.grant = StealthGrant.fromJson(reply);
        final renewal = api.grantGate = Completer<void>();
        final app = await initialize();
        await app.quickConnect();
        await pumpEventQueue();
        expect(app.activeProtocol, VpnProtocol.stealth);
        expect(api.requests, 1);
        await app.disconnectVpn();
        expect(app.vpnStatus, VpnStatus.disconnected);

        final timeout = bridge.connectGate = Completer<void>();
        bridge.failures = 1;
        final reconnecting = app.quickConnect();
        await pumpEventQueue();
        expect(bridge.attempts, hasLength(2));
        renewal.complete();
        await pumpEventQueue();
        expect(store.cache?.grant, same(api.grant));
        timeout.complete();
        await reconnecting;
        expect(bridge.attempts, [
          original.attempts.first,
          original.attempts.first,
          changed ? api.grant.attempts.first : original.attempts[1],
        ]);
        expect(api.requests, 1);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.activeProtocol, VpnProtocol.stealth);
      },
    );
  }

  test('a renewal preserves a concurrent AmneziaWG removal', () async {
    withHostPlatform(HostPlatform.macos);
    seedCache();
    api
      ..advertiseAll = true
      ..hasWireGuard = true
      ..hasAmnezia = true;
    bridge.amneziaAvailable = true;
    store.cache = store.cache!.withAmnezia(
      api._amnezia.configuration,
      _amneziaKey,
    );
    now = api.grant.refreshAfter.add(const Duration(hours: 1));
    api.grant = _grant(shortId: 'dd22', refreshAfter: '2030-01-06T00:00:00Z');
    final gate = api.grantGate = Completer<void>();
    final app = await initialize();
    await app.quickConnect();
    await pumpEventQueue();
    expect(api.requests, 1);
    expect(store.cache?.amneziaWg, isNotNull);
    api
      ..hasAmnezia = false
      ..amneziaError = _busy;
    await app.refreshDevices();
    await pumpEventQueue();
    expect(store.cache?.amneziaWg, isNull);
    gate.complete();
    await pumpEventQueue();
    expect(api.requests, 1);
    expect(bridge.renewals, hasLength(1));
    expect(store.cache?.amneziaWg, isNull);
    expect(store.cache?.grant, same(api.grant));
  });

  test('a renewal completing after sign-out cannot restore its cache', () async {
    withHostPlatform(HostPlatform.macos);
    seedCache();
    now = api.grant.refreshAfter.add(const Duration(hours: 1));
    final gate = api.grantGate = Completer<void>();
    final app = await initialize();
    await app.quickConnect();
    await pumpEventQueue();
    expect(api.requests, 1);
    await app.signOut();
    gate.complete();
    await pumpEventQueue();
    expect(app.profile, isNull);
    expect(store.cache, isNull);
    expect(bridge.renewals, isEmpty);
  });

  test('availability can be read again after a failed sign-out', () async {
    withHostPlatform(HostPlatform.macos);
    store.failTokenDelete = true;
    final oldRead = api.availabilityGate = Completer<void>();
    final app = await initialize();
    expect(api.availabilityReads, 1);
    await app.signOut();
    expect(app.profile?.userId, audit.account.userId);

    final newRead = api.availabilityGate = Completer<void>();
    final retry = app.refreshStealth();
    await pumpEventQueue();
    expect(api.availabilityReads, 2);
    oldRead.complete();
    await pumpEventQueue();
    expect(app.stealthAvailable, isFalse);
    expect(app.refreshStealth(), same(retry));
    newRead.complete();
    await retry;
    expect(app.stealthAvailable, isTrue);
    await app.refreshStealth();
    expect(api.availabilityReads, 3);
  });

  test('a bad secondary address keeps the previous grant intact', () async {
    withHostPlatform(HostPlatform.macos);
    seedCache();
    now = api.grant.refreshAfter.add(const Duration(hours: 1));
    final mixed = _grant(shortId: 'dd22').toJson();
    final entries = mixed['entries'] as List;
    (entries.last as Map)['address'] = '240.0.0.1';
    api.grantResponse = mixed;
    final app = await initialize();
    await app.quickConnect();
    await pumpEventQueue();
    expect(api.requests, 1);
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(bridge.renewals, isEmpty);
    expect(store.cache?.grant, same(api.grant));
  });

  test('a local cache cannot name or renew another macOS user’s VPN', () async {
    withHostPlatform(HostPlatform.macos);
    seedCache();
    now = api.grant.refreshAfter.add(const Duration(hours: 1));
    bridge
      ..connected = true
      ..protectionActive = true
      ..ownedByAnotherUser = true
      .._backend = VpnProtocol.stealth;
    final app = await initialize();
    expect(app.usesAnotherAccountsVpn, isTrue);
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, isNull);
    expect(app.tunnelLocation, isNull);
    expect(
      await app.prepareLocationChange(audit.source),
      LocationChangePreparation.confirmationRequired,
    );
    expect(api.requests, 0);
    expect(bridge.renewals, isEmpty);
  });

  test('a late tunnel status can reveal a different macOS owner', () async {
    withHostPlatform(HostPlatform.macos);
    seedCache();
    now = api.grant.refreshAfter.add(const Duration(hours: 1));
    final handshaking = bridge.connectGate = Completer<void>();
    final app = await initialize();
    final connecting = app.quickConnect();
    await bridge.started.future.timeout(const Duration(seconds: 3));
    bridge.ownedByAnotherUser = true;
    handshaking.complete();
    await connecting;
    await pumpEventQueue();
    expect(app.usesAnotherAccountsVpn, isTrue);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, isNull);
    expect(app.connectedAt, isNull);
    expect(api.requests, 0);
    expect(bridge.renewals, isEmpty);
  });

  test('a refused stop detects a replacement by another macOS user', () async {
    withHostPlatform(HostPlatform.macos);
    seedCache();
    final app = await initialize();
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(app.tunnelLocationId, audit.source.id);
    expect(app.connectedAt, isNotNull);
    bridge.failDisconnect = true;
    await app.disconnectVpn();
    expect(app.usesAnotherAccountsVpn, isFalse);
    expect(app.tunnelLocationId, audit.source.id);
    expect(app.connectedAt, isNotNull);

    bridge.ownedByAnotherUser = true;
    await app.disconnectVpn();
    expect(app.usesAnotherAccountsVpn, isTrue);
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.tunnelLocationId, isNull);
    expect(app.tunnelLocation, isNull);
    expect(app.connectedAt, isNull);
    for (var tick = 0; tick < 5; tick++) {
      await app.checkTunnelHealthNow();
    }
    expect(
      await app.prepareLocationChange(audit.source),
      LocationChangePreparation.confirmationRequired,
    );

    // Losing the other-owner flag cannot identify the original tunnel.
    bridge.ownedByAnotherUser = false;
    for (var tick = 0; tick < 5; tick++) {
      await app.checkTunnelHealthNow();
    }
    expect(app.usesAnotherAccountsVpn, isFalse);
    expect(app.tunnelLocationId, isNull);
  });

  desktopPlatforms(() {
    group('Manual connection during profile preparation', () {
      setUp(() {
        api.advertiseAll = true;
        bridge.amneziaAvailable = true;
      });

      void expectOneDevice() {
        expect(api.registrations, [audit.source.id]);
        expect(api.wireGuardAttachments, isEmpty);
        expect(api.newAmneziaDevices, 0);
        expect(api.amneziaAttachments, [audit.device.deviceId]);
        expect(api.requests, 1);
        expect(store.deviceId, audit.device.deviceId);
        expect(store.cache?.grant, same(api.grant));
        expect(store.cache?.amneziaWg?.deviceId, audit.device.deviceId);
      }

      for (final (preference, protocol) in [
        ('wireguard', VpnProtocol.wireGuard),
        ('openvpn', VpnProtocol.openVpn),
        ('amneziawg', VpnProtocol.amneziaWg),
        ('stealth', VpnProtocol.stealth),
      ]) {
        void check(AppController app, {required bool connected}) {
          expect(app.activeProtocol, connected ? protocol : null);
          expect(app.isConnectionBusy, !connected);
          expect(
            openVpn.importCalls,
            connected && protocol == VpnProtocol.openVpn ? 1 : 0,
          );
          expect(bridge.sequence, [
            if (connected && protocol != VpnProtocol.openVpn) protocol,
          ]);
        }

        for (final availability in [true, false]) {
          final response = availability ? 'availability' : 'grant';
          test(
            '$preference joins enrollment with pending Stealth $response',
            () async {
              store.preference = preference;
              final register = api.registerGate = Completer<void>();
              final gate = Completer<void>();
              // With Stealth selected, startup itself joins availability.
              // Fail that read so the click can join a pending retry.
              final retry = availability && protocol == VpnProtocol.stealth;
              if (retry) {
                api.getError = _busy;
              } else if (availability) {
                api.availabilityGate = gate;
              } else {
                api.grantGate = gate;
              }
              final app = await initialize();
              if (retry) {
                api
                  ..getError = null
                  ..availabilityGate = gate;
              }
              final preparation = app.prepareConnectionProfiles();
              final connecting = app.quickConnect();
              await pumpEventQueue();
              expect(api.registrations, [audit.source.id]);
              expect(api.newAmneziaDevices, 0);
              expect(api.amneziaAttachments, isEmpty);
              expect(openVpn.importCalls, 0);
              expect(bridge.sequence, isEmpty);
              register.complete();
              await pumpEventQueue();
              try {
                expect(api.availabilityReads, greaterThan(0));
                expect(api.requests, availability ? 0 : 1);
                expect(store.cache?.grant, isNull);
                check(app, connected: protocol != VpnProtocol.stealth);
              } finally {
                gate.complete();
                await Future.wait([connecting, preparation]);
              }
              expectOneDevice();
              check(app, connected: true);
            },
          );
        }

        for (final before in [true, false]) {
          final order = before ? 'before' : 'after';
          testWidgets(
            '$preference with a grant $order the click and slow AmneziaWG',
            (tester) async {
              store.preference = preference;
              final grant = api.grantGate = Completer<void>();
              final attach = api.amneziaGate = Completer<void>();
              final app = createController();
              Future<void> advance(Duration duration) async {
                now = now.add(duration);
                await tester.pump(duration);
              }

              try {
                var initialized = false;
                unawaited(app.initialize().then((_) => initialized = true));
                await advance(const Duration(seconds: 3));
                expect(initialized, isTrue);
                var prepared = false;
                unawaited(
                  app.prepareConnectionProfiles().then((_) => prepared = true),
                );
                expect(api.requests, 1);
                if (before) {
                  grant.complete();
                  await tester.pump();
                }
                var finished = false;
                unawaited(app.quickConnect().then((_) => finished = true));
                await advance(const Duration(milliseconds: 50));
                final needsAmnezia = protocol == VpnProtocol.amneziaWg;
                if (!before) {
                  check(
                    app,
                    connected: !needsAmnezia && protocol != VpnProtocol.stealth,
                  );
                  grant.complete();
                  await tester.pump();
                }
                expect(store.cache?.grant, same(api.grant));
                expect(api.amneziaAttachments, [audit.device.deviceId]);
                check(app, connected: !needsAmnezia);
                attach.complete();
                await advance(const Duration(milliseconds: 500));
                expect(api.hasAmnezia, isTrue);
                await advance(const Duration(seconds: 19));
                expect(store.cache?.amneziaWg, isNull);
                check(app, connected: !needsAmnezia);
                expect(prepared, isFalse);
                expect(finished, !needsAmnezia);
                await advance(const Duration(seconds: 1));
                check(app, connected: true);
                expectOneDevice();
                expect(prepared, isTrue);
                expect(finished, isTrue);
              } finally {
                if (!grant.isCompleted) grant.complete();
                if (!attach.isCompleted) {
                  attach.complete();
                  await advance(const Duration(seconds: 21));
                }
                app.dispose();
                running = null;
              }
            },
          );
        }
      }

      test('a Stealth retry reuses the pending grant', () async {
        store.preference = 'stealth';
        api.amneziaRetrySeconds = 0;
        final grant = api.grantGate = Completer<void>();
        final attach = api.amneziaGate = Completer<void>();
        final app = await initialize();
        final preparing = app.prepareConnectionProfiles();
        final connecting = app.quickConnect();
        await pumpEventQueue();
        try {
          expect(api.requests, 1);
          await app.disconnectVpn().timeout(const Duration(seconds: 2));
          await connecting;
          expect(app.vpnStatus, VpnStatus.disconnected);
          final retry = app.quickConnect();
          await pumpEventQueue();
          expect(bridge.sequence, isEmpty);
          grant.complete();
          await pumpEventQueue();
          expect(app.activeProtocol, VpnProtocol.stealth);
          expect(api.amneziaAttachments, [audit.device.deviceId]);
          await retry;
        } finally {
          if (!grant.isCompleted) grant.complete();
          attach.complete();
          await preparing;
        }
        expectOneDevice();
        expect(bridge.sequence, [VpnProtocol.stealth]);
      });

      test('a grant arriving during the shared attachment survives', () async {
        store.preference = 'amneziawg';
        api.amneziaRetrySeconds = 0;
        final grant = api.grantGate = Completer<void>();
        final attach = api.amneziaGate = Completer<void>();
        final app = await initialize();
        final preparation = app.prepareConnectionProfiles();
        final connecting = app.quickConnect();
        await pumpEventQueue();
        try {
          expect(api.amneziaAttachments, [audit.device.deviceId]);
          grant.complete();
          await pumpEventQueue();
          expect(store.cache?.grant, same(api.grant));
          expect(store.cache?.amneziaWg, isNull);
          expect(api.amneziaAttachments, [audit.device.deviceId]);
          expect(bridge.sequence, isEmpty);
        } finally {
          if (!grant.isCompleted) grant.complete();
          attach.complete();
          await Future.wait([connecting, preparation]);
        }
        expectOneDevice();
        expect(bridge.sequence, [VpnProtocol.amneziaWg]);
      });

      test('a cancelled click leaves one attachment for a retry', () async {
        store.preference = 'amneziawg';
        api.amneziaRetrySeconds = 0;
        final grant = api.grantGate = Completer<void>();
        final attach = api.amneziaGate = Completer<void>();
        final app = await initialize();
        final preparation = app.prepareConnectionProfiles();
        final connecting = app.quickConnect();
        await pumpEventQueue();
        try {
          expect(api.amneziaAttachments, [audit.device.deviceId]);
          await app.disconnectVpn().timeout(const Duration(seconds: 2));
          await connecting;
          expect(app.vpnStatus, VpnStatus.disconnected);
          final retry = app.quickConnect();
          await pumpEventQueue();
          expect(api.amneziaAttachments, [audit.device.deviceId]);
          expect(bridge.sequence, isEmpty);
          attach.complete();
          await retry.timeout(const Duration(seconds: 2));
          expect(app.activeProtocol, VpnProtocol.amneziaWg);
          expect(store.cache?.grant, isNull);
        } finally {
          if (!attach.isCompleted) attach.complete();
          grant.complete();
          await Future.wait([connecting, preparation]);
        }
        expectOneDevice();
        expect(bridge.sequence, [VpnProtocol.amneziaWg]);
      });
    });
  });

  group('Automatic', () {
    const wg = VpnProtocol.wireGuard;
    const awg = VpnProtocol.amneziaWg;
    const stealth = VpnProtocol.stealth;

    setUp(() {
      api.advertiseAll = true;
      bridge.amneziaAvailable = true;
      store.preference = 'auto';
    });

    Future<AppController> prepare() async {
      final app = await initialize();
      await app.prepareConnectionProfiles();
      return app;
    }

    StealthCache persisted(StealthCache cache) => StealthCache.fromJson(
      jsonDecode(jsonEncode(cache.toJson())) as Map<String, dynamic>,
    );

    DeviceConfiguration wireGuard({
      String endpoint = 'old.example.test:51820',
      List<String> dns = const ['10.0.0.1'],
      String? ipv6,
    }) => DeviceConfiguration(
      deviceId: _activation.deviceId,
      address: _activation.address,
      addresses: [_activation.address, ?ipv6],
      ipFamilies: [IpFamily.ipv4, if (ipv6 != null) IpFamily.ipv6],
      dns: dns,
      serverPublicKey: _activation.serverPublicKey,
      endpoint: endpoint,
      allowedIps: ['0.0.0.0/0', if (ipv6 != null) '::/0'],
    );

    void seedPreparedCache() {
      store
        ..deviceId = audit.device.deviceId
        ..cache = persisted(
          StealthCache(
            accountId: audit.account.userId,
            publicKey: _clientKey,
            location: _allProtocols,
            configuration: _activation,
            amneziaWg: api._amnezia.configuration,
            amneziaPublicKey: _amneziaKey,
            grant: api.grant,
          ),
        );
    }

    for (final host in HostPlatform.values) {
      for (final protocol in const [awg, stealth]) {
        test(
          'a remembered connection that succeeds after its cancellation '
          'does not stop the next one (${host.name}, ${protocol.name})',
          () async {
            withHostPlatform(host);
            seedPreparedCache();
            // Automatic reaches AmneziaWG after a WireGuard with no answer.
            bridge.failDirect = protocol == awg;
            store.preference = protocol == awg ? 'auto' : 'stealth';
            final gate = bridge.connectGate = Completer<void>();
            final app = await initialize();
            final connecting = app.quickConnect();
            await bridge.started.future.timeout(const Duration(seconds: 3));
            final stopping = app.disconnectVpn();
            gate.complete();
            await Future.wait([connecting, stopping]);
            final attempted = [if (protocol == awg) wg, protocol];
            expect(bridge.sequence, attempted);
            expect(app.vpnStatus, VpnStatus.disconnected);
            // Only the explicit stop.
            expect(bridge.disconnectCalls, 1);

            await app.quickConnect();
            await pumpEventQueue();
            expect(bridge.sequence, [...attempted, ...attempted]);
            expect(app.vpnStatus, VpnStatus.connected);
            expect(app.activeProtocol, protocol);
            expect(bridge.disconnectCalls, 1);
          },
        );
      }
    }

    test(
      'a missing active WireGuard profile must be restored before a new grant',
      () async {
        api.postError = const ApiException(
          statusCode: HttpStatus.conflict,
          observedHttpStatus: HttpStatus.conflict,
          errorCode: 'device_not_wireguard',
        );
        final app = await initialize();
        expect(app.stealthAvailable, isFalse);
        expect(api.requests, 1);
        expect(store.cache?.grant, isNull);
        api.postError = null;
        await app.refreshDevices();
        await app.prepareConnectionProfiles();
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
        expect(api.requests, 2);
        expect(store.cache?.grant, isNotNull);
        expect(api.registrations, [audit.source.id]);
        expect(api.newAmneziaDevices, 0);
      },
    );

    test(
      'prepares three transports on one device without opening a tunnel',
      () async {
        final app = await initialize();
        expect(store.cache?.grant, isNotNull);
        expect(store.cache?.amneziaWg, isNotNull);
        await app.prepareConnectionProfiles();
        expect(app.protocolPreference, VpnProtocolPreference.automatic);
        expect(app.vpnStatus, VpnStatus.disconnected);
        expect(api.registrations, [audit.source.id]);
        expect(api.newAmneziaDevices, 0);
        expect(api.amneziaAttachments, [audit.device.deviceId]);
        expect(api.requests, 1);
        expect(store.deviceId, audit.device.deviceId);
        expect(store.cache?.configuration.deviceId, store.deviceId);
        expect(store.cache?.amneziaWg?.deviceId, store.deviceId);
        expect(store.cache?.grant?.deviceId, store.deviceId);
        expect(bridge.sequence, isEmpty);
        expect(bridge.prepareCalls, 0);
        expect(openVpn.importCalls, 0);
      },
    );

    for (final split in [true, false]) {
      test('a move skips the previous grant (split $split)', () async {
        withHostPlatform(HostPlatform.macos);
        store.splitTunnel = SplitTunnelSettings.disabled.copyWith(
          enabled: split,
        );
        final gate = api.grantGate = Completer<void>();
        final app = await initialize();
        final previous = app.prepareConnectionProfiles();
        expect(api.requests, 1);
        api.grantGate = null;
        await app.selectLocation(audit.target);
        final connecting = app.quickConnect();
        await pumpEventQueue();
        final next = api.grant;
        try {
          expect(bridge.sequence, [wg]);
          expect(app.tunnelLocationId, audit.target.id);
          expect(api.registrations, [audit.source.id, audit.target.id]);
          expect(api.requests, 2);
          expect(store.cache?.grant, same(next));
        } finally {
          api.grant = _grant(shortId: 'aa55');
          gate.complete();
          await Future.wait([connecting, previous]);
        }
        expect(api.amneziaAttachments, isEmpty);
        expect(store.cache?.location.id, audit.target.id);
        expect(store.cache?.grant, same(next));
      });
    }

    test('a move waits for attachment but skips activation polling', () async {
      withHostPlatform(HostPlatform.macos);
      final gate = api.amneziaGate = Completer<void>();
      final app = await initialize();
      expect(api.amneziaAttachments, [audit.device.deviceId]);
      final previous = app.prepareConnectionProfiles();
      await app.selectLocation(audit.target);
      final connecting = app.quickConnect();
      await pumpEventQueue();
      try {
        expect(api.registrations, [audit.source.id]);
        expect(bridge.sequence, isEmpty);
      } finally {
        gate.complete();
      }
      await Future.wait([connecting, previous])
          .timeout(const Duration(seconds: 2));
      expect(api.hasAmnezia, isFalse);
      expect(api.registrations, [audit.source.id, audit.target.id]);
      expect(bridge.sequence, [wg]);
      expect(app.tunnelLocationId, audit.target.id);
      expect(store.cache?.amneziaWg, isNull);
    });

    test('a move joins enrollment and skips its alternatives', () async {
      withHostPlatform(HostPlatform.macos);
      final gate = api.registerGate = Completer<void>();
      final app = await initialize();
      await app.selectLocation(audit.target);
      final connecting = app.quickConnect();
      await pumpEventQueue();
      try {
        expect(api.registrations, [audit.source.id]);
        expect(bridge.sequence, isEmpty);
      } finally {
        gate.complete();
      }
      await connecting;
      await app.prepareConnectionProfiles();
      expect(api.registrations, [audit.source.id, audit.target.id]);
      expect(api.requests, 1);
      expect(api.amneziaAttachments, isEmpty);
      expect(bridge.sequence, [wg]);
      expect(app.tunnelLocationId, audit.target.id);
      expect(store.cache?.location.id, audit.target.id);
      expect(store.cache?.grant, isNotNull);
    });

    test('a move waiting for an attachment can be cancelled', () async {
      withHostPlatform(HostPlatform.macos);
      final gate = api.amneziaGate = Completer<void>();
      final app = await initialize();
      final previous = app.prepareConnectionProfiles();
      await app.selectLocation(audit.target);
      final connecting = app.quickConnect();
      await pumpEventQueue();
      try {
        expect(app.isConnectionBusy, isTrue);
        await app.disconnectVpn().timeout(const Duration(seconds: 2));
        await connecting;
        expect(app.vpnStatus, VpnStatus.disconnected);
      } finally {
        api.amneziaError = _busy;
        gate.complete();
      }
      await previous;
      expect(bridge.sequence, isEmpty);
      expect(api.registrations, [audit.source.id]);
      expect(app.vpnStatus, VpnStatus.disconnected);
    });

    test('a pending grant never delays an available direct tunnel', () async {
      final gate = api.grantGate = Completer<void>();
      final app = await initialize();
      expect(api.requests, 1);
      expect(store.cache?.grant, isNull);
      final connecting = app.quickConnect();
      await pumpEventQueue();
      try {
        expect(bridge.sequence, [wg]);
        expect(app.activeProtocol, wg);
      } finally {
        gate.complete();
      }
      await connecting;
      await app.prepareConnectionProfiles();
      expect(api.requests, 1);
      expect(store.cache?.amneziaWg, isNotNull);
      expect(store.cache?.grant, isNotNull);
    });

    for (final (split, winner) in [(false, wg), (true, wg), (false, awg)]) {
      test(
        'a new enrollment starts $winner before its grant (split $split)',
        () async {
          withHostPlatform(HostPlatform.macos);
          store.splitTunnel = SplitTunnelSettings.disabled.copyWith(
            enabled: split,
          );
          final app = await prepare();
          if (split) expect(api.amneziaAttachments, isEmpty);
          await app.selectLocation(audit.target);
          await app.quickConnect();
          await app.disconnectVpn();
          await app.selectLocation(_allProtocols);
          bridge.failDirect = winner == awg;
          final requests = api.requests;
          final gate = api.grantGate = Completer<void>();
          final connecting = app.quickConnect();
          await pumpEventQueue();
          try {
            expect(api.registrations, [
              audit.source.id,
              audit.target.id,
              audit.source.id,
            ]);
            expect(bridge.sequence, [wg, wg, if (winner == awg) awg]);
            expect(app.activeProtocol, winner);
            expect(app.tunnelLocationId, audit.source.id);
            expect(api.requests, requests + 1);
          } finally {
            gate.complete();
            await connecting;
          }
          await app.prepareConnectionProfiles();
          expect(store.cache?.grant, isNotNull);
          expect(store.cache?.amneziaWg, split ? isNull : isNotNull);
          if (split) expect(api.amneziaAttachments, isEmpty);
        },
      );
    }

    for (final change in ['endpoint', 'dns', 'ipv6']) {
      test('one retry uses and persists the new WireGuard $change', () async {
        withHostPlatform(HostPlatform.macos);
        store.preference = 'wireguard';
        api.wireGuardProfile = wireGuard();
        final app = await prepare();
        final next = api.wireGuardProfile = switch (change) {
          'endpoint' => wireGuard(endpoint: 'new.example.test:51820'),
          'dns' => wireGuard(dns: ['10.0.0.3']),
          _ => wireGuard(ipv6: 'fd00::2/128'),
        };
        bridge.directFailures.add(
          change == 'endpoint'
              ? 'endpoint_resolution_failed'
              : 'tunnel_handshake_timeout',
        );
        await app.quickConnect();
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
        expect(bridge.sequence, [wg, wg]);
        expect(bridge.directProfiles.last, same(next));
        expect(app.activeProtocol, wg);
        final saved = persisted(store.cache!).configuration;
        expect(saved.endpoint, next.endpoint);
        expect(saved.dns, next.dns);
        expect(saved.effectiveAddresses, next.effectiveAddresses);
        expect(saved.ipFamilies, next.ipFamilies);
        expect(saved.allowedIps, next.allowedIps);
      });
    }

    for (final result in ['unavailable', 'identical', 'unresolvable']) {
      test('resolution failure revalidates only once ($result)', () async {
        withHostPlatform(HostPlatform.macos);
        api
          ..enabled = false
          ..wireGuardProfile = wireGuard();
        bridge.amneziaAvailable = false;
        final app = await prepare();
        final original = persisted(store.cache!).configuration;
        final changed = result == 'unresolvable';
        if (result == 'unavailable') api.wireGuardAttachError = _busy;
        api.wireGuardProfile = changed
            ? wireGuard(endpoint: 'new.example.test:51820')
            : original;
        bridge.directFailures.addAll([
          'endpoint_resolution_failed',
          'endpoint_resolution_failed',
        ]);
        await app.quickConnect();
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
        expect(bridge.sequence, [wg, if (changed) wg]);
        expect(app.activeProtocol, isNull);
        expect(app.errorMessage, contains('nom du serveur WireGuard'));
        expect(
          persisted(store.cache!).configuration.endpoint,
          changed ? 'new.example.test:51820' : original.endpoint,
        );
      });
    }

    group('last Stealth grant after a WireGuard resolution failure', () {
      Future<AppController> staleActivation({
        bool amnezia = false,
        bool grant = false,
      }) async {
        withHostPlatform(HostPlatform.macos);
        bridge.amneziaAvailable = amnezia;
        api
          ..wireGuardProfile = wireGuard()
          ..postError = grant ? null : _busy;
        bridge.expectedStealthProfile = api.wireGuardProfile;
        final app = await prepare();
        expect(store.cache?.grant, grant ? isNotNull : isNull);
        expect(api.wireGuardAttachments, isEmpty);
        api
          ..wireGuardProfile = wireGuard(endpoint: 'new.example.test:51820')
          ..postError = _busy;
        bridge.directFailures.add('endpoint_resolution_failed');
        return app;
      }

      for (final failure in [
        for (final reason in ['stealth_unavailable', 'device_not_wireguard'])
          ApiException(
            statusCode: HttpStatus.conflict,
            observedHttpStatus: HttpStatus.conflict,
            errorCode: reason,
          ),
        _busy,
        const ApiException(
          statusCode: HttpStatus.tooManyRequests,
          observedHttpStatus: HttpStatus.tooManyRequests,
          errorCode: 'rate_limited',
          retryAfterSeconds: 60,
        ),
      ]) {
        test('revalidates once after ${failure.errorCode}', () async {
          final app = await staleActivation();
          api.postError = failure;
          final requests = api.requests;
          await app.quickConnect();
          expect(api.requests, greaterThan(requests));
          expect(api.wireGuardAttachments, [audit.device.deviceId]);
          expect(bridge.sequence, [wg, wg]);
          expect(bridge.directProfiles.map((p) => p.endpoint), [
            'old.example.test:51820',
            'new.example.test:51820',
          ]);
          expect(app.activeProtocol, wg);
          expect(app.errorMessage, isNull);
          expect(app.deviceEnrollmentIssue, isNull);
          expect(
            persisted(store.cache!).configuration.endpoint,
            'new.example.test:51820',
          );
        });
      }

      test('keeps the original cause if both API calls fail', () async {
        final app = await staleActivation();
        api.wireGuardAttachError = _busy;
        await app.quickConnect();
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
        expect(bridge.sequence, [wg]);
        expect(app.errorMessage, contains('nom du serveur WireGuard'));
        expect(store.cache?.configuration.endpoint, 'old.example.test:51820');
      });

      test('an intervening AmneziaWG timeout preserves the cause', () async {
        final app = await staleActivation(amnezia: true);
        bridge.failAmnezia = true;
        api.wireGuardAttachError = _busy;
        await app.quickConnect();
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
        expect(bridge.sequence, [wg, awg]);
        expect(app.errorMessage, contains('nom du serveur WireGuard'));
      });

      test('cannot revalidate a second time after the retry', () async {
        final app = await staleActivation();
        bridge.directFailures.add('endpoint_resolution_failed');
        await app.quickConnect();
        expect(bridge.sequence, [wg, wg]);
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
        expect(app.activeProtocol, isNull);
        expect(app.errorMessage, contains('nom du serveur WireGuard'));
      });

      test('revalidates when a stored grant cannot be renewed', () async {
        final app = await staleActivation(grant: true);
        bridge.failures = api.grant.attempts.length;
        await app.quickConnect();
        expect(bridge.sequence, [wg, ...List.filled(5, stealth), wg]);
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
        expect(app.activeProtocol, wg);
      });

      for (final code in ['key_unavailable', 'network_protection_failed']) {
        test('does not retry after native Stealth $code', () async {
          final app = await staleActivation(grant: true);
          bridge.stealthFailure = PlatformException(code: code);
          await app.quickConnect();
          expect(bridge.sequence, [wg, stealth]);
          expect(api.wireGuardAttachments, isEmpty);
          expect(app.activeProtocol, isNull);
          expect(app.errorMessage, isNot(contains('nom du serveur WireGuard')));
        });
      }

      for (final (status, reason) in [
        (HttpStatus.unauthorized, 'unauthorized'),
        (HttpStatus.forbidden, 'subscription_required'),
        (HttpStatus.forbidden, 'account_login_required'),
        (HttpStatus.conflict, 'device_identity_revoked'),
      ]) {
        test('does not retry after $reason', () async {
          final app = await staleActivation();
          final requests = api.requests;
          api.postError = ApiException(
            statusCode: status,
            observedHttpStatus: status,
            errorCode: reason,
          );
          await app.quickConnect();
          expect(api.requests, requests + 1);
          expect(api.wireGuardAttachments, isEmpty);
          expect(bridge.sequence, [wg]);
          expect(app.activeProtocol, isNull);
          if (reason == 'unauthorized') expect(app.profile, isNull);
        });
      }

      test('a cancelled request cannot revalidate later', () async {
        final app = await staleActivation();
        final gate = api.grantGate = Completer<void>();
        final requests = api.requests;
        final connecting = app.quickConnect();
        await pumpEventQueue();
        expect(api.requests, requests + 1);
        final stopping = app.disconnectVpn();
        gate.complete();
        await Future.wait([connecting, stopping]);
        expect(api.wireGuardAttachments, isEmpty);
        expect(bridge.sequence, [wg]);
        expect(app.vpnStatus, VpnStatus.disconnected);
      });
    });

    for (final (ipv4Dns, fallback) in [
      (true, awg),
      (true, stealth),
      (false, awg),
      (false, null),
    ]) {
      test('IPv4 only checks each transport DNS ($ipv4Dns, $fallback)', () async {
        withHostPlatform(HostPlatform.macos);
        store.onlyIpv4 = true;
        api.wireGuardProfile = wireGuard(
          endpoint: '[2001:db8::11]:51820',
          ipv6: 'fd00::2/128',
          dns: [if (ipv4Dns) '10.0.0.1', 'fd00::1'],
        );
        bridge
          ..amneziaAvailable = fallback == awg
          ..expectedStealthProfile = api.wireGuardProfile
          ..directFailures.add('wireguard_ipv4_unavailable');
        final app = await prepare();
        expect(store.cache?.grant, isNotNull);
        if (fallback == awg) expect(store.cache?.amneziaWg, isNotNull);
        await app.quickConnect();
        expect(bridge.sequence, [wg, ?fallback]);
        expect(app.activeProtocol, fallback);
        if (fallback == stealth) {
          expect(bridge.attempts.single['address'], '203.0.113.1');
        }
        if (fallback == null) {
          expect(app.errorMessage, contains('serveur ou DNS IPv4 indisponible'));
        }
        expect(openVpn.importCalls, 0);
      });
    }

    test('an availability that one request missed is asked again', () async {
      api.getError = _busy;
      bridge
        ..failDirect = true
        ..failAmnezia = true;
      final app = await prepare();
      expect(app.stealthAvailable, isFalse);
      api.getError = null;
      await app.quickConnect();
      expect(bridge.sequence, [wg, awg, stealth]);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, stealth);
    });

    test('an availability still missing keeps the direct failure', () async {
      api.getError = _busy;
      bridge
        ..failDirect = true
        ..failAmnezia = true;
      final app = await prepare();
      await app.quickConnect();
      expect(bridge.sequence, [wg, awg]);
      expect(app.vpnStatus, isNot(VpnStatus.connected));
      expect(app.errorMessage, isNot(contains('mode furtif')));
    });

    test('an availability that hangs delays no stored activation', () async {
      store
        ..deviceId = audit.device.deviceId
        ..cache = persisted(
          StealthCache(
            accountId: audit.account.userId,
            publicKey: _clientKey,
            location: _allProtocols,
            configuration: _activation,
          ),
        )
        // Stealth won the last time on this network.
        ..networkMemory = jsonEncode({
          'version': 1,
          'network': window.network,
          'location': _allProtocols.id,
          'step': 2,
          'since': now.millisecondsSinceEpoch,
        });
      api.getError = _busy;
      final app = await initialize();
      final gate = api.availabilityGate = Completer<void>();
      addTearDown(gate.complete);
      await app.quickConnect().timeout(const Duration(seconds: 1));
      expect(api.availabilityReads, greaterThan(1));
      expect(bridge.sequence, [wg]);
      expect(app.activeProtocol, wg);
    });

    test('a disconnect does not wait for the availability', () async {
      bridge
        ..failDirect = true
        ..failAmnezia = true;
      api.getError = _busy;
      final app = await prepare();
      final gate = api.availabilityGate = Completer<void>();
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(bridge.sequence, [wg, awg]);
      expect(app.isConnectionBusy, isTrue);
      await app.disconnectVpn().timeout(const Duration(seconds: 1));
      await connecting.timeout(const Duration(seconds: 1));
      expect(app.vpnStatus, VpnStatus.disconnected);
      gate.complete();
      await pumpEventQueue();
      expect(bridge.sequence, [wg, awg]);
    });

    test('joining an enrollment waits only for the activation', () async {
      withHostPlatform(HostPlatform.macos);
      final register = api.registerGate = Completer<void>();
      final grant = api.grantGate = Completer<void>();
      final app = await initialize();
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(bridge.sequence, isEmpty);
      register.complete();
      await pumpEventQueue();
      try {
        expect(api.registrations, [audit.source.id]);
        expect(api.requests, 1);
        expect(bridge.sequence, [wg]);
        expect(app.activeProtocol, wg);
      } finally {
        grant.complete();
        await connecting;
      }
      await app.prepareConnectionProfiles();
      expect(api.amneziaAttachments, [audit.device.deviceId]);
      expect(store.cache?.grant, isNotNull);
    });

    test('quick connect joins an enrollment already in progress', () async {
      api.registerGate = Completer<void>();
      final app = await initialize();
      expect(api.registrations, [audit.source.id]);
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(bridge.sequence, isEmpty);
      api.registerGate!.complete();
      await connecting;
      expect(bridge.sequence, [wg]);
      expect(api.registrations, [audit.source.id]);
      expect(api.newAmneziaDevices, 0);
      expect(api.amneziaAttachments, [audit.device.deviceId]);
      expect(api.requests, 1);
    });

    test('a disconnect does not wait for an enrollment in progress', () async {
      final gate = api.registerGate = Completer<void>();
      final app = await initialize();
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(app.isConnectionBusy, isTrue);

      await app.disconnectVpn().timeout(const Duration(seconds: 1));
      await connecting.timeout(const Duration(seconds: 1));

      expect(app.vpnStatus, VpnStatus.disconnected);
      expect(app.requiresExplicitDisconnect, isFalse);
      gate.complete();
      await pumpEventQueue();
      expect(bridge.sequence, isEmpty);
    });

    test('a disconnect does not wait for a profile being prepared', () async {
      final gate = api.grantGate = Completer<void>();
      bridge.failDirect = true;
      final app = await initialize();
      final connecting = app.quickConnect();
      await pumpEventQueue();
      expect(bridge.sequence, [wg]);
      expect(app.isConnectionBusy, isTrue);

      await app.disconnectVpn().timeout(const Duration(seconds: 1));
      await connecting.timeout(const Duration(seconds: 1));

      expect(app.vpnStatus, VpnStatus.disconnected);
      gate.complete();
      await pumpEventQueue();
      expect(bridge.sequence, [wg]);
    });

    test(
      'a changed WireGuard key stops fallback before any tunnel starts',
      () async {
        final app = await prepare();
        bridge.localKey = base64.encode(List.filled(32, 7));
        await app.quickConnect();
        expect(bridge.sequence, isEmpty);
        expect(app.activeProtocol, isNull);
        expect(openVpn.importCalls, 0);
        expect(api.registrations, [audit.source.id]);
      },
    );

    test(
      'enriches an existing AmneziaWG device without consuming a second slot',
      () async {
        store.deviceId = audit.device.deviceId;
        api.hasAmnezia = true;
        await prepare();
        expect(api.registrations, isEmpty);
        expect(api.wireGuardAttachments, [audit.device.deviceId]);
        expect(api.newAmneziaDevices, 0);
        expect(store.cache?.amneziaWg?.deviceId, audit.device.deviceId);
        expect(store.cache?.grant?.deviceId, audit.device.deviceId);
      },
    );

    test(
      'gives the AmneziaWG profile back to reach another server',
      () async {
        final app = await prepare();
        expect(app.currentDeviceHasAmneziaWgProfile, isTrue);
        // The prepared profile holds the device on its server. Choosing
        // another one is enough: nothing is removed by hand.
        await app.selectLocation(audit.target);
        await app.quickConnect();
        await pumpEventQueue();
        expect(app.errorMessage, isNull);
        expect(api.hasAmnezia, isFalse);
        expect(api.hasWireGuard, isTrue);
        expect(api.registrations, [audit.source.id, audit.target.id]);
        expect(api.movedTo, audit.target.id);
        expect(app.activeProtocol, wg);
        expect(app.tunnelLocationId, audit.target.id);
        expect(app.currentDeviceHasAmneziaWgProfile, isFalse);
        expect(app.currentDeviceId, audit.device.deviceId);
        expect(store.cache?.configuration.deviceId, audit.device.deviceId);
        expect(store.cache?.location.id, audit.target.id);
        expect(store.cache?.amneziaWg, isNull);
        expect(store.cache?.amneziaRemoved, isFalse);
        expect(api.newAmneziaDevices, 0);
      },
    );

    test(
      'switching to Automatic prepares AmneziaWG on a manually enrolled device',
      () async {
        store.preference = 'wireguard';
        bridge.version = null;
        final app = await initialize();
        await app.quickConnect();
        await app.disconnectVpn();
        await pumpEventQueue();
        expect(api.registrations, [audit.source.id]);
        expect(api.amneziaAttachments, isEmpty);
        await app.setProtocolPreference(VpnProtocolPreference.automatic);
        await pumpEventQueue();
        expect(api.amneziaAttachments, [audit.device.deviceId]);
        expect(store.cache?.amneziaWg, isNotNull);
        // The first network that blocks direct WireGuard already has its
        // fallback.
        bridge.failDirect = true;
        await app.quickConnect();
        expect(bridge.sequence, [wg, wg, awg]);
        expect(app.activeProtocol, awg);
        expect(api.newAmneziaDevices, 0);
      },
    );

    test(
      'attaches AmneziaWG during the attempt when none was prepared',
      () async {
        api.amneziaError = const ApiException(
          statusCode: HttpStatus.serviceUnavailable,
          observedHttpStatus: HttpStatus.serviceUnavailable,
          errorCode: 'node_unavailable',
        );
        final app = await prepare();
        expect(store.cache?.amneziaWg, isNull);
        api.amneziaError = null;
        final attempts = api.amneziaAttachments.length;
        bridge.failDirect = true;
        await app.quickConnect();
        expect(api.amneziaAttachments, hasLength(attempts + 1));
        expect(bridge.sequence, [wg, awg]);
        expect(app.activeProtocol, awg);
        expect(app.tunnelLocationId, audit.source.id);
        expect(api.newAmneziaDevices, 0);
      },
    );

    test(
      'a removed device is enrolled again by a requested connection only',
      () async {
        var app = await prepare();
        expect(api.registrations, hasLength(1));
        await app.refreshDevices();
        final device = app.devices.singleWhere(
          (item) => item.deviceId == app.currentDeviceId,
        );
        expect(await app.revokeDevice(device), DeviceRevocationResult.revoked);
        expect(app.currentDeviceId, isNull);

        // Opening the Devices page again must not put the PC back.
        await app.refreshDevices();
        await app.prepareConnectionProfiles();
        await pumpEventQueue();
        expect(api.registrations, hasLength(1));
        expect(app.devices, isEmpty);

        // Nor does the next launch.
        app = await prepare();
        expect(api.registrations, hasLength(1));
        expect(app.currentDeviceId, isNull);

        await app.quickConnect();
        expect(api.registrations, hasLength(2));
        expect(app.currentDeviceId, audit.device.deviceId);
        expect(store.removedDeviceAccountValue, isNull);
      },
    );

    test(
      'a device removed from another client is not enrolled again unasked',
      () async {
        final app = await prepare();
        expect(api.registrations, hasLength(1));
        api
          ..hasWireGuard = false
          ..hasAmnezia = false;
        await app.refreshDevices();
        expect(app.currentDeviceId, isNull);
        await app.prepareConnectionProfiles();
        await pumpEventQueue();
        expect(api.registrations, hasLength(1));
        expect(store.removedDeviceAccountValue, audit.account.userId);
      },
    );

    test(
      'a revoked AmneziaWG identity is renewed once for Automatic',
      () async {
        const revoked = ApiException(
          statusCode: HttpStatus.conflict,
          observedHttpStatus: HttpStatus.conflict,
          errorCode: 'device_identity_revoked',
        );
        api.amneziaError = revoked;
        final app = await prepare();
        // The account refuses every key: one renewal, however many times
        // the preparation runs.
        expect(store.cache?.amneziaWg, isNull);
        expect(bridge.amneziaResets, 1);
        bridge.failDirect = true;
        await app.quickConnect();
        expect(bridge.amneziaResets, 1);
        // AmneziaWG stays out of reach and the sequence moves on.
        expect(bridge.sequence, [wg, VpnProtocol.stealth]);
        expect(app.activeProtocol, VpnProtocol.stealth);
      },
    );

    test(
      'a renewed AmneziaWG identity lets Automatic reach AmneziaWG',
      () async {
        api.amneziaError = const ApiException(
          statusCode: HttpStatus.conflict,
          observedHttpStatus: HttpStatus.conflict,
          errorCode: 'device_identity_revoked',
        );
        bridge.onAmneziaReset = () => api.amneziaError = null;
        final app = await prepare();
        expect(bridge.amneziaResets, 1);
        expect(store.cache?.amneziaWg, isNotNull);
        bridge.failDirect = true;
        await app.quickConnect();
        expect(bridge.amneziaResets, 1);
        expect(bridge.sequence, [wg, awg]);
        expect(app.activeProtocol, awg);
        expect(api.newAmneziaDevices, 0);
      },
    );

    test(
      'an AmneziaWG profile that cannot be attached reports the WireGuard failure',
      () async {
        api.amneziaError = const ApiException(
          statusCode: HttpStatus.serviceUnavailable,
          observedHttpStatus: HttpStatus.serviceUnavailable,
          errorCode: 'node_unavailable',
        );
        api.enabled = false;
        final app = await prepare();
        bridge.failDirect = true;
        await app.quickConnect();
        expect(bridge.sequence, [wg]);
        expect(app.activeProtocol, isNull);
        expect(app.errorMessage, isNotNull);
        expect(openVpn.importCalls, 0);
      },
    );

    test(
      'an adapter Windows is still preparing is named as such',
      () async {
        bridge
          ..failDirect = true
          ..amneziaFailure = PlatformException(
            code: 'tunnel_failure',
            details: const {'stage': 'adapter_pending'},
          );
        final app = await prepare();
        await app.quickConnect();
        expect(bridge.sequence, [wg, awg]);
        expect(app.activeProtocol, isNull);
        expect(app.errorMessage, contains('Windows prépare encore'));
        expect(app.errorMessage, isNot(contains('choisissez un autre')));

        // Any other start failure keeps the general advice.
        await app.disconnectVpn();
        bridge.amneziaFailure = PlatformException(
          code: 'tunnel_failure',
          details: const {'stage': 'adapter_create'},
        );
        await app.quickConnect();
        expect(app.errorMessage, contains('La connexion AmneziaWG a échoué'));
      },
    );

    test('reattaches WireGuard when devices explicitly reports its absence despite a matching cache', () async {
      seedPreparedCache();
      api
        ..hasAmnezia = true
        ..hasWireGuard = false;
      final app = await prepare();
      expect(api.wireGuardAttachments, [audit.device.deviceId]);
      expect(api.hasWireGuard, isTrue);
      await app.quickConnect();
      expect(bridge.sequence, [wg]);
      expect(app.activeProtocol, wg);
      expect(app.tunnelLocationId, _allProtocols.id);
      expect(api.registrations, isEmpty);
      expect(api.newAmneziaDevices, 0);
      expect(api.wireGuardAttachments, [audit.device.deviceId]);
    });

    test(
      'no token means no identity, registration or profile requests',
      () async {
        store.signedIn = false;
        final app = await prepare();
        await app.quickConnect();
        expect(bridge.identityCalls, 0);
        expect(bridge.sequence, isEmpty);
        expect(api.registrations, isEmpty);
        expect(api.wireGuardAttachments, isEmpty);
        expect(api.amneziaAttachments, isEmpty);
        expect(api.newAmneziaDevices, 0);
        expect(api.requests, 0);
        expect(api.availabilityReads, 0);
      },
    );

    for (final (winner, order) in [
      (wg, [wg]),
      (awg, [wg, awg]),
      (stealth, [wg, awg, stealth]),
    ]) {
      test(
        'stops at the first successful handshake (${winner.name})',
        () async {
          bridge
            ..failDirect = winner != wg
            ..failAmnezia = winner == stealth;
          final app = await prepare();
          await app.quickConnect();
          expect(bridge.sequence, order);
          expect(app.activeProtocol, winner);
          expect(app.tunnelLocationId, audit.source.id);
          expect(app.protocolPreference, VpnProtocolPreference.automatic);
          expect(api.newAmneziaDevices, 0);
          expect(api.registrations, [audit.source.id]);
          expect(openVpn.importCalls, 0);
        },
      );
    }

    test('no OpenVPN fallback when every eligible protocol fails', () async {
      api.enabled = false;
      bridge
        ..failDirect = true
        ..failAmnezia = true;
      final app = await prepare();
      await app.quickConnect();
      expect(bridge.sequence, [wg, awg]);
      expect(openVpn.importCalls, 0);
      expect(app.activeProtocol, isNull);
      expect(api.requests, 0);
    });

    test(
      'a failed last transport triggers one refresh and no OpenVPN',
      () async {
        bridge
          ..failDirect = true
          ..failAmnezia = true
          ..failures = 15;
        final app = await prepare();
        expect(api.requests, 1);
        await app.quickConnect();
        expect(bridge.sequence, [wg, awg, ...List.filled(5, stealth)]);
        expect(api.requests, 2);
        expect(app.activeProtocol, isNull);
        expect(openVpn.importCalls, 0);
        await app.disconnectVpn();
        await app.quickConnect();
        expect(bridge.attempts, hasLength(10));
        expect(api.requests, 2);
        expect(openVpn.importCalls, 0);
      },
    );

    test('split tunnelling skips the unsupported AmneziaWG attempt', () async {
      store.splitTunnel = SplitTunnelSettings.disabled.copyWith(enabled: true);
      bridge.failDirect = true;
      final app = await prepare();
      await app.quickConnect();
      expect(bridge.sequence, [wg, stealth]);
      expect(app.activeProtocol, stealth);
      expect(openVpn.importCalls, 0);
    });

    for (final reset in ['network change', '24 hours', 'unknown network']) {
      test('reuses the winner on this network until $reset', () async {
        bridge.failDirect = true;
        final app = await prepare();
        await app.quickConnect();
        expect(app.activeProtocol, awg);
        await app.disconnectVpn();
        bridge
          ..failDirect = false
          ..sequence.clear();
        now = now.add(const Duration(minutes: 5));
        await app.quickConnect();
        expect(bridge.sequence, [awg]);
        await app.disconnectVpn();
        bridge.sequence.clear();
        switch (reset) {
          case 'network change':
            window.network = 'physical-2';
          case 'unknown network':
            window.network = null;
          case '24 hours':
            now = now.add(const Duration(hours: 24));
        }
        await app.quickConnect();
        expect(bridge.sequence, [wg]);
        expect(app.activeProtocol, wg);
      });
    }

    for (final host in [HostPlatform.macos, HostPlatform.windows]) {
      test('U11: a slow remembered protocol still wins on ${host.name}', () async {
        withHostPlatform(host);
        bridge.failDirect = true;
        final app = await prepare();
        await app.quickConnect();
        expect(bridge.sequence, [wg, awg]);
        await app.disconnectVpn();
        bridge
          ..failDirect = false
          ..sequence.clear();
        final gate = bridge.connectGate = Completer<void>();
        final connecting = app.quickConnect();
        try {
          await pumpEventQueue();
          expect(bridge.sequence, [awg]);
          // Only the handshake already in progress waits on this gate.
          // WireGuard could now succeed immediately if it were raced.
          bridge.connectGate = null;
          await pumpEventQueue();
          expect(bridge.sequence, [awg]);
          expect(app.vpnStatus, isNot(VpnStatus.connected));
        } finally {
          gate.complete();
        }
        await connecting;
        expect(bridge.sequence, [awg]);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.activeProtocol, awg);
      });
    }

    test(
      'a remembered AmneziaWG that stops working falls back to WireGuard',
      () async {
        bridge.failDirect = true;
        final app = await prepare();
        await app.quickConnect();
        expect(app.activeProtocol, awg);
        await app.disconnectVpn();
        // The network now blocks AmneziaWG only.
        bridge
          ..failDirect = false
          ..failAmnezia = true
          ..sequence.clear();
        await app.quickConnect();
        expect(bridge.sequence, [awg, wg]);
        expect(app.activeProtocol, wg);
        expect(app.protocolPreference, VpnProtocolPreference.automatic);
        expect(store.networkMemory, isNull);
        expect(openVpn.importCalls, 0);
        await app.disconnectVpn();
        bridge.sequence.clear();
        await app.quickConnect();
        expect(bridge.sequence, [wg]);
      },
    );

    test(
      'a remembered step that fails keeps its place while nothing else works',
      () async {
        api.enabled = false;
        bridge.failDirect = true;
        final app = await prepare();
        await app.quickConnect();
        expect(app.activeProtocol, awg);
        final remembered = store.networkMemory;
        await app.disconnectVpn();
        bridge
          ..failAmnezia = true
          ..sequence.clear();
        await app.quickConnect();
        expect(bridge.sequence, [awg, wg]);
        expect(app.activeProtocol, isNull);
        expect(app.vpnStatus, isNot(VpnStatus.connected));
        expect(store.networkMemory, remembered);
        expect(openVpn.importCalls, 0);
      },
    );

    test(
      'a remembered Stealth that stops working falls back to the direct steps',
      () async {
        bridge
          ..failDirect = true
          ..failAmnezia = true;
        final app = await prepare();
        await app.quickConnect();
        expect(app.activeProtocol, stealth);
        final since =
            (jsonDecode(store.networkMemory!) as Map<String, dynamic>)['since'];
        await app.disconnectVpn();
        // Every entry now fails; AmneziaWG is reachable again.
        bridge
          ..failAmnezia = false
          ..failures = 100
          ..sequence.clear();
        await app.quickConnect();
        expect(bridge.sequence.first, stealth);
        expect(bridge.sequence.where((step) => step != stealth), [wg, awg]);
        expect(app.activeProtocol, awg);
        final memory = jsonDecode(store.networkMemory!) as Map<String, dynamic>;
        expect(memory['step'], 1);
        // The daily direct attempt is not postponed by the new winner.
        expect(memory['since'], since);
        expect(openVpn.importCalls, 0);
      },
    );

    for (final (name, failure) in [
      (
        'asks to wait',
        const ApiException(
          statusCode: HttpStatus.tooManyRequests,
          observedHttpStatus: HttpStatus.tooManyRequests,
          errorCode: 'rate_limited',
          retryAfterSeconds: 30,
        ),
      ),
      ('fails', _busy),
      ('does not answer', null),
    ]) {
      test('a remembered Stealth that stops working falls back to the direct '
          'steps when the service $name', () async {
        bridge
          ..failDirect = true
          ..failAmnezia = true;
        final app = await prepare();
        await app.quickConnect();
        expect(app.activeProtocol, stealth);
        await app.disconnectVpn();
        final requests = api.requests;
        api
          ..postError = failure
          ..offline = failure == null;
        bridge
          ..failDirect = false
          ..failures = 100
          ..sequence.clear();
        await app.quickConnect();
        expect(api.requests, requests + 1);
        expect(bridge.sequence, [...List.filled(5, stealth), wg]);
        expect(app.activeProtocol, wg);
        expect(app.vpnStatus, VpnStatus.connected);
        expect(app.errorMessage, isNull);
        expect(app.deviceEnrollmentIssue, isNull);
        await app.disconnectVpn();
        bridge.sequence.clear();
        await app.quickConnect();
        expect(bridge.sequence, [wg]);
      });
    }

    test('a refused session still ends a remembered Stealth', () async {
      bridge
        ..failDirect = true
        ..failAmnezia = true;
      final app = await prepare();
      await app.quickConnect();
      expect(app.activeProtocol, stealth);
      await app.disconnectVpn();
      api.postError = const ApiException(
        statusCode: HttpStatus.unauthorized,
        observedHttpStatus: HttpStatus.unauthorized,
        errorCode: 'unauthorized',
      );
      bridge
        ..failDirect = false
        ..failures = 100
        ..sequence.clear();
      await app.quickConnect();
      expect(bridge.sequence, List.filled(5, stealth));
      expect(app.activeProtocol, isNull);
      expect(app.profile, isNull);
    });

    test('remembers stealth on this network but always restarts with first RAW entry', () async {
      bridge
        ..failDirect = true
        ..failAmnezia = true
        ..failures = 4;
      final app = await prepare();
      await app.quickConnect();
      expect(bridge.attempts.last['address'], '203.0.113.2');
      await app.disconnectVpn();
      bridge.sequence.clear();
      await app.quickConnect();
      expect(bridge.sequence, [stealth]);
      expect(bridge.attempts.last, bridge.attempts.first);
    });

    for (final (winner, order) in [
      (wg, [wg]),
      (awg, [wg, awg]),
      (stealth, [wg, awg, stealth]),
    ]) {
      test(
        'cold offline startup can reach ${winner.name} from the same cache',
        () async {
          seedPreparedCache();
          api.offline = true;
          bridge
            ..failDirect = winner != wg
            ..failAmnezia = winner == stealth;
          final app = await prepare();
          expect(app.canResumeOffline, isTrue);
          await app.quickConnect();
          expect(bridge.sequence, order, reason: app.errorMessage);
          expect(app.activeProtocol, winner);
          expect(app.tunnelLocationId, audit.source.id);
          expect(api.registrations, isEmpty);
          expect(api.amneziaAttachments, isEmpty);
          expect(api.requests, 0);
          expect(api.subscriptionReads, 0);
        },
      );
    }
  });

  test(
    'native bridge forwards one attempt alongside the unchanged activation',
    () async {
      const channel = MethodChannel('com.fuzevpn/windows_wireguard');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final calls = <MethodCall>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      final realBridge = WireGuardBridge();
      final attempt = api.grant.attempts.first;
      await realBridge.prepareStealthConnection();
      await realBridge.connect(_activation);
      await realBridge.connectStealth(
        _activation,
        accountId: audit.account.userId,
        clientPublicKey: _clientKey,
        attempt: attempt,
      );
      await realBridge.renewStealth(
        _activation,
        accountId: audit.account.userId,
        clientPublicKey: _clientKey,
        entries: api.grant.attempts,
      );
      expect(calls.map((call) => call.method), [
        'prepareConnection',
        'connect',
        'connectStealth',
        'renewStealth',
      ]);
      expect(calls.first.arguments, containsPair('stealth', true));
      expect(calls[2].arguments, {
        ...calls[1].arguments as Map<Object?, Object?>,
        'accountId': audit.account.userId,
        'clientPublicKey': _clientKey,
        'stealth': attempt,
      });
      expect(calls.last.arguments, {
        'accountId': audit.account.userId,
        'clientPublicKey': _clientKey,
        'deviceId': _activation.deviceId,
        'serverPublicKey': _activation.serverPublicKey,
        'entries': api.grant.attempts,
      });
    },
  );

  test(
    'stealth filters only new locations, preserving the public catalogue',
    () async {
      final app = await selectStealth();
      expect(app.preferredLocation([audit.source]), audit.source);
      expect(app.preferredLocation([audit.target]), isNull);
      final prepared = api.requests;
      await app.setProtocolPreference(VpnProtocolPreference.automatic);
      expect(app.preferredLocation([audit.target]), audit.target);
      expect(api.requests, prepared);
    },
  );

  test(
    'a held Stealth namesake keeps its number before a grant exists',
    () async {
      store.deviceId = audit.device.deviceId;
      api
        ..locationsOffered = [audit.target.id]
        ..postError = _busy;
      final app = await selectStealth();
      expect(store.cache?.grant, isNull);
      const offered = Location(
        id: 'target',
        city: 'Source',
        countryCode: 'DE',
        displayName: 'Source',
      );
      app.locations = const [offered];
      expect(
        app.orderedLocations.map((item) => item.id),
        unorderedEquals(['source', 'target']),
      );
      expect(app.locationNames.name(audit.source).title, 'Source #1');
      expect(app.locationNames.name(offered).title, 'Source #2');
    },
  );

  test('stealth asks again for an availability that one request missed', () async {
    api.getError = _busy;
    store.preference = 'stealth';
    final app = await initialize();
    expect(app.stealthAvailable, isFalse);
    final reads = api.availabilityReads;
    await app.quickConnect();
    expect(api.availabilityReads, greaterThan(reads));
    expect(app.vpnStatus, isNot(VpnStatus.connected));
    expect(app.errorMessage, 'Le mode furtif est indisponible.');

    api.getError = null;
    await app.quickConnect();
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(app.errorMessage, isNull);
  });

  for (final connected in [true, false]) {
    test('another server asks again for the availability '
        '(from a tunnel: $connected)', () async {
      seedCache();
      api
        ..locationsOffered = [audit.source.id, audit.target.id]
        ..getError = _busy;
      final app = await initialize();
      if (connected) await app.quickConnect();
      expect(bridge.connected, connected);

      api.getError = null;
      await app.prepareLocationChange(audit.target);
      if (connected) {
        await app.confirmPreparedLocationChange();
      } else {
        await app.quickConnect();
      }
      expect(app.errorMessage, isNull);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(app.tunnelLocationId, audit.target.id);
    });
  }

  test('a stored grant does not wait for the availability', () async {
    seedCache();
    api.getError = _busy;
    final app = await initialize();
    final gate = api.availabilityGate = Completer<void>();
    addTearDown(gate.complete);
    await app.quickConnect().timeout(const Duration(seconds: 1));
    expect(app.vpnStatus, VpnStatus.connected);
    expect(app.activeProtocol, VpnProtocol.stealth);
  });

  test('already enrolled device can use an empty location list', () async {
    store.deviceId = audit.device.deviceId;
    api.locationsOffered = [];
    final app = await selectStealth();
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(api.requests, 1);
    expect(bridge.connectCalls, 0);
  });

  test(
    'switching from WireGuard reuses its activation without enrollment',
    () async {
      final app = await initialize();
      await app.prepareConnectionProfiles();
      expect(api.requests, 1);
      expect(bridge.sequence, isEmpty);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.wireGuard);
      expect(api.requests, 1);
      await app.disconnectVpn();
      await app.setProtocolPreference(VpnProtocolPreference.stealth);
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(api.registrations, [audit.source.id]);
      expect(api.requests, 1);
      expect(bridge.connectCalls, 1);
      expect(bridge.attempts, hasLength(1));
    },
  );

  test(
    'overdue refresh waits for the cached handshake and preserves the tunnel',
    () async {
      seedCache();
      now = api.grant.refreshAfter.add(const Duration(hours: 1));
      api.grant = _grant(shortId: 'dd22', refreshAfter: '2030-01-06T00:00:00Z');
      bridge.connectGate = Completer<void>();
      final app = await initialize();
      final connecting = app.quickConnect();
      await bridge.started.future.timeout(const Duration(seconds: 3));
      await pumpEventQueue();
      expect(api.requests, 0);
      expect(bridge.attempts.single['shortId'], 'cafe');
      bridge.connectGate!.complete();
      await connecting;
      await pumpEventQueue();
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(api.requests, 1);
      expect(store.cache?.grant?.attempts.first['shortId'], 'dd22');
      expect(bridge.attempts, hasLength(1));
      expect(bridge.disconnectCalls, 0);
    },
  );

  for (final (host, protocol, told) in [
    (HostPlatform.macos, VpnProtocol.stealth, 1),
    (HostPlatform.macos, VpnProtocol.wireGuard, 0),
    (HostPlatform.windows, VpnProtocol.stealth, 0),
  ]) {
    test('a renewed grant reaches the macOS extension that may replay its '
        'Stealth tunnel (${host.name}, ${protocol.name})', () async {
      withHostPlatform(host);
      seedCache();
      if (protocol != VpnProtocol.stealth) store.preference = 'auto';
      now = api.grant.refreshAfter.add(const Duration(hours: 1));
      api.grant = _grant(shortId: 'dd22', refreshAfter: '2030-01-06T00:00:00Z');
      final app = await initialize();
      await app.quickConnect();
      await pumpEventQueue();
      expect(app.activeProtocol, protocol);
      expect(api.requests, 1);
      expect(bridge.renewals, hasLength(told));
      if (told == 0) return;
      expect(bridge.renewals.single, api.grant.attempts);
      expect(bridge.attempts, hasLength(1));
    });
  }

  for (final protocol in [VpnProtocol.stealth, VpnProtocol.wireGuard]) {
    test('a new grant that is due already is not asked for again at once '
        '(${protocol.name})', () async {
      seedCache();
      if (protocol != VpnProtocol.stealth) store.preference = 'auto';
      now = api.grant.refreshAfter.add(const Duration(hours: 1));
      final app = await initialize();
      await app.quickConnect();
      expect(app.activeProtocol, protocol);
      // The service keeps answering with the same grant, still valid.
      await pumpEventQueue(times: 30);
      final requests = api.requests;
      expect(app.vpnStatus, VpnStatus.connected);
      expect(requests, 1);
    });
  }

  testWidgets('a due grant is asked for every five minutes until it ends', (
    tester,
  ) async {
    seedCache();
    final start = api.grant.validUntil.subtract(const Duration(minutes: 12));
    now = start;
    final starting = initialize();
    await tester.pump(const Duration(seconds: 1));
    final app = await starting;
    final connecting = app.quickConnect();
    await tester.pump(const Duration(seconds: 1));
    await connecting;
    expect(app.activeProtocol, VpnProtocol.stealth);
    final observed = <int>[];
    for (var minute = 1; minute <= 30; ++minute) {
      now = start.add(Duration(minutes: minute));
      await tester.pump(const Duration(minutes: 1));
      observed.add(api.requests);
    }
    expect(observed.take(12), [
      ...List.filled(4, 1),
      ...List.filled(5, 2),
      ...List.filled(3, 3),
    ]);
    // Past its end, only a connection asks for another one.
    expect(observed.last, 3);
    app.dispose();
    running = null;
  });

  test('a different account cannot use the saved grant', () async {
    seedCache(accountId: 'other-user');
    api.enabled = false;
    final app = await initialize();
    expect(app.stealthAvailable, isFalse);
    await app.quickConnect();
    expect(api.requests, 0);
    expect(bridge.attempts, isEmpty);
    expect(bridge.connectCalls, 0);
  });

  test('offline startup replays only the stored device activation', () async {
    seedCache();
    api.offline = true;
    final app = await initialize();
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(app.tunnelLocationId, audit.source.id);
    expect(api.requests, 0);
    expect(api.registrations, isEmpty);
    expect(bridge.attempts, hasLength(1));
    expect(bridge.connectCalls, 0);
  });

  test(
    'a retained kill switch resumes stealth without plain WireGuard',
    () async {
      seedCache();
      api.offline = true;
      bridge.protectionActive = true;
      final app = await initialize();
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(app.vpnStatus, VpnStatus.connected);
      expect(bridge.attempts, hasLength(1));
      expect(bridge.reconnectCalls, 0);
      expect(bridge.disconnectCalls, 0);
      expect(api.requests, 0);
    },
  );

  test('sign-out removes the activation and its relay credentials', () async {
    seedCache();
    final app = await initialize();
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.stealth);
    await app.signOut();
    expect(app.profile, isNull);
    expect(app.stealthAvailable, isFalse);
    expect(bridge.connected, isFalse);
    expect(store.cache, isNull);
  });

  test('a different location requires its own activation and grant', () async {
    seedCache();
    api.locationsOffered = [audit.target.id];
    api.grant = _grant(shortId: 'ba10');
    final app = await initialize();
    await app.selectLocation(audit.target);
    await app.quickConnect();
    expect(api.registrations, [audit.target.id]);
    expect(api.requests, 1);
    expect(bridge.attempts.single['shortId'], 'ba10');
    expect(store.cache?.location.id, audit.target.id);
    expect(app.tunnelLocationId, audit.target.id);
  });

  test(
    'new device uses WireGuard and attempts entry, transport, then family',
    () async {
      bridge.failures = 4;
      final app = await selectStealth();
      await app.quickConnect();
      expect(api.registrations, [audit.source.id]);
      expect(api.requests, 1);
      expect(bridge.connectCalls, 0);
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(app.tunnelLocationId, audit.source.id);
      expect(store.cache?.grant?.deviceId, audit.device.deviceId);
      expect(bridge.attempts.map((a) => (a['address'], a['type'])), [
        ('203.0.113.1', _raw),
        ('2001:db8::1', _raw),
        ('203.0.113.1', _xhttp),
        ('2001:db8::1', _xhttp),
        ('203.0.113.2', _raw),
      ]);
      expect(bridge.attempts[2]['path'], '/test');
      for (final attempt in bridge.attempts) {
        expect(attempt['persistentKeepalive'], 19);
        expect(attempt['maxParallelConnections'], 2);
      }
      await app.disconnectVpn();
      final previousReads = api.subscriptionReads;
      api.offline = true;
      await app.quickConnect();
      expect(app.activeProtocol, VpnProtocol.stealth);
      expect(bridge.attempts.last, bridge.attempts.first);
      expect(api.registrations, [audit.source.id]);
      expect(api.requests, 1);
      expect(api.subscriptionReads, previousReads);
    },
  );

  test('available=false keeps a valid grant only for its own location until expiry', () async {
    seedCache();
    api.enabled = false;
    final app = await initialize();
    expect(app.protocolPreference, VpnProtocolPreference.stealth);
    expect(app.stealthAvailable, isTrue);
    expect(app.preferredLocation([audit.target]), isNull);
    await app.quickConnect();
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(api.registrations, isEmpty);
    expect(api.requests, 0);
    await app.disconnectVpn();
    now = api.grant.validUntil;
    await app.quickConnect();
    expect(app.activeProtocol, isNull);
    expect(bridge.attempts, hasLength(1));
    expect(bridge.connectCalls, 0);
    expect(api.requests, 0);
  });

  for (final outdated in [false, true]) {
    test(
      'availability refuses cached stealth with ${outdated ? 'an old engine' : 'HTTP 404'}',
      () async {
        seedCache();
        if (outdated) {
          api.minimum = '26.11.10';
        } else {
          api.getError = _notFound;
        }
        final app = await initialize();
        expect(app.stealthAvailable, isFalse);
        expect(app.stealthUpdateRequired, outdated);
        await app.quickConnect();
        expect(api.requests, 0);
        expect(bridge.attempts, isEmpty);
        expect(bridge.connectCalls, 0);
      },
    );
  }

  test(
    'a refused device stops further requests, including on a later refresh',
    () async {
      api.postError = _notFound;
      store.preference = 'stealth';
      final app = await initialize();
      await app.quickConnect();
      expect(api.requests, 1);
      await app.disconnectVpn();
      await app.refreshStealth();
      await app.quickConnect();
      expect(api.requests, 1);
      expect(bridge.attempts, isEmpty);
      expect(bridge.connectCalls, 0);
    },
  );

  test('POST requiring a newer engine blocks further requests', () async {
    api.postError = const ApiException(
      statusCode: HttpStatus.conflict,
      observedHttpStatus: HttpStatus.conflict,
      errorCode: 'stealth_engine_outdated',
    );
    store.preference = 'stealth';
    final app = await initialize();
    await app.quickConnect();
    expect(app.stealthUpdateRequired, isTrue);
    expect(app.stealthAvailable, isFalse);
    await app.disconnectVpn();
    await app.quickConnect();
    expect(api.requests, 1);
    expect(bridge.attempts, isEmpty);
    expect(bridge.connectCalls, 0);
  });

  test(
    'Retry-After prevents a second grant request until the delay ends',
    () async {
      api.postError = const ApiException(
        statusCode: HttpStatus.tooManyRequests,
        observedHttpStatus: HttpStatus.tooManyRequests,
        errorCode: 'rate_limited',
        retryAfterSeconds: 30,
      );
      final app = await selectStealth();
      await app.quickConnect();
      expect(api.requests, 1);
      await app.disconnectVpn();
      api.postError = null;
      now = now.add(const Duration(seconds: 29));
      await app.quickConnect();
      expect(api.requests, 1);
      await app.disconnectVpn();
      now = now.add(const Duration(seconds: 1));
      await app.quickConnect();
      expect(api.requests, 2);
      expect(app.activeProtocol, VpnProtocol.stealth);
    },
  );

  test('a failed cache replay retries the rotated grant once', () async {
    seedCache();
    bridge.failures = 5;
    api.grant = _grant(shortId: 'bead');
    final app = await initialize();
    await app.quickConnect();
    expect(api.requests, 1);
    expect(bridge.attempts, hasLength(6));
    expect(bridge.attempts.first['shortId'], 'cafe');
    expect(bridge.attempts.last['shortId'], 'bead');
    expect(app.activeProtocol, VpnProtocol.stealth);
    expect(bridge.connectCalls, 0);
  });

  test(
    'unchanged entries after a failed replay suppress early refresh',
    () async {
      seedCache();
      bridge.failures = 20;
      final app = await initialize();
      await app.quickConnect();
      expect(api.requests, 1);
      expect(bridge.attempts, hasLength(5));
      await app.disconnectVpn();
      await app.quickConnect();
      expect(api.requests, 1);
      expect(bridge.attempts, hasLength(10));
      expect(bridge.connectCalls, 0);
    },
  );

  test(
    'cancelled handshake stops candidate iteration without refreshing',
    () async {
      seedCache();
      bridge
        ..failures = 1
        ..connectGate = Completer<void>();
      final app = await initialize();
      final connecting = app.quickConnect();
      await bridge.started.future.timeout(const Duration(seconds: 3));
      final stopping = app.disconnectVpn();
      bridge.connectGate!.complete();
      await Future.wait([connecting, stopping]);
      expect(api.requests, 0);
      expect(bridge.attempts, hasLength(1));
      expect(bridge.connectCalls, 0);
      expect(app.vpnStatus, VpnStatus.disconnected);
    },
  );
}
