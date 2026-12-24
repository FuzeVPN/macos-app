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
  int requests = 0;
  int availabilityReads = 0;
  int subscriptionReads = 0;
  int newAmneziaDevices = 0;
  Completer<void>? registerGate;
  Completer<void>? grantGate;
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
    expect(publicKey, _clientKey);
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
    return _activation;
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
    expect(publicKey, _clientKey);
    hasWireGuard = true;
    return _activation;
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
    if (offline) throw const SocketException('offline');
    if (amneziaError case final error?) throw error;
    expect(publicKey, _amneziaKey);
    expect(locationId, _allProtocols.id);
    hasAmnezia = true;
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
    return grant;
  }
}

class _Store extends audit.ProbeStore {
  String? deviceId;
  String preference = 'wireguard';
  StealthCache? cache;
  bool signedIn = true;
  String? networkMemory;
  SplitTunnelSettings splitTunnel = SplitTunnelSettings.disabled;

  @override
  Future<String?> token() async => signedIn ? super.token() : null;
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
  bool amneziaAvailable = false;
  String localKey = _clientKey;
  String? version = _version;
  bool failDirect = false;
  bool failAmnezia = false;
  PlatformException? amneziaFailure;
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
    expect(configuration.deviceId, audit.device.deviceId);
    expect(accountId, audit.account.userId);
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
    expectSync(configuration.endpoint, _activation.endpoint);
    expectSync(configuration.allowedIps, _activation.allowedIps);
    expectSync(configuration.serverPublicKey, _activation.serverPublicKey);
    expectSync(accountId, audit.account.userId);
    expectSync(clientPublicKey, _clientKey);
    attempts.add(attempt);
    if (!started.isCompleted) started.complete();
    await connectGate?.future;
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

  Future<AppController> initialize() async {
    running?.dispose();
    final app = AppController(
      api: api,
      wireguard: bridge,
      store: store,
      window: window,
      openVpn: openVpn,
      updates: _NoUpdates(),
      now: () => now,
    );
    running = app;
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
