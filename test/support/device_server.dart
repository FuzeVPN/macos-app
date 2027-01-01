// SPDX-License-Identifier: MPL-2.0
// A synthetic FuzeVPN service for one account per device: it keeps a device
// on one VPN server, matches it by the key that enrolled it, and only the
// server that holds the device answers a handshake. Its answers can be cut.
// No production credentials, network calls or system changes.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/amneziawg_models.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';
import 'package:fuzevpn_macos/core/split_tunnel.dart';
import 'package:fuzevpn_macos/core/stealth_cache.dart';
import 'package:fuzevpn_macos/core/stealth_models.dart';
import 'package:fuzevpn_macos/core/windows_update_controller.dart';

import '../amneziawg_api_test.dart' show amneziaWgProfileJson;
import 'audit_fixtures.dart';

const _protocols = {
  VpnProtocol.wireGuard,
  VpnProtocol.amneziaWg,
  VpnProtocol.openVpn,
};
const serverA = Location(
  id: 'source',
  city: 'Source',
  countryCode: 'DE',
  displayName: 'Source',
  supportedProtocols: _protocols,
);
const serverB = Location(
  id: 'target',
  city: 'Target',
  countryCode: 'DE',
  displayName: 'Target',
  supportedProtocols: _protocols,
);
const accountA = UserProfile(
  userId: 'account-a',
  email: 'a@example.invalid',
  firstName: 'A',
  emailVerified: true,
);
const accountB = UserProfile(
  userId: 'account-b',
  email: 'b@example.invalid',
  firstName: 'B',
  emailVerified: true,
);

ApiException refusal(int status, String code) => ApiException(
  statusCode: status,
  observedHttpStatus: status,
  errorCode: code,
);

class ServerDevice {
  ServerDevice(this.id, this.account, this.location);

  final String id;
  final String account;
  String location;
  String? wireGuardKey;
  String? amneziaKey;
  bool openVpn = false;
}

class DeviceServer extends ProbeApi {
  int limit = 5;

  /// Changes the key every VPN server answers with.
  int generation = 1;

  bool subscribed = true;
  int subscriptionReads = 0;

  /// The identifiers of the VPN servers that answer nothing.
  final silent = <String>{};
  UserProfile signedIn = accountA;
  final accounts = <ServerDevice>[];

  /// The state-changing requests carried out, in order.
  final requests = <String>[];
  int deviceReads = 0;

  /// The servers that left the public list and keep their devices.
  final hidden = <String>{};

  /// The servers the device list does not name.
  final unlocated = <String>{};
  final catalogueOverrides = <String, Location>{};
  final deviceOverrides = <String, Location>{};
  List<String> stealthLocations = [serverA.id, serverB.id];

  /// The servers that refuse OpenVPN, to their own devices as well.
  final full = <String>{};
  int openVpnRequests = 0;

  /// When the Stealth entries it hands out were issued.
  DateTime stealthIssued = DateTime.utc(2030);

  /// Runs once, when the named request has been carried out and before its
  /// answer: it can cancel a connection, or throw to lose the answer.
  final beforeAnswer = <String, FutureOr<void> Function()>{};

  /// Runs before the named request reaches the server.
  final beforeRequest = <String, FutureOr<void> Function()>{};

  /// Keys the account withdrew, with their device or their profile.
  final _revokedKeys = <String>{};
  int _created = 0;

  List<ServerDevice> get devicesOfAccount =>
      accounts.where((item) => item.account == signedIn.userId).toList();

  void addOtherComputer({String account = 'account-a'}) =>
      accounts.add(ServerDevice('other-${accounts.length}', account, 'source'));

  void removeDevice(String id) {
    final device = accounts.singleWhere((item) => item.id == id);
    accounts.remove(device);
    if (device.wireGuardKey case final key?) _revokedKeys.add(key);
  }

  DeviceConfiguration configurationOf(ServerDevice device) =>
      DeviceConfiguration(
        deviceId: device.id,
        address: '10.0.0.2/32',
        dns: const ['10.0.0.1'],
        serverPublicKey: syntheticKey(
          100 + generation * 2 + (device.location == serverA.id ? 0 : 1),
        ),
        endpoint: device.location == serverA.id
            ? '198.51.100.10:51820'
            : '198.51.100.20:51820',
        allowedIps: const ['0.0.0.0/0'],
      );

  /// Whether the server [configuration] names answers [key].
  bool answers(DeviceConfiguration configuration, String key) =>
      accounts.any((device) {
        final current = configurationOf(device);
        return !silent.contains(device.location) &&
            device.wireGuardKey == key &&
            current.endpoint == configuration.endpoint &&
            current.serverPublicKey == configuration.serverPublicKey;
      });

  String get _amneziaServerKey => syntheticKey(60 + generation);

  bool answersAmnezia(AmneziaWgConfiguration configuration, String key) =>
      accounts.any(
        (device) =>
            !silent.contains(device.location) &&
            device.amneziaKey == key &&
            device.location == configuration.locationId &&
            _amneziaServerKey == configuration.serverPublicKey,
      );

  Future<T> _carryOut<T>(String request, T Function() action) async {
    if (beforeRequest.remove(request) case final hook?) await hook();
    if (offline) throw const SocketException('Simulated offline');
    requests.add(request);
    final result = action();
    if (beforeAnswer.remove(request) case final hook?) await hook();
    return result;
  }

  ServerDevice _byId(String id) => accounts.singleWhere(
    (item) => item.id == id && item.account == signedIn.userId,
    orElse: () => throw refusal(HttpStatus.notFound, 'not_found'),
  );

  ServerDevice _create(String locationId) {
    if (devicesOfAccount.length >= limit) {
      throw refusal(HttpStatus.conflict, 'device_limit');
    }
    final device = ServerDevice(
      'device-${++_created}',
      signedIn.userId,
      locationId,
    );
    accounts.add(device);
    return device;
  }

  @override
  Future<List<Location>> locations() async {
    if (beforeRequest.remove('locations') case final hook?) await hook();
    if (offline) throw const SocketException('Simulated offline');
    return [
      for (final location in const [serverA, serverB])
        if (!hidden.contains(location.id))
          catalogueOverrides[location.id] ?? location,
    ];
  }

  @override
  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    signedIn = email == accountB.email ? accountB : accountA;
    return const AuthSession(accessToken: 'synthetic-token');
  }

  @override
  Future<UserProfile> me(String token) async {
    if (beforeRequest.remove('me') case final hook?) await hook();
    if (offline) throw const SocketException('Simulated offline');
    return signedIn;
  }

  @override
  Future<DeviceList> devices(String token) async {
    deviceReads++;
    if (beforeRequest.remove('devices') case final hook?) await hook();
    if (offline) throw const SocketException('Simulated offline');
    return DeviceList(
      limit: limit,
      devices: [
        for (final device in devicesOfAccount)
          VpnDevice(
            deviceId: device.id,
            name: 'Computer',
            location: unlocated.contains(device.location)
                ? null
                : deviceOverrides[device.location] ??
                      (device.location == serverA.id ? serverA : serverB),
            hasWireGuardProfile: device.wireGuardKey != null,
            hasAmneziaWgProfile: device.amneziaKey != null,
            createdAt: null,
          ),
      ],
    );
  }

  @override
  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) => _carryOut('register $locationId', () {
    if (_revokedKeys.contains(publicKey)) {
      throw refusal(HttpStatus.conflict, 'device_identity_revoked');
    }
    final known = devicesOfAccount
        .where((item) => item.wireGuardKey == publicKey)
        .firstOrNull;
    if (known != null &&
        known.location != locationId &&
        (known.amneziaKey != null || known.openVpn)) {
      throw refusal(HttpStatus.conflict, 'device_location_locked');
    }
    final device = known ?? _create(locationId)
      ..location = locationId
      ..wireGuardKey = publicKey;
    return configurationOf(device);
  });

  @override
  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) => _carryOut('attach', () {
    final device = _byId(deviceId);
    if (device.wireGuardKey != null && device.wireGuardKey != publicKey) {
      throw refusal(HttpStatus.conflict, 'wireguard_profile_exists');
    }
    device.wireGuardKey = publicKey;
    return configurationOf(device);
  });

  AmneziaWgProfile _amnezia(ServerDevice device, {bool created = false}) =>
      AmneziaWgProfile.fromJson({
        ...amneziaWgProfileJson(),
        'device_id': device.id,
        'location_id': device.location,
        'server_public_key': _amneziaServerKey,
      }, createdByRequest: created);

  @override
  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) => _carryOut('create amneziawg $locationId', () {
    if (_revokedKeys.contains(publicKey)) {
      throw refusal(HttpStatus.conflict, 'device_identity_revoked');
    }
    final known = devicesOfAccount
        .where((item) => item.amneziaKey == publicKey)
        .firstOrNull;
    if (known != null && known.location != locationId) {
      throw refusal(HttpStatus.conflict, 'device_location_locked');
    }
    final device = known ?? _create(locationId)
      ..amneziaKey = publicKey;
    return _amnezia(device, created: known == null);
  });

  @override
  Future<AmneziaWgProfile> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) => _carryOut('attach amneziawg', () {
    if (_revokedKeys.contains(publicKey)) {
      throw refusal(HttpStatus.conflict, 'device_identity_revoked');
    }
    final device = _byId(deviceId);
    if (device.location != locationId) {
      throw refusal(HttpStatus.conflict, 'device_location_locked');
    }
    final created = device.amneziaKey == null;
    device.amneziaKey = publicKey;
    return _amnezia(device, created: created);
  });

  @override
  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async {
    if (offline) throw const SocketException('Simulated offline');
    final device = _byId(deviceId);
    if (device.amneziaKey == null) {
      throw refusal(HttpStatus.notFound, 'not_found');
    }
    return _amnezia(device);
  }

  @override
  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) => _carryOut('release amneziawg', () {
    final device = _byId(deviceId);
    if (device.amneziaKey == null) {
      throw refusal(HttpStatus.notFound, 'not_found');
    }
    _revokedKeys.add(device.amneziaKey!);
    device.amneziaKey = null;
    // A device that held this profile alone gives its place back.
    if (device.wireGuardKey == null && !device.openVpn) {
      accounts.remove(device);
    }
  });

  @override
  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) => _carryOut('release openvpn', () => _byId(deviceId).openVpn = false);

  @override
  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) async {
    openVpnRequests++;
    if (beforeRequest.remove('openvpn') case final hook?) await hook();
    if (accounts.every((item) => item.id != deviceId)) {
      throw refusal(HttpStatus.conflict, 'device_identity_revoked');
    }
    if (full.contains(_byId(deviceId).location)) {
      throw refusal(HttpStatus.conflict, 'server_full');
    }
    return super.createOpenVpnProfile(
      token: token,
      deviceId: deviceId,
      csrPem: csrPem,
      ipFamilies: ipFamilies,
    );
  }

  @override
  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) => _carryOut('remove', () => removeDevice(_byId(deviceId).id));

  @override
  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) => _carryOut('migrate $locationId', () {
    final device = _byId(deviceId);
    final from = device.location;
    device.location = locationId;
    return LocationMigration(
      migrationId: 'migration-1',
      deviceId: deviceId,
      sourceLocationId: from,
      targetLocationId: locationId,
      status: LocationMigrationStatus.draining,
      retryAfterSeconds: 60,
    );
  });

  @override
  Future<Subscription> subscription(String token) async {
    subscriptionReads++;
    if (beforeRequest.remove('subscription') case final hook?) await hook();
    if (offline) throw const SocketException('Simulated offline');
    if (!subscribed) {
      return const Subscription(
        status: SubscriptionStatus.expired,
        hasAccess: false,
        renewsAutomatically: false,
        cancelAtPeriodEnd: false,
      );
    }
    return super.subscription(token);
  }

  @override
  Future<StealthAvailability> getStealth(String token) async {
    if (beforeRequest.remove('stealth') case final hook?) await hook();
    if (offline) throw const SocketException('Simulated offline');
    return StealthAvailability.fromJson({
      'available': true,
      'location_ids': stealthLocations,
      'transports': ['vless-reality-raw'],
      'engine': {'name': 'xray-core', 'min_version': stealthEngine},
    });
  }

  @override
  Future<StealthGrant> requestStealth(
    String token, {
    required String deviceId,
    required String engineVersion,
  }) async {
    if (offline) throw const SocketException('Simulated offline');
    String day(int offset) => stealthIssued
        .add(Duration(days: offset))
        .toIso8601String()
        .replaceFirst('.000Z', 'Z');
    return StealthGrant.fromJson({
      'device_id': _byId(deviceId).id,
      'wireguard': {'persistent_keepalive': 19},
      'entries': [
        {
          'entry_id': 'ent_1',
          'address': '203.0.113.1',
          'port': 443,
          'transports': [
            {
              'type': 'vless-reality-raw',
              'uuid': 'e62a1d9a-3afb-4d15-b3d4-0dd48541a1b1',
              'server_name': 'relay.example.test',
              'public_key': base64Url
                  .encode(List.filled(32, 3))
                  .replaceAll('=', ''),
              'short_id': 'cafe',
              'fingerprint': 'chrome',
            },
          ],
        },
      ],
      'policy': {'max_parallel_connections': 2, 'order': 'as_listed'},
      'refresh_after': day(2),
      'valid_until': day(14),
    });
  }
}

const stealthEngine = '26.11.9';

String syntheticKey(int value) => base64.encode(List.filled(32, value));

/// Keeps what the application stores, across restarts of the window.
class DeviceStore extends ProbeStore {
  String? savedToken = 'synthetic-token';
  String? deviceId;
  String preference = 'auto';
  String? location = serverA.id;
  Future<String?> Function()? readLocation;
  StealthCache? cache;
  bool automaticReconnectSetting = true;
  SplitTunnelSettings splitTunnel = SplitTunnelSettings.disabled;
  bool failRemovalRead = false;
  bool failRemovalWrite = false;
  bool failEnrollmentClear = false;
  bool failDeviceRead = false;
  bool failOwnerRead = false;

  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async => splitTunnel;

  @override
  Future<String?> removedDeviceAccount() async {
    if (failRemovalRead) throw PlatformException(code: 'storage_error');
    return super.removedDeviceAccount();
  }

  @override
  Future<void> saveRemovedDeviceAccount(String value) async {
    if (failRemovalWrite) throw PlatformException(code: 'storage_error');
    await super.saveRemovedDeviceAccount(value);
  }

  @override
  Future<void> clearDeviceEnrollment(String accountId) async {
    if (failEnrollmentClear) throw PlatformException(code: 'storage_error');
    await super.clearDeviceEnrollment(accountId);
  }

  @override
  Future<({String accountId, String deviceId})?> deviceOwner() async {
    if (failOwnerRead) throw PlatformException(code: 'storage_error');
    return super.deviceOwner();
  }

  /// Holds a security setting being saved until it completes.
  Completer<void>? settingGate;

  @override
  Future<void> saveSecuritySettings(SecuritySettings value) async =>
      settingGate?.future;

  @override
  Future<SecuritySettings> securitySettings() async => SecuritySettings(
    killSwitch: killSwitchSetting,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: automaticReconnectSetting,
  );

  @override
  Future<String?> token() async => savedToken;
  @override
  Future<void> saveToken(String value) async => savedToken = value;
  @override
  Future<void> clearToken() async => savedToken = null;
  @override
  Future<String?> selectedLocation() async => readLocation?.call() ?? location;
  @override
  Future<void> saveSelectedLocation(String value) async => location = value;
  @override
  Future<String?> automaticNetworkMemory() async => null;
  @override
  Future<void> saveAutomaticNetworkMemory(String? value) async {}
  @override
  Future<String?> currentDeviceId() async {
    if (failDeviceRead) throw PlatformException(code: 'storage_error');
    return deviceId;
  }

  bool failDeviceIdWrite = false;
  int deviceIdWrites = 0;
  @override
  Future<void> saveCurrentDeviceId(String value) async {
    deviceIdWrites++;
    if (failDeviceIdWrite) throw PlatformException(code: 'storage_error');
    deviceId = value;
  }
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

  StoredLocationMigration? marker;
  @override
  Future<StoredLocationMigration?> locationMigration() async => marker;
  @override
  Future<void> saveLocationMigration(StoredLocationMigration value) async =>
      marker = value;
  @override
  Future<void> clearLocationMigration() async => marker = null;
}

/// Native identities and engines: a tunnel starts only when [server] answers.
class DeviceBridge extends ProbeWireGuard {
  DeviceBridge(this.server);

  final DeviceServer server;
  int _keys = 0;
  String? _identityAccount;
  String? _wireGuardKey;
  String? _amneziaKey;

  /// The keys of the other accounts, which only the macOS runner keeps.
  final _keptKeys = <String, (String?, String?)>{};

  /// The tunnels started or attempted, by protocol and endpoint.
  final attempts = <String>[];

  /// macOS: some ranges stay outside the kill switch, so its block is partial.
  bool excludesRanges = false;

  /// The runtime resumes nothing by itself.
  bool resumesNothing = false;

  /// Holds a resume until it completes.
  Completer<void>? resumeGate;
  VpnProtocol _backend = VpnProtocol.wireGuard;

  /// The last connection that worked, which a resume repeats.
  ({VpnProtocol protocol, String server, bool Function() answered})? _saved;
  bool wireGuardBlocked = false;
  bool amneziaBlocked = false;
  bool stealthBlocked = false;

  /// Runs once, while a tunnel waits for the answer of its server.
  FutureOr<void> Function()? duringHandshake;

  /// Holds a stop until it completes.
  Completer<void>? disconnectGate;

  @override
  Future<void> disconnect() async {
    await disconnectGate?.future;
    await super.disconnect();
  }

  bool get hasWireGuardKey => _wireGuardKey != null;

  /// Null in a build without the Stealth engine.
  String? stealthVersion = stealthEngine;
  bool awgAvailable = true;

  @override
  Future<String?> stealthEngineVersion() async => stealthVersion;
  @override
  Future<bool> isAmneziaWgAvailable() async => awgAvailable;
  @override
  Future<VpnProtocol?> activeProtocol() async => connected ? _backend : null;
  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      NetworkProtectionStatus(
        active: connected || protectionActive,
        killSwitch: appliedKillSwitch,
        killSwitchVerified: (connected || protectionActive) && appliedKillSwitch,
        sessionGeneration: 'session',
        appliedSplitMode: excludesRanges ? 'exclude' : 'off',
        hasRouteExceptions: excludesRanges,
        phase: connected
            ? 'tunnel'
            : protectionActive
            ? 'prepared'
            : 'inactive',
        ownedByAnotherUser: ownedByAnotherUser,
      );

  @override
  Future<void> prepareIdentityForAccount(String accountId) async {
    final previous = _identityAccount;
    if (previous != null && previous != accountId) {
      if (PlatformFeatures.identityPerAccount) {
        _keptKeys[previous] = (_wireGuardKey, _amneziaKey);
      }
      final kept = _keptKeys.remove(accountId);
      _wireGuardKey = kept?.$1;
      _amneziaKey = kept?.$2;
    }
    _identityAccount = accountId;
  }

  @override
  Future<String> getOrCreatePublicKey({required String accountId}) async {
    if (server.beforeRequest.remove('identity') case final hook?) await hook();
    await prepareIdentityForAccount(accountId);
    // Replacing the identity stops the tunnels of the WireGuard family.
    if (_wireGuardKey == null) connected = false;
    return _wireGuardKey ??= syntheticKey(++_keys);
  }

  @override
  Future<String> getOrCreateAmneziaWgPublicKey(String accountId) async {
    await prepareIdentityForAccount(accountId);
    return _amneziaKey ??= syntheticKey(++_keys);
  }

  @override
  Future<void> recreateIdentityForAccount(String accountId) async {
    _identityAccount = accountId;
    _wireGuardKey = null;
  }

  @override
  Future<void> resetIdentity() async {
    await super.resetIdentity();
    _wireGuardKey = null;
  }

  @override
  Future<void> resetAmneziaWgIdentity({String? accountId}) async =>
      _amneziaKey = null;

  @override
  Future<void> prepareNetworkProtection() async {
    await super.prepareNetworkProtection();
    onPrepare?.call();
  }

  @override
  Future<void> prepareStealthConnection() => prepareNetworkProtection();
  @override
  Future<void> prepareAmneziaWgConnection() => prepareNetworkProtection();

  void _handshake(bool answered) {
    if (!answered) throw PlatformException(code: 'tunnel_handshake_timeout');
    connected = true;
    protectionActive = true;
  }

  @override
  Future<void> connect(DeviceConfiguration configuration) async {
    attempts.add('wireguard ${configuration.endpoint}');
    final during = duringHandshake;
    duringHandshake = null;
    await during?.call();
    _handshake(
      !wireGuardBlocked && server.answers(configuration, _wireGuardKey!),
    );
    _backend = VpnProtocol.wireGuard;
    _saved = (
      protocol: _backend,
      server: configuration.endpoint,
      answered: () =>
          !wireGuardBlocked && server.answers(configuration, _wireGuardKey!),
    );
  }

  @override
  Future<bool> reconnect() async {
    reconnectCalls++;
    final saved = _saved;
    if (saved == null || resumesNothing) return false;
    attempts.add('resume ${saved.server}');
    await resumeGate?.future;
    _handshake(saved.answered());
    _backend = saved.protocol;
    return true;
  }

  @override
  Future<void> connectStealth(
    DeviceConfiguration configuration, {
    required String accountId,
    required String clientPublicKey,
    required Map<String, Object> attempt,
  }) async {
    attempts.add('stealth ${configuration.endpoint}');
    _handshake(
      !stealthBlocked && server.answers(configuration, _wireGuardKey!),
    );
    _backend = VpnProtocol.stealth;
  }

  @override
  Future<void> connectAmneziaWg(
    AmneziaWgConfiguration configuration, {
    required String accountId,
  }) async {
    attempts.add('amneziawg ${configuration.locationId}');
    _handshake(
      !amneziaBlocked && server.answersAmnezia(configuration, _amneziaKey!),
    );
    _backend = VpnProtocol.amneziaWg;
    _saved = (
      protocol: _backend,
      server: configuration.locationId,
      answered: () =>
          !amneziaBlocked && server.answersAmnezia(configuration, _amneziaKey!),
    );
  }
}

class DeviceOpenVpn extends ProbeOpenVpn {
  bool available = false;
  int resumes = 0;

  /// Its server is silent: a resume of the last connection fails.
  @override
  Future<bool> reconnect() async {
    resumes++;
    throw PlatformException(code: 'openvpn_connection_timeout');
  }

  /// Runs at each stop asked for.
  void Function()? onDisconnect;

  @override
  Future<bool> isAvailable() async => available;
  @override
  Future<void> disconnect() async {
    onDisconnect?.call();
    await super.disconnect();
  }

  @override
  Future<void> suspendForMigration() async => connected = false;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

/// One computer: its stored state and native identities outlive the windows
/// opened by [launch].
class DeviceLab {
  final server = DeviceServer();
  final store = DeviceStore();
  late final bridge = DeviceBridge(server);
  final openVpn = DeviceOpenVpn();
  final window = ProbeWindow();
  DateTime now = DateTime.utc(2030);
  AppController? _window;
  AppController get app => _window!;

  AppController open() {
    close();
    return _window = AppController(
      api: server,
      store: store,
      wireguard: bridge,
      window: window,
      openVpn: openVpn,
      updates: _NoUpdates(),
      now: () => now,
    );
  }

  void close() {
    _window?.dispose();
    _window = null;
  }

  /// The device this computer holds, as the service sees it.
  List<ServerDevice> get computers =>
      server.accounts.where((item) => !item.id.startsWith('other-')).toList();
}
