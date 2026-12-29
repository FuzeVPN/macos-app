// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

const _raw = 'vless-reality-raw';
const _xhttp = 'vless-reality-xhttp';
const stealthTransports = [_raw, _xhttp];

final _identifier = RegExp(r'^[A-Za-z0-9_-]{1,64}$');
final _transportName = RegExp(r'^[a-z0-9][a-z0-9-]{0,39}$');
final _ipV6Literal = RegExp(r'^[0-9A-Fa-f:]{2,39}$');
final _version = RegExp(r'^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$');
final _label = RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$');
final _uuid = RegExp(r'^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$');
final _shortId = RegExp(r'^(?:[0-9a-f]{2}){1,8}$');
final _path = RegExp(r'^/[a-zA-Z0-9/_-]{1,64}$');
// Exactly 32 bytes, base64url without padding. The final digit contributes
// four bits, so its two least significant bits must both be zero.
final _key = RegExp(r'^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$');

bool validStealthRequest(String deviceId, String engineVersion) =>
    _identifier.hasMatch(deviceId) && _version.hasMatch(engineVersion);

// Neither decoder failures nor the models' default toString expose secrets.
Never _invalid() => throw const FormatException('Invalid stealth response.');

class StealthAvailability {
  const StealthAvailability.unavailable()
    : available = false,
      locationIds = const [],
      minVersion = null;

  const StealthAvailability._(this.locationIds, this.minVersion)
    : available = true;

  final bool available;
  final List<String> locationIds;
  final String? minVersion;

  factory StealthAvailability.fromJson(Map<String, dynamic> json) {
    if (json['available'] == false && json.length == 1) {
      return const StealthAvailability.unavailable();
    }
    final ids = json['location_ids'];
    final transports = json['transports'];
    final engine = json['engine'];
    if (json['available'] != true ||
        ids is! List ||
        ids.any((id) => id is! String || !_identifier.hasMatch(id)) ||
        ids.toSet().length != ids.length ||
        transports is! List ||
        transports.isEmpty ||
        transports.first != _raw ||
        transports.any(
          (value) => value is! String || !_transportName.hasMatch(value),
        ) ||
        transports.toSet().length != transports.length ||
        engine is! Map<String, dynamic> ||
        engine['name'] != 'xray-core') {
      _invalid();
    }
    final minimum = engine['min_version'];
    if (minimum is! String || !_version.hasMatch(minimum)) _invalid();
    return StealthAvailability._(List<String>.unmodifiable(ids), minimum);
  }

  bool supportsEngine(String version) {
    final minimum = minVersion;
    if (minimum == null || !_version.hasMatch(version)) return false;
    final have = version.split('.');
    final need = minimum.split('.');
    for (var i = 0; i < have.length; ++i) {
      final difference = int.parse(have[i]) - int.parse(need[i]);
      if (difference != 0) return difference > 0;
    }
    return true;
  }
}

String _timestamp(DateTime date) =>
    date.toIso8601String().replaceFirst('.000Z', 'Z');

DateTime _parseTimestamp(Object? value) {
  if (value is! String || value.length != 20) _invalid();
  final parsed = DateTime.tryParse(value);
  // DateTime.parse otherwise normalizes dates such as February 31.
  if (parsed == null || !parsed.isUtc || _timestamp(parsed) != value) {
    _invalid();
  }
  return parsed;
}

/// One device's complete grant. Store only alongside its encrypted activation.
class StealthGrant {
  const StealthGrant._({
    required this.deviceId,
    required this.persistentKeepalive,
    required this.entries,
    required this.maxParallelConnections,
    required this.refreshAfter,
    required this.validUntil,
  });

  final String deviceId;
  final int persistentKeepalive;
  final List<StealthEntry> entries;
  final int maxParallelConnections;
  final DateTime refreshAfter;
  final DateTime validUntil;

  factory StealthGrant.fromJson(
    Map<String, dynamic> json, {
    String? expectedDeviceId,
  }) {
    final deviceId = json['device_id'];
    final wireGuard = json['wireguard'];
    final policy = json['policy'];
    final entries = json['entries'];
    if (deviceId is! String ||
        !_identifier.hasMatch(deviceId) ||
        (expectedDeviceId != null && deviceId != expectedDeviceId) ||
        wireGuard is! Map<String, dynamic> ||
        policy is! Map<String, dynamic> ||
        policy['order'] != 'as_listed' ||
        entries is! List ||
        entries.isEmpty ||
        entries.length > 3) {
      _invalid();
    }
    final keepalive = wireGuard['persistent_keepalive'];
    final parallel = policy['max_parallel_connections'];
    final refreshAfter = _parseTimestamp(json['refresh_after']);
    final validUntil = _parseTimestamp(json['valid_until']);
    if (keepalive is! int ||
        keepalive < 1 ||
        keepalive > 65535 ||
        parallel is! int ||
        parallel < 1 ||
        parallel > 3 ||
        refreshAfter.isAfter(validUntil)) {
      _invalid();
    }
    final parsed = entries.map(StealthEntry._parse).toList();
    if (parsed.map((entry) => entry.entryId).toSet().length != parsed.length) {
      _invalid();
    }
    return StealthGrant._(
      deviceId: deviceId,
      persistentKeepalive: keepalive,
      entries: List.unmodifiable(parsed),
      maxParallelConnections: parallel,
      refreshAfter: refreshAfter,
      validUntil: validUntil,
    );
  }

  Map<String, Object> toJson() => {
    'device_id': deviceId,
    'wireguard': {'persistent_keepalive': persistentKeepalive},
    'entries': entries.map((entry) => entry._toJson()).toList(),
    'policy': {
      'max_parallel_connections': maxParallelConnections,
      'order': 'as_listed',
    },
    'refresh_after': _timestamp(refreshAfter),
    'valid_until': _timestamp(validUntil),
  };

  Set<(String, String, String)> get _credentials => {
    for (final entry in entries)
      for (final transport in entry.transports)
        (entry.entryId, transport.uuid, transport.shortId),
  };

  /// New timestamps or a different relay order do not constitute a rotation.
  bool sameCredentials(StealthGrant other) {
    final before = _credentials;
    final after = other._credentials;
    return deviceId == other.deviceId &&
        before.length == after.length &&
        before.containsAll(after);
  }

  /// A relay can move without rotating credentials. Compare exactly what
  /// the bridge receives, ignoring priority and grant timestamps. There are
  /// at most twelve attempts, each with scalar values only.
  bool sameAttempts(StealthGrant other) {
    if (deviceId != other.deviceId) return false;
    final remaining = other.attempts;
    for (final attempt in attempts) {
      final match = remaining.indexWhere(
        (candidate) =>
            candidate.length == attempt.length &&
            attempt.entries.every((e) => candidate[e.key] == e.value),
      );
      if (match < 0) return false;
      remaining.removeAt(match);
    }
    return remaining.isEmpty;
  }

  /// The native runtime skips addresses unreachable on the physical network.
  List<Map<String, Object>> get attempts => [
    for (final entry in entries)
      for (final transport in entry.transports)
        for (final address in [entry.address, ?entry.addressIpv6])
          {
            'address': address,
            'port': entry.port,
            'persistentKeepalive': persistentKeepalive,
            'maxParallelConnections': maxParallelConnections,
            'type': transport.type,
            'uuid': transport.uuid,
            'serverName': transport.serverName,
            'publicKey': transport.publicKey,
            'shortId': transport.shortId,
            'fingerprint': 'chrome',
            if (transport.type == _xhttp) ...{
              'path': transport.path!,
              'mode': 'auto',
            },
          },
  ];
}

String _address(Object? value, InternetAddressType family) {
  if (value is! String ||
      value.length > 39 ||
      (family == InternetAddressType.IPv6 && !_ipV6Literal.hasMatch(value))) {
    _invalid();
  }
  final ip = InternetAddress.tryParse(value);
  if (ip == null ||
      ip.type != family ||
      ip.isLoopback ||
      ip.isLinkLocal ||
      ip.isMulticast ||
      ip.rawAddress.every((byte) => byte == 0)) {
    _invalid();
  }
  if (family == InternetAddressType.IPv4) {
    // Both native validators also refuse 0/8 and 240/4. Reject the grant
    // before it can replace the last usable one in the cache.
    final bytes = ip.rawAddress;
    if (bytes.first == 0 || bytes.first >= 240 || bytes.join('.') != value) {
      _invalid();
    }
  } else {
    final bytes = ip.rawAddress;
    if (bytes.take(10).every((byte) => byte == 0) &&
        bytes[10] == 255 &&
        bytes[11] == 255) {
      _invalid();
    }
  }
  return value;
}

class StealthEntry {
  const StealthEntry._(
    this.entryId,
    this.address,
    this.addressIpv6,
    this.port,
    this.transports,
  );

  final String entryId;
  final String address;
  final String? addressIpv6;
  final int port;
  final List<StealthTransport> transports;

  factory StealthEntry._parse(Object? value) {
    if (value is! Map<String, dynamic>) _invalid();
    final id = value['entry_id'];
    final port = value['port'];
    final transports = value['transports'];
    if (id is! String ||
        !_identifier.hasMatch(id) ||
        port is! int ||
        port < 1 ||
        port > 65535 ||
        transports is! List ||
        transports.isEmpty ||
        transports.length > stealthTransports.length) {
      _invalid();
    }
    final byType = <String, StealthTransport>{};
    for (final item in transports) {
      final parsed = StealthTransport._parse(item);
      if (byType.containsKey(parsed.type)) _invalid();
      byType[parsed.type] = parsed;
    }
    return StealthEntry._(
      id,
      _address(value['address'], InternetAddressType.IPv4),
      value.containsKey('address_ipv6')
          ? _address(value['address_ipv6'], InternetAddressType.IPv6)
          : null,
      port,
      List.unmodifiable([for (final type in stealthTransports) ?byType[type]]),
    );
  }

  Map<String, Object> _toJson() => {
    'entry_id': entryId,
    'address': address,
    'address_ipv6': ?addressIpv6,
    'port': port,
    'transports': transports.map((transport) => transport._toJson()).toList(),
  };
}

bool _validServerName(String host) =>
    host.length >= 4 &&
    host.length <= 253 &&
    host.contains('.') &&
    host != 'fuzevpn.com' &&
    !host.endsWith('.fuzevpn.com') &&
    !RegExp(r'^[0-9.]+$').hasMatch(host) &&
    host.split('.').every(_label.hasMatch);

class StealthTransport {
  const StealthTransport._(
    this.type,
    this.uuid,
    this.serverName,
    this.publicKey,
    this.shortId,
    this.path,
  );

  final String type;
  final String uuid;
  final String serverName;
  final String publicKey;
  final String shortId;
  final String? path;

  factory StealthTransport._parse(Object? value) {
    if (value is! Map<String, dynamic>) _invalid();
    final type = value['type'];
    final uuid = value['uuid'];
    final name = value['server_name'];
    final key = value['public_key'];
    final shortId = value['short_id'];
    if (type is! String ||
        !stealthTransports.contains(type) ||
        uuid is! String ||
        !_uuid.hasMatch(uuid) ||
        uuid == '00000000-0000-0000-0000-000000000000' ||
        name is! String ||
        !_validServerName(name) ||
        key is! String ||
        !_key.hasMatch(key) ||
        shortId is! String ||
        !_shortId.hasMatch(shortId) ||
        value['fingerprint'] != 'chrome') {
      _invalid();
    }
    String? path;
    if (type == _xhttp) {
      final candidate = value['path'];
      if (candidate is! String ||
          !_path.hasMatch(candidate) ||
          value['mode'] != 'auto') {
        _invalid();
      }
      path = candidate;
    } else if (value.containsKey('path') || value.containsKey('mode')) {
      _invalid();
    }
    return StealthTransport._(type, uuid, name, key, shortId, path);
  }

  Map<String, Object> _toJson() => {
    'type': type,
    'uuid': uuid,
    'server_name': serverName,
    'public_key': publicKey,
    'short_id': shortId,
    'fingerprint': 'chrome',
    'path': ?path,
    if (type == _xhttp) 'mode': 'auto',
  };
}
