// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

const amneziaWgSchemaVersion = 1;
const amneziaWgProtocolVersion = '3.1';
const amneziaWgIpFamily = 'ipv4';
const amneziaWgDualStackIpFamilies = ['ipv4', 'ipv6'];

final _identifier = RegExp(r'^[A-Za-z0-9_-]{3,64}$');
final _capability = RegExp(r'^[A-Za-z0-9_.-]{1,32}$');
final _base64Key = RegExp(r'^[A-Za-z0-9+/]{43}=$');
final _messageType = RegExp(r'^(0|[1-9][0-9]{0,9})$');
// No zone identifier and no embedded dotted IPv4, as the service requires.
final _ipV6Literal = RegExp(r'^[0-9A-Fa-f:]{2,39}$');

bool _matches(RegExp pattern, Object? value) =>
    value is String && pattern.stringMatch(value) == value;

bool isAmneziaWgKey(Object? value) {
  if (!_matches(_base64Key, value)) return false;
  final text = value as String;
  final bytes = base64Decode(text);
  return bytes.length == 32 && base64Encode(bytes) == text;
}

bool _isIpV4Literal(String value) {
  final parsed = InternetAddress.tryParse(value);
  return parsed != null &&
      parsed.type == InternetAddressType.IPv4 &&
      parsed.address == value;
}

bool _isHostAddress(String value) =>
    value.endsWith('/32') &&
    _isIpV4Literal(value.substring(0, value.length - 3));

/// The private address (fc00::/7) a dual-stack profile adds to its tunnel.
bool _isPrivateIpV6HostAddress(String value) {
  if (!value.endsWith('/128')) return false;
  final text = value.substring(0, value.length - 4);
  final parsed = _matches(_ipV6Literal, text)
      ? InternetAddress.tryParse(text)
      : null;
  return parsed != null &&
      parsed.type == InternetAddressType.IPv6 &&
      (parsed.rawAddress.first & 0xfe) == 0xfc;
}

List<String>? _stringList(Object? value) =>
    value is List && value.every((item) => item is String)
    ? List<String>.unmodifiable(value.cast<String>())
    : null;

/// Reads `protocol_capabilities` of one `GET /v1/locations` entry: the IP
/// families AmneziaWG carries there, or null when this engine cannot use the
/// location. A location is usable when it shares this engine's wire version
/// and carries IPv4. Malformed capabilities hide AmneziaWG without affecting
/// the location's historical protocols.
List<String>? _usableIpFamilies(Object? capabilities) {
  if (capabilities is! Map<String, dynamic>) return null;
  final amneziaWg = capabilities['amneziawg'];
  if (amneziaWg is! Map<String, dynamic>) return null;
  final versions = _stringList(amneziaWg['protocol_versions']);
  final families = _stringList(amneziaWg['supported_ip_families']);
  return versions != null &&
          families != null &&
          versions.every((value) => _matches(_capability, value)) &&
          families.every((value) => _matches(_capability, value)) &&
          versions.contains(amneziaWgProtocolVersion) &&
          families.contains(amneziaWgIpFamily)
      ? families
      : null;
}

bool amneziaWgCapabilitiesCompatible(Object? capabilities) =>
    _usableIpFamilies(capabilities) != null;

/// The location also hands out profiles that carry IPv6 in the tunnel. The
/// API withdraws this while the node's IPv6 exit is not confirmed.
bool amneziaWgCapabilitiesDualStack(Object? capabilities) =>
    _usableIpFamilies(capabilities)?.contains('ipv6') ?? false;

class AmneziaWgProfile {
  const AmneziaWgProfile._({
    required this.deviceId,
    required this.locationId,
    required this.configuration,
    required this.retryAfterSeconds,
    required this.createdByRequest,
  });

  final String deviceId;
  final String locationId;
  final AmneziaWgConfiguration? configuration;
  final int retryAfterSeconds;

  /// Only a creation acknowledged by the enrollment response can be undone.
  /// Replaying a profile or polling for readiness does not establish ownership.
  final bool createdByRequest;

  bool get ready => configuration != null;

  factory AmneziaWgProfile.fromJson(
    Map<String, dynamic> json, {
    String? expectedDeviceId,
    String? expectedLocationId,
    int retryAfterSeconds = 2,
    bool createdByRequest = false,
  }) {
    final schema = json['schema_version'];
    final deviceId = json['device_id'];
    final locationId = json['location_id'];
    final state = json['state'];
    if (schema is! int ||
        schema != amneziaWgSchemaVersion ||
        json['protocol'] != 'amneziawg' ||
        json['protocol_version'] != amneziaWgProtocolVersion ||
        deviceId is! String ||
        !_matches(_identifier, deviceId) ||
        (expectedDeviceId != null && deviceId != expectedDeviceId) ||
        locationId is! String ||
        !_matches(_identifier, locationId) ||
        (expectedLocationId != null && locationId != expectedLocationId) ||
        (state != 'activating' && state != 'ready')) {
      throw const FormatException('Invalid AmneziaWG profile.');
    }

    return AmneziaWgProfile._(
      deviceId: deviceId,
      locationId: locationId,
      configuration: state == 'ready'
          ? AmneziaWgConfiguration._fromJson(
              json,
              deviceId: deviceId,
              locationId: locationId,
            )
          : null,
      retryAfterSeconds: retryAfterSeconds,
      createdByRequest: createdByRequest,
    );
  }
}

/// The header protection key belongs to the node. Cache it only in protected
/// storage. The private key remains in the broker.
class AmneziaWgConfiguration {
  const AmneziaWgConfiguration._({
    required this.deviceId,
    required this.locationId,
    required this.addresses,
    required this.dns,
    required this.serverPublicKey,
    required this.endpoint,
    required this.allowedIps,
    required this.mtu,
    required this.persistentKeepaliveSeconds,
    required this.parameters,
  });

  final String deviceId;
  final String locationId;
  final List<String> addresses;
  final List<String> dns;
  final String serverPublicKey;
  final String endpoint;
  final List<String> allowedIps;
  final int mtu;
  final int persistentKeepaliveSeconds;
  final Map<String, Object> parameters;

  /// The tunnel carries IPv6 beside IPv4. The endpoint and the resolvers stay
  /// IPv4 in both shapes.
  bool get dualStack => addresses.length == 2;

  /// Preserve the ready profile for validation by [AmneziaWgProfile.fromJson]
  /// on reload. A cached profile never conveys creation or rollback rights.
  Map<String, Object> toProfileJson() => {
    'schema_version': amneziaWgSchemaVersion,
    'protocol': 'amneziawg',
    'protocol_version': amneziaWgProtocolVersion,
    'device_id': deviceId,
    'location_id': locationId,
    'state': 'ready',
    'ip_families': dualStack
        ? amneziaWgDualStackIpFamilies
        : const [amneziaWgIpFamily],
    'addresses': addresses,
    'dns': dns,
    'server_public_key': serverPublicKey,
    'endpoint': endpoint,
    'allowed_ips': allowedIps,
    'mtu': mtu,
    'persistent_keepalive_seconds': persistentKeepaliveSeconds,
    'parameters': parameters,
  };

  Map<String, Object> get channelArguments => {
    'deviceId': deviceId,
    'addresses': addresses,
    'dns': dns,
    'serverPublicKey': serverPublicKey,
    'endpoint': endpoint,
    'allowedIps': allowedIps,
    'mtu': mtu,
    'persistentKeepaliveSeconds': persistentKeepaliveSeconds,
    'parameters': parameters,
  };

  factory AmneziaWgConfiguration._fromJson(
    Map<String, dynamic> json, {
    required String deviceId,
    required String locationId,
  }) {
    final families = _stringList(json['ip_families']);
    final addresses = _stringList(json['addresses']);
    final dns = _stringList(json['dns']);
    final serverPublicKey = json['server_public_key'];
    final endpoint = json['endpoint'];
    final allowedIps = _stringList(json['allowed_ips']);
    final mtu = json['mtu'];
    final keepalive = json['persistent_keepalive_seconds'];
    const port = ':51821';
    // IPv4 alone, or IPv4 with a private IPv6 address and both default routes.
    final dualStack = switch (families) {
      ['ipv4'] => false,
      ['ipv4', 'ipv6'] => true,
      _ => null,
    };
    final routed = switch (allowedIps) {
      ['0.0.0.0/0'] => false,
      ['0.0.0.0/0', '::/0'] => true,
      _ => null,
    };
    if (dualStack == null ||
        routed != dualStack ||
        addresses == null ||
        addresses.length != (dualStack ? 2 : 1) ||
        !_isHostAddress(addresses.first) ||
        (dualStack && !_isPrivateIpV6HostAddress(addresses.last)) ||
        dns == null ||
        dns.isEmpty ||
        dns.length > 8 ||
        !dns.every(_isIpV4Literal) ||
        serverPublicKey is! String ||
        !isAmneziaWgKey(serverPublicKey) ||
        endpoint is! String ||
        !endpoint.endsWith(port) ||
        !_isIpV4Literal(endpoint.substring(0, endpoint.length - port.length)) ||
        allowedIps == null ||
        mtu is! int ||
        mtu != 1280 ||
        keepalive is! int ||
        keepalive < 0 ||
        keepalive > 65535) {
      throw const FormatException('Invalid AmneziaWG configuration.');
    }

    return AmneziaWgConfiguration._(
      deviceId: deviceId,
      locationId: locationId,
      addresses: addresses,
      dns: dns,
      serverPublicKey: serverPublicKey,
      endpoint: endpoint,
      allowedIps: allowedIps,
      mtu: mtu,
      persistentKeepaliveSeconds: keepalive,
      parameters: _parseParameters(json['parameters']),
    );
  }

  static Map<String, Object> _parseParameters(Object? value) {
    if (value is! Map<String, dynamic> ||
        value.length != 11 ||
        !isAmneziaWgKey(value['HeaderProtectionKey']) ||
        value['RandomTrailers'] != true ||
        value['DisableCookies'] != false) {
      throw const FormatException('Invalid AmneziaWG parameters.');
    }
    final messageTypes = <int>{};
    for (var index = 1; index <= 4; index++) {
      final prefix = value['S$index'];
      final type = value['H$index'];
      if (prefix is! int ||
          prefix != 16 ||
          type is! String ||
          !_matches(_messageType, type)) {
        throw const FormatException('Invalid AmneziaWG parameters.');
      }
      final number = int.parse(type);
      if (number > 0xffffffff || !messageTypes.add(number)) {
        throw const FormatException('Invalid AmneziaWG parameters.');
      }
    }
    return Map<String, Object>.unmodifiable(value);
  }
}
