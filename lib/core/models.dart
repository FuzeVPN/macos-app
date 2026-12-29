// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'amneziawg_models.dart';
import 'platform_features.dart';

export 'subscription_models.dart';

enum VpnStatus {
  disconnected,
  preparing,
  connecting,
  connected,
  disconnecting,
  blocked,
  error,
}

enum VpnProtocol {
  wireGuard,
  openVpn,
  amneziaWg,
  stealth;

  VpnProtocol get nativeOwner => this == openVpn ? openVpn : wireGuard;

  bool get usesWireGuardActivation => this == wireGuard || this == stealth;

  String get diagnosticArea => switch (this) {
    wireGuard || stealth => 'wireguard',
    openVpn => 'openvpn',
    amneziaWg => 'amneziawg',
  };
}

/// Applied native policy, independently of the preferences in this window.
/// A WFP session can exist solely for IPv6/DNS/UDP protection and therefore
/// does not by itself prove that ordinary IPv4 traffic is blocked.
class NetworkProtectionStatus {
  const NetworkProtectionStatus({
    required this.active,
    required this.killSwitch,
    required this.phase,
    this.ownedByAnotherUser = false,
    this.runtimeAbsent = false,
    this.stoppedOutsideApp = false,
    this.onDemandArmed = false,
    this.blockedWithoutSession = false,
    this.configurationRequestOpen = false,
    this.splitTunnelRangesUnrouted = false,
    this.sessionOwner,
    this.sessionGeneration,
    this.appliedSplitMode,
    this.appliedIpv4Only,
    this.hasRouteExceptions,
    this.killSwitchVerified = false,
  });

  final bool active;
  final bool killSwitch;
  final String phase;
  final bool ownedByAnotherUser;

  /// No privileged runtime process exists: the interface read this policy
  /// itself from what a previous runtime persisted in Windows. Nothing can
  /// reconnect a tunnel under it, and only an explicit Disconnect, which
  /// starts a runtime, releases it.
  final bool runtimeAbsent;

  /// macOS: FuzeVPN was turned off outside the application (System
  /// Settings, the VPN menu, scutil) or its configuration was removed. Like
  /// an explicit Disconnect, nothing reconnects it until the user connects
  /// again. Never set while a session runs; Windows never sends it.
  final bool stoppedOutsideApp;

  /// macOS: no session runs and nothing blocks, but the kill switch's
  /// on-demand rule of this account's last connection, made with the
  /// protocol family that reports it, is still on. macOS may start that
  /// session by itself, with its settings, until a Disconnect. Windows never
  /// sends it.
  final bool onDemandArmed;

  /// macOS: [killSwitch] is only the saved rule, which no session answers.
  /// Nothing confirms a block, and an attempt has no tunnel to interrupt.
  /// Also set while macOS tries to start that session, never for one that is
  /// up with a silent extension.
  final bool blockedWithoutSession;

  /// macOS: the first connection waits for the user to answer the system's
  /// request to add the VPN configuration. Windows never sends it.
  final bool configurationRequestOpen;

  /// macOS: included split-tunnel ranges have no route in the running
  /// tunnel, which does not carry their address family, and stay blocked.
  /// Set only while a tunnel runs; Windows never sends it.
  final bool splitTunnelRangesUnrouted;

  /// macOS reports the observed engine and an opaque identifier for this
  /// application of its settings. Neither identifies a user or a destination.
  final String? sessionOwner;
  final String? sessionGeneration;

  /// Absent for an older extension, a pending or failed application of the
  /// settings, or a mismatch with the session's current phase or routing flags.
  final String? appliedSplitMode;
  final bool? appliedIpv4Only;
  final bool? hasRouteExceptions;
  final bool killSwitchVerified;

  bool get planConfirmed =>
      active &&
      sessionGeneration != null &&
      appliedSplitMode != null &&
      hasRouteExceptions != null;

  bool get confirmedKillSwitch =>
      active &&
      killSwitch &&
      (!PlatformFeatures.isMacOS || (planConfirmed && killSwitchVerified));

  /// Full routing coverage if the engine is unavailable. A silent tunnel
  /// keeps its applied routes until the extension installs its standby plan.
  bool get blocksTraffic =>
      confirmedKillSwitch &&
      (!PlatformFeatures.isMacOS ||
          (hasRouteExceptions == false &&
              (phase == 'prepared' ||
                  (phase == 'tunnel' && appliedSplitMode != 'include'))));

  /// An unanswered observation cannot release a session or change its owner,
  /// but it cannot keep endorsing an earlier generation of network settings.
  NetworkProtectionStatus withoutConfirmation() => NetworkProtectionStatus(
    active: active,
    killSwitch: killSwitch,
    phase: phase,
    ownedByAnotherUser: ownedByAnotherUser,
    sessionOwner: sessionOwner,
  );

  /// Two observations of the same phase can describe different sessions,
  /// protections or accounts. Keep the comparison independent of preferences.
  bool sameProtectionAs(NetworkProtectionStatus? other) =>
      other != null &&
      active == other.active &&
      phase == other.phase &&
      killSwitch == other.killSwitch &&
      ownedByAnotherUser == other.ownedByAnotherUser &&
      runtimeAbsent == other.runtimeAbsent &&
      blockedWithoutSession == other.blockedWithoutSession &&
      splitTunnelRangesUnrouted == other.splitTunnelRangesUnrouted &&
      sessionOwner == other.sessionOwner &&
      sessionGeneration == other.sessionGeneration &&
      appliedSplitMode == other.appliedSplitMode &&
      appliedIpv4Only == other.appliedIpv4Only &&
      hasRouteExceptions == other.hasRouteExceptions &&
      killSwitchVerified == other.killSwitchVerified;

  factory NetworkProtectionStatus.fromMap(Map<Object?, Object?> value) {
    final active = value['active'];
    final killSwitch = value['killSwitch'];
    final phase = value['phase'];
    final ownedByAnotherUser = value['ownedByAnotherUser'] ?? false;
    final runtimeAbsent = value['runtimeAbsent'] ?? false;
    final stoppedOutsideApp = value['stoppedOutsideApp'] ?? false;
    final onDemandArmed = value['onDemandArmed'] ?? false;
    final blockedWithoutSession = value['blockedWithoutSession'] ?? false;
    final configurationRequestOpen = value['configurationRequestOpen'] ?? false;
    final splitTunnelRangesUnrouted =
        value['splitTunnelRangesUnrouted'] ?? false;
    final sessionOwner = value['sessionOwner'];
    final sessionGeneration = value['sessionGeneration'];
    final appliedSplitMode = value['appliedSplitMode'];
    final appliedIpv4Only = value['appliedIpv4Only'];
    final hasRouteExceptions = value['hasRouteExceptions'];
    final killSwitchVerified = value['killSwitchVerified'] ?? false;
    if (active is! bool ||
        killSwitch is! bool ||
        phase is! String ||
        ownedByAnotherUser is! bool ||
        runtimeAbsent is! bool ||
        stoppedOutsideApp is! bool ||
        onDemandArmed is! bool ||
        blockedWithoutSession is! bool ||
        configurationRequestOpen is! bool ||
        splitTunnelRangesUnrouted is! bool ||
        sessionOwner is! String? ||
        (sessionOwner != null &&
            !{
              'none',
              'wireguard',
              'amneziawg',
              'openvpn',
              'stealth',
            }.contains(sessionOwner)) ||
        sessionGeneration is! String? ||
        (sessionGeneration != null &&
            (sessionGeneration.isEmpty || sessionGeneration.length > 64)) ||
        appliedSplitMode is! String? ||
        appliedIpv4Only is! bool? ||
        (appliedSplitMode != null &&
            !{'off', 'include', 'exclude'}.contains(appliedSplitMode)) ||
        hasRouteExceptions is! bool? ||
        killSwitchVerified is! bool ||
        (killSwitchVerified && (!active || !killSwitch)) ||
        (appliedSplitMode == 'include' &&
            phase == 'tunnel' &&
            hasRouteExceptions == false) ||
        !{'inactive', 'prepared', 'tunnel'}.contains(phase) ||
        active != (phase != 'inactive') ||
        (stoppedOutsideApp && active) ||
        (onDemandArmed && (active || stoppedOutsideApp)) ||
        (configurationRequestOpen && active)) {
      throw const FormatException('État de protection réseau invalide.');
    }
    return NetworkProtectionStatus(
      active: active,
      killSwitch: killSwitch,
      phase: phase,
      ownedByAnotherUser: ownedByAnotherUser,
      runtimeAbsent: runtimeAbsent,
      stoppedOutsideApp: stoppedOutsideApp,
      onDemandArmed: onDemandArmed,
      blockedWithoutSession: blockedWithoutSession,
      configurationRequestOpen: configurationRequestOpen,
      splitTunnelRangesUnrouted: splitTunnelRangesUnrouted,
      sessionOwner: sessionOwner,
      sessionGeneration: sessionGeneration,
      appliedSplitMode: appliedSplitMode,
      appliedIpv4Only: appliedIpv4Only,
      hasRouteExceptions: hasRouteExceptions,
      killSwitchVerified: killSwitchVerified,
    );
  }
}

enum IpFamily { ipv4, ipv6 }

const dualStackIpFamilies = <IpFamily>[IpFamily.ipv4, IpFamily.ipv6];

IpFamily? ipFamilyFromApi(String value) => switch (value) {
  'ipv4' => IpFamily.ipv4,
  'ipv6' => IpFamily.ipv6,
  _ => null,
};

extension IpFamilyApiValue on IpFamily {
  String get apiValue => switch (this) {
    IpFamily.ipv4 => 'ipv4',
    IpFamily.ipv6 => 'ipv6',
  };
}

/// User preference. `automatic` is resolved locally to a concrete protocol
/// before any API or native tunnel call is made.
enum VpnProtocolPreference { automatic, wireGuard, openVpn, amneziaWg, stealth }

enum LocationMigrationStatus { draining, activating, ready, blocked }

const _maxOpenVpnCertificatePemBytes = 64 * 1024;
const _maxOpenVpnTlsCryptV2KeyBytes = 8 * 1024;

/// Size of [values] in a JSON message of the macOS runner, which also escapes
/// each slash.
int _messageBytes(List<String> values) {
  final json = jsonEncode(values);
  return utf8.encode(json).length + '/'.allMatches(json).length;
}

bool _isStrictPemSequence(
  String value, {
  required String label,
  required int maxBytes,
  required bool allowMultiple,
}) {
  if (value.isEmpty ||
      utf8.encode(value).length > maxBytes ||
      value.contains('\u0000')) {
    return false;
  }

  final normalized = value.replaceAll('\r\n', '\n');
  if (normalized.contains('\r')) return false;

  final lines = normalized.split('\n');
  final begin = '-----BEGIN $label-----';
  final end = '-----END $label-----';
  var index = 0;
  var blockCount = 0;

  while (index < lines.length && lines[index].isNotEmpty) {
    if (lines[index++] != begin) return false;

    final payload = StringBuffer();
    var payloadLines = 0;
    while (index < lines.length && lines[index] != end) {
      final line = lines[index++];
      if (line.isEmpty ||
          line.length > 64 ||
          !RegExp(r'^[A-Za-z0-9+/]*={0,2}$').hasMatch(line)) {
        return false;
      }
      payload.write(line);
      payloadLines++;
    }
    if (payloadLines == 0 || index >= lines.length || lines[index++] != end) {
      return false;
    }

    try {
      if (base64Decode(payload.toString()).isEmpty) return false;
    } on FormatException {
      return false;
    }

    blockCount++;
    while (index < lines.length && lines[index].isEmpty) {
      index++;
    }
    if (!allowMultiple && index < lines.length) return false;
  }

  return blockCount > 0 && (allowMultiple || blockCount == 1);
}

LocationMigrationStatus? locationMigrationStatusFromApi(String value) =>
    switch (value) {
      'draining' => LocationMigrationStatus.draining,
      'activating' => LocationMigrationStatus.activating,
      'ready' => LocationMigrationStatus.ready,
      'blocked' => LocationMigrationStatus.blocked,
      _ => null,
    };

// Bound oversized delays before converting to microseconds for timers.
// The shorter lifetime of pending diagnostics does not apply to a VPN.
const maxServerRetrySeconds = 0x7fffffff;

/// Public, non-secret state of an asynchronous device location change.
class LocationMigration {
  const LocationMigration({
    required this.migrationId,
    required this.deviceId,
    required this.sourceLocationId,
    required this.targetLocationId,
    required this.status,
    required this.retryAfterSeconds,
    this.hasRetryAfterHeader = false,
  });

  final String migrationId;
  final String deviceId;
  final String sourceLocationId;
  final String targetLocationId;
  final LocationMigrationStatus status;
  final int retryAfterSeconds;
  final bool hasRetryAfterHeader;

  factory LocationMigration.fromJson(
    Map<String, dynamic> json, {
    required String expectedDeviceId,
    int? retryAfterSeconds,
  }) {
    String requiredIdentifier(String key) {
      final value = json[key];
      if (value is! String ||
          !RegExp(r'^[A-Za-z0-9_-]{1,128}$').hasMatch(value)) {
        throw const FormatException('Migration d’emplacement invalide.');
      }
      return value;
    }

    final deviceId = requiredIdentifier('device_id');
    final statusValue = json['status'];
    final status = statusValue is String
        ? locationMigrationStatusFromApi(statusValue)
        : null;
    if (deviceId != expectedDeviceId || status == null) {
      throw const FormatException('Migration d’emplacement invalide.');
    }
    final bodyRetryAfter = json['retry_after_seconds'];
    final bodySeconds = bodyRetryAfter is int
        ? bodyRetryAfter
        : bodyRetryAfter is num &&
              bodyRetryAfter == bodyRetryAfter.roundToDouble()
        ? bodyRetryAfter.toInt()
        : null;
    // The body suggests a polling cadence (bounded to two minutes).
    // An explicit HTTP Retry-After takes precedence and may be much longer.
    final pollSeconds = bodySeconds ?? 2;
    final seconds = retryAfterSeconds ?? (pollSeconds > 120 ? 120 : pollSeconds);
    if (seconds < 0) {
      throw const FormatException('Migration d’emplacement invalide.');
    }
    return LocationMigration(
      migrationId: requiredIdentifier('migration_id'),
      deviceId: deviceId,
      sourceLocationId: requiredIdentifier('source_location_id'),
      targetLocationId: requiredIdentifier('target_location_id'),
      status: status,
      // Apply the same bound as the transport's Retry-After decoder.
      retryAfterSeconds: seconds.clamp(0, maxServerRetrySeconds),
      hasRetryAfterHeader: retryAfterSeconds != null,
    );
  }
}

/// DPAPI-protected resume marker. Only public identifiers and the destination's
/// advertised protocols are needed to resume a move after a restart.
class StoredLocationMigration {
  const StoredLocationMigration({
    required this.migrationId,
    required this.deviceId,
    required this.targetLocationId,
    required this.userId,
    this.targetProtocols = const {},
  });

  final String migrationId;
  final String deviceId;
  final String targetLocationId;
  final String userId;
  final Set<VpnProtocol> targetProtocols;
}

VpnProtocol? vpnProtocolFromApi(String value) => switch (value) {
  'wireguard' => VpnProtocol.wireGuard,
  'openvpn' => VpnProtocol.openVpn,
  _ => null,
};

class Location {
  const Location({
    required this.id,
    required this.city,
    required this.countryCode,
    required this.displayName,
    this.supportedProtocols = const {VpnProtocol.wireGuard},
    this.protocolsAdvertised = true,
    this.supportedIpFamilies = const {IpFamily.ipv4},
    this.amneziaWgDualStack = false,
    this.p2pAllowed = false,
  });
  final String id;
  final String city;
  final String countryCode;
  final String displayName;
  final Set<VpnProtocol> supportedProtocols;

  /// Abbreviated device records can omit the list. Their legacy default
  /// must not override a known destination's explicit protocol list.
  final bool protocolsAdvertised;
  final Set<IpFamily> supportedIpFamilies;

  /// AmneziaWG announces its own families: its profiles here can also carry
  /// IPv6, whatever [supportedIpFamilies] says for the historical protocols.
  final bool amneziaWgDualStack;

  /// The owner allows P2P (torrent) traffic on this node. The API sends
  /// `p2p_allowed`; absent or anything but `true` means blocked.
  final bool p2pAllowed;

  bool get supportsIpv6 => supportedIpFamilies.contains(IpFamily.ipv6);

  factory Location.fromJson(Map<String, dynamic> json) {
    final advertised = json['supported_protocols'] as List? ?? const [];
    final protocols = advertised
        .whereType<String>()
        .map(vpnProtocolFromApi)
        .whereType<VpnProtocol>()
        .toSet();
    // AmneziaWG is offered only with capabilities this engine can use. Its
    // own families apply: the root `supported_ip_families` keeps describing
    // the historical protocols.
    final capabilities = json['protocol_capabilities'];
    final amneziaWg =
        advertised.contains('amneziawg') &&
        amneziaWgCapabilitiesCompatible(capabilities);
    if (amneziaWg) protocols.add(VpnProtocol.amneziaWg);
    final families = (json['supported_ip_families'] as List? ?? const [])
        .whereType<String>()
        .map(ipFamilyFromApi)
        .whereType<IpFamily>()
        .toSet();
    return Location(
      id: json['id'] as String,
      city: json['city'] as String,
      countryCode: json['country_code'] as String,
      displayName: json['display_name'] as String,
      protocolsAdvertised: json.containsKey('supported_protocols'),
      // Only a legacy location without the field defaults to WireGuard.
      supportedProtocols: json.containsKey('supported_protocols')
          ? protocols
          : const {VpnProtocol.wireGuard},
      supportedIpFamilies: families.isEmpty ? const {IpFamily.ipv4} : families,
      amneziaWgDualStack:
          amneziaWg && amneziaWgCapabilitiesDualStack(capabilities),
      p2pAllowed: json['p2p_allowed'] == true,
    );
  }
}

class _TunnelIpConfiguration {
  const _TunnelIpConfiguration({
    required this.addresses,
    required this.allowedIps,
    required this.ipFamilies,
  });

  final List<String> addresses;
  final List<String> allowedIps;
  final List<IpFamily> ipFamilies;
}

bool _isIpv4Cidr(String value) {
  final parts = value.split('/');
  final prefix = parts.length == 2 ? int.tryParse(parts[1]) : null;
  return parts.length == 2 &&
      prefix != null &&
      parts[1] == prefix.toString() &&
      prefix >= 0 &&
      prefix <= 32 &&
      InternetAddress.tryParse(parts[0])?.type == InternetAddressType.IPv4;
}

bool _isUlaIpv6HostCidr(String value) {
  final parts = value.split('/');
  if (parts.length != 2 || parts[1] != '128') return false;
  final address = InternetAddress.tryParse(parts[0]);
  return address?.type == InternetAddressType.IPv6 &&
      address!.rawAddress.isNotEmpty &&
      (address.rawAddress.first & 0xfe) == 0xfc;
}

List<String> _stringList(Object? value) {
  if (value is! List || value.any((item) => item is! String)) {
    throw const FormatException('Configuration réseau invalide.');
  }
  return value.cast<String>().toList(growable: false);
}

_TunnelIpConfiguration _parseTunnelIpConfiguration(
  Map<String, dynamic> json, {
  required String address,
  required List<String> historicalAllowedIps,
}) {
  if (!_isIpv4Cidr(address)) {
    throw const FormatException('Configuration réseau invalide.');
  }

  final hasAddresses = json.containsKey('addresses');
  final hasFamilies = json.containsKey('ip_families');
  if (!hasAddresses && !hasFamilies) {
    // Historical responses sometimes listed both default routes despite
    // providing only one IPv4 address. Preserve that input format but send
    // exactly the family the engine can configure. Never rewrite a signed
    // routing list or silently discard arbitrary prefixes.
    final routes = switch (historicalAllowedIps) {
      [] || ['0.0.0.0/0'] => historicalAllowedIps,
      ['0.0.0.0/0', '::/0'] when ServerAuthorization.fromJson(json) == null =>
        const ['0.0.0.0/0'],
      _ => throw const FormatException('Configuration réseau invalide.'),
    };
    return _TunnelIpConfiguration(
      addresses: List.unmodifiable([address]),
      allowedIps: List.unmodifiable(routes),
      ipFamilies: const [IpFamily.ipv4],
    );
  }
  if (!hasAddresses || !hasFamilies) {
    throw const FormatException('Configuration réseau invalide.');
  }

  final addresses = _stringList(json['addresses']);
  final rawFamilies = _stringList(json['ip_families']);
  final allowedIps = json.containsKey('allowed_ips')
      ? _stringList(json['allowed_ips'])
      : historicalAllowedIps;

  if (rawFamilies.length == 1 &&
      rawFamilies[0] == 'ipv4' &&
      addresses.length == 1 &&
      addresses[0] == address &&
      allowedIps.length == 1 &&
      allowedIps[0] == '0.0.0.0/0') {
    return _TunnelIpConfiguration(
      addresses: List.unmodifiable(addresses),
      allowedIps: List.unmodifiable(allowedIps),
      ipFamilies: const [IpFamily.ipv4],
    );
  }

  if (rawFamilies.length != 2 ||
      rawFamilies[0] != 'ipv4' ||
      rawFamilies[1] != 'ipv6' ||
      addresses.length != 2 ||
      addresses[0] != address ||
      !_isIpv4Cidr(addresses[0]) ||
      !_isUlaIpv6HostCidr(addresses[1]) ||
      allowedIps.length != 2 ||
      allowedIps[0] != '0.0.0.0/0' ||
      allowedIps[1] != '::/0') {
    throw const FormatException('Configuration réseau invalide.');
  }
  return _TunnelIpConfiguration(
    addresses: List.unmodifiable(addresses),
    allowedIps: List.unmodifiable(allowedIps),
    ipFamilies: dualStackIpFamilies,
  );
}

/// Optional API attestation of a configuration (docs/server-authorization.md,
/// audit M4). Dart never trusts or interprets it: it is forwarded unchanged to
/// the service, which verifies it against its pinned keys. A missing or
/// malformed attestation is not forwarded; when the service requires one, it
/// then refuses the connection (fail-closed).
class ServerAuthorization {
  const ServerAuthorization({
    required this.keyId,
    required this.expires,
    required this.signature,
  });

  final String keyId;
  final String expires;
  final String signature;

  /// Arguments of `wireguard.connect` / `openvpn.importAndConnect`, within
  /// the service protocol's bounds (64 / 20 / 128 characters).
  Map<String, Object> get channelArguments => {
    'serverAuthorizationKeyId': keyId,
    'serverAuthorizationExpires': expires,
    'serverAuthorizationSignature': signature,
  };

  static final _keyId = RegExp(r'^[\x21-\x2b\x2d-\x7e]{1,64}$');
  static final _expires = RegExp(r'^[0-9]{1,20}$');
  static final _signature = RegExp(r'^[A-Za-z0-9+/=]{1,128}$');

  static ServerAuthorization? fromJson(Map<String, dynamic> json) {
    final keyId = json['server_authorization_key_id'];
    final rawExpires = json['server_authorization_expires'];
    final signature = json['server_authorization_signature'];
    final expires = rawExpires is int && rawExpires >= 0
        ? rawExpires.toString()
        : rawExpires;
    if (keyId is! String ||
        expires is! String ||
        signature is! String ||
        !_keyId.hasMatch(keyId) ||
        !_expires.hasMatch(expires) ||
        !_signature.hasMatch(signature)) {
      return null;
    }
    return ServerAuthorization(
      keyId: keyId,
      expires: expires,
      signature: signature,
    );
  }
}

class DeviceConfiguration {
  const DeviceConfiguration({
    required this.deviceId,
    required this.address,
    required this.dns,
    required this.serverPublicKey,
    required this.endpoint,
    required this.allowedIps,
    this.addresses = const [],
    this.ipFamilies = const [IpFamily.ipv4],
    this.serverAuthorization,
  });
  final String deviceId;
  final String address;
  final List<String> dns;
  final String serverPublicKey;
  final String endpoint;
  final List<String> allowedIps;
  final List<String> addresses;
  final List<IpFamily> ipFamilies;
  final ServerAuthorization? serverAuthorization;

  List<String> get effectiveAddresses =>
      addresses.isEmpty ? List.unmodifiable([address]) : addresses;
  bool get supportsIpv6 =>
      ipFamilies.length == 2 &&
      ipFamilies[0] == IpFamily.ipv4 &&
      ipFamilies[1] == IpFamily.ipv6;

  factory DeviceConfiguration.fromJson(Map<String, dynamic> json) {
    final address = json['address'] as String;
    final dns = _stringList(json['dns']);
    if (dns.isEmpty ||
        dns.length > 8 ||
        dns.any(
          (server) =>
              server.contains('\u0000') ||
              server.contains('%') ||
              InternetAddress.tryParse(server) == null,
        )) {
      throw const FormatException('Configuration réseau invalide.');
    }
    final historicalAllowedIps = _stringList(json['allowed_ips']);
    final tunnel = _parseTunnelIpConfiguration(
      json,
      address: address,
      historicalAllowedIps: historicalAllowedIps,
    );
    // WireGuard is a full tunnel, whatever the response form (the historical
    // one included): exactly what the native service accepts, so that an
    // AllowedIPs list leaving destinations outside the tunnel is refused
    // here, at parsing, rather than at connection.
    final allowed = tunnel.allowedIps;
    final fullTunnel =
        (allowed.length == 1 && allowed[0] == '0.0.0.0/0') ||
        (allowed.length == 2 &&
            allowed[0] == '0.0.0.0/0' &&
            allowed[1] == '::/0');
    if (!fullTunnel) {
      throw const FormatException('Configuration réseau invalide.');
    }
    return DeviceConfiguration(
      deviceId: json['device_id'] as String,
      address: address,
      dns: List.unmodifiable(dns),
      serverPublicKey: json['server_public_key'] as String,
      endpoint: json['endpoint'] as String,
      allowedIps: tunnel.allowedIps,
      addresses: tunnel.addresses,
      ipFamilies: tunnel.ipFamilies,
      serverAuthorization: ServerAuthorization.fromJson(json),
    );
  }
}

/// A device enrolled on the signed-in FuzeVPN account.
///
/// This deliberately contains no WireGuard key, tunnel address, endpoint, or
/// other connection secret. Those values are only used transiently by the
/// native tunnel bridge when a connection is requested.
class VpnDevice {
  const VpnDevice({
    required this.deviceId,
    required this.name,
    required this.location,
    required this.createdAt,
    this.hasWireGuardProfile,
    this.hasAmneziaWgProfile = false,
  });

  final String deviceId;
  final String name;

  /// Some account devices, such as browser extensions, do not have a VPN
  /// location. The device list must remain usable when that metadata is null.
  final Location? location;
  final DateTime? createdAt;
  final bool? hasWireGuardProfile;
  final bool hasAmneziaWgProfile;

  factory VpnDevice.fromJson(Map<String, dynamic> json) {
    final createdAtValue = json['created_at'];
    final locationValue = json['location'];
    final profiles = json['profiles'];
    return VpnDevice(
      deviceId: json['device_id'] as String,
      name: json['name'] as String? ?? 'Appareil sans nom',
      location: locationValue is Map
          ? Location.fromJson(Map<String, dynamic>.from(locationValue))
          : null,
      createdAt: createdAtValue is String
          ? DateTime.tryParse(createdAtValue)?.toLocal()
          : null,
      hasWireGuardProfile: profiles is List
          ? profiles.any(
              (profile) => profile is Map && profile['protocol'] == 'wireguard',
            )
          : null,
      hasAmneziaWgProfile:
          profiles is List &&
          profiles.any(
            (profile) =>
                profile is Map &&
                profile['protocol'] == 'amneziawg' &&
                profile['status'] == 'active',
          ),
    );
  }
}

class DeviceList {
  const DeviceList({required this.limit, required this.devices});

  final int limit;
  final List<VpnDevice> devices;

  factory DeviceList.fromJson(Map<String, dynamic> json) {
    final items = json['devices'];
    final limit = json['limit'] ?? 2;
    if (items is! List || limit is! int || limit <= 0) {
      throw const FormatException('Liste des appareils invalide.');
    }
    final devices = items
        .map((item) {
          if (item is! Map<String, dynamic> ||
              item['device_id'] is! String ||
              (item['device_id'] as String).isEmpty) {
            throw const FormatException('Appareil invalide.');
          }
          return VpnDevice.fromJson(item);
        })
        .toList(growable: false);
    if (devices.map((device) => device.deviceId).toSet().length !=
        devices.length) {
      throw const FormatException('Identifiants d’appareil dupliqués.');
    }
    return DeviceList(limit: limit, devices: devices);
  }
}

class VpnProfile {
  const VpnProfile({required this.protocol, required this.status});

  final VpnProtocol protocol;
  final String status;

  factory VpnProfile.fromJson(Map<String, dynamic> json) {
    final protocol = json['protocol'];
    final parsedProtocol = protocol is String
        ? vpnProtocolFromApi(protocol)
        : null;
    if (parsedProtocol == null) {
      throw const FormatException('Profil VPN invalide.');
    }
    final status = json['status'];
    return VpnProfile(
      protocol: parsedProtocol,
      status: status is String && RegExp(r'^[a-z0-9_]{1,64}$').hasMatch(status)
          ? status
          : 'unknown',
    );
  }
}

class DeviceProfiles {
  const DeviceProfiles({required this.profiles});

  final List<VpnProfile> profiles;

  factory DeviceProfiles.fromJson(Map<String, dynamic> json) => DeviceProfiles(
    profiles: (json['profiles'] as List? ?? const [])
        .whereType<Map<String, dynamic>>()
        .map(VpnProfile.fromJson)
        .toList(growable: false),
  );
}

/// Activation data is intentionally short-lived. It is handed straight to
/// the Windows OpenVPN bridge and is never displayed, logged or persisted by
/// Dart, which keeps only [notAfter]: at the next connection it decides
/// whether the certificate is renewed first. Natively, only the
/// private key and CSR are persisted (DPAPI); the certificate lives solely in
/// the broker's in-memory reconnect cache.
class OpenVpnActivation {
  const OpenVpnActivation({
    required this.deviceId,
    required this.protocol,
    required this.certificatePem,
    required this.caCertificatePem,
    required this.tlsCryptV2ClientKey,
    required this.endpoint,
    required this.dns,
    required this.address,
    required this.serverName,
    required this.remoteCertTlsServer,
    required this.ciphers,
    required this.notAfter,
    this.addresses = const [],
    this.allowedIps = const [],
    this.ipFamilies = const [IpFamily.ipv4],
    this.serverAuthorization,
  });

  final String deviceId;
  final String protocol;
  final String certificatePem;
  final String caCertificatePem;
  final String tlsCryptV2ClientKey;
  final String endpoint;
  final List<String> dns;
  final String address;
  final String serverName;
  final bool remoteCertTlsServer;
  final List<String> ciphers;
  final DateTime notAfter;
  final List<String> addresses;
  final List<String> allowedIps;
  final List<IpFamily> ipFamilies;
  final ServerAuthorization? serverAuthorization;

  List<String> get effectiveAddresses =>
      addresses.isEmpty ? List.unmodifiable([address]) : addresses;
  bool get supportsIpv6 =>
      ipFamilies.length == 2 &&
      ipFamilies[0] == IpFamily.ipv4 &&
      ipFamilies[1] == IpFamily.ipv6;

  factory OpenVpnActivation.fromJson(
    Map<String, dynamic> json, {
    required String expectedDeviceId,
  }) {
    String requiredValue(String key) {
      final value = json[key];
      if (value is! String || value.isEmpty || value.contains('\u0000')) {
        throw const FormatException('Profil OpenVPN invalide.');
      }
      return value;
    }

    final deviceId = requiredValue('device_id');
    if (deviceId != expectedDeviceId ||
        !RegExp(r'^[A-Za-z0-9_-]{1,128}$').hasMatch(deviceId) ||
        json['protocol'] != 'openvpn') {
      throw const FormatException('Profil OpenVPN invalide.');
    }

    final endpoint = requiredValue('endpoint');
    if (InternetAddress.tryParse(endpoint)?.type != InternetAddressType.IPv4) {
      throw const FormatException('Profil OpenVPN invalide.');
    }
    final serverName = requiredValue('server_name');
    if (!RegExp(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$').hasMatch(serverName)) {
      throw const FormatException('Profil OpenVPN invalide.');
    }
    final rawCiphers = json['ciphers'];
    final maximum = PlatformFeatures.openVpnMaximumCiphers;
    if (rawCiphers is! List ||
        rawCiphers.isEmpty ||
        (maximum != null && rawCiphers.length > maximum)) {
      throw const FormatException('Profil OpenVPN invalide.');
    }
    final ciphers = rawCiphers
        .map((item) {
          if (item is! String ||
              !RegExp(r'^[A-Za-z0-9_-]{1,64}$').hasMatch(item)) {
            throw const FormatException('Profil OpenVPN invalide.');
          }
          return item;
        })
        .toList(growable: false);

    final rawDns = json['dns'];
    if (rawDns is! List || rawDns.isEmpty || rawDns.length > 8) {
      throw const FormatException('Profil OpenVPN invalide.');
    }
    final dns = rawDns
        .map((item) {
          if (item is! String ||
              item.contains('\u0000') ||
              InternetAddress.tryParse(item)?.type !=
                  InternetAddressType.IPv4) {
            throw const FormatException('Profil OpenVPN invalide.');
          }
          return item;
        })
        .toList(growable: false);

    final address = requiredValue('address');
    if (json['remote_cert_tls_server'] != true) {
      throw const FormatException('Profil OpenVPN invalide.');
    }
    final historicalAllowedIps = json.containsKey('allowed_ips')
        ? _stringList(json['allowed_ips'])
        : const <String>[];
    final tunnel = _parseTunnelIpConfiguration(
      json,
      address: address,
      historicalAllowedIps: historicalAllowedIps,
    );
    final notAfter = parseApiInstant(requiredValue('not_after'));
    if (notAfter == null) {
      throw const FormatException('Profil OpenVPN invalide.');
    }

    final certificatePem = requiredValue('certificate_pem');
    final caCertificatePem = requiredValue('ca_certificate_pem');
    final tlsCryptV2ClientKey = requiredValue('tls_crypt_v2_client_key');
    if (!_isStrictPemSequence(
          certificatePem,
          label: 'CERTIFICATE',
          maxBytes: _maxOpenVpnCertificatePemBytes,
          allowMultiple: false,
        ) ||
        !_isStrictPemSequence(
          caCertificatePem,
          label: 'CERTIFICATE',
          maxBytes: _maxOpenVpnCertificatePemBytes,
          allowMultiple: true,
        ) ||
        !_isStrictPemSequence(
          tlsCryptV2ClientKey,
          label: 'OpenVPN tls-crypt-v2 client key',
          maxBytes: _maxOpenVpnTlsCryptV2KeyBytes,
          allowMultiple: false,
        )) {
      throw const FormatException('Profil OpenVPN invalide.');
    }
    final messageLimit = PlatformFeatures.openVpnProfileMessageBytes;
    if (messageLimit != null &&
        _messageBytes([
              certificatePem,
              caCertificatePem,
              tlsCryptV2ClientKey,
              ...ciphers,
            ]) >
            messageLimit) {
      throw const FormatException('Profil OpenVPN invalide.');
    }

    return OpenVpnActivation(
      deviceId: deviceId,
      protocol: 'openvpn',
      certificatePem: certificatePem,
      caCertificatePem: caCertificatePem,
      tlsCryptV2ClientKey: tlsCryptV2ClientKey,
      endpoint: endpoint,
      dns: dns,
      address: address,
      serverName: serverName,
      remoteCertTlsServer: true,
      ciphers: ciphers,
      notAfter: notAfter.toUtc(),
      addresses: tunnel.addresses,
      allowedIps: tunnel.allowedIps,
      ipFamilies: tunnel.ipFamilies,
      serverAuthorization: ServerAuthorization.fromJson(json),
    );
  }
}

class AuthSession {
  const AuthSession({required this.accessToken});

  final String accessToken;

  factory AuthSession.fromJson(Map<String, dynamic> json) =>
      AuthSession(accessToken: requireAccessToken(json['access_token']));

  /// Older classic tokens have several shapes. All must be safe to send
  /// as a bearer, including after a read from protected storage.
  static String requireAccessToken(Object? value) {
    if (!_isSessionToken(value)) {
      throw const FormatException('Réponse d’authentification invalide.');
    }
    return value as String;
  }
}

bool _isSessionToken(Object? value) =>
    value is String &&
    RegExp(r'^[\x21-\x7e]{1,8192}$').stringMatch(value) == value;

final _apiInstant = RegExp(
  r'^(\d{4})-(\d{2})-(\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d'
  r'(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$',
);

/// Validate the calendar day before applying the zone. DateTime.tryParse
/// alone normalizes impossible dates and assumes local time without a zone.
DateTime? parseApiInstant(Object? value) {
  if (value is! String || value.length > 64) return null;
  final match = _apiInstant.firstMatch(value);
  if (match == null) return null;
  final year = int.parse(match[1]!);
  final month = int.parse(match[2]!);
  final day = int.parse(match[3]!);
  final date = DateTime.utc(year, month, day);
  if (date.year != year || date.month != month || date.day != day) {
    return null;
  }
  return DateTime.tryParse(value);
}

/// The token pair of a renewable session and the API's UTC expiries, as the
/// upgrade and refresh routes return them.
class SessionTokens {
  const SessionTokens({
    required this.accessToken,
    required this.expiresAt,
    required this.refreshToken,
    required this.refreshExpiresAt,
  });

  final String accessToken;
  final DateTime expiresAt;
  final String refreshToken;
  final DateTime refreshExpiresAt;

  factory SessionTokens.fromJson(Map<String, dynamic> json) {
    final accessToken = json['access_token'];
    final refreshToken = json['refresh_token'];
    final expiresAt = parseApiInstant(json['expires_at']);
    final refreshExpiresAt = parseApiInstant(json['refresh_expires_at']);
    if (!_isSessionToken(accessToken) ||
        !_isSessionToken(refreshToken) ||
        expiresAt == null ||
        refreshExpiresAt == null) {
      // Never repeats a value.
      throw const FormatException('Session renouvelable invalide.');
    }
    return SessionTokens(
      accessToken: accessToken as String,
      expiresAt: expiresAt,
      refreshToken: refreshToken as String,
      refreshExpiresAt: refreshExpiresAt,
    );
  }

  Map<String, String> toJson() => {
    'access_token': accessToken,
    'expires_at': expiresAt.toUtc().toIso8601String(),
    'refresh_token': refreshToken,
    'refresh_expires_at': refreshExpiresAt.toUtc().toIso8601String(),
  };
}

/// A conversion ([upgrade]) or renewal that may have reached the server
/// without its answer. It is only ever sent again as it is: same route,
/// same presented [token], same [requestId].
class PendingSessionRequest {
  const PendingSessionRequest({
    required this.upgrade,
    required this.token,
    required this.requestId,
  });

  final bool upgrade;
  final String token;
  final String requestId;
}

/// The stored renewable session with its pending request, in one record so
/// that a single replacement stores a new pair and drops the request it
/// answers. [tokens] is null only while the first conversion is pending,
/// when the classic token is still the access token.
class RenewableSession {
  const RenewableSession({this.tokens, this.pending})
    : assert(tokens != null || pending != null);

  final SessionTokens? tokens;
  final PendingSessionRequest? pending;

  String get accessToken => tokens?.accessToken ?? pending!.token;

  String encode() => jsonEncode({
    'version': 1,
    ...?tokens?.toJson(),
    if (pending case final pending?)
      'pending': {
        'route': pending.upgrade ? 'upgrade' : 'refresh',
        'token': pending.token,
        'request_id': pending.requestId,
      },
  });

  factory RenewableSession.decode(String value) {
    try {
      final json = jsonDecode(value) as Map<String, dynamic>;
      final stored = json['pending'] as Map<String, dynamic>?;
      final pending = stored == null
          ? null
          : PendingSessionRequest(
              upgrade: switch (stored['route']) {
                'upgrade' => true,
                'refresh' => false,
                _ => throw const FormatException(),
              },
              token: stored['token'] as String,
              requestId: stored['request_id'] as String,
            );
      final tokens = json.containsKey('access_token')
          ? SessionTokens.fromJson(json)
          : null;
      if (json['version'] == 1 &&
          (tokens != null || pending?.upgrade == true) &&
          (pending == null ||
              (_isSessionToken(pending.token) &&
                  RegExp(r'^[A-Za-z0-9_-]{43}$')
                      .hasMatch(pending.requestId)))) {
        return RenewableSession(tokens: tokens, pending: pending);
      }
    } catch (_) {
      // Falls through: the error never repeats the stored value.
    }
    throw const FormatException('Session enregistrée illisible.');
  }
}

class UserProfile {
  const UserProfile({
    required this.userId,
    required this.email,
    required this.firstName,
    required this.emailVerified,
  });

  final String userId;
  final String email;
  final String firstName;
  final bool emailVerified;

  factory UserProfile.fromJson(Map<String, dynamic> json) => UserProfile(
    userId: json['user_id'] as String? ?? '',
    email: json['email'] as String? ?? '',
    firstName: json['first_name'] as String? ?? '',
    emailVerified: json['email_verified'] as bool? ?? false,
  );
}
