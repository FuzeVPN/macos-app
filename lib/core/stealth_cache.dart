// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'amneziawg_models.dart';
import 'models.dart';
import 'stealth_models.dart';

/// The current WireGuard activation, any relay credentials issued for it,
/// and the optional AmneziaWG profile attached to the same device and node.
/// The caller checks the active account, device, local public key, location
/// and grant lifetime before use. The private key stays in the broker.
class StealthCache {
  const StealthCache({
    required this.accountId,
    required this.publicKey,
    required this.location,
    required this.configuration,
    this.grant,
    this.suppressEarlyRefresh = false,
    this.amneziaWg,
    this.amneziaPublicKey,
    this.amneziaRemoved = false,
  });

  final String accountId;
  final String publicKey;
  final Location location;
  final DeviceConfiguration configuration;
  final StealthGrant? grant;
  final bool suppressEarlyRefresh;
  final AmneziaWgConfiguration? amneziaWg;
  final String? amneziaPublicKey;
  // Explicit removal unlocks server migration, including across restarts.
  final bool amneziaRemoved;

  StealthCache withAmnezia(
    AmneziaWgConfiguration? profile,
    String? key, {
    bool removed = false,
  }) {
    _checkBinding(profile, key);
    return StealthCache(
      accountId: accountId,
      publicKey: publicKey,
      location: location,
      configuration: configuration,
      grant: grant,
      suppressEarlyRefresh: suppressEarlyRefresh,
      amneziaWg: profile,
      amneziaPublicKey: key,
      amneziaRemoved: removed,
    );
  }

  void _checkBinding(AmneziaWgConfiguration? profile, String? key) {
    if ((profile == null) != (key == null) ||
        (profile != null &&
            (profile.deviceId != configuration.deviceId ||
                profile.locationId != location.id))) {
      throw _invalid;
    }
  }

  Map<String, Object?> toJson() {
    _checkBinding(amneziaWg, amneziaPublicKey);
    if ((amneziaRemoved && amneziaWg != null) ||
        (grant != null && grant!.deviceId != configuration.deviceId) ||
        (amneziaPublicKey != null && !isAmneziaWgKey(amneziaPublicKey))) {
      throw _invalid;
    }
    return {
      'version': 1,
      'account_id': accountId,
      'public_key': publicKey,
      'location': {
        'id': location.id,
        'city': location.city,
        'country_code': location.countryCode,
        'display_name': location.displayName,
        'protocols': [for (final p in location.supportedProtocols) p.name],
        'advertised': location.protocolsAdvertised,
        'families': [for (final f in location.supportedIpFamilies) f.name],
        'amneziawg_dual_stack': location.amneziaWgDualStack,
        'p2p_allowed': location.p2pAllowed,
      },
      'configuration': {
        'device_id': configuration.deviceId,
        'address': configuration.address,
        'addresses': configuration.effectiveAddresses,
        'ip_families': [for (final f in configuration.ipFamilies) f.apiValue],
        'dns': configuration.dns,
        'server_public_key': configuration.serverPublicKey,
        'endpoint': configuration.endpoint,
        'allowed_ips': configuration.allowedIps,
        if (configuration.serverAuthorization case final authorization?) ...{
          'server_authorization_key_id': authorization.keyId,
          'server_authorization_expires': authorization.expires,
          'server_authorization_signature': authorization.signature,
        },
      },
      'grant': grant?.toJson(),
      'suppress_early_refresh': suppressEarlyRefresh,
      'amneziawg': ?amneziaWg?.toProfileJson(),
      'amnezia_public_key': ?amneziaPublicKey,
      if (amneziaRemoved) 'amnezia_removed': true,
    };
  }

  factory StealthCache.fromJson(Map<String, dynamic> json) {
    try {
      final config = json['configuration'] as Map<String, dynamic>;
      final activation = DeviceConfiguration.fromJson(config);
      final metadata = json['location'] as Map<String, dynamic>;
      final location = Location(
        id: metadata['id'] as String,
        city: metadata['city'] as String,
        countryCode: metadata['country_code'] as String,
        displayName: metadata['display_name'] as String,
        supportedProtocols: {
          for (final p in metadata['protocols'] as List)
            VpnProtocol.values.byName(p as String),
        },
        protocolsAdvertised: metadata['advertised'] as bool,
        supportedIpFamilies: {
          for (final f in metadata['families'] as List)
            IpFamily.values.byName(f as String),
        },
        amneziaWgDualStack: metadata['amneziawg_dual_stack'] as bool,
        p2pAllowed: metadata['p2p_allowed'] as bool,
      );
      final account = json['account_id'] as String;
      final key = json['public_key'] as String;
      if (json['version'] != 1 ||
          !_id.hasMatch(account) ||
          !_id.hasMatch(activation.deviceId) ||
          !_id.hasMatch(location.id) ||
          !location.supportedProtocols.contains(VpnProtocol.wireGuard) ||
          location.supportedIpFamilies.isEmpty ||
          !_validKey(key) ||
          !_validKey(activation.serverPublicKey) ||
          !_validEndpoint(activation.endpoint) ||
          (activation.serverAuthorization == null &&
              config.keys.any(
                (key) => key.startsWith('server_authorization_'),
              ))) {
        throw _invalid;
      }
      final rawGrant = json['grant'] as Map<String, dynamic>?;
      final rawProfile = json['amneziawg'] as Map<String, dynamic>?;
      final amneziaKey = json['amnezia_public_key'] as String?;
      final removed = json['amnezia_removed'] as bool? ?? false;
      final amnezia = rawProfile == null
          ? null
          : AmneziaWgProfile.fromJson(
              rawProfile,
              expectedDeviceId: activation.deviceId,
              expectedLocationId: location.id,
            ).configuration;
      if (rawProfile == null
          ? amneziaKey != null
          : removed || amnezia == null || !isAmneziaWgKey(amneziaKey)) {
        throw _invalid;
      }
      return StealthCache(
        accountId: account,
        publicKey: key,
        location: location,
        configuration: activation,
        grant: rawGrant == null
            ? null
            : StealthGrant.fromJson(
                rawGrant,
                expectedDeviceId: activation.deviceId,
              ),
        suppressEarlyRefresh: json['suppress_early_refresh'] as bool,
        amneziaWg: amnezia,
        amneziaPublicKey: amneziaKey,
        amneziaRemoved: removed,
      );
    } on TypeError {
      throw _invalid;
    } on ArgumentError {
      throw _invalid;
    } on FormatException {
      throw _invalid;
    }
  }

  static const _invalid = FormatException('Cache du mode furtif invalide.');
  static final _id = RegExp(r'^[A-Za-z0-9_-]{1,128}$');
  static final _key = RegExp(r'^[A-Za-z0-9+/]{43}=$');
  static bool _validKey(String key) =>
      _key.hasMatch(key) && base64Encode(base64Decode(key)) == key;

  static final _endpoint = RegExp(
    r'^(\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+):([0-9]{1,5})$',
  );
  static final _label = RegExp(
    r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$',
  );
  static bool _validEndpoint(String value) {
    final match = _endpoint.firstMatch(value);
    if (match == null) return false;
    final port = int.parse(match[2]!);
    if (port == 0 || port > 65535) return false;
    final host = match[1]!;
    if (host.startsWith('[')) {
      return InternetAddress.tryParse(host.substring(1, host.length - 1))
              ?.type ==
          InternetAddressType.IPv6;
    }
    if (RegExp(r'^[0-9.]+$').hasMatch(host)) {
      return InternetAddress.tryParse(host)?.type == InternetAddressType.IPv4;
    }
    final name = host.endsWith('.') ? host.substring(0, host.length - 1) : host;
    return name.length <= 253 && name.split('.').every(_label.hasMatch);
  }
}
