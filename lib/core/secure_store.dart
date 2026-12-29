// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'package:flutter/services.dart';

import 'models.dart';
import 'platform_features.dart';
import 'split_tunnel.dart';
import 'stealth_cache.dart';

class SecuritySettings {
  const SecuritySettings({
    required this.killSwitch,
    required this.dnsProtection,
    required this.webRtcProtection,
    required this.automaticReconnect,
  });

  static const secureDefaults = SecuritySettings(
    killSwitch: true,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: true,
  );

  final bool killSwitch;
  final bool dnsProtection;
  final bool webRtcProtection;
  final bool automaticReconnect;

  String toStorageValue() =>
      'v3|${killSwitch ? 1 : 0}|${dnsProtection ? 1 : 0}|'
      '${webRtcProtection ? 1 : 0}|'
      '${automaticReconnect ? 1 : 0}';

  static SecuritySettings? tryParse(String? value) {
    final parts = value?.split('|');
    if (parts == null) return null;
    if (parts.length == 5 && parts.first == 'v3') {
      final values = parts.skip(1).map(_parseBoolean).toList();
      if (values.any((value) => value == null)) return null;
      return SecuritySettings(
        killSwitch: values[0]!,
        dnsProtection: values[1]!,
        webRtcProtection: values[2]!,
        automaticReconnect: values[3]!,
      );
    }
    if (parts.length == 6 && parts.first == 'v2') {
      final values = parts.skip(1).map(_parseBoolean).toList();
      if (values.any((value) => value == null)) return null;
      return SecuritySettings(
        killSwitch: values[0]!,
        dnsProtection: values[1]!,
        webRtcProtection: values[3]!,
        automaticReconnect: values[4]!,
      );
    }
    if (parts.length == 5 && parts.first == 'v1') {
      final values = parts.skip(1).map(_parseBoolean).toList();
      if (values.any((value) => value == null)) return null;
      return SecuritySettings(
        killSwitch: values[0]!,
        dnsProtection: values[1]!,
        webRtcProtection: true,
        automaticReconnect: values[3]!,
      );
    }
    return null;
  }

  static bool? _parseBoolean(String value) => switch (value) {
    '1' => true,
    '0' => false,
    _ => null,
  };
}

/// A first enrollment that may already have reserved a device on the
/// account. The identity itself stays in the corresponding native engine.
typedef PendingDeviceEnrollment = ({VpnProtocol protocol, String locationId});

class SecureStore {
  static const _token = 'access_token';
  static const _renewableSession = 'renewable_session';
  static const _selectedLocation = 'selected_location';
  static const _themeMode = 'theme_mode';
  static const _vpnProtocol = 'vpn_protocol';
  static const _automaticNetworkMemory = 'automatic_network_memory';
  static const _appLanguage = 'app_language';
  static const _killSwitch = 'kill_switch';
  static const _dnsProtection = 'dns_protection';
  static const _automaticReconnect = 'automatic_reconnect';
  static const _autoConnectOnLaunch = 'auto_connect_on_launch';
  static const _windowsNotifications = 'windows_notifications';
  // macOS only (PlatformFeatures.trayVisibilitySetting).
  static const _menuBarIcon = 'menu_bar_icon';
  static const _favoriteLocations = 'favorite_locations';
  static const _recentLocations = 'recent_locations';
  static const _securitySettings = 'security_settings';
  static const _ipv4Only = 'ipv4_only';
  static const _splitTunnelSettings = 'split_tunnel_settings';
  static const _currentDeviceId = 'current_device_id';
  static const _deviceRemoved = 'device_removed';
  static const _stealthCache = 'stealth_cache';
  static const _migrationId = 'location_migration_id';
  static const _migrationDeviceId = 'location_migration_device_id';
  static const _migrationTargetLocationId =
      'location_migration_target_location_id';
  static const _migrationUserId = 'location_migration_user_id';
  static const _migrationState = 'location_migration_state';
  // The OpenVPN renewal marker and the owner of this PC's device share the
  // migration record: none holds a secret, and the native store only accepts
  // its fixed key list.
  static const _openVpnRenewalDevice = 'openvpn_renewal_device';
  static const _openVpnRenewalCsr = 'openvpn_renewal_csr_sha256';
  static const _ownerAccount = 'device_owner_account';
  static const _ownedDevice = 'device_owner_device';
  static const _otherOwners = 'device_owner_others';
  static const _pendingEnrollments = 'pending_device_enrollments';
  static const _deferredRemovals = 'deferred_device_removals';
  static const _sharedEntries = [
    _deferredRemovals,
    _pendingEnrollments,
    _openVpnRenewalDevice,
    _openVpnRenewalCsr,
    _ownerAccount,
    _ownedDevice,
    _otherOwners,
  ];
  // Resolved per call: the name depends on the host (PlatformFeatures).
  static MethodChannel get _channel =>
      MethodChannel(PlatformFeatures.nativeChannel('secure_store'));
  // Serializes the record's read-modify-write updates.
  Future<void> _migrationStateUpdates = Future.value();

  /// The renewable session's access token when one is stored, else the
  /// classic session token.
  Future<String?> token() async {
    final renewable = await renewableSession();
    if (renewable != null) return renewable.accessToken;
    final classic = await _read(_token);
    return classic == null ? null : AuthSession.requireAccessToken(classic);
  }

  /// Stores a classic session, which replaces any renewable one.
  Future<void> saveToken(String value) async {
    AuthSession.requireAccessToken(value);
    await _delete(_renewableSession);
    await _write(_token, value);
  }

  Future<void> clearToken() async {
    // Drop the fallback first. An interruption must not expose an older
    // classic token when the preferred record is corrupt.
    await _delete(_token);
    await _delete(_renewableSession);
  }

  Future<RenewableSession?> renewableSession() async {
    final value = await _read(_renewableSession);
    return value == null ? null : RenewableSession.decode(value);
  }

  /// One atomic replacement of the record (see secure_store_channel.cpp).
  Future<void> saveRenewableSession(RenewableSession value) =>
      _write(_renewableSession, value.encode());

  /// Returns to the classic session, whose token stays stored.
  Future<void> clearRenewableSession() => _delete(_renewableSession);
  Future<String?> selectedLocation() => _read(_selectedLocation);
  Future<void> saveSelectedLocation(String value) =>
      _write(_selectedLocation, value);
  Future<String?> themeMode() => _read(_themeMode);
  Future<void> saveThemeMode(String value) => _write(_themeMode, value);
  Future<String?> vpnProtocol() => _read(_vpnProtocol);
  Future<void> saveVpnProtocol(String value) => _write(_vpnProtocol, value);
  Future<String?> automaticNetworkMemory() => _read(_automaticNetworkMemory);
  Future<void> saveAutomaticNetworkMemory(String? value) => value == null
      ? _delete(_automaticNetworkMemory)
      : _write(_automaticNetworkMemory, value);
  Future<String?> appLanguage() => _read(_appLanguage);
  Future<void> saveAppLanguage(String value) => _write(_appLanguage, value);
  Future<String?> killSwitch() => _read(_killSwitch);
  Future<void> saveKillSwitch(bool value) =>
      _write(_killSwitch, value ? 'true' : 'false');
  Future<String?> dnsProtection() => _read(_dnsProtection);
  Future<void> saveDnsProtection(bool value) =>
      _write(_dnsProtection, value ? 'true' : 'false');
  Future<String?> automaticReconnect() => _read(_automaticReconnect);
  Future<void> saveAutomaticReconnect(bool value) =>
      _write(_automaticReconnect, value ? 'true' : 'false');
  Future<String?> autoConnectOnLaunch() => _read(_autoConnectOnLaunch);
  Future<void> saveAutoConnectOnLaunch(bool value) =>
      _write(_autoConnectOnLaunch, value ? 'true' : 'false');
  Future<String?> windowsNotifications() => _read(_windowsNotifications);
  Future<void> saveWindowsNotifications(bool value) =>
      _write(_windowsNotifications, value ? 'true' : 'false');
  Future<String?> menuBarIcon() => _read(_menuBarIcon);
  Future<void> saveMenuBarIcon(bool value) =>
      _write(_menuBarIcon, value ? 'true' : 'false');
  Future<List<String>> favoriteLocationIds() async =>
      _decodeLocationIds(await _read(_favoriteLocations));
  Future<void> saveFavoriteLocationIds(Iterable<String> values) =>
      _write(_favoriteLocations, _encodeLocationIds(values));
  Future<List<String>> recentLocationIds() async =>
      _decodeLocationIds(await _read(_recentLocations));
  Future<void> saveRecentLocationIds(Iterable<String> values) =>
      _write(_recentLocations, _encodeLocationIds(values));
  Future<SecuritySettings> securitySettings() async {
    // A failed read is not an absent value: never overwrite an unreadable
    // record with legacy settings or a weaker default.
    final storedValue = await _read(_securitySettings);
    final stored = SecuritySettings.tryParse(storedValue);
    if (stored != null) {
      if (!(storedValue?.startsWith('v3|') ?? false)) {
        try {
          await saveSecuritySettings(stored);
        } catch (_) {
          // Older secure values remain usable if their v3 migration fails.
        }
      }
      return stored;
    }
    if (storedValue != null) {
      throw const FormatException('Préférences de sécurité illisibles.');
    }

    // Migrate the remaining legacy preferences once. IPv6 protection is no
    // longer a preference: it is mandatory in the native tunnel layer.
    // WebRTC did not have a legacy key, so it receives the secure default.
    // A failed legacy read must not turn into a permanent default when
    // these three keys are consolidated into security_settings.
    final legacyValues = await Future.wait([
      killSwitch(),
      dnsProtection(),
      automaticReconnect(),
    ]);
    if (legacyValues.any(
      (value) => value != null && value != 'true' && value != 'false',
    )) {
      throw const FormatException('Préférences de sécurité illisibles.');
    }
    final migrated = SecuritySettings(
      killSwitch: legacyValues[0] != 'false',
      dnsProtection: legacyValues[1] != 'false',
      webRtcProtection: true,
      automaticReconnect: legacyValues[2] != 'false',
    );
    try {
      await saveSecuritySettings(migrated);
    } catch (_) {
      // Reading remains possible even if the one-time migration cannot be
      // committed. The controller will still use the recovered values.
    }
    return migrated;
  }

  Future<void> saveSecuritySettings(SecuritySettings value) =>
      _write(_securitySettings, value.toStorageValue());

  Future<bool> ipv4Only() async => switch (await _read(_ipv4Only)) {
    'true' => true,
    null || 'false' => false,
    _ => throw const FormatException('Réglage IPv4 illisible.'),
  };

  Future<void> saveIpv4Only(bool value) =>
      _write(_ipv4Only, value ? 'true' : 'false');

  /// Absent means never configured: split tunneling stays off. A present
  /// but unreadable record is an error, never silently replaced.
  Future<SplitTunnelSettings> splitTunnelSettings() async {
    final stored = await _read(_splitTunnelSettings);
    if (stored == null) return SplitTunnelSettings.disabled;
    final parsed = SplitTunnelSettings.tryParse(stored);
    if (parsed == null) {
      throw const FormatException('Réglages du tunnel fractionné illisibles.');
    }
    return parsed;
  }

  Future<void> saveSplitTunnelSettings(SplitTunnelSettings value) =>
      _write(_splitTunnelSettings, value.toStorageValue());

  Future<String?> currentDeviceId() => _read(_currentDeviceId);
  Future<void> saveCurrentDeviceId(String value) =>
      _write(_currentDeviceId, value);
  Future<void> clearCurrentDeviceId() => _delete(_currentDeviceId);

  /// Removals by account and pending device cleanups. Earlier versions
  /// used this same protected entry for one account identifier.
  Future<String?> removedDeviceAccount() => _read(_deviceRemoved);
  Future<void> saveRemovedDeviceAccount(String value) =>
      _write(_deviceRemoved, value);
  Future<void> clearRemovedDeviceAccount() => _delete(_deviceRemoved);

  /// A confirmed remote removal cannot be undone if device_removed is
  /// unavailable. Keep its account alongside the owner until that entry
  /// can be committed, including across a sign-out and a restart.
  Future<Set<String>> deferredDeviceRemovals() async {
    await _migrationStateUpdates;
    final state = await _migrationRecord();
    if (state == null || !state.containsKey(_deferredRemovals)) return {};
    final value = state[_deferredRemovals];
    if (value is String) {
      final accounts = jsonDecode(value);
      if (accounts is List &&
          accounts.every((a) => a is String && a.isNotEmpty)) {
        return accounts.cast<String>().toSet();
      }
    }
    throw const FormatException('Invalid deferred device removals.');
  }

  Future<void> saveDeferredDeviceRemovals(Set<String> accounts) {
    final value = accounts.isEmpty ? null : jsonEncode(accounts.toList());
    return _updateMigrationState((state) async {
      if (state[_deferredRemovals] == value) return false;
      if (value == null) {
        state.remove(_deferredRemovals);
      } else {
        await _commitLegacyMigration(state);
        state[_deferredRemovals] = value;
      }
      return true;
    });
  }

  static Map<String, PendingDeviceEnrollment> _decodeEnrollments(
    Map<String, dynamic>? state,
  ) {
    if (state == null || !state.containsKey(_pendingEnrollments)) return {};
    const invalid = FormatException('Invalid device enrollment record.');
    final value = state[_pendingEnrollments];
    if (value is! String) throw invalid;
    final entries = jsonDecode(value);
    if (entries is! Map<String, dynamic>) throw invalid;
    final result = <String, PendingDeviceEnrollment>{};
    for (final entry in entries.entries) {
      if (entry.value
          case {
            'protocol': final String protocol,
            'location': final String location,
          }
          when entry.key.isNotEmpty && location.isNotEmpty) {
        result[entry.key] = (
          protocol: switch (protocol) {
            'wireguard' => VpnProtocol.wireGuard,
            'amneziawg' => VpnProtocol.amneziaWg,
            _ => throw invalid,
          },
          locationId: location,
        );
      } else {
        throw invalid;
      }
    }
    return result;
  }

  static String _encodeEnrollments(
    Map<String, PendingDeviceEnrollment> values,
  ) => jsonEncode({
    for (final entry in values.entries)
      entry.key: {
        'protocol': entry.value.protocol.name.toLowerCase(),
        'location': entry.value.locationId,
      },
  });

  Future<PendingDeviceEnrollment?> pendingDeviceEnrollment(
    String accountId,
  ) async {
    await _migrationStateUpdates;
    return _decodeEnrollments(await _migrationRecord())[accountId];
  }

  /// Never replace an unresolved first request, even if a background
  /// preparation and a manual connection both observed an empty record.
  Future<PendingDeviceEnrollment?> beginDeviceEnrollment(
    String accountId,
    PendingDeviceEnrollment request,
  ) async {
    if (accountId.isEmpty ||
        request.locationId.isEmpty ||
        (request.protocol != VpnProtocol.wireGuard &&
            request.protocol != VpnProtocol.amneziaWg)) {
      throw ArgumentError('Invalid first device enrollment.');
    }
    PendingDeviceEnrollment? previous;
    await _updateMigrationState((state) async {
      final entries = _decodeEnrollments(state);
      previous = entries[accountId];
      if (previous != null) return false;
      await _commitLegacyMigration(state);
      entries[accountId] = request;
      state[_pendingEnrollments] = _encodeEnrollments(entries);
      return true;
    });
    return previous;
  }

  Future<void> clearDeviceEnrollment(String accountId) =>
      _updateMigrationState((state) async {
        final entries = _decodeEnrollments(state);
        if (entries.remove(accountId) == null) return false;
        if (entries.isEmpty) {
          state.remove(_pendingEnrollments);
        } else {
          state[_pendingEnrollments] = _encodeEnrollments(entries);
        }
        return true;
      });

  /// One protected record (DPAPI on Windows, a Keychain item on macOS) so a
  /// refresh or location change cannot leave a grant paired with another
  /// activation, even if the system interrupts the write.
  Future<StealthCache?> stealthCache() async {
    final value = await _read(_stealthCache);
    if (value == null) return null;
    try {
      final json = jsonDecode(value);
      if (json is Map<String, dynamic>) return StealthCache.fromJson(json);
    } on FormatException {
      // The decoder attaches the original JSON to its exception.
    }
    throw const FormatException('Cache du mode furtif invalide.');
  }

  Future<void> saveStealthCache(StealthCache value) =>
      _write(_stealthCache, jsonEncode(value.toJson()));

  Future<void> clearStealthCache() => _delete(_stealthCache);

  Future<StoredLocationMigration?> locationMigration() async {
    final state = await _read(_migrationState);
    if (state != null) {
      final value = jsonDecode(state);
      if (value is! Map<String, dynamic> ||
          value['version'] != 1 ||
          !value.containsKey('migration')) {
        throw const FormatException(
          'Reprise de changement de serveur invalide.',
        );
      }
      final migration = value['migration'];
      if (migration == null) return null;
      if (migration is! Map<String, dynamic>) {
        throw const FormatException(
          'Reprise de changement de serveur invalide.',
        );
      }
      final fields = ['id', 'device', 'target', 'user'];
      if (fields.any(
        (key) =>
            migration[key] is! String || (migration[key] as String).isEmpty,
      )) {
        throw const FormatException(
          'Reprise de changement de serveur incomplète.',
        );
      }
      return StoredLocationMigration(
        migrationId: migration['id'] as String,
        deviceId: migration['device'] as String,
        targetLocationId: migration['target'] as String,
        userId: migration['user'] as String,
        targetProtocols: {
          if (migration['protocols'] case final List protocols)
            for (final name in protocols.whereType<String>())
              if (vpnProtocolFromApi(name) case final protocol?) protocol,
        },
      );
    }
    final values = await Future.wait([
      _read(_migrationId),
      _read(_migrationDeviceId),
      _read(_migrationTargetLocationId),
      _read(_migrationUserId),
    ]);
    if (values.any((value) => value == null || value.isEmpty)) return null;
    return StoredLocationMigration(
      migrationId: values[0]!,
      deviceId: values[1]!,
      targetLocationId: values[2]!,
      userId: values[3]!,
    );
  }

  Future<void> saveLocationMigration(StoredLocationMigration value) =>
      _updateMigrationState((state) async {
        state['migration'] = _encodeMigration(value);
        return true;
      }, replaceEmptyEnvelope: true);

  Future<void> clearLocationMigration() async {
    // Keep an atomic tombstone so incomplete legacy cleanup cannot resurrect
    // an older migration on the next launch.
    await _updateMigrationState((state) async {
      state['migration'] = null;
      return true;
    }, replaceEmptyEnvelope: true);
    for (final key in [
      _migrationId,
      _migrationDeviceId,
      _migrationTargetLocationId,
      _migrationUserId,
    ]) {
      try {
        await _delete(key);
      } catch (_) {
        // The authoritative tombstone has already committed the deletion.
      }
    }
  }

  /// The device whose OpenVPN renewal was requested but whose renewed
  /// certificate has not connected yet. Only identifiers are stored.
  Future<String?> openVpnRenewalDeviceId() async {
    final value = await _migrationRecord();
    final deviceId = value?[_openVpnRenewalDevice];
    return deviceId is String && deviceId.isNotEmpty ? deviceId : null;
  }

  /// The SHA-256 of the pending CSR that renewal was requested for, when the
  /// marker recorded it.
  Future<String?> openVpnRenewalCsrSha256() async {
    final value = await _migrationRecord();
    final fingerprint = value?[_openVpnRenewalCsr];
    return value?[_openVpnRenewalDevice] is String && _isSha256(fingerprint)
        ? fingerprint as String
        : null;
  }

  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) => _updateMigrationState((state) async {
    if (state[_openVpnRenewalDevice] == deviceId &&
        state[_openVpnRenewalCsr] == csrSha256) {
      return false;
    }
    await _commitLegacyMigration(state);
    state[_openVpnRenewalDevice] = deviceId;
    if (csrSha256 == null) {
      state.remove(_openVpnRenewalCsr);
    } else {
      state[_openVpnRenewalCsr] = csrSha256;
    }
    return true;
  });

  Future<void> clearOpenVpnRenewalDeviceId() =>
      _updateMigrationState((state) async {
        final device = state.remove(_openVpnRenewalDevice);
        final fingerprint = state.remove(_openVpnRenewalCsr);
        return device != null || fingerprint != null;
      });

  /// The last account that enrolled this PC, and its device there. Kept when
  /// the session ends, as the native identity is: the same account then finds
  /// its device again.
  Future<({String accountId, String deviceId})?> deviceOwner() async {
    final value = await _migrationRecord();
    return switch ((value?[_ownerAccount], value?[_ownedDevice])) {
      (final String account, final String device)
          when account.isNotEmpty && device.isNotEmpty =>
        (accountId: account, deviceId: device),
      _ => null,
    };
  }

  Future<void> saveDeviceOwner({
    required String accountId,
    required String deviceId,
  }) => _updateMigrationState((state) async {
    if (state[_ownerAccount] == accountId && state[_ownedDevice] == deviceId) {
      return false;
    }
    await _commitLegacyMigration(state);
    state[_ownerAccount] = accountId;
    state[_ownedDevice] = deviceId;
    return true;
  });

  /// [accountId] signs in after another account: returns the device it had on
  /// this computer, now the one in use, if it is known. With [keepOthers],
  /// the device of the other account is kept for its return.
  Future<String?> changeDeviceOwner(
    String accountId, {
    required bool keepOthers,
  }) async {
    String? device;
    await _updateMigrationState((state) async {
      final others = _decodeOwners(state.remove(_otherOwners));
      if ((state.remove(_ownerAccount), state.remove(_ownedDevice)) case (
        final String account,
        final String owned,
      )) {
        others[account] = owned;
      } else if (!others.containsKey(accountId)) {
        return false;
      }
      device = others.remove(accountId);
      if (device case final owned?) {
        state[_ownerAccount] = accountId;
        state[_ownedDevice] = owned;
      }
      if (keepOthers && others.isNotEmpty) {
        state[_otherOwners] = jsonEncode(others);
      }
      return true;
    });
    return device;
  }

  static Map<String, String> _decodeOwners(Object? value) {
    if (value is! String) return {};
    try {
      final owners = jsonDecode(value);
      return {
        if (owners is Map)
          for (final MapEntry(:key, value: device) in owners.entries)
            if (key is String && device is String) key: device,
      };
    } on FormatException {
      return {};
    }
  }

  Future<void> clearDeviceOwner() => _updateMigrationState((state) async {
    final account = state.remove(_ownerAccount);
    final device = state.remove(_ownedDevice);
    return account != null || device != null;
  });

  Future<Map<String, dynamic>?> _migrationRecord({
    bool replaceEmptyEnvelope = false,
  }) async {
    final state = await _read(_migrationState);
    if (state == null) return null;
    final value = jsonDecode(state);
    // Migration writes historically repaired version-only records. No
    // field can be lost when the envelope contains just a version number.
    if (replaceEmptyEnvelope &&
        value is Map<String, dynamic> &&
        value.length == 1 &&
        value['version'] is int) {
      return null;
    }
    if (value is! Map<String, dynamic> || value['version'] != 1) {
      throw const FormatException('Reprise de changement de serveur invalide.');
    }
    return value;
  }

  static bool _isSha256(Object? value) =>
      value is String && RegExp(r'^[0-9a-f]{64}$').hasMatch(value);

  /// A first write of the record commits the legacy migration it would
  /// otherwise hide.
  Future<void> _commitLegacyMigration(Map<String, dynamic> state) async {
    if (state.containsKey('migration')) return;
    final legacy = await locationMigration();
    state['migration'] = legacy == null ? null : _encodeMigration(legacy);
  }

  /// Only a confirmed absence or an empty envelope allows a new record.
  /// A failed read must preserve all owners, migration and CSR data.
  Future<void> _updateMigrationState(
    Future<bool> Function(Map<String, dynamic> state) update, {
    bool replaceEmptyEnvelope = false,
  }) {
    final result = _migrationStateUpdates.then((_) async {
      final state =
          await _migrationRecord(replaceEmptyEnvelope: replaceEmptyEnvelope) ??
          <String, dynamic>{'version': 1};
      if (!await update(state)) return;
      await _write(
        _migrationState,
        jsonEncode({
          'version': 1,
          'migration': state['migration'],
          for (final key in _sharedEntries)
            if (state[key] case final String value) key: value,
        }),
      );
    });
    _migrationStateUpdates = result.then<void>((_) {}, onError: (_) {});
    return result;
  }

  static Map<String, Object> _encodeMigration(StoredLocationMigration value) =>
      {
        'id': value.migrationId,
        'device': value.deviceId,
        'target': value.targetLocationId,
        'user': value.userId,
        // AmneziaWG requires its own live capabilities and cannot migrate.
        if (value.targetProtocols.isNotEmpty)
          'protocols': [
            if (value.targetProtocols.contains(VpnProtocol.wireGuard))
              'wireguard',
            if (value.targetProtocols.contains(VpnProtocol.openVpn)) 'openvpn',
          ],
      };

  static String _encodeLocationIds(Iterable<String> values) => values
      .where((value) => value.isNotEmpty && !value.contains('\n'))
      .toSet()
      .join('\n');
  static List<String> _decodeLocationIds(String? value) =>
      value
          ?.split('\n')
          .where((item) => item.isNotEmpty)
          .toSet()
          .toList(growable: false) ??
      const [];
  Future<String?> _read(String key) =>
      _channel.invokeMethod<String>('read', {'key': key});
  Future<void> _write(String key, String value) =>
      _channel.invokeMethod<void>('write', {'key': key, 'value': value});
  Future<void> _delete(String key) =>
      _channel.invokeMethod<void>('delete', {'key': key});
}
