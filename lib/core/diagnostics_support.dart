// SPDX-License-Identifier: MPL-2.0
import 'diagnostic_trace_vocabulary.dart';
import 'diagnostics_models.dart';
import 'local_diagnostic_trace.dart';
import 'platform_features.dart';

// A closed, structured extension shared by the complete report and its queue.
// No exception messages, raw log lines, paths or account data are accepted.
class DiagnosticSupport {
  static const maxEvents = 1152;
  static const _states = {
    'absent',
    'unknown',
    'stopped',
    'start_pending',
    'stop_pending',
    'running',
    'continue_pending',
    'pause_pending',
    'paused',
  };
  static const _logStates = {
    'ok',
    'absent',
    'read_failed',
    'rejected',
    'timeout',
    'unavailable',
  };

  static Map<String, Object?> nativeObservation(Object? value) {
    final raw = _map(value);
    if (raw['schema_version'] != 1 || raw['collection_pending'] == true) {
      _invalid();
    }
    final result = <String, Object?>{'schema_version': 1};
    var rejected = 0;
    // Independently validated fragments keep a damaged log from erasing SCM
    // status or installation evidence. Rejected content never enters exports.
    for (final fragment in <String, Map<String, Object?> Function(Object?)>{
      'environment': _environment,
      'service': _service,
      'runtime': _runtime,
      if (PlatformFeatures.isMacOS) 'network_extension': _networkExtension,
      'native_log': _nativeLog,
    }.entries) {
      // macOS has no service control manager: its runner omits `service`,
      // which is then absent rather than rejected.
      if (const {'service', 'network_extension'}.contains(fragment.key) &&
          PlatformFeatures.isMacOS &&
          raw[fragment.key] == null) {
        continue;
      }
      try {
        result[fragment.key] = fragment.value(raw[fragment.key]);
      } on FormatException {
        rejected++;
        if (fragment.key == 'native_log') {
          result['native_log'] = {
            'status': 'rejected',
            'truncated': false,
            'discarded_lines': 1,
            'events': <Object?>[],
          };
        }
      }
    }
    Map<String, Object?> collectionError = const {};
    try {
      collectionError = _intFields(raw, {'collection_error'});
    } on FormatException {
      rejected++;
    }
    result['collection'] = {
      'status': collectionError.isNotEmpty
          ? 'read_failed'
          : rejected > 0
          ? 'rejected'
          : 'ok',
      'truncated': false,
      'discarded_lines': rejected,
      if (collectionError.isNotEmpty)
        'win32_error': collectionError['collection_error'],
    };
    return result;
  }

  static Map<String, Object?> _nativeLog(Object? value) {
    final log = _map(value);
    final events = log['events'];
    if (events is! List || events.length > 128) _invalid();
    final normalized = <Map<String, Object?>>[];
    var discarded = 0;
    for (final event in events) {
      final safe = sanitizeLocalNativeEvent(event);
      if (safe == null) {
        discarded++;
      } else {
        normalized.add(safe);
      }
    }
    final metadata = _log(log, allowEvents: true, nativeLog: true);
    return {
      ...metadata,
      'discarded_lines': ((metadata['discarded_lines'] as int) + discarded)
          .clamp(0, 1000000),
      'events': normalized,
    };
  }

  /// Never relax the persisted / server schema for a bad system clock.
  /// A local-only document can still carry all the validated observations.
  static Map<String, Object?> localCollection(
    Map<String, Object?> fields,
    DateTime collectedAt,
  ) {
    final stamp = collectedAt.toUtc().toIso8601String();
    final reliable = _timestamp(stamp);
    return _validate({
      ...fields,
      'collected_at': reliable ? stamp : null,
    }, unreliableClock: !reliable);
  }

  static Map<String, Object?> validate(Object? value) =>
      _validate(value, unreliableClock: false);

  static Map<String, Object?> _validate(
    Object? value, {
    required bool unreliableClock,
  }) {
    final raw = _map(value);
    _keys(raw, {
      'schema_version',
      'collected_at',
      'collection',
      'environment',
      'service',
      'runtime',
      if (PlatformFeatures.isMacOS) 'network_extension',
      'timeline',
    });
    if (raw['schema_version'] != 1 ||
        (!unreliableClock && !_timestamp(raw['collected_at']))) {
      _invalid();
    }
    final collection = _map(raw['collection']);
    _keys(collection, {'application_log', 'native', 'native_log', 'report'});
    final result = <String, Object?>{
      'schema_version': 1,
      'collected_at': raw['collected_at'],
      if (unreliableClock) 'clock_unreliable': true,
      'collection': {
        if (collection['report'] != null)
          'report': _enum(collection['report'], {
            'ok',
            'failed',
            'not_run',
            'cancelled',
            'busy',
          }),
        'application_log': _log(collection['application_log']),
        'native': _log(collection['native']),
        'native_log': _log(collection['native_log'], nativeLog: true),
      },
      if (raw['environment'] != null)
        'environment': _environment(raw['environment']),
      if (raw['service'] != null) 'service': _service(raw['service']),
      if (raw['runtime'] != null) 'runtime': _runtime(raw['runtime']),
      if (raw['network_extension'] != null)
        'network_extension': _networkExtension(raw['network_extension']),
    };
    final timeline = raw['timeline'];
    if (timeline is! List || timeline.length > maxEvents) _invalid();
    final normalized = <Map<String, Object?>>[];
    for (final item in timeline) {
      final entry = _map(item);
      if (!_timestamp(entry['timestamp'])) _invalid();
      final source = entry.remove('source');
      final safe = source == 'application'
          ? LocalDiagnosticTrace.supportEvent(entry)
          : source == 'native'
          ? sanitizeNativeEvent(entry)
          : null;
      if (safe == null || safe.length != entry.length) _invalid();
      normalized.add({'source': source, ...safe});
    }
    result['timeline'] = normalized;
    return result;
  }

  /// A native event for the timeline of the complete report. Where that report
  /// can be sent it keeps the version-1 vocabulary: the backend rejects a whole
  /// report for one value outside it. Elsewhere it keeps the exact event.
  static Map<String, Object?>? sanitizeNativeEvent(Object? value) {
    final event = sanitizeLocalNativeEvent(value);
    if (event == null || !PlatformFeatures.diagnosticReports) return event;
    if ((event['event'] as String).endsWith('_succeeded') ||
        _extensionEvent(event['area'], event['event'])) {
      return null;
    }
    if (event['area'] == 'wireguard' &&
        event['event'] == 'connection_attempt_snapshot') {
      // v1 has no WireGuard snapshot or success event. Only a failed final
      // candidate can describe a failed connection, not an intermediate retry.
      final count = event['candidates'];
      if (event['success'] != 0 ||
          count is! int ||
          count < 1 ||
          event['candidate_index'] != count - 1) {
        return null;
      }
      event['event'] = 'connect_failed';
    }
    event.updateAll(
      (key, value) =>
          value is String && (key == 'code' || _errorFields.contains(key))
          ? _reportedCode(value)
          : value,
    );
    if (event['last_event'] == 'TUN_IFACE_CREATE') {
      event['last_event'] = 'unknown';
    }
    event.removeWhere(
      (key, value) =>
          value == null ||
          _localAttemptFields.contains(key) ||
          key == 'stage' && !_attemptStages.contains(value),
    );
    return event;
  }

  /// The version-1 word of a native code, null without one.
  static String? _reportedCode(String code) => _reportedCodes.contains(code)
      ? code
      : _unreportedCodes.contains(code)
      ? null
      : diagnosticCode(code);

  static const _localAttemptFields = {
    'candidates',
    'candidate_index',
    'handshake',
    'service_start_ms',
    'handshake_wait_ms',
    'stop_ms',
    'tx_bytes',
    'rx_bytes',
    'stats_reads',
  };

  static Map<String, Object?>? sanitizeLocalNativeEvent(Object? value) {
    if (value is! Map || value.length > 40) return null;
    final raw = Map<Object?, Object?>.from(value);
    final area = raw['area'], event = raw['event'];
    if (!_timestamp(raw['timestamp']) ||
        !_nativeEvent(area, event) && !_extensionEvent(area, event)) {
      return null;
    }
    final result = <String, Object?>{
      'timestamp': raw['timestamp'],
      'area': area,
      'event': event,
    };
    for (final entry in raw.entries) {
      final MapEntry(:key, :value) = entry;
      if (const {'timestamp', 'area', 'event'}.contains(key)) continue;
      // Old macOS mirrors span multiple desktops and predate the current
      // session. Only the live, owner-checked snapshot can carry byte totals.
      if (PlatformFeatures.isMacOS && (key == 'tx_bytes' || key == 'rx_bytes')) {
        continue;
      }
      if (key == 'code') {
        if (value is int && value >= 0 && value <= 0xffffffff ||
            _nativeCode(value)) {
          result['code'] = value;
        }
      } else if (const {
        'peer_ready',
        'send_attempts',
        'send_ok',
        'send_failed',
        'received',
        'reconnects',
        'command_failed',
        'success',
        'engine_connect_ms',
        'setup_commands_ms',
        'setup_validation_ms',
        'first_failed_code',
        'postcondition_failures',
        'address_expected',
        'address_matched',
        'address_tentative',
        'address_duplicate',
        'complete',
        'last_code',
        'failure_count',
        'pending_groups',
        'elapsed_ms',
        'budget_ms',
        ..._localAttemptFields,
      }.contains(key)) {
        if (value is int && value >= 0 && value <= 0xffffffff) {
          result[key as String] = value;
        }
      } else if (key == 'stage' &&
          (_attemptStages.contains(value) || _failureStages.contains(value))) {
        result['stage'] = value;
      } else if (_errorFields.contains(key) && _nativeCode(value)) {
        result[key as String] = value;
      } else if (const {'first_failed_action', 'last_action'}.contains(key) &&
          const {
            'none',
            'unknown',
            'command_other',
            'command_route_add',
            'command_route_delete',
            'command_address_set',
            'command_address_delete',
            'command_interface',
            'command_dns_set',
            'command_dns_add',
            'command_dns_delete',
            'command_dns_flush',
            'route_lookup',
            'route_create',
            'route_remove',
            'setup_actions',
            'postcondition_adapter',
            'postcondition_address',
            'postcondition_route',
            'postcondition_dns',
            'postcondition_read_adapter',
            'postcondition_read_routes',
            'postcondition_read_nrpt',
            'dns_manager_open',
            'dns_service_open',
            'dns_notify',
            'dns_gpo_notify',
          }.contains(value)) {
        result[key as String] = value;
      } else if (key == 'last_event' &&
          const {
            'none',
            'unknown',
            'RESOLVE',
            'WAIT',
            'WAIT_PROXY',
            'CONNECTING',
            'GET_CONFIG',
            'ASSIGN_IP',
            'ADD_ROUTES',
            'CONNECTED',
            'RECONNECTING',
            'AUTH_PENDING',
            'DISCONNECTED',
            'PAUSE',
            'RESUME',
            'TRANSPORT_ERROR',
            'TUN_ERROR',
            'AUTH_FAILED',
            'CERT_VERIFY_FAIL',
            'TLS_ALERT_HANDSHAKE_FAILURE',
            'TUN_SETUP_FAILED',
            'TUN_IFACE_CREATE',
            'CONNECTION_TIMEOUT',
            'CLIENT_SETUP',
          }.contains(value)) {
        result['last_event'] = value;
      }
    }
    return result;
  }

  static const _errorFields = {
    'first_error',
    'last_error',
    'failure_before_stop',
  };

  static bool _nativeCode(Object? value) =>
      _reportedCodes.contains(value) ||
      _unreportedCodes.contains(value) ||
      nativeTunnelTraceCodes.contains(value) ||
      openVpnClientCertificateTraceCodes.contains(value) ||
      value == 'tunnel_active';

  /// Native codes a version-1 report carries as they are.
  static const _reportedCodes = {
    ...diagnosticCodes,
    'none',
    'other',
    'runtime_detection_failed',
    'runtime_owned_by_another_user',
    'maintenance_in_progress',
    'network_protection_release_failed',
    'openvpn_transport_started',
    'openvpn_adapter_opened',
  };

  /// Native codes that name no failure: a connection the user cancelled, and
  /// the starts the macOS extension refuses. A version-1 report drops them.
  static const _unreportedCodes = {
    'connection_cancelled',
    'start_requires_app',
    'stopped_outside_app',
  };

  /// How far a connection attempt went.
  static const _attemptStages = {
    'starting',
    'adapter_open',
    'peer_ready',
    'packet_received',
    'tls_active',
    'assign_ip',
    'add_routes',
    'connected',
  };

  /// Step of a failure, that only the macOS extension writes.
  static final _failureStages = {
    ...DiagnosticTraceVocabulary.nativeFailureStages,
    'adapter_pending',
    'resolution',
  };

  /// Events that only the macOS extension writes: a version-1 report has no
  /// word for them.
  static bool _extensionEvent(Object? area, Object? event) => switch (area) {
    'broker' => const {
      'start_refused',
      'restore_started',
      'standby_failed',
    }.contains(event),
    'wireguard' || 'openvpn' =>
      event == 'engine_stopped' ||
          event == 'domain_routes_failed' ||
          _operationEvent(event, const {
            'connectStealth',
            'connectAmneziaWg',
            'reconnect',
            'prepareAmneziaWgConnection',
            'resetAmneziaWgIdentity',
            'deleteProfile',
          }),
    _ => false,
  };

  static bool _operationEvent(Object? event, Set<String> operations) {
    for (final operation in operations) {
      for (final state in const {'started', 'succeeded', 'failed'}) {
        if (event == '${operation}_$state') return true;
      }
    }
    return false;
  }

  static bool _nativeEvent(Object? area, Object? event) {
    if (area == 'broker') {
      return const {
        'broker_ready',
        'client_connected',
        'request_read',
        'client_authenticated',
        'request_decoded',
        'wireguard_dispatch',
        'wireguard_complete',
        'openvpn_dispatch',
        'openvpn_complete',
        'response_acknowledged',
        'shutdown_pending',
        'shutdown_unconfirmed',
        'shutdown_complete',
        'service_install_failed',
        'connection_failed',
        'request_write_failed',
        'response_unavailable',
        'response_ack_failed',
      }.contains(event);
    }
    if (area == 'runtime') {
      return const {
        'runtime_detection_failed',
        'runtime_status_unavailable',
      }.contains(event);
    }
    if (area != 'wireguard' && area != 'openvpn') return false;
    // Both engines write a per-attempt snapshot, as the native reader accepts.
    if (event == 'native_error' ||
        event == 'connection_attempt_snapshot' ||
        area == 'openvpn' && event == 'cleanup_snapshot') {
      return true;
    }
    return _operationEvent(event, const {
      'connect',
      'prepareConnection',
      'disconnect',
      'prepareIdentityForAccount',
      'recreateIdentityForAccount',
      'resetIdentity',
      'importAndConnect',
      'suspendForMigration',
    });
  }

  static Map<String, Object?> _environment(Object? value) {
    final raw = _map(value);
    _keys(raw, {
      'installation_mode',
      'service_executable_present',
      'tunnel_executable_present',
      'runtime_executable_present',
      'binary_version',
      'win32_error',
    });
    return {
      if (raw['installation_mode'] != null)
        'installation_mode': _enum(raw['installation_mode'], {
          'installed',
          'portable',
          'unavailable',
        }),
      ..._boolFields(raw, {
        'service_executable_present',
        'tunnel_executable_present',
        'runtime_executable_present',
      }),
      ..._intFields(raw, {'win32_error'}),
      ..._version(raw),
    };
  }

  static Map<String, Object?> _service(Object? value) {
    final raw = _map(value);
    _keys(raw, {
      'name',
      'state',
      'query_stage',
      'win32_error',
      'win32_exit_code',
      'service_exit_code',
      'configuration_win32_error',
      'process_present',
      'binary_version',
      'service_binary_matches_application',
    });
    if (raw['name'] != 'FuzeVPNService') _invalid();
    return {
      'name': 'FuzeVPNService',
      'state': _enum(raw['state'], _states),
      'query_stage': _enum(raw['query_stage'], {
        'scm_open',
        'service_open',
        'service_status',
        'completed',
      }),
      ..._intFields(raw, {
        'win32_error',
        'win32_exit_code',
        'service_exit_code',
        'configuration_win32_error',
      }),
      ..._boolFields(raw, {
        'process_present',
        'service_binary_matches_application',
      }),
      ..._version(raw),
    };
  }

  static Map<String, Object?> _runtime(Object? value) {
    final raw = _map(value);
    _keys(raw, {'presence', 'detection_failed', 'win32_error'});
    return {
      'presence': _enum(raw['presence'], {'present', 'absent', 'unknown'}),
      ..._boolFields(raw, {'detection_failed'}),
      ..._intFields(raw, {'win32_error'}),
    };
  }

  /// macOS: the system extension and the saved VPN configuration, as the
  /// runner knows them without a session.
  static Map<String, Object?> _networkExtension(Object? value) {
    final raw = _map(value);
    const flags = {'removed', 'configured', 'on_demand', 'stopped_outside_app'};
    _keys(raw, {'state', 'last_error', ...flags});
    return {
      'state': _enum(raw['state'], {
        'idle',
        'activating',
        'awaiting_approval',
        'reboot_required',
        'activated',
        'failed',
      }),
      if (raw['last_error'] != null)
        'last_error': _enum(raw['last_error'], macOSExtensionTraceCodes),
      ..._boolFields(raw, flags),
    };
  }

  static Map<String, Object?> _log(
    Object? value, {
    bool allowEvents = false,
    bool nativeLog = false,
  }) {
    final raw = _map(value);
    const mirrorFields = {'refresh', 'origin', 'age_ms'};
    final mirror = nativeLog && PlatformFeatures.isMacOS;
    // nativeObservation separately validates and extracts events.
    _keys(raw, {
      'status',
      'truncated',
      'discarded_lines',
      'win32_error',
      if (allowEvents) 'events',
      if (mirror) ...mirrorFields,
    });
    if (raw['truncated'] is! bool || raw['discarded_lines'] is! int) {
      _invalid();
    }
    final provenance = <String, Object?>{};
    if (mirror && raw.keys.any(mirrorFields.contains)) {
      final refresh = _enum(raw['refresh'], {
        'updated',
        'no_session',
        'timeout',
        'request_failed',
        'invalid_reply',
        'write_failed',
      });
      final origin = _enum(raw['origin'], {'live', 'cache', 'none'});
      final expected = raw['status'] != 'ok'
          ? 'none'
          : refresh == 'updated'
          ? 'live'
          : 'cache';
      if (origin != expected || (origin == 'none' && raw['age_ms'] != null)) {
        _invalid();
      }
      provenance['refresh'] = refresh;
      provenance['origin'] = origin;
      provenance.addAll(
        _intFields(raw, {'age_ms'}, maximum: 9007199254740991),
      );
    }
    return {
      'status': _enum(raw['status'], _logStates),
      ...provenance,
      ..._boolFields(raw, {'truncated'}),
      ..._intFields(raw, {'discarded_lines'}, maximum: 1000000),
      ..._intFields(raw, {'win32_error'}),
    };
  }

  static Map<String, Object?> _version(Map<String, Object?> value) {
    final version = value['binary_version'];
    if (version == null) return {};
    if (version is! String ||
        !RegExp(r'^[0-9]{1,5}(\.[0-9]{1,5}){0,3}$').hasMatch(version)) {
      _invalid();
    }
    return {'binary_version': version};
  }

  static Map<String, Object?> _boolFields(
    Map<String, Object?> raw,
    Set<String> keys,
  ) => {
    for (final key in keys)
      if (raw[key] != null) key: raw[key] is bool ? raw[key] : _invalid(),
  };
  static Map<String, Object?> _intFields(
    Map<String, Object?> raw,
    Set<String> keys, {
    int maximum = 0xffffffff,
  }) => {
    for (final key in keys)
      if (raw[key] != null)
        key:
            raw[key] is int &&
                (raw[key]! as int) >= 0 &&
                (raw[key]! as int) <= maximum
            ? raw[key]
            : _invalid(),
  };
  static bool _timestamp(Object? value) {
    if (value is! String ||
        value.length > 32 ||
        !RegExp(
          r'^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$',
        ).hasMatch(value)) {
      return false;
    }
    final parsed = DateTime.tryParse(value);
    return parsed != null &&
        parsed.isUtc &&
        parsed.toIso8601String().substring(0, 19) == value.substring(0, 19);
  }

  static String _enum(Object? value, Set<String> allowed) =>
      value is String && allowed.contains(value) ? value : _invalid();
  static Map<String, Object?> _map(Object? value) {
    if (value is! Map ||
        value.length > 40 ||
        value.keys.any((key) => key is! String)) {
      _invalid();
    }
    return Map<String, Object?>.from(value);
  }

  static void _keys(Map<String, Object?> value, Set<String> allowed) {
    if (value.keys.any((key) => !allowed.contains(key))) _invalid();
  }

  static Never _invalid() =>
      throw const FormatException('Invalid complete diagnostic evidence.');
}
