// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

// Detailed update references stay local. Reports keep the versioned API's
// existing categories rather than introducing unsupported error identifiers.
String _updateReportCode(String code) => switch (code) {
  'update_application_signature_invalid' => 'update_unsigned_application',
  'update_application_open_failed' => 'update_storage_failed',
  'update_archive_extract_failed' ||
  'update_portable_target_invalid' => 'update_storage_failed',
  'update_portable_replace_failed' => 'update_install_failed',
  'update_application_architecture_mismatch' => 'update_unsupported',
  'update_download_http_error' ||
  'update_download_redirect_rejected' ||
  'update_download_network_error' ||
  'update_download_timeout' ||
  'update_download_url_invalid' ||
  'update_download_too_large' ||
  'update_download_empty' => 'update_download_failed',
  'update_network_timeout' => 'update_network_failed',
  'update_hash_mismatch' ||
  'update_signature_invalid' ||
  'update_publisher_mismatch' ||
  'update_untrusted_publisher' ||
  'update_version_mismatch' ||
  'update_package_architecture_mismatch' ||
  'update_package_mode_mismatch' ||
  'update_archive_invalid' ||
  'update_archive_unsafe' ||
  'update_archive_too_large' ||
  'update_portable_manifest_invalid' ||
  'update_package_version_mismatch' => 'update_verification_failed',
  'update_prepare_failed' => 'update_request_failed',
  'update_uac_cancelled' => 'update_cancelled',
  _ => code,
};

bool _reliableDiagnosticTime(DateTime utc) =>
    utc.year >= 2000 && utc.year < 2100;

class DiagnosticCheckView {
  const DiagnosticCheckView(
    this.label,
    this.result,
    this.ageAtMeasurementMs, {
    this.measuredAt,
    this.clock = DateTime.now,
    this.id = 'unknown',
    this.code,
    this.windowsError,
    this.httpStatus,
    String? tlsReason,
    this.note,
    // Keep a public named argument while validating its private backing field.
    // ignore: prefer_initializing_formals
  }) : _tlsReason = tlsReason;
  final String id;
  final String label;
  final String result;
  final int? ageAtMeasurementMs;
  final DateTime? measuredAt;
  final DateTime Function() clock;

  // Only the visible age advances. The evidence in the report is immutable.
  int? get ageMs {
    final age = ageAtMeasurementMs;
    final measured = measuredAt;
    if (age == null || measured == null) return age;
    final now = clock().toUtc();
    if (!_reliableDiagnosticTime(measured) || !_reliableDiagnosticTime(now)) {
      return null;
    }
    final elapsed = now.difference(measured);
    return elapsed.isNegative ? null : age + elapsed.inSeconds * 1000;
  }

  final String? code;
  final int? windowsError;
  final int? httpStatus;
  final String? _tlsReason;

  /// Why a skipped check did not run, as a catalogue key.
  final String? note;
  String? get tlsReason =>
      DiagnosticLog.tlsFailureReasons.contains(_tlsReason) ? _tlsReason : null;
}

// A local error reference is deliberately narrower than arbitrary exception
// text. These additional native references are not part of the API v1 schema.
const _localDiagnosticCodes = {
  'api_resolver_invalid_response',
  connectionCancelledCode,
  'maintenance_in_progress',
  'network_unreachable',
  'runtime_detection_failed',
  'runtime_owned_by_another_user',
};

String? _localDiagnosticCode(String? code) => code == null
    ? null
    : diagnosticCodes.contains(code) || _localDiagnosticCodes.contains(code)
    ? code
    : 'unknown_error';

String _diagnosticApiCheckLabel(String? code, int? httpStatus) {
  if (httpStatus != null) return 'Accès aux services FuzeVPN';
  return switch (code) {
    'api_bootstrap_unavailable' ||
    'api_resolution_unavailable' ||
    'api_resolver_invalid_response' ||
    'endpoint_resolution_failed' => 'Résolution réseau',
    'storage_access_denied' ||
    'storage_corrupt' ||
    'storage_decryption_failed' ||
    'storage_error' ||
    'storage_failure' ||
    'storage_io_error' ||
    'storage_unavailable' ||
    'secure_storage_corrupt' ||
    'secure_storage_read_failed' ||
    'secure_storage_write_failed' => 'Stockage protégé',
    'broker_unavailable' ||
    'broker_busy' ||
    'broker_write_failed' ||
    'broker_response_timeout' ||
    'broker_protocol_error' ||
    'runtime_detection_failed' ||
    'runtime_status_unavailable' ||
    'runtime_unavailable' ||
    'runtime_owned_by_another_user' ||
    'service_configuration_mismatch' ||
    'service_unavailable' ||
    'native_bridge_unavailable' ||
    'native_operation_failed' ||
    'maintenance_in_progress' => 'Moteur VPN',
    'permission_denied' => 'Autorisations',
    'network_unreachable' ||
    'network_error' ||
    'network_unavailable' ||
    'network_timeout' ||
    'request_timeout' ||
    'tls_handshake_failed' ||
    'api_transport_unsupported' ||
    'invalid_api_response' ||
    'invalid_response' => 'Connexion de l’application',
    _ => 'Vérification technique',
  };
}

// Native detail is for the local view only. The versioned report retains its
// existing code schema and never includes raw exception text or details.
class _LocalDiagnosticApiFailure {
  const _LocalDiagnosticApiFailure(
    this.code,
    this.windowsError,
    this.httpStatus,
    this.tlsReason,
  );
  final String code;
  final int? windowsError;
  final int? httpStatus;
  final String? tlsReason;
}

final _diagnosticApiFailures = Expando<_LocalDiagnosticApiFailure>();
final _diagnosticNativeFailures = Expando<_LocalDiagnosticApiFailure>();

class DiagnosticDeliveryView {
  const DiagnosticDeliveryView(
    this.id,
    this.status, {
    this.pending = false,
    this.retryable = false,
  });
  final String id;
  final String status;
  final bool pending;
  final bool retryable;
}

extension AppDiagnostics on AppController {
  List<DiagnosticDeliveryView> get diagnosticDeliveries => [
    for (final report in diagnostics.pendingReports)
      DiagnosticDeliveryView(
        report.reportId,
        diagnostics.sendingReportId == report.reportId
            ? 'Envoi en cours…'
            : report.pausedForAuth
            ? 'Envoi suspendu : reconnectez-vous au même compte.'
            : report.terminalCode != null
            ? 'Envoi arrêté. Consultez l’assistance.'
            : report.automaticAttempts >= 5
            ? 'Envoi suspendu : réessayez manuellement.'
            : 'Rapport en attente d’envoi.',
        pending: true,
        retryable:
            report.terminalCode == null &&
            !report.pausedForAuth &&
            profile != null &&
            !diagnostics.isSending,
      ),
    for (final receipt in diagnostics.receipts)
      DiagnosticDeliveryView(receipt.reportId, 'Rapport reçu par le serveur.'),
  ];
  bool get canRunDiagnostic =>
      !_disposed &&
      !diagnosticRunning &&
      !diagnosticRepairRunning &&
      !isConnectionBusy &&
      !_session.isSigningOut &&
      !_automaticReconnectInProgress &&
      !isLocationMigrationActive;

  bool get canSendPreparedDiagnostic =>
      PlatformFeatures.diagnosticReports &&
      profile != null &&
      preparedDiagnosticReport != null &&
      !diagnostics.pendingReports.any(
        (r) => r.reportId == preparedDiagnosticReport!.reportId,
      ) &&
      !diagnostics.receipts.any(
        (r) => r.clientReportId == preparedDiagnosticReport!.reportId,
      ) &&
      !diagnosticRunning &&
      !diagnosticRepairRunning &&
      !_session.isSigningOut;

  String? get diagnosticDeliveryError {
    final code = diagnostics.lastFailure?.code;
    if (code == null ||
        code == 'diagnostic_collection_failed' ||
        code == 'diagnostic_cancelled') {
      return null;
    }
    if (!PlatformFeatures.diagnosticReports) {
      return 'Le diagnostic est incomplet. Réessayez.';
    }
    return 'Le rapport n’a pas pu être envoyé ou enregistré. Le VPN continue de fonctionner indépendamment.';
  }

  String? get diagnosticDeliveryCode {
    final value = diagnostics.lastFailure?.code;
    return value == null
        ? null
        : diagnosticCodes.contains(value) ||
              const {
                'invalid_diagnostic',
                'diagnostic_conflict',
                'diagnostic_too_large',
                'diagnostic_quota_exceeded',
                'diagnostics_unavailable',
                'diagnostic_content_unavailable',
                'diagnostic_session_required',
                'diagnostics_storage_failed',
                'diagnostic_delivery_unknown',
                'diagnostic_rate_limited',
                'diagnostic_queue_full',
                'diagnostic_environment_invalid',
                'diagnostic_preparation_failed',
                'diagnostic_collection_failed',
                'diagnostic_cancelled',
                'broker_unavailable',
                'runtime_detection_failed',
              }.contains(value)
        ? value
        : 'unknown_error';
  }

  int? get diagnosticDeliveryHttpStatus {
    final value = diagnostics.lastFailure?.httpStatus;
    return value != null && value >= 100 && value <= 599 ? value : null;
  }

  String? get diagnosticPreview => preparedDiagnosticReport == null
      ? null
      : const JsonEncoder.withIndent('  ')
            .convert(preparedDiagnosticReport!.json);

  /// The on-disk files have no account boundary. Only this process knows
  /// exactly which of the last 1,024 lines were written in this session.
  List<String> get diagnosticLocalTrace => DiagnosticLog.recentLinesSince(
    _diagnosticTraceBoundary,
    _diagnosticRequestBoundary,
  );

  String get diagnosticLocalExport =>
      diagnosticPreview ??
      _localClockDiagnostic?.json ??
      const JsonEncoder.withIndent('  ').convert({
        'status': 'not_collected',
        if (_diagnosticSupport != null) 'support': _diagnosticSupport,
      });

  String? get diagnosticCopyId =>
      preparedDiagnosticReport?.reportId ?? _localClockDiagnostic?.id;

  void _prepareDiagnosticReport(Map<String, Object?> snapshot) {
    final support = _diagnosticSupport;
    if (support == null || support['clock_unreliable'] != true) {
      preparedDiagnosticReport = diagnostics.prepareManualReport(
        snapshot: snapshot,
      );
      return;
    }
    // Keep the copy separate from the report queue. Validate the rest of the
    // snapshot normally, including any other fields under 'windows'.
    final windows = Map<String, Object?>.from(snapshot['windows'] as Map)
      ..remove('support');
    final fields = Map<String, Object?>.of(snapshot)
      ..remove('protocol')
      ..remove('state')
      ..remove('windows');
    if (windows.isNotEmpty) fields['windows'] = windows;
    final evidence = diagnostics.manualEvidence(fields);
    final fragments = evidence.fragments;
    final copy = const JsonEncoder.withIndent('  ').convert({
      'status': 'unreliable_clock',
      'platform': PlatformFeatures.isMacOS ? 'macos' : 'windows',
      'app_version': BrandConfig.appVersion,
      if (const {
        'wireguard',
        'openvpn',
        'unknown',
      }.contains(snapshot['protocol']))
        'protocol': snapshot['protocol'],
      if (diagnosticStates.contains(snapshot['state']))
        'state': snapshot['state'],
      if (evidence.error case final error?) 'error': error.toJson(),
      if (evidence.events.isNotEmpty) 'events': evidence.events,
      'dropped_events': evidence.droppedEvents,
      'truncated': evidence.droppedEvents > 0,
      ...fragments,
      'windows': {
        ...?fragments['windows'] as Map<String, Object?>?,
        'support': support,
      },
    });
    preparedDiagnosticReport = null;
    _localClockDiagnostic = (id: newDiagnosticId(), json: copy);
  }

  Future<void> copyDiagnostic() =>
      _diagnosticsBridge.copyDiagnostic(diagnosticLocalExport);

  bool get canRunCompleteDiagnostic =>
      !_disposed &&
      !diagnosticRunning &&
      !diagnosticRepairRunning &&
      !diagnosticExportRunning &&
      !diagnosticSendRunning &&
      !_completeDiagnosticRunning &&
      !_session.isSigningOut;

  /// The current complete diagnostic was collected for the signed-in account
  /// and has not been handed to delivery yet.
  bool get hasUnsentCompleteDiagnostic {
    final report = preparedDiagnosticReport;
    final account = profile?.userId;
    return report != null &&
        account != null &&
        report.reportId == _unsentCompleteDiagnosticId &&
        account == _unsentCompleteDiagnosticAccount &&
        !diagnostics.pendingReports.any((r) => r.reportId == report.reportId) &&
        !diagnostics.receipts.any((r) => r.clientReportId == report.reportId);
  }

  bool get canSendCompleteDiagnostic =>
      PlatformFeatures.diagnosticReports &&
      hasUnsentCompleteDiagnostic &&
      canRunCompleteDiagnostic;

  Future<String> collectLocalDiagnosticExport() {
    final existing = _diagnosticExport;
    if (existing != null) return existing;
    final future = _collectCompleteDiagnosticExport();
    _diagnosticExport = future;
    return future;
  }

  Future<String> _collectCompleteDiagnosticExport() async {
    diagnosticExportRunning = true;
    _clearDiagnosticPresentation();
    _notifyDiagnosticView();
    try {
      if (canRunDiagnostic) {
        await runUserDiagnostic();
      } else {
        final generation = _diagnosticGeneration;
        // No check runs here to read the environment of the report.
        final environment = _loadDiagnosticEnvironment().timeout(
          const Duration(seconds: 3),
          onTimeout: () {},
        );
        final support = await _collectCompleteSupport(report: 'busy');
        await environment;
        if (!_disposed && generation == _diagnosticGeneration) {
          _diagnosticSupport = support;
          _prepareDiagnosticReport({
            'protocol': _diagnosticProtocol,
            'state': _diagnosticState,
            'snapshot': {
              if (PlatformFeatures.isMacOS)
                'local_kill_switch_requested': killSwitchEnabled
              else
                'kill_switch_requested': killSwitchEnabled,
            },
            'windows': {'support': support},
          });
        }
      }
      return diagnosticLocalExport;
    } finally {
      _diagnosticExport = null;
      diagnosticExportRunning = false;
      _notifyDiagnosticView();
    }
  }

  Future<void> runCompleteDiagnostic() async {
    if (!canRunCompleteDiagnostic) return;
    _completeDiagnosticRunning = true;
    try {
      await _runCompleteDiagnostic();
    } finally {
      _completeDiagnosticRunning = false;
      _notifyDiagnosticView();
    }
  }

  Future<void> _runCompleteDiagnostic() async {
    final account = profile?.userId;
    final sessionEpoch = _session.epoch;
    await collectLocalDiagnosticExport();
    // The saved account may have been verified meanwhile, in the same epoch.
    if (_disposed ||
        _session.isSigningOut ||
        sessionEpoch != _session.epoch ||
        (account != null && account != profile?.userId)) {
      return;
    }
    final report = preparedDiagnosticReport;
    if (_localClockDiagnostic != null) {
      diagnosticMessage = AppController._wrongClockMessage;
    } else if (report == null) {
      diagnosticMessage = 'Le diagnostic est incomplet. Réessayez.';
    } else if (!PlatformFeatures.diagnosticReports) {
      // Nothing is sent from here, signed in or not: the panel says to copy it.
      diagnosticMessage =
          'Diagnostic terminé. Consultez les résultats ci-dessous.';
    } else if (account == null) {
      diagnosticMessage = 'Diagnostic complet collecté. Connectez-vous à votre compte pour l’envoyer.';
    } else {
      // The complete report (logs, traffic counters) is tagged "manual", the
      // only consent its server contract accepts: it therefore stays on this
      // device until the user explicitly sends it, whatever the automatic
      // setting, which covers only the short error reports.
      _unsentCompleteDiagnosticId = report.reportId;
      _unsentCompleteDiagnosticAccount = account;
      diagnosticMessage = 'Diagnostic complet collecté sur cet appareil. Vous pouvez le copier ou l’envoyer à l’assistance.';
    }
    _notifyDiagnosticView();
  }

  /// Sends, once, the complete diagnostic just collected: only this explicit
  /// action sends it (tagged manual), whatever the automatic setting. A new
  /// diagnostic run is required to send again.
  Future<void> sendCompleteDiagnostic() async {
    if (!canSendCompleteDiagnostic) return;
    final report = preparedDiagnosticReport!;
    final account = profile!.userId;
    final sessionEpoch = _session.epoch;
    _unsentCompleteDiagnosticId = null;
    _unsentCompleteDiagnosticAccount = null;
    diagnosticSendRunning = true;
    _notifyDiagnosticView();
    try {
      await _deliverCompleteDiagnostic(
        report,
        account: account,
        sessionEpoch: sessionEpoch,
      );
    } finally {
      diagnosticSendRunning = false;
      _notifyDiagnosticView();
    }
  }

  Future<void> _deliverCompleteDiagnostic(
    FrozenDiagnosticReport report, {
    required String account,
    required int sessionEpoch,
  }) async {
    final received = await diagnostics.sendPreparedReport(report);
    if (_disposed ||
        sessionEpoch != _session.epoch ||
        account != profile?.userId ||
        !identical(preparedDiagnosticReport, report)) {
      return;
    }
    _pendingCompleteDiagnosticId = report.reportId;
    _refreshDiagnosticDelivery(received: received, initial: true);
  }

  Future<Map<String, Object?>> _collectCompleteSupport({
    required String report,
  }) async {
    final nativeBoundary = _diagnosticNativeBoundary;
    Map<String, Object?> unavailable(String status, {int? windowsError}) => {
      'status': status,
      'truncated': false,
      'discarded_lines': 0,
      if (windowsError != null &&
          windowsError >= 0 &&
          windowsError <= 0xffffffff)
        'win32_error': windowsError,
    };
    final applicationFuture = () async {
      try {
        final count = DiagnosticLog.lineCount - _diagnosticTraceBoundary;
        final result = await LocalDiagnosticTrace.collect(
          currentLines: diagnosticLocalTrace,
          includePersisted: false,
        ).timeout(const Duration(seconds: 3));
        if (count > LocalDiagnosticTrace.maximumEvents) {
          result['truncated'] = true;
        }
        return result;
      } on TimeoutException {
        return {...unavailable('timeout'), 'events': <Object?>[]};
      } catch (_) {
        return {...unavailable('read_failed'), 'events': <Object?>[]};
      }
    }();
    final nativeFuture = () async {
      try {
        final value = await _diagnosticsBridge
            .collectLocalDiagnostics()
            .timeout(const Duration(seconds: 5));
        return <String, Object?>{
          'observation': value,
          'collection': value['collection'] ?? unavailable('ok'),
        };
      } on TimeoutException {
        return <String, Object?>{'collection': unavailable('timeout')};
      } on FormatException {
        return <String, Object?>{'collection': unavailable('rejected')};
      } on TypeError {
        return <String, Object?>{'collection': unavailable('rejected')};
      } on PlatformException catch (error) {
        final details = error.details;
        final code = details is Map ? details['win32_error'] : null;
        return <String, Object?>{
          'collection': unavailable(
            'unavailable',
            windowsError: code is int ? code : null,
          ),
        };
      } catch (_) {
        return <String, Object?>{'collection': unavailable('unavailable')};
      }
    }();
    final application = await applicationFuture;
    final native = await nativeFuture;
    final boundaryConfirmed =
        nativeBoundary == null ||
        await nativeBoundary.timeout(
          const Duration(seconds: 1),
          onTimeout: () => false,
        );
    final observation =
        native['observation'] as Map<String, Object?>? ?? const {};
    final nativeLog =
        observation['native_log'] as Map<String, Object?>? ??
        unavailable('unavailable');
    final timeline = <Map<String, Object?>>[];
    final collectedAt = _now().toUtc();
    _observeDiagnosticClock(collectedAt);
    final nativeSince = _diagnosticNativeSince;
    // A session started with a bad clock has no safe native lower bound.
    // Once the date recovers, start a new window for future collections.
    final unreliableBoundary =
        nativeSince != null && !_reliableDiagnosticTime(nativeSince);
    if (unreliableBoundary && _reliableDiagnosticTime(collectedAt)) {
      _diagnosticNativeSince = collectedAt;
    }
    Map<String, Object?> addLog(String source, Map<String, Object?> value) {
      final metadata = Map.of(value);
      final events = metadata.remove('events') as List? ?? const [];
      var discarded = metadata['discarded_lines'] as int;
      for (final event in events) {
        final safe = source == 'application'
            ? LocalDiagnosticTrace.supportEvent(event as Map)
            : DiagnosticSupport.sanitizeNativeEvent(event);
        if (safe == null) {
          discarded++;
        } else {
          if (source == 'native' && nativeSince != null) {
            // The extension's mirror outlives accounts and app launches.
            // A runner that cannot establish ownership supplies no history.
            if (!boundaryConfirmed) {
              discarded++;
              continue;
            }
            if (nativeBoundary == null) {
              // Windows has no private boot-relative stamps.
              final at = DateTime.parse(safe['timestamp'] as String);
              if (unreliableBoundary ||
                  !at.isAfter(nativeSince) ||
                  at.isAfter(collectedAt)) {
                continue;
              }
            }
          }
          timeline.add({'source': source, ...safe});
        }
      }
      metadata['discarded_lines'] = discarded.clamp(0, 1000000);
      return metadata;
    }

    final applicationMetadata = addLog('application', application);
    final nativeMetadata = addLog('native', nativeLog);
    timeline.sort((a, b) {
      final order = DateTime.parse(a['timestamp'] as String)
          .compareTo(DateTime.parse(b['timestamp'] as String));
      return order != 0 ? order : jsonEncode(a).compareTo(jsonEncode(b));
    });
    return DiagnosticSupport.localCollection({
      'schema_version': 1,
      'collection': {
        'report': report,
        'application_log': applicationMetadata,
        'native': native['collection'],
        'native_log': nativeMetadata,
      },
      if (observation['environment'] != null)
        'environment': observation['environment'],
      if (observation['service'] != null) 'service': observation['service'],
      if (observation['runtime'] != null) 'runtime': observation['runtime'],
      if (observation['network_extension'] != null)
        'network_extension': observation['network_extension'],
      'timeline': timeline,
    }, collectedAt);
  }

  bool _verifiedMacOSBlock(Object? presence, Object? snapshot) =>
      PlatformFeatures.isMacOS &&
      presence == 'present' &&
      snapshot is Map &&
      snapshot['kill_switch_requested'] == true &&
      snapshot['kill_switch_verified'] == true &&
      snapshot['traffic_blocked'] == true;

  /// A retained policy can interfere with the probe even when its scope
  /// could not be verified. Only a confirmed block survives an absent
  /// runtime on macOS.
  bool _protectionHeld(Object? presence) =>
      requiresExplicitDisconnect &&
      vpnStatus != VpnStatus.connected &&
      (!PlatformFeatures.isMacOS ||
          presence != 'absent' ||
          confirmedBlockingProtection);

  DateTime? get diagnosticMeasuredAt {
    final measured = _diagnosticMeasuredAt;
    return measured != null &&
            _localClockDiagnostic == null &&
            _reliableDiagnosticTime(measured)
        ? measured
        : null;
  }

  List<DiagnosticCheckView> get diagnosticChecks {
    final values = diagnosticResults?['checks'];
    if (values is! List) return const [];
    final checks = values
        .whereType<Map>()
        .map(
          (check) => DiagnosticCheck.fromMap(Map<String, Object?>.from(check)),
        )
        .toList(growable: false);
    final runtime = diagnosticResults?['runtime'];
    final snapshot = diagnosticResults?['snapshot'];
    final presence = runtime is Map ? runtime['presence'] : null;
    // FuzeVPN's own protection can hold traffic without a live runtime; its
    // skipped checks then prove nothing about the policy Windows enforces.
    final verifiedPlan = _verifiedMacOSBlock(presence, snapshot);
    final protectionHeld =
        verifiedPlan ||
        (_diagnosticProtectionHeld ?? _protectionHeld(presence));
    // A skipped tunnel check proves that no tunnel is active, unless the
    // runtime belongs to another Windows user.
    final tunnelSkipped =
        !protectionHeld &&
        (presence == 'present' || presence == 'absent') &&
        !(runtime is Map && runtime['owned_by_another_user'] == true) &&
        checks.any(
          (check) =>
              check.id == 'tunnel_connection' && check.result == 'skipped',
        );
    // Only a present runtime with readable filters proves that nothing else
    // is enforced; an absent one may have left a persisted policy.
    final noTunnel = tunnelSkipped && presence == 'present';
    final killSwitchOff =
        snapshot is Map &&
        (snapshot['kill_switch_requested'] == false ||
            (presence == 'absent' &&
                snapshot['local_kill_switch_requested'] == false));
    // Skipping a probe under a partial or uncertain policy cannot establish
    // a full block. Use the evidence collected with this diagnostic, even
    // when the live connection has changed since the measurement.
    // When the runtime is absent, _protectionHeld already requires a
    // separately confirmed native block. Never override a negative check.
    final confirmedWithoutRuntime =
        presence == 'absent' &&
        snapshot is Map &&
        snapshot['kill_switch_requested'] == true &&
        snapshot['kill_switch_verified'] == null &&
        snapshot['traffic_blocked'] == null;
    final blockingConfirmed =
        protectionHeld &&
        !killSwitchOff &&
        (!PlatformFeatures.isMacOS || verifiedPlan || confirmedWithoutRuntime);
    return checks
        .map((check) {
          final measuredAt = check.id == 'api_reachability'
              ? _diagnosticApiMeasuredAt ?? _diagnosticMeasuredAt
              : _diagnosticMeasuredAt;
          final failure = check.id == 'api_reachability'
              ? _diagnosticApiFailures[this]
              : check.id == 'service_availability'
              ? _diagnosticNativeFailures[this]
              : null;
          final code = _localDiagnosticCode(failure?.code ?? check.code);
          return DiagnosticCheckView(
            switch (check.id) {
              'api_reachability' =>
                check.result == 'passed'
                    ? 'Accès aux services FuzeVPN'
                    : _diagnosticApiCheckLabel(code, failure?.httpStatus),
              'service_availability' => 'Moteur VPN',
              'driver_availability' when PlatformFeatures.networkDriver =>
                'Pilote VPN',
              'driver_availability' => 'Interface réseau du VPN',
              'secure_storage' => 'Stockage protégé',
              'tunnel_configuration' => 'Configuration du tunnel',
              'tunnel_connection' => 'État du tunnel',
              'handshake' => 'Échange avec le serveur VPN',
              'routing' => 'Routes du tunnel',
              'dns' => 'Configuration DNS',
              'ipv4' => 'Configuration IPv4',
              'ipv6' => 'Configuration IPv6',
              'kill_switch' => 'Kill switch',
              'webrtc' => 'Protection WebRTC',
              'certificate' => 'Certificat VPN',
              'cleanup' => 'Nettoyage du tunnel',
              'connectivity' => 'Accès Internet',
              'permissions' => 'Autorisations',
              _ => 'Vérification technique',
            },
            check.result,
            check.ageMs,
            measuredAt: measuredAt,
            clock: _now,
            id: check.id,
            code: code,
            windowsError: failure?.windowsError,
            httpStatus: failure?.httpStatus,
            tlsReason: failure?.tlsReason,
            note: check.result != 'skipped'
                ? null
                : switch (check.id) {
                    'tunnel_connection' when tunnelSkipped =>
                      'Aucun tunnel VPN n’est actif.',
                    'kill_switch' || 'connectivity' when blockingConfirmed =>
                      'Trafic bloqué par le kill switch',
                    'kill_switch' when killSwitchOff && !protectionHeld =>
                      'Désactivé',
                    'kill_switch' ||
                    'driver_availability' ||
                    'service_availability' when noTunnel =>
                      'Nécessite une connexion VPN active.',
                    _ => null,
                  },
          );
        })
        .toList(growable: false);
  }

  bool get canRepairDiagnosticCleanup {
    final runtime = diagnosticResults?['runtime'];
    return !isConnectionBusy &&
        !_session.isSigningOut &&
        !runtimeOwnedByAnotherUser &&
        !diagnosticRepairRunning &&
        runtime is Map &&
        runtime['presence'] == 'present' &&
        runtime['cleanup_eligible'] == true &&
        runtime['owned_by_another_user'] == false;
  }

  void _refreshDiagnosticDelivery({
    bool received = false,
    bool initial = false,
  }) {
    final id = _pendingCompleteDiagnosticId;
    if (id == null || preparedDiagnosticReport?.reportId != id) return;
    final pending = diagnostics.pendingReports
        .where((report) => report.reportId == id)
        .firstOrNull;
    if (received || diagnostics.receipts.any((r) => r.clientReportId == id)) {
      diagnosticMessage = 'Diagnostic complet transmis à l’assistance.';
    } else if (pending != null && pending.terminalCode == null) {
      diagnosticMessage = 'Diagnostic complet conservé, en attente d’envoi.';
      return;
    } else if (pending?.terminalCode == 'diagnostic_cancelled') {
      diagnosticMessage = 'Annulé';
    } else if (initial || pending != null) {
      diagnosticMessage = 'Le diagnostic complet n’a pas pu être transmis. Consultez le code d’erreur.';
    } else {
      // The report expired or was removed from the queue.
      diagnosticMessage = null;
    }
    _pendingCompleteDiagnosticId = null;
  }

  void _onDiagnosticsChanged() {
    if (_disposed) return;
    _refreshDiagnosticDelivery();
    _notifyDiagnosticView();
  }

  void _clearDiagnosticPresentation() {
    diagnosticResults = null;
    preparedDiagnosticReport = null;
    _diagnosticSupport = null;
    _localClockDiagnostic = null;
    diagnosticMessage = null;
    _unsentCompleteDiagnosticId = null;
    _unsentCompleteDiagnosticAccount = null;
    _pendingCompleteDiagnosticId = null;
    _diagnosticMeasuredAt = null;
    _diagnosticApiMeasuredAt = null;
    _diagnosticProtectionHeld = null;
    _diagnosticNativeFailures[this] = null;
    _diagnosticApiFailures[this] = null;
  }

  // Session changes must not move the start of the native timeline back
  // when the system clock jumps backwards. The stopwatch accounts for the
  // interval since the last reliable sample, even without a prior report.
  DateTime _observeDiagnosticClock(DateTime now) {
    if (!_reliableDiagnosticTime(now)) return now;
    final latest = _diagnosticLatestTime;
    if (latest != null && latest != now) {
      final floor = latest.add(_diagnosticClock.elapsed);
      if (now.isBefore(floor)) return floor;
    }
    _diagnosticLatestTime = now;
    _diagnosticClock
      ..reset()
      ..start();
    return now;
  }

  void _startDiagnosticSession(String? account) {
    _diagnosticGeneration++;
    _diagnosticAccount = account;
    _diagnosticCandidate = null;
    _diagnosticTraceSession.close();
    _diagnosticTraceSession = DiagnosticTraceSession();
    _diagnosticTraceBoundary = DiagnosticLog.lineCount;
    _diagnosticRequestBoundary = DiagnosticLog.requestCount;
    if (PlatformFeatures.isMacOS) {
      _diagnosticNativeBoundary = _diagnosticsBridge.beginDiagnosticSession();
    }
    _diagnosticNativeSince = _observeDiagnosticClock(_now().toUtc());
    _clearDiagnosticPresentation();
  }

  void _bindDiagnosticSession() {
    final account = profile?.userId;
    if (account == null || _disposed || _session.isSigningOut) return;
    if (_diagnosticAccount != account) _startDiagnosticSession(account);
    // macOS cannot send reports yet (PlatformFeatures.diagnosticReports):
    // without a bound session nothing is queued, retried or uploaded, and
    // the local diagnostic and its export work as before.
    if (!PlatformFeatures.diagnosticReports) {
      diagnostics.followLocalAccount(account);
      return;
    }
    final epoch = _session.epoch;
    unawaited(_loadDiagnosticEnvironment());
    unawaited(
      diagnostics.sessionChanged(
        accountId: account,
        tokenProvider: () async {
          if (_disposed ||
              _session.isSigningOut ||
              epoch != _session.epoch ||
              profile?.userId != account) {
            return null;
          }
          final token = await _accessToken();
          return _disposed ||
                  _session.isSigningOut ||
                  epoch != _session.epoch ||
                  profile?.userId != account
              ? null
              : token;
        },
      ),
    );
  }

  Future<void> _loadDiagnosticEnvironment() async {
    try {
      final env = await const WindowsUpdateBridge().getEnvironment();
      if (_disposed) return;
      diagnostics.updateEnvironment(
        appVersion: env.version.toString(),
        environment: _diagnosticEnvironmentFields(env),
      );
    } catch (_) {
      /* The collection remains independent of startup. */
    }
  }

  /// The report's environment fragment. macOS has no Windows build and no
  /// portable copy: both fields are left out rather than invented.
  static Map<String, Object?> _diagnosticEnvironmentFields(
    WindowsUpdateEnvironment env,
  ) {
    if (PlatformFeatures.isMacOS) {
      final major = _macOSMajorVersion();
      return {
        'architecture': env.arch,
        'os_family': 'macos',
        'os_major': ?major,
      };
    }
    return {
      'architecture': env.arch,
      'os_family': 'windows',
      'os_major': env.windowsBuild >= 22000 ? 11 : 10,
      'windows_build': env.windowsBuild,
      'installation_mode': env.installationMode.name,
    };
  }

  /// The first number of `Platform.operatingSystemVersion` ("Version 15.2
  /// (Build 24C101)" on macOS), or null when it is not a plausible major.
  static int? _macOSMajorVersion() {
    final match = RegExp(r'(\d{1,3})\.\d')
        .firstMatch(Platform.operatingSystemVersion);
    final major = match == null ? null : int.tryParse(match.group(1)!);
    return major != null && major >= 1 && major <= 100 ? major : null;
  }

  void _suspendDiagnostics({required bool purge}) {
    _startDiagnosticSession(null);
    if (PlatformFeatures.diagnosticReports) {
      unawaited(diagnostics.suspendSession(purge: purge));
    } else {
      diagnostics.followLocalAccount(null);
    }
  }

  Future<void> _resumeDiagnostics() async {
    try {
      await diagnostics.resumePending();
    } catch (_) {
      /* Best effort. */
    }
  }

  Future<bool> setDiagnosticAutomaticConsent(bool value) async {
    if (profile == null || _session.isSigningOut || _disposed) return false;
    final saved = await diagnostics.setAutomaticConsent(value);
    if (!_disposed) _notifyDiagnosticView();
    return saved;
  }

  String get _diagnosticProtocol =>
      switch (activeProtocol ?? _retainedProtectionProtocol ?? vpnProtocol) {
        VpnProtocol.openVpn => 'openvpn',
        VpnProtocol.wireGuard || VpnProtocol.stealth => 'wireguard',
        // The v1 vocabulary cannot identify AmneziaWG. Its broker is shared.
        VpnProtocol.amneziaWg => 'unknown',
      };

  String get _diagnosticState => switch (vpnStatus) {
    VpnStatus.preparing || VpnStatus.connecting => 'connecting',
    VpnStatus.blocked => 'degraded',
    _ => vpnStatus.name,
  };

  Future<Map<String, Object?>> _collectDiagnosticSnapshot() async {
    final generation = _diagnosticGeneration;
    var protocol = _diagnosticProtocol;
    final result = <String, Object?>{};
    try {
      final environment = await const WindowsUpdateBridge()
          .getEnvironment()
          .timeout(const Duration(seconds: 3));
      final fields = _diagnosticEnvironmentFields(environment);
      diagnostics.updateEnvironment(
        appVersion: environment.version.toString(),
        environment: fields,
      );
      result['environment'] = fields;
    } catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'runtime_state',
        event: 'failed',
        stage: 'diagnostic_environment',
        error: error,
      );
      /* Environment remains unknown, never guessed from UI. */
    }
    if (_disposed || generation != _diagnosticGeneration || isConnectionBusy) {
      throw const DiagnosticsFailure('diagnostic_cancelled');
    }
    _diagnosticNativeFailures[this] = null;
    try {
      final native = await _diagnosticsBridge.collectSnapshot().timeout(
        const Duration(seconds: 8),
      );
      result.addAll(native);
      final runtime = native['runtime'];
      if (PlatformFeatures.isMacOS &&
          runtime is Map &&
          runtime['presence'] == 'present') {
        // The connected session may come from another desktop. Its protocol
        // (including unknown for AmneziaWG) supersedes this user's choice.
        protocol = runtime['protocol'] as String? ?? 'unknown';
      } else if (protocol != 'unknown' &&
          runtime is Map &&
          const {'openvpn', 'wireguard'}.contains(runtime['protocol'])) {
        protocol = runtime['protocol'] as String;
      }
    } catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'runtime_state',
        event: 'failed',
        stage: 'native_snapshot',
        error: error,
      );
      final details = error is PlatformException ? error.details : null;
      final nativeCode = details is Map ? details['win32_error'] : null;
      final windowsError =
          nativeCode is int && nativeCode >= 0 && nativeCode <= 0xffffffff
          ? nativeCode
          : null;
      final code = _localDiagnosticCode(
        error is PlatformException
            ? error.code
            : error is TimeoutException
            ? 'request_timeout'
            : 'native_bridge_unavailable',
      )!;
      _diagnosticNativeFailures[this] = _LocalDiagnosticApiFailure(
        code,
        windowsError,
        null,
        null,
      );
      result['runtime'] = <String, Object?>{'presence': 'unknown'};
      result['checks'] = <Object?>[
        {
          'id': 'service_availability',
          'result': 'unknown',
          'code': diagnosticCode(code),
        },
        {'id': 'tunnel_connection', 'result': 'unknown'},
        {'id': 'kill_switch', 'result': 'unknown'},
      ];
    }
    if (_disposed || generation != _diagnosticGeneration || isConnectionBusy) {
      throw const DiagnosticsFailure('diagnostic_cancelled');
    }
    final checks = <Object?>[...?result['checks'] as List?];
    // The local API probe can take several seconds or outlive a policy
    // change. Record the native evidence and its context before that probe.
    _diagnosticMeasuredAt = _now().toUtc();
    final runtime = result['runtime'];
    final presence = runtime is Map ? runtime['presence'] : null;
    // The engine can enter standby between two GUI polls. Its API relay
    // can still answer while the acknowledged plan blocks ordinary traffic.
    final verifiedBlock = _verifiedMacOSBlock(presence, result['snapshot']);
    final protectionHeld = verifiedBlock || _protectionHeld(presence);
    _diagnosticProtectionHeld = protectionHeld;
    final localKillSwitch = killSwitchEnabled;
    final state = verifiedBlock ? 'degraded' : _diagnosticState;
    final clock = Stopwatch()..start();
    _diagnosticApiFailures[this] = null;
    // The same unauthenticated request measures Internet access: any HTTP
    // reply proves it, only a network-level failure disproves it, and a local
    // resolver, broker or storage failure leaves it unmeasured.
    var connectivity = 'skipped';
    String? connectivityCode;
    int? locationsStatus;
    try {
      await _api.diagnosticLocations((status) => locationsStatus = status);
      connectivity = 'passed';
      checks.add(
        DiagnosticCheck(
          id: 'api_reachability',
          result: 'passed',
          durationMs: clock.elapsedMilliseconds,
          ageMs: 0,
        ).toJson(),
      );
    } catch (error) {
      final code = _localDiagnosticCode(switch (error) {
        final ApiException error => error.diagnosticErrorCode,
        final PlatformException error => error.code,
        TlsException _ => 'tls_handshake_failed',
        SocketException _ => 'network_unreachable',
        TimeoutException _ => 'request_timeout',
        // The peer closed an established exchange, also after the client's
        // retry on another connection: the API did not answer.
        HttpException _ => 'network_error',
        FormatException _ || TypeError _ => 'invalid_api_response',
        _ => 'unexpected_error',
      })!;
      final nativeCode = switch (error) {
        final ApiException error => error.windowsError,
        final SocketException error => error.osError?.errorCode,
        _ => null,
      };
      final windowsError =
          nativeCode != null &&
              nativeCode >= -0x80000000 &&
              nativeCode <= 0xffffffff
          ? nativeCode
          : null;
      final observedStatus =
          locationsStatus ??
          (error is ApiException ? error.observedHttpStatus : null);
      final httpStatus =
          observedStatus != null &&
              observedStatus >= 100 &&
              observedStatus <= 599
          ? observedStatus
          : null;
      // Dart's TLS osError code belongs to the TLS implementation, not Win32.
      // Only a canonical reason from its bounded allowlist reaches the UI.
      final tlsReason = error is TlsException
          ? DiagnosticLog.tlsFailureReason(error)
          : null;
      _diagnosticApiFailures[this] = _LocalDiagnosticApiFailure(
        code,
        windowsError,
        httpStatus,
        tlsReason,
      );
      final localUnavailable =
          httpStatus == null &&
          (error is PlatformException ||
              error is ApiException && error.localErrorCode != null ||
              const {
                'Moteur VPN',
                'Stockage protégé',
                'Résolution réseau',
                'Autorisations',
                'Vérification technique',
              }.contains(_diagnosticApiCheckLabel(code, null)) ||
              code == 'api_transport_unsupported' ||
              code == 'unknown_error' ||
              code == 'unexpected_error');
      if (httpStatus != null) {
        connectivity = 'passed';
      } else if (!localUnavailable &&
          // A closed exchange had a connection: it does not disprove access.
          error is! HttpException &&
          const {
            'network_unreachable',
            'network_error',
            'network_unavailable',
            'network_timeout',
            'request_timeout',
          }.contains(code)) {
        connectivity = 'failed';
        connectivityCode = code;
      }
      checks.add(
        DiagnosticCheck(
          id: 'api_reachability',
          result: localUnavailable ? 'unknown' : 'failed',
          code: code == 'runtime_detection_failed'
              ? 'runtime_status_unavailable'
              : code,
          durationMs: clock.elapsedMilliseconds,
          ageMs: 0,
        ).toJson(),
      );
    }
    if (_disposed || generation != _diagnosticGeneration || isConnectionBusy) {
      throw const DiagnosticsFailure('diagnostic_cancelled');
    }
    _diagnosticApiMeasuredAt = _now().toUtc();
    // While FuzeVPN's filters hold traffic they decide this request, so it
    // says nothing about the Internet connection itself.
    if (protectionHeld) {
      connectivity = 'skipped';
      connectivityCode = null;
    }
    checks.add(
      DiagnosticCheck(
        id: 'connectivity',
        result: connectivity,
        code: connectivityCode,
      ).toJson(),
    );
    final snapshot = <String, Object?>{
      ...?result['snapshot'] as Map<String, Object?>?,
      if (PlatformFeatures.isMacOS)
        'local_kill_switch_requested': localKillSwitch
      else
        'kill_switch_requested': localKillSwitch,
    };
    if (PlatformFeatures.isMacOS && runtime is Map) {
      final other = runtime['owned_by_another_user'];
      if (other is bool) snapshot['owned_by_another_user'] = other;
      if (snapshot['owned_by_another_user'] != false) {
        snapshot.remove('bytes_sent');
        snapshot.remove('bytes_received');
      }
    }
    result.addAll({
      'checks': checks,
      'snapshot': snapshot,
      'protocol': protocol,
      'state': state,
    });
    return result;
  }

  Future<void> runUserDiagnostic({bool send = false}) async {
    if (!canRunDiagnostic) return;
    final generation = ++_diagnosticGeneration;
    final account = profile?.userId;
    diagnosticRunning = true;
    _clearDiagnosticPresentation();
    _notifyDiagnosticView();
    try {
      final snapshot = await _diagnosticTraceSession.run(diagnostics.runChecks);
      if (_disposed || generation != _diagnosticGeneration) return;
      if (snapshot != null) {
        _diagnosticMeasuredAt ??= _now().toUtc();
        final runtime = snapshot['runtime'];
        _diagnosticProtectionHeld ??= _protectionHeld(
          runtime is Map ? runtime['presence'] : null,
        );
      }
      final support = await _collectCompleteSupport(
        report: snapshot == null ? 'failed' : 'ok',
      );
      if (_disposed || generation != _diagnosticGeneration) return;
      _diagnosticSupport = support;
      final completeSnapshot = <String, Object?>{
        ...?snapshot,
        if (snapshot == null) 'protocol': _diagnosticProtocol,
        if (snapshot == null) 'state': _diagnosticState,
        'windows': {
          ...?snapshot?['windows'] as Map<String, Object?>?,
          'support': support,
        },
      };
      diagnosticResults = snapshot == null ? null : completeSnapshot;
      _prepareDiagnosticReport(completeSnapshot);
      diagnosticMessage = _localClockDiagnostic != null
          ? AppController._wrongClockMessage
          : 'Diagnostic terminé. Consultez les résultats ci-dessous.';
      diagnosticRunning = false;
      _notifyDiagnosticView();
      if (send &&
          account != null &&
          account == profile?.userId &&
          preparedDiagnosticReport != null) {
        unawaited(diagnostics.sendPreparedReport(preparedDiagnosticReport!));
      }
    } catch (_) {
      if (!_disposed && generation == _diagnosticGeneration) {
        diagnosticMessage = 'Le diagnostic est incomplet. Réessayez.';
      }
    } finally {
      if (!_disposed) {
        diagnosticRunning = false;
        _notifyDiagnosticView();
      }
    }
  }

  Future<void> sendUserDiagnostic() async {
    if (!canSendPreparedDiagnostic) return;
    await diagnostics.sendPreparedReport(preparedDiagnosticReport!);
  }

  Future<void> retryDiagnostic(String id) => diagnostics.retry(id);
  Future<void> cancelDiagnostic(String id) => diagnostics.cancel(id);

  Future<void> repairDiagnosticCleanup() async {
    if (!canRepairDiagnosticCleanup || diagnosticRunning) return;
    final sessionEpoch = _session.epoch;
    final account = profile?.userId;
    diagnosticRepairRunning = true;
    final stopwatch = Stopwatch()..start();
    var confirmed = false;
    final protocol =
        activeProtocol ?? _retainedProtectionProtocol ?? vpnProtocol;
    _notifyDiagnosticView();
    try {
      await _runConnectionCommand(
        (operationId) async {
          _transitionConnection(operationId, VpnStatus.disconnecting);
          // "Finish the disconnection" is an explicit stop, like Disconnect:
          // nothing reconnects on its own afterwards, neither the automatic
          // reconnection, a migration's reconnection nor the launch one.
          _noteUserStop();
          _deferredStartupAutoConnect = false;
          _migration.reconnectProtocol = null;
          _cancelAutomaticReconnect();
          try {
            await _disconnectActiveTunnel(explicit: true);
            final states = await Future.wait([
              _safe<bool>(_wireguard.isConnected()),
              _safe<bool>(_openVpn.isConnected()),
              _safe<NetworkProtectionStatus>(
                _wireguard.networkProtectionStatus(),
              ),
              _safe<NetworkProtectionStatus>(
                _openVpn.networkProtectionStatus(),
              ),
            ]);
            confirmed =
                states[0] == false &&
                states[1] == false &&
                states[2] is NetworkProtectionStatus &&
                states[3] is NetworkProtectionStatus &&
                !(states[2] as NetworkProtectionStatus).active &&
                !(states[3] as NetworkProtectionStatus).active &&
                !(states[2] as NetworkProtectionStatus).ownedByAnotherUser &&
                !(states[3] as NetworkProtectionStatus).ownedByAnotherUser;
            if (!_acceptConnectionOperation(operationId)) {
              confirmed = false;
              return;
            }
            if (confirmed) {
              confirmed = _markNativeDisconnected(operationId: operationId);
            } else {
              await _restoreNetworkStateAfterFailedDisconnect(
                protocol,
                operationId: operationId,
              );
            }
          } catch (_) {
            await _restoreNetworkStateAfterFailedDisconnect(
              protocol,
              operationId: operationId,
            );
          }
        },
        initialState: vpnStatus == VpnStatus.disconnected
            ? VpnStatus.preparing
            : VpnStatus.disconnecting,
        // This cleanup only disconnects: an explicit stop joins it.
        cancellable: false,
      );
    } finally {
      diagnosticRepairRunning = false;
    }
    stopwatch.stop();
    if (_disposed ||
        sessionEpoch != _session.epoch ||
        account != profile?.userId ||
        _session.isSigningOut) {
      return;
    }
    // A competing connection can make the recollection unavailable. Clear the
    // previous result and require this recollection's generation before adding
    // repair evidence, rather than attaching it to a stale snapshot.
    final previousDiagnosticGeneration = _diagnosticGeneration;
    _clearDiagnosticPresentation();
    await runUserDiagnostic();
    if (_disposed ||
        sessionEpoch != _session.epoch ||
        account != profile?.userId ||
        _session.isSigningOut ||
        _diagnosticGeneration != previousDiagnosticGeneration + 1 ||
        diagnosticResults == null) {
      if (!_disposed &&
          sessionEpoch == _session.epoch &&
          account == profile?.userId &&
          !_session.isSigningOut &&
          _diagnosticGeneration == previousDiagnosticGeneration) {
        diagnosticMessage = 'Le diagnostic est incomplet. Réessayez.';
        _notifyDiagnosticView();
      }
      return;
    }
    diagnosticResults = {
      ...diagnosticResults!,
      'repairs': [
        DiagnosticRepair(
          id: 'cleanup',
          before: 'failed',
          after: confirmed ? 'passed' : 'unknown',
          result: confirmed ? 'passed' : 'failed',
          durationMs: stopwatch.elapsedMilliseconds,
          code: confirmed ? null : 'cleanup_failed',
        ).toJson(),
      ],
    };
    _prepareDiagnosticReport(diagnosticResults!);
    if (account != null && preparedDiagnosticReport != null) {
      _unsentCompleteDiagnosticId = preparedDiagnosticReport!.reportId;
      _unsentCompleteDiagnosticAccount = account;
    }
    diagnosticMessage = confirmed
        ? 'La déconnexion et le nettoyage sont confirmés.'
        : 'Le nettoyage reste non confirmé.';
    _notifyDiagnosticView();
  }

  void _observeDiagnosticEvent(String area, String event, String? code) {
    // Sample between reports as well. This includes periods when the app
    // sleeps and the monotonic clock may pause.
    if (!_disposed && !PlatformFeatures.isMacOS) {
      _observeDiagnosticClock(_now().toUtc());
    }
    if (_disposed ||
        _session.isSigningOut ||
        _session.isExpiring ||
        !const {'openvpn', 'wireguard', 'amneziawg'}.contains(area)) {
      return;
    }
    // OpenVPN's generic events are its certificate renewal's steps.
    final renewalStep =
        area == 'openvpn' &&
        const {'started', 'completed', 'attempt_failed'}.contains(event);
    final stage = renewalStep
        ? 'certificate_renewal'
        : event.contains('disconnect')
        ? 'disconnect'
        : event.contains('protection')
        ? 'guard_verify'
        : event.contains('enrollment')
        ? 'enrollment'
        : event.contains('renew')
        ? 'certificate_renewal'
        : event.contains('identity') || event.contains('binding')
        ? 'storage'
        : event.contains('release')
        ? 'profile_revoke'
        : event.contains('profile')
        ? 'profile_create'
        : 'tunnel_start';
    final failed = event.endsWith('_failed');
    final cancelled = const {
      'operation_cancelled',
      connectionCancelledCode,
      'permission_denied',
      'runtime_owned_by_another_user',
      'maintenance_in_progress',
    }.contains(code);
    final outcome = cancelled
        ? 'cancelled'
        : renewalStep
        ? switch (event) {
            'started' => 'begin',
            'attempt_failed' => 'retry',
            _ => 'end',
          }
        : failed
        ? 'error'
        : event.endsWith('_started')
        ? 'begin'
        : event.contains('cancel')
        ? 'cancelled'
        : event.contains('pending')
        ? 'waiting'
        : 'end';
    diagnostics.recordEvent(
      DiagnosticEvent(
        stage: stage,
        event: outcome,
        // A handled step such as openvpn_profile_release_required keeps its
        // code in the local trace only; v1 would report it as unknown_error.
        // Recovered native errors keep their catalogued v1 code. A connect
        // the user cancelled is no error: its local-only code stays out of
        // the report, where v1 would call it unknown_error.
        code: code == connectionCancelledCode
            ? null
            : outcome == 'error' ||
                  outcome == 'cancelled' ||
                  diagnosticCodes.contains(code)
            ? code
            : null,
      ),
    );
    if (failed && !cancelled && code != null && _connectionCommand != null) {
      _diagnosticCandidate = DiagnosticError(
        code: code,
        domain: stage == 'guard_verify' ? 'protection' : 'tunnel',
        operation: _diagnosticOperation,
        stage: stage,
      );
    }
  }

  void _finishDiagnosticOperation(int operationId) {
    if (_disposed ||
        !_acceptConnectionOperation(operationId) ||
        runtimeOwnedByAnotherUser ||
        diagnosticRepairRunning) {
      return;
    }
    // Reported once, when the quick attempts are used up and not before. Each
    // slow one that follows only renews the last error of a copied diagnostic.
    final attemptFollows = _automaticReconnectTimer != null;
    if (attemptFollows && !_quickReconnectsUsed) return;
    final repeated =
        attemptFollows &&
        _automaticReconnectAttempts > AppController._reconnectDelays.length;
    if (vpnStatus != VpnStatus.error &&
        vpnStatus != VpnStatus.blocked &&
        !(_diagnosticOperation == 'disconnect' &&
            _diagnosticCandidate != null)) {
      return;
    }
    final error =
        _diagnosticCandidate ??
        (_quickReconnectsUsed
            ? DiagnosticError(
                code: 'tunnel_failure',
                domain: 'tunnel',
                operation: 'restore',
                stage: 'recovery',
              )
            : null);
    if (error != null) _emitDiagnosticError(error, terminal: !repeated);
  }

  void _emitDiagnosticFailure(
    String code, {
    required String operation,
    required String stage,
    int? httpStatus,
  }) {
    if (const {
      'operation_cancelled',
      connectionCancelledCode,
      'permission_denied',
      'runtime_owned_by_another_user',
      'maintenance_in_progress',
      'update_cancelled',
      'update_busy',
      'update_portable_manual',
      'update_installer_manual',
      'update_changed',
      'update_not_prepared',
    }.contains(code)) {
      return;
    }
    _emitDiagnosticError(
      DiagnosticError(
        code: code,
        operation: operation,
        stage: stage,
        domain: operation == 'update'
            ? 'client'
            : httpStatus != null
            ? 'api'
            : 'tunnel',
        httpStatus: httpStatus,
      ),
    );
  }

  /// Without [terminal], the error is dated and kept in the timeline, but no
  /// automatic report follows.
  void _emitDiagnosticError(DiagnosticError error, {bool terminal = true}) {
    if (_disposed ||
        _session.isSigningOut ||
        profile == null ||
        const {
          'invalid_credentials',
          'unauthorized',
          'session_expired',
          'api_token_expired',
          'rate_limited',
          'device_limit',
          'device_exists',
          'subscription_required',
          'email_verification_required',
          'verification_email_cooldown',
          'invalid_location',
          'openvpn_operation_pending',
          'update_unavailable',
          'update_unsupported',
        }.contains(error.code)) {
      return;
    }
    diagnostics.recordTerminalError(
      error,
      protocol: _diagnosticProtocol,
      state: _diagnosticState,
      terminal: terminal,
    );
  }
}
