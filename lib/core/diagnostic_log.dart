// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:collection';
import 'dart:io';

import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:flutter/services.dart';

import 'diagnostic_trace_vocabulary.dart';
import 'diagnostics_models.dart';
import 'platform_features.dart';
import 'runtime_storage_diagnostics.dart';

/// Structured failure metadata only; implementations must never expose bodies,
/// credentials, addresses or arbitrary exception text through these fields.
abstract interface class DiagnosticFailureDetails {
  String get diagnosticFailureCode;
  int? get diagnosticWindowsError;
  int? get diagnosticHttpStatus;
}

/// Marks work at dispatch time, before asynchronous API and transport calls.
/// A late completion may still help local troubleshooting on disk, but cannot
/// become a business event or a timeline entry of the next account.
class DiagnosticTraceSession {
  static final _key = Object();
  bool _active = true;

  void close() => _active = false;

  T run<T>(T Function() work) => runZoned(work, zoneValues: {_key: this});

  static DiagnosticTraceSession? get _current =>
      Zone.current[_key] as DiagnosticTraceSession?;
}

/// Writes a small, local, secret-free execution trace for VPN operations.
///
/// Callers may provide only stable identifiers. Messages, API bodies, tunnel
/// configurations, addresses, keys, tokens and exception details are never
/// accepted by this API.
class DiagnosticLog {
  DiagnosticLog._();

  static const _maxBytes = 1024 * 1024;
  static final RegExp _safeIdentifier = RegExp(r'^[a-z0-9_.-]{1,80}$');
  static const _maxPendingLines = 256;
  static final _pending = Queue<String>();
  static final _recent = Queue<
    ({String line, DiagnosticTraceSession? session, int? request})
  >();
  static int _lineCount = 0;
  static const _requestIdLimit = 0x7ffffffe;
  static int _requestCount = 0;
  static Future<void>? _writer;
  static final _observers = <void Function(String, String, String?)>{};

  static List<String> get recentLines =>
      List.unmodifiable(_recent.map((entry) => entry.line));

  // A session boundary must also work if the wall clock changes, two
  // records have the same timestamp or a previous disk append is pending.
  static int get lineCount => _lineCount;
  static int get requestCount => _requestCount;

  static List<String> recentLinesSince(int boundary, int requestBoundary) {
    final count = (_lineCount - boundary).clamp(0, _recent.length);
    return List.unmodifiable(
      _recent
          .skip(_recent.length - count)
          .where(
            (entry) =>
                (entry.session?._active ?? true) &&
                (entry.request == null || entry.request! > requestBoundary),
          )
          .map((entry) => entry.line),
    );
  }

  static const tlsFailureReasons = <String>{
    'certificate_expired',
    'certificate_not_yet_valid',
    'certificate_hostname_mismatch',
    'certificate_issuer_missing',
    'certificate_self_signed',
    'certificate_revoked',
    'certificate_verify_failed',
    'protocol_rejected',
    'handshake_rejected',
    'peer_closed',
  };

  /// Dart puts BoringSSL's verification detail in OSError.message, separate
  /// from the generic HandshakeException.message. Inspect both in memory,
  /// returning only fixed references; neither source message is exported.
  static String? tlsFailureReason(TlsException error) {
    final detail = '${error.message} ${error.osError?.message ?? ''}'
        .toUpperCase();
    if (detail.contains('CERTIFICATE_VERIFY_FAILED')) {
      if (detail.contains('CERTIFICATE HAS EXPIRED')) {
        return 'certificate_expired';
      }
      if (detail.contains('CERTIFICATE IS NOT YET VALID')) {
        return 'certificate_not_yet_valid';
      }
      if (detail.contains('HOSTNAME MISMATCH') ||
          detail.contains('IP ADDRESS MISMATCH')) {
        return 'certificate_hostname_mismatch';
      }
      if (detail.contains('UNABLE TO GET LOCAL ISSUER CERTIFICATE') ||
          detail.contains('UNABLE TO GET ISSUER CERTIFICATE') ||
          detail.contains('UNABLE TO VERIFY THE FIRST CERTIFICATE')) {
        return 'certificate_issuer_missing';
      }
      if (detail.contains('SELF-SIGNED CERTIFICATE') ||
          detail.contains('SELF SIGNED CERTIFICATE')) {
        return 'certificate_self_signed';
      }
      if (detail.contains('CERTIFICATE REVOKED')) {
        return 'certificate_revoked';
      }
      return 'certificate_verify_failed';
    }
    if (detail.contains('WRONG_VERSION_NUMBER') ||
        detail.contains('UNSUPPORTED_PROTOCOL') ||
        detail.contains('ALERT_PROTOCOL_VERSION')) {
      return 'protocol_rejected';
    }
    if (detail.contains('HANDSHAKE_FAILURE')) return 'handshake_rejected';
    if (detail.contains('CONNECTION TERMINATED DURING HANDSHAKE')) {
      return 'peer_closed';
    }
    return null;
  }

  static int nextRequestId() => _requestCount++ % _requestIdLimit + 1;

  /// Observers receive identifiers only. They must not perform synchronous I/O;
  /// a collector failure must never affect a VPN operation.
  static void Function() observe(
    void Function(String area, String event, String? code) observer,
  ) {
    _observers.add(observer);
    return () => _observers.remove(observer);
  }

  /// Test-only: redirects the log to a private file. `flutter test` runs test
  /// files in parallel processes that share one profile, so a test asserting
  /// on file content must not depend on the shared log's rotation.
  @visibleForTesting
  static String? debugFilePathOverride;

  /// Real I/O must continue after a widget test's fake clock is discarded.
  @visibleForTesting
  static Zone? debugWriterZone;

  static String? get filePath {
    final override = debugFilePathOverride;
    if (override != null) return override;
    if (PlatformFeatures.isMacOS) {
      // ~/Library/Logs/FuzeVPN, inside the application's sandbox container
      // when sandboxed (HOME then names the container). Made private to the
      // account before anything is written (appendToFile).
      final home = Platform.environment['HOME'];
      if (home == null || !home.startsWith('/')) return null;
      final base = home.endsWith('/')
          ? home.substring(0, home.length - 1)
          : home;
      return '$base/Library/Logs/FuzeVPN/diagnostic.log';
    }
    final localAppData = Platform.environment['LOCALAPPDATA'];
    if (localAppData == null || localAppData.isEmpty) return null;
    return '$localAppData${Platform.pathSeparator}FuzeVPN'
        '${Platform.pathSeparator}diagnostic.log';
  }

  /// Every value is a word or a bounded number of [DiagnosticTraceVocabulary],
  /// so that the reader keeps the line. [windowsError] is the error of the
  /// running system: an errno, an NSError code or an OSStatus on macOS, where
  /// the field is named `os_error`.
  static Future<void> record({
    required String area,
    required String event,
    String? code,
    String? stage,
    int? durationMs,
    int? windowsError,
    int? tlsError,
    int? trustStatus,
    int? httpStatus,
    int? requestId,
    String? serverRequestId,
    int? connectionId,
    int? attempt,
    String? family,
    String? errorKind,
    String? reason,
    int? count,
    int? bytes,
  }) {
    final safeArea = _sanitize(area);
    final safeEvent = _sanitize(event);
    // The trace names the exact refusal; the observers, which feed the reports,
    // get its reportable category.
    final exact =
        macOSExtensionTraceCodes.contains(code) ||
        nativeTunnelTraceCodes.contains(code);
    final reportedCode = code == null
        ? null
        : _sanitize(
            exact || openVpnClientCertificateTraceCodes.contains(code)
                ? diagnosticCode(code)
                : code,
          );
    final tracedCode = exact ? code : reportedCode;
    final session = DiagnosticTraceSession._current;
    if (session?._active ?? true) {
      for (final observer in _observers.toList(growable: false)) {
        try {
          observer(safeArea, safeEvent, reportedCode);
        } catch (_) {
          // Diagnostics are strictly best-effort and outside the VPN lifecycle.
        }
      }
    }
    final line = <String>[
      DateTime.now().toUtc().toIso8601String(),
      'area=$safeArea',
      'event=$safeEvent',
      ?_word('code', tracedCode),
      ?_word('stage', stage),
      ?_number('duration_ms', durationMs),
      ?_number(
        PlatformFeatures.isMacOS ? 'os_error' : 'windows_error',
        windowsError,
      ),
      ?_number('tls_error', tlsError),
      ?_number('trust_status', trustStatus),
      ?_number('http_status', httpStatus),
      ?_number('request_id', requestId),
      if (serverRequestId != null &&
          DiagnosticTraceVocabulary.serverRequestId.hasMatch(serverRequestId))
        '${DiagnosticTraceVocabulary.serverRequestIdField}=$serverRequestId',
      ?_number('connection_id', connectionId),
      ?_number('attempt', attempt),
      if (family != null && DiagnosticTraceVocabulary.accepts('family', family))
        'family=$family',
      ?_word('error_kind', errorKind),
      ?_word('reason', reason),
      ?_number('count', count),
      ?_number('bytes', bytes),
    ].join(' ');

    if (_recent.length == 1024) _recent.removeFirst();
    // Transport and response-body callbacks can leave the initiating zone.
    // Keep an unwrapped dispatch counter internally even though the public
    // request identifier is bounded by the trace schema.
    final request = requestId == null || requestId > _requestCount
        ? null
        : _requestCount - (_requestCount - requestId) % _requestIdLimit;
    _recent.addLast((line: line, session: session, request: request));
    _lineCount++;

    // Bound memory during slow disk/antivirus operations. Keep the most
    // recent diagnostics and serialize rotation with appends.
    if (_pending.length == _maxPendingLines) _pending.removeFirst();
    _pending.addLast(line);
    unawaited(_writer ??= debugWriterZone?.run(_drain) ?? _drain());
    // Existing callers may await record; disk latency must never become a
    // dependency of the VPN command itself.
    return Future<void>.value();
  }

  static Future<void> recordFailure({
    required String area,
    required String event,
    required Object error,
    String? stage,
    int? durationMs,
    int? requestId,
    int? connectionId,
    int? attempt,
    String? family,
    int? count,
  }) {
    String code = 'unexpected_error';
    String kind = 'unexpected';
    String? reason;
    int? windowsError;
    int? tlsError;
    int? httpStatus;
    if (error is DiagnosticFailureDetails) {
      final reference = error.diagnosticFailureCode;
      code = DiagnosticTraceVocabulary.failureCodes.contains(reference)
          ? reference
          : 'unexpected_error';
      kind = 'structured';
      windowsError = error.diagnosticWindowsError;
      httpStatus = error.diagnosticHttpStatus;
    } else if (error is HandshakeException || error is TlsException) {
      code = 'tls_handshake_failed';
      kind = 'tls';
      final tls = error as TlsException;
      // This is BoringSSL's status (often -1), not a Windows system code.
      tlsError = tls.osError?.errorCode;
      reason = tlsFailureReason(tls);
    } else if (error is SocketException) {
      code = 'network_error';
      kind = 'socket';
      windowsError = error.osError?.errorCode;
    } else if (error is TimeoutException) {
      code = 'request_timeout';
      kind = 'timeout';
    } else if (error is HttpException) {
      code = 'network_error';
      kind = 'http_transport';
    } else if (error is MissingPluginException) {
      code = 'native_bridge_unavailable';
      kind = 'native_bridge';
    } else if (error is PlatformException) {
      // Expected native interruptions are control flow, not failed engine
      // operations. Preserve only the fixed references consumed by the
      // diagnostic observer so cancellation cannot create a false incident.
      code =
          _nativeInterruptionCodes.contains(error.code) ||
              DiagnosticTraceVocabulary.failureCodes.contains(error.code)
          ? error.code
          : 'native_operation_failed';
      kind = 'native_bridge';
      final details = error.details;
      windowsError = _nativeSystemError(details);
      // A pending adapter is the adapter creation stage, still under way.
      final reportedStage = details is Map ? details['stage'] : null;
      final nativeStage = reportedStage == 'adapter_pending'
          ? 'adapter_create'
          : reportedStage;
      if (area == 'amneziawg' &&
          const {
            'tunnel_failure',
            'invalid_configuration',
            'tunnel_handshake_timeout',
          }.contains(error.code) &&
          DiagnosticTraceVocabulary.amneziaWgStages.contains(nativeStage)) {
        stage = nativeStage as String;
      }
      if (error.code == 'openvpn_connection_failed' &&
          nativeStage == 'openvpn_native_exception') {
        stage = 'openvpn_native_exception';
      }
      if (error.code == 'network_protection_failed' &&
          DiagnosticTraceVocabulary.firewallStages.contains(nativeStage)) {
        stage = nativeStage as String;
      }
      if (error.code == 'invalid_configuration' &&
          nativeStage == 'server_authorization') {
        stage = 'server_authorization';
        final refusal = details is Map ? details['reason'] : null;
        if (serverAuthorizationReasons.contains(refusal)) {
          reason = refusal as String;
        }
      }
      if (error.code == 'storage_failure' &&
          runtimeStorageStages.contains(nativeStage)) {
        stage = nativeStage as String;
      }
      if (error.code == 'storage_error') {
        // Only the binding write delegates its step to the native store; any
        // other caller's stage (e.g. a sign-in step) is the precise one.
        if ((stage == null || stage == 'device_binding_storage') &&
            secureStoreStages.contains(nativeStage)) {
          stage = nativeStage as String;
        }
        final attempts = details is Map ? details['attempts'] : null;
        if (attempts is int) attempt ??= attempts;
      }
      if (const {
            'broker_unavailable',
            'broker_write_failed',
            'broker_response_timeout',
            'installation_required',
          }.contains(error.code) &&
          DiagnosticTraceVocabulary.brokerStages.contains(nativeStage)) {
        stage = nativeStage as String;
      }
      // macOS names its own steps, whatever the code: a refused VPN
      // configuration and a session that did not start share the same one.
      if (DiagnosticTraceVocabulary.macOSFailureStages.contains(nativeStage)) {
        stage = nativeStage as String;
      }
    } else if (error is FormatException || error is TypeError) {
      code = 'invalid_response';
      kind = 'format';
    } else if (error is FileSystemException || error is OSError) {
      code = 'storage_io_error';
      kind = 'storage';
      windowsError = error is FileSystemException
          ? error.osError?.errorCode
          : (error as OSError).errorCode;
    }
    return record(
      area: area,
      event: event,
      code: code,
      stage: stage,
      durationMs: durationMs,
      windowsError: windowsError,
      tlsError: tlsError,
      httpStatus: httpStatus,
      requestId: requestId,
      connectionId: connectionId,
      attempt: attempt,
      family: family,
      errorKind: kind,
      reason: reason,
      count: count,
    );
  }

  /// The system error of a native failure: `win32_error` on Windows,
  /// `os_error` or the Keychain's `os_status` on macOS.
  static int? _nativeSystemError(Object? details) {
    if (details is! Map) return null;
    for (final key in const ['win32_error', 'os_error', 'os_status']) {
      final value = details[key];
      if (value is int) return value;
    }
    return null;
  }

  static String? _number(String field, int? value) =>
      value != null && DiagnosticTraceVocabulary.inRange(field, value)
      ? '$field=$value'
      : null;

  /// [value] when it is a word of [field]. Another native or server code is
  /// still worth its category; nothing else of it may enter the trace.
  static String? _word(String field, String? value) {
    if (value == null) return null;
    final safe = _sanitize(value);
    return DiagnosticTraceVocabulary.accepts(field, safe)
        ? '$field=$safe'
        : field == 'code'
        ? 'code=unknown_error'
        : '$field=${DiagnosticTraceVocabulary.redacted}';
  }

  /// Why the service refused a server configuration (stage
  /// server_authorization of invalid_configuration, docs/server-authorization.md).
  static const serverAuthorizationReasons = {
    'invalid_tunnel',
    'partial_tunnel',
    'dns_outside_tunnel',
    'hostile_dns',
    'hostile_endpoint',
    'attestation_required',
    'attestation_malformed',
    'attestation_unknown_key',
    'attestation_expired',
    'attestation_invalid',
  };

  static const _nativeInterruptionCodes = {
    'operation_cancelled',
    'connection_cancelled',
    'permission_denied',
    'runtime_owned_by_another_user',
    'maintenance_in_progress',
  };

  /// Waits for diagnostics when explicitly needed, e.g. a local export/test.
  static Future<void> flush() => _writer ?? Future<void>.value();

  static String _sanitize(String value) => _safeIdentifier.hasMatch(value)
      ? value
      : DiagnosticTraceVocabulary.redacted;

  static Future<void> _drain() async {
    try {
      while (_pending.isNotEmpty) {
        final batch = <String>[];
        while (_pending.isNotEmpty) {
          batch.add(_pending.removeFirst());
        }
        try {
          await _append(batch.join(_lineEnding));
        } on FileSystemException {
          // Logging failure must not change the result of a VPN operation.
        }
      }
    } finally {
      _writer = null;
    }
  }

  // Windows keeps CRLF; macOS writes plain LF lines. The reader
  // (LocalDiagnosticTrace) accepts both.
  static String get _lineEnding => PlatformFeatures.isMacOS ? '\n' : '\r\n';

  static Future<void> _append(String line) async {
    final path = filePath;
    if (path == null) return;
    // POSIX modes exist only on a macOS host (never on the Windows host of a
    // macOS-mode test).
    await appendToFile(
      path,
      line,
      private: PlatformFeatures.isMacOS && !Platform.isWindows,
    );
  }

  /// Appends [line] to the log at [path], rotating it at its size limit.
  /// With [private] (macOS), the log directory is made 0700 and the files
  /// 0600 before anything is written: Dart creates them 0777 and 0666 minus
  /// the umask, readable by every account with the usual umask 022, and the
  /// timeline of sign-ins and connections belongs to this account only. A
  /// mode that cannot be restricted leaves the line unwritten. Public for
  /// tests; the application writes through [record] and [recordFailure].
  @visibleForTesting
  static Future<void> appendToFile(
    String path,
    String line, {
    bool private = false,
    Future<void> Function(String path, String mode) restrictMode = _restrictMode,
  }) async {
    final file = File(path);
    final previous = File('$path.previous');
    await file.parent.create(recursive: true);
    if (private) {
      // A path is not a file identity. Recheck each batch, including after
      // a refused chmod, replacement or rotation. chmod runs only if needed.
      await restrictMode(file.parent.path, '700');
      if (await file.exists()) await restrictMode(path, '600');
      if (await previous.exists()) await restrictMode(previous.path, '600');
    }
    if (await file.exists() && await file.length() >= _maxBytes) {
      if (await previous.exists()) await previous.delete();
      await file.rename(previous.path);
    }
    if (private && !await file.exists()) {
      await file.create(exclusive: true);
      await restrictMode(path, '600');
    }
    await file.writeAsString(
      '$line$_lineEnding',
      mode: FileMode.append,
      flush: true,
    );
  }

  /// Removes every group and other permission of [path] (octal [mode]).
  static Future<void> _restrictMode(String path, String mode) async {
    final expectedType = mode == '700'
        ? FileSystemEntityType.directory
        : FileSystemEntityType.file;
    if (await FileSystemEntity.type(path, followLinks: false) != expectedType) {
      throw const FileSystemException('Unexpected diagnostic log type.');
    }
    final stat = await FileStat.stat(path);
    if (stat.type != expectedType) {
      throw const FileSystemException('Cannot inspect diagnostic log mode.');
    }
    final target = int.parse(mode, radix: 8);
    if (stat.mode & 0x1ff == target) return;
    try {
      final result = await Process.run('/bin/chmod', [mode, path]);
      if (result.exitCode == 0) {
        final confirmed = await FileStat.stat(path);
        if (confirmed.type == expectedType && confirmed.mode & 0x1ff == target) {
          return;
        }
      }
    } on ProcessException {
      // Reported below like a refused change.
    }
    throw const FileSystemException(
      'The diagnostic log cannot be made private.',
    );
  }
}
