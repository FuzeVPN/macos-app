// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';

import '../brand_config.dart';
import 'amneziawg_models.dart';
import 'diagnostic_log.dart';
import 'diagnostics_models.dart';
import 'dns_filter.dart';
import 'models.dart';
import 'platform_features.dart';
import 'stealth_models.dart';
import 'windows_tls_trust.dart';
import 'windows_update_models.dart';
import 'wireguard_bridge.dart';

const _apiTraceZoneKey = #fuzeApiTraceRequest;
final _locationsStatusKey = Object();

extension DiagnosticLocations on ApiClient {
  /// Observe just this probe's response headers, even when reading or decoding
  /// the body fails. A parallel refresh must not affect the diagnostic.
  Future<List<Location>> diagnosticLocations(void Function(int) onStatus) =>
      runZoned(locations, zoneValues: {_locationsStatusKey: onStatus});
}

/// A deliberately small representation of an API error.
///
/// It keeps only the stable fields the UI is allowed to act upon. Raw
/// responses, credentials and VPN configuration are intentionally discarded.
class ApiException implements Exception, DiagnosticFailureDetails {
  const ApiException({
    required this.statusCode,
    required this.errorCode,
    this.retryAfterSeconds,
    this.hasRetryAfterHeader = false,
    this.serverRequestId,
    this.observedHttpStatus,
    this.localErrorCode,
    this.windowsError,
  });

  final int statusCode;
  final String errorCode;
  final int? retryAfterSeconds;
  final bool hasRetryAfterHeader;

  /// Bounded support reference returned by an AmneziaWG server failure.
  final String? serverRequestId;

  /// Null for locally synthesized transport failures, not an observed HTTP reply.
  final int? observedHttpStatus;

  /// Allowlisted local failure, never native exception text or credentials.
  final String? localErrorCode;
  final int? windowsError;

  String get diagnosticErrorCode => localErrorCode ?? errorCode;

  @override
  String get diagnosticFailureCode =>
      localErrorCode ??
      (browserAuthTraceCodes.contains(errorCode) ||
              deviceEnrollmentTraceCodes.contains(errorCode)
          ? errorCode
          : diagnosticCode(errorCode));
  @override
  int? get diagnosticWindowsError => windowsError;
  @override
  int? get diagnosticHttpStatus => observedHttpStatus;

  static const _resolverLocalCodes = <String>{
    'api_bootstrap_unavailable',
    'api_resolver_invalid_response',
    'native_bridge_unavailable',
    'native_operation_failed',
    'broker_busy',
    'broker_protocol_error',
    'broker_response_timeout',
    'broker_unavailable',
    'broker_write_failed',
    'maintenance_in_progress',
    'permission_denied',
    'runtime_owned_by_another_user',
    'runtime_detection_failed',
    'runtime_status_unavailable',
    'runtime_unavailable',
    'service_configuration_mismatch',
    'service_unavailable',
  };

  static ApiException _resolverFailure(Object error) {
    String? code;
    int? windowsError;
    if (error is PlatformException &&
        _resolverLocalCodes.contains(error.code)) {
      code = error.code;
      final details = error.details;
      final value = details is Map ? details['win32_error'] : null;
      if (value is int && value >= 0 && value <= 0xffffffff) {
        windowsError = value;
      }
    } else if (error is MissingPluginException) {
      code = 'native_bridge_unavailable';
    } else if (error is FormatException || error is TypeError) {
      code = 'api_resolver_invalid_response';
    } else if (error is TimeoutException) {
      code = 'network_timeout';
    } else {
      code = 'native_operation_failed';
    }
    return ApiException(
      statusCode: 503,
      errorCode: 'api_resolution_unavailable',
      localErrorCode: code,
      windowsError: windowsError,
    );
  }

  /// An intermediary status or an inconsistent body cannot revoke a session.
  bool get isUnauthorized =>
      statusCode == HttpStatus.unauthorized && errorCode == 'unauthorized';

  factory ApiException.fromResponse({
    required int statusCode,
    required String body,
    String? retryAfterHeader,
    int maxRetryAfterSeconds = 86400,
    bool keepServerRequestId = false,
    DateTime? now,
  }) {
    var errorCode = 'api_error';
    int? retryAfterSeconds = _retryAfter(
      retryAfterHeader,
      now: now,
      maximum: maxRetryAfterSeconds,
    );
    final hasRetryAfterHeader = retryAfterSeconds != null;
    String? serverRequestId;
    try {
      final decoded = jsonDecode(body);
      if (decoded is Map<String, dynamic>) {
        final candidate = decoded['error'];
        if (candidate is String && _isStableErrorCode(candidate)) {
          errorCode = candidate;
        }
        retryAfterSeconds ??= _retryAfterValue(
          decoded['retry_after_seconds'],
          maxRetryAfterSeconds,
        );
        final reference = decoded['request_id'];
        if (keepServerRequestId &&
            statusCode == HttpStatus.internalServerError &&
            reference is String &&
            RegExp(r'^[A-Za-z0-9_-]{1,64}$').stringMatch(reference) ==
                reference) {
          serverRequestId = reference;
        }
      }
    } catch (_) {
      // A malformed error response is still represented without retaining it.
    }
    return ApiException(
      statusCode: statusCode,
      errorCode: errorCode,
      retryAfterSeconds: retryAfterSeconds,
      hasRetryAfterHeader: hasRetryAfterHeader,
      serverRequestId: serverRequestId,
      observedHttpStatus: statusCode,
    );
  }

  static bool _isStableErrorCode(String value) =>
      RegExp(r'^[a-z0-9_]{1,64}$').hasMatch(value);

  static int? _retryAfter(
    String? value, {
    DateTime? now,
    int maximum = maxServerRetrySeconds,
  }) {
    if (value == null) return null;
    final numeric = _retryAfterValue(value, maximum);
    if (numeric != null) return numeric;
    try {
      final clock = (now ?? DateTime.now()).toUtc();
      final text = value.trim();
      var date = HttpDate.parse(text).toUtc();
      final shortYear = RegExp(
        r'^(Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), '
        r'\d{2}-[A-Za-z]{3}-(\d{2}) \d{2}:\d{2}:\d{2} GMT$',
      ).firstMatch(text);
      if (shortYear != null) {
        // Dart leaves RFC 850's two-digit year unexpanded. RFC 9110 section
        // 5.6.7 maps it to the most recent matching year at most 50 years ahead.
        final latest = DateTime.utc(
          clock.year + 50,
          clock.month,
          clock.day,
          clock.hour,
          clock.minute,
          clock.second,
          clock.millisecond,
          clock.microsecond,
        );
        var year = ((clock.year + 50) ~/ 100) * 100 + date.year;
        DateTime expand() => DateTime.utc(
          year,
          date.month,
          date.day,
          date.hour,
          date.minute,
          date.second,
        );
        var expanded = expand();
        if (expanded.isAfter(latest)) {
          year -= 100;
          expanded = expand();
        }
        date = expanded;
      }
      final difference = date.difference(clock);
      if (difference <= Duration.zero) return 0;
      // Round up so a fractional remaining second cannot resume an upload early.
      final seconds = (difference.inMicroseconds + 999999) ~/ 1000000;
      return seconds > maximum ? maximum : seconds;
    } on HttpException {
      return null;
    } on FormatException {
      return null;
    }
  }

  static int? _retryAfterValue(Object? value, int maximum) {
    if (value is String) {
      final text = value.trim();
      if (!RegExp(r'^[0-9]+$').hasMatch(text)) return null;
      final seconds = int.tryParse(text);
      // Positive overflow must not turn into a short fallback delay.
      return seconds == null || seconds > maximum ? maximum : seconds;
    }
    if (value is int) {
      return value < 0 ? null : (value > maximum ? maximum : value);
    }
    if (value is! num ||
        !value.isFinite ||
        value < 0 ||
        value != value.truncateToDouble()) {
      return null;
    }
    return value >= maximum ? maximum : value.toInt();
  }

  @override
  String toString() => retryAfterSeconds == null
      ? 'ApiException(statusCode: $statusCode, errorCode: $errorCode)'
      : 'ApiException(statusCode: $statusCode, errorCode: $errorCode, retryAfterSeconds: $retryAfterSeconds)';
}

/// A retry deadline must survive manual changes to the computer's date.
Duration Function() startRetryClock() {
  final clock = Stopwatch()..start();
  return () => clock.elapsed;
}

/// Cancels one diagnostics request without closing the shared API transport.
class DiagnosticRequestCancellation {
  final _cancelled = Completer<void>();
  void Function()? _abort;
  bool get isCancelled => _cancelled.isCompleted;
  void cancel() {
    if (isCancelled) return;
    _cancelled.complete();
    _abort?.call();
  }

  void check() {
    if (isCancelled) throw const DiagnosticsFailure('diagnostic_cancelled');
  }

  Future<T> wait<T>(Future<T> work) => Future.any([
    work,
    _cancelled.future.then<T>(
      (_) => throw const DiagnosticsFailure('diagnostic_cancelled'),
    ),
  ]);
}

class _WindowsUpdateCache {
  WindowsUpdateRelease? release;
  String? etag;
  Duration? cachedAt;
  Duration freshness = const Duration(seconds: 60);
  Future<WindowsUpdateRelease?>? request;
  bool requestRevalidates = false;
}

class ApiClient {
  ApiClient({
    HttpClient? client,
    Uri? baseUri,
    Duration connectionTimeout = const Duration(seconds: 10),
    Duration requestTimeout = const Duration(seconds: 20),
    int maxResponseBytes = 1024 * 1024,
    Future<List<String>> Function()? resolveApiAddresses,
    SecurityContext? securityContext,
    Future<Uint8List?> Function(Uint8List, String)? verifyApiCertificate,
    DateTime Function()? retryAfterClock,
    this.windowsUpdateClock,
  }) : assert(connectionTimeout > Duration.zero),
       assert(requestTimeout > Duration.zero),
       assert(maxResponseBytes > 0),
       _suppliedClient = client != null,
       _connectionTimeout = connectionTimeout,
       _initialSecurityContext = securityContext,
       _baseUri = baseUri ?? Uri.parse(baseUrl),
       _requestTimeout = requestTimeout,
       _maxResponseBytes = maxResponseBytes,
       _retryAfterClock = retryAfterClock ?? DateTime.now,
       _securityContext = securityContext {
    _verifyApiCertificate =
        verifyApiCertificate ??
        (PlatformFeatures.nativeTlsTrustRecovery &&
                _baseUri.origin == Uri.parse(baseUrl).origin &&
                securityContext == null
            ? WindowsTlsTrust().verifyApiCertificate
            : null);
    // Windows: the service resolves the API and permits these addresses
    // through its network protection. macOS: the network extension answers
    // with its loopback relay while the kill switch blocks this process.
    _resolveApiAddresses =
        resolveApiAddresses ??
        (PlatformFeatures.nativeApiResolver &&
                _baseUri.origin == Uri.parse(baseUrl).origin
            ? WireGuardBridge().resolveApiAddresses
            : null);
    _client = _configured(client ?? HttpClient(context: securityContext));
  }

  HttpClient _configured(HttpClient client) {
    client.connectionTimeout = _connectionTimeout;
    if (_resolveApiAddresses != null) {
      // HTTP(S)_PROXY and NO_PROXY are ignored for the API, as they already
      // are for update downloads: HttpClient's default findProxy reads them
      // and then hands the factory below a proxy, which it must refuse, so a
      // proxy variable made the API unreachable. Going direct is also the
      // only secure option: the API address comes from the native,
      // tunnel-aware resolver and the network protection permits this
      // process, whereas a proxy (often on the local network) would sit
      // outside the tunnel and see every request's destination.
      client.findProxy = (_) => 'DIRECT';
      // HttpClient's custom connection factory owns TLS as well as TCP.
      // Connect to a native-resolved IP, then authenticate the ORIGINAL URI
      // hostname with RawSecureSocket.secure (including SNI). Never accept an
      // invalid certificate or fall back to the shared Windows DNS resolver.
      client.connectionFactory = (uri, proxyHost, proxyPort) async {
        if (uri.origin != _baseUri.origin ||
            uri.scheme != 'https' ||
            proxyHost != null ||
            proxyPort != null) {
          throw const ApiException(
            statusCode: 502,
            errorCode: 'api_transport_unsupported',
          );
        }
        final attempt = _ResolvedApiConnection(
          uri: uri,
          resolve: _resolvedAddresses,
          resolvedBefore: _keepsAddresses,
          context: _securityContext,
          timeout: _connectionTimeout,
          onFailure: invalidateBootstrapCache,
          now: _retryAfterClock,
          onDateRejected: () => _noteClock(wrong: true),
          recoverTlsTrust: _verifyApiCertificate == null
              ? null
              : (certificate) => _recoverApiTlsTrust(certificate, uri.host),
        );
        final socket = attempt.connect();
        // A resolver may fail in the microtask that precedes HttpClient's
        // subscription to the returned ConnectionTask. Observe that future
        // immediately while preserving the same error for HttpClient.
        unawaited(
          socket.then<void>((_) {}, onError: (Object _, StackTrace _) {}),
        );
        return ConnectionTask.fromSocket(socket, attempt.cancel);
      };
    }
    return client;
  }

  static const baseUrl = BrandConfig.apiBaseUrl;
  late HttpClient _client;
  // A client the caller supplied is the caller's to replace.
  final bool _suppliedClient;
  final Duration _connectionTimeout;
  final SecurityContext? _initialSecurityContext;
  final Uri _baseUri;
  final Duration _requestTimeout;
  final int _maxResponseBytes;
  final DateTime Function() _retryAfterClock;
  final _responseClocks = Expando<Stopwatch>();
  // Keep the time of this response independent of parallel requests and of
  // wall-clock adjustments made while its body is being read.
  final _responseDates = Expando<({DateTime at, Stopwatch age})>();
  ({DateTime at, Stopwatch age})? _serverTime;
  final _responseRequestIds = Expando<int>();
  SecurityContext? _securityContext;
  Future<Uint8List?> Function(Uint8List, String)? _verifyApiCertificate;
  Future<SecurityContext?>? _tlsTrustRecovery;
  bool _closed = false;
  Future<List<String>> Function()? _resolveApiAddresses;
  Future<List<_ApiEndpoint>>? _addressResolution;
  Stopwatch? _addressAge;
  int _addressGeneration = 0;
  final Duration Function()? windowsUpdateClock;

  /// Asked once when an authenticated request is answered 401 unauthorized:
  /// a token it returns is used for a single retry of that request.
  Future<String?> Function(String rejectedToken)? retryTokenAfterUnauthorized;
  Duration? _serverClockOffset;

  /// How far the API's clock is ahead of this computer's, from the date of
  /// its last answer. Null before the first one.
  Duration? get serverClockOffset => _serverClockOffset;
  ({DateTime at, Stopwatch age, bool wrong})? _clockCheck;

  /// Whether the last exchange with the service showed a wrong date on this
  /// computer: more than five minutes away from that of the answer, or outside
  /// the validity of the certificate. Unknown again once the date was changed,
  /// or the computer slept, until the next exchange.
  bool get clockLooksWrong {
    final check = _clockCheck;
    if (check == null || !check.wrong) return false;
    final elapsed = _retryAfterClock().difference(check.at);
    return (elapsed - check.age.elapsed).abs() < const Duration(minutes: 1);
  }

  void _noteClock({required bool wrong}) => _clockCheck = (
    at: _retryAfterClock(),
    age: Stopwatch()..start(),
    wrong: wrong,
  );
  final Stopwatch _windowsUpdateLifetime = Stopwatch()..start();
  final _windowsUpdateCaches = <String, _WindowsUpdateCache>{};

  Duration get _windowsUpdateNow =>
      windowsUpdateClock?.call() ?? _windowsUpdateLifetime.elapsed;

  /// Public release discovery. It never reads or changes account credentials.
  Future<WindowsUpdateRelease?> latestWindowsUpdate({
    String arch = 'x64',
    String channel = 'stable',
    WindowsUpdatePackage package = WindowsUpdatePackage.installer,
    bool revalidate = false,
  }) async {
    if (!const {'x64', 'arm64'}.contains(arch)) {
      throw const FormatException('Unsupported Windows update architecture.');
    }
    if (!const {'stable', 'beta'}.contains(channel)) {
      throw const FormatException('Unsupported Windows update channel.');
    }
    final cache = _windowsUpdateCaches.putIfAbsent(
      '$arch/$channel/${package.name}',
      _WindowsUpdateCache.new,
    );
    final cachedAt = cache.cachedAt;
    final age = cachedAt == null ? null : _windowsUpdateNow - cachedAt;
    if (!revalidate &&
        age != null &&
        age >= Duration.zero &&
        age < cache.freshness) {
      return cache.release;
    }
    final running = cache.request;
    if (running != null) {
      if (!revalidate || cache.requestRevalidates) return running;
      // A safety revalidation must not be satisfied by an ordinary in-flight
      // request that an intermediary could serve from its own cache.
      try {
        await running;
      } catch (_) {}
      return latestWindowsUpdate(
        arch: arch,
        channel: channel,
        package: package,
        revalidate: true,
      );
    }
    cache.requestRevalidates = revalidate;
    final request = _fetchWindowsUpdate(
      cache: cache,
      arch: arch,
      channel: channel,
      package: package,
      revalidate: revalidate,
    );
    cache.request = request;
    try {
      return await request;
    } finally {
      if (identical(cache.request, request)) {
        cache.request = null;
      }
    }
  }

  void _clearWindowsUpdateCache(_WindowsUpdateCache cache) {
    cache.release = null;
    cache.etag = null;
    cache.cachedAt = null;
    cache.freshness = const Duration(seconds: 60);
  }

  Future<WindowsUpdateRelease?> _fetchWindowsUpdate({
    required _WindowsUpdateCache cache,
    required String arch,
    required String channel,
    required WindowsUpdatePackage package,
    required bool revalidate,
  }) async {
    final previous = cache.release;
    final previousEtag = cache.etag;
    try {
      final response = await _request(
        'GET',
        '/v1/updates/windows/latest?arch=$arch&channel=$channel'
            '&package=${package.name}',
        cacheControl: revalidate ? 'no-cache' : 'max-age=60',
        ifNoneMatch: previousEtag,
        allowNotModified: true,
      );
      final body = await _readResponseBody(response);
      final etag = response.headers.value(HttpHeaders.etagHeader);
      if (etag != null &&
          (etag.length > 512 ||
              !RegExp(r'^(W/)?"[\x21\x23-\x7e]*"$').hasMatch(etag))) {
        throw const FormatException('Invalid update ETag.');
      }
      late final WindowsUpdateRelease release;
      if (response.statusCode == HttpStatus.notModified) {
        if (previous == null ||
            previousEtag == null ||
            body.isNotEmpty ||
            (etag != null &&
                etag.replaceFirst(RegExp(r'^W/'), '') !=
                    previousEtag.replaceFirst(RegExp(r'^W/'), ''))) {
          throw const FormatException(
            'Unexpected update revalidation response.',
          );
        }
        release = previous;
      } else {
        if (response.statusCode != HttpStatus.ok) {
          throw const FormatException('Invalid update response status.');
        }
        final decoded = jsonDecode(body);
        if (decoded is! Map<String, dynamic>) {
          throw const FormatException('Invalid update manifest.');
        }
        release = WindowsUpdateRelease.fromJson(decoded, package: package);
      }
      final cacheDirectives = _cacheDirectives(response);
      if (cacheDirectives.contains('no-store')) {
        _clearWindowsUpdateCache(cache);
      } else {
        cache.release = release;
        cache.etag =
            etag ??
            (response.statusCode == HttpStatus.notModified
                ? previousEtag
                : null);
        cache.cachedAt = _windowsUpdateNow;
        // A response may already have spent part of its lifetime in a CDN.
        // Do not add another full minute after receiving an aged response.
        var seconds = cacheDirectives.contains('no-cache') ? 0 : 60;
        for (final directive in cacheDirectives) {
          if (!directive.startsWith('max-age=')) continue;
          final maximum = int.tryParse(directive.substring(8));
          if (maximum == null || maximum < 0) {
            seconds = 0;
          } else if (maximum < seconds) {
            seconds = maximum;
          }
        }
        final ageHeader = response.headers.value(HttpHeaders.ageHeader);
        final responseAge = ageHeader == null ? 0 : int.tryParse(ageHeader);
        seconds = responseAge == null || responseAge < 0
            ? 0
            : (seconds - responseAge).clamp(0, 60);
        cache.freshness = Duration(seconds: seconds);
      }
      return release;
    } on ApiException catch (error) {
      _clearWindowsUpdateCache(cache);
      if (error.statusCode == HttpStatus.notFound &&
          error.errorCode == 'update_not_available') {
        cache.cachedAt = _windowsUpdateNow;
        return null;
      }
      rethrow;
    } catch (_) {
      _clearWindowsUpdateCache(cache);
      rethrow;
    }
  }

  void invalidateBootstrapCache() {
    _addressGeneration++;
    _addressResolution = null;
    _addressAge = null;
  }

  /// Makes the next requests open their own connection. One kept from before
  /// a tunnel started, stopped or was suspended still has the previous path's
  /// source address: its packets can be dropped without an error, and a
  /// request sent on it would only end by its timeout.
  ///
  /// Requests already sent keep their connection until they are answered, as
  /// closing it would leave the outcome of a change of state unknown.
  void resetConnections() {
    if (_closed || _suppliedClient) return;
    final previous = _client;
    _client = _configured(HttpClient(context: _initialSecurityContext));
    previous.close();
  }

  /// Nothing has been sent while a connection opens: a request whose
  /// connection [resetConnections] cancelled opens another one.
  Future<HttpClientRequest> _open(String method, Uri uri) async {
    while (true) {
      final client = _client;
      try {
        return await client.openUrl(method, uri);
      } catch (_) {
        if (_closed || identical(client, _client)) rethrow;
      }
    }
  }

  void close() {
    _closed = true;
    _client.close(force: true);
  }

  Future<SecurityContext?> _recoverApiTlsTrust(
    Uint8List certificate,
    String hostname,
  ) {
    if (_closed) return Future.value();
    final pending = _tlsTrustRecovery;
    if (pending != null) return pending;
    final recovery = () async {
      final traceId = Zone.current[_apiTraceZoneKey] as int?;
      final timer = Stopwatch()..start();
      unawaited(
        DiagnosticLog.record(
          area: 'api_transport',
          event: 'windows_trust_started',
          stage: 'windows_certificate_verification',
          requestId: traceId,
        ),
      );
      try {
        final anchor = await _verifyApiCertificate!(
          certificate,
          hostname,
        ).timeout(_requestTimeout);
        if (_closed || anchor == null) {
          unawaited(
            DiagnosticLog.record(
              area: 'api_transport',
              event: 'windows_trust_rejected',
              stage: 'windows_certificate_verification',
              requestId: traceId,
              durationMs: timer.elapsedMilliseconds,
            ),
          );
          return null;
        }
        if (anchor.isEmpty || anchor.length > 65536) {
          throw const FormatException('Invalid Windows trust anchor.');
        }
        final encoded = base64Encode(anchor);
        final pem = StringBuffer('-----BEGIN CERTIFICATE-----\n');
        for (var offset = 0; offset < encoded.length; offset += 64) {
          final end = offset + 64 < encoded.length
              ? offset + 64
              : encoded.length;
          pem.writeln(encoded.substring(offset, end));
        }
        pem.writeln('-----END CERTIFICATE-----');
        // Only an anchor returned after strict Windows chain/SSL policy
        // verification is added. The rejected server certificate is never
        // trusted directly, and the next TLS handshake still checks its chain
        // and original hostname with Dart's ordinary certificate verifier.
        final refreshed = SecurityContext(withTrustedRoots: true)
          ..setTrustedCertificatesBytes(utf8.encode(pem.toString()));
        _securityContext = refreshed;
        unawaited(
          DiagnosticLog.record(
            area: 'api_transport',
            event: 'windows_trust_completed',
            stage: 'windows_certificate_verification',
            requestId: traceId,
            durationMs: timer.elapsedMilliseconds,
          ),
        );
        return refreshed;
      } catch (error) {
        unawaited(
          DiagnosticLog.recordFailure(
            area: 'api_transport',
            event: 'windows_trust_failed',
            stage: 'windows_certificate_verification',
            error: error,
            requestId: traceId,
            durationMs: timer.elapsedMilliseconds,
          ),
        );
        return null;
      }
    }();
    _tlsTrustRecovery = recovery;
    unawaited(
      recovery.then<void>((_) {
        if (identical(_tlsTrustRecovery, recovery)) _tlsTrustRecovery = null;
      }),
    );
    return recovery;
  }

  bool get _keepsAddresses {
    final age = _addressAge;
    return _addressResolution != null &&
        age != null &&
        age.elapsed < const Duration(seconds: 30);
  }

  Future<List<_ApiEndpoint>> _resolvedAddresses() {
    final traceId = Zone.current[_apiTraceZoneKey] as int?;
    if (_keepsAddresses) {
      unawaited(
        DiagnosticLog.record(
          area: 'api_transport',
          event: 'resolver_cache_hit',
          stage: 'native_resolution',
          requestId: traceId,
        ),
      );
      return _addressResolution!;
    }
    final generation = _addressGeneration;
    final resolving = () async {
      final timer = Stopwatch()..start();
      unawaited(
        DiagnosticLog.record(
          area: 'api_transport',
          event: 'native_resolution_started',
          stage: 'native_resolution',
          requestId: traceId,
        ),
      );
      try {
        final values = await _resolveApiAddresses!().timeout(_requestTimeout);
        if (values.length > 16) {
          throw const FormatException('Invalid API address list.');
        }
        if (values.isEmpty && generation == _addressGeneration) {
          // Exclusive native signal: no VPN runtime exists, so normal DNS is
          // safe and login must not start a privileged service. Never cache
          // this absence across a later protection/connection operation.
          _addressAge = null;
        }
        final addresses = <_ApiEndpoint>[];
        final seen = <String>{};
        for (final value in values) {
          final endpoint = _ApiEndpoint.tryParse(value);
          if (endpoint == null) {
            throw const FormatException('Invalid API address.');
          }
          if (seen.add(endpoint.key)) addresses.add(endpoint);
        }
        unawaited(
          DiagnosticLog.record(
            area: 'api_transport',
            event: 'native_resolution_completed',
            stage: 'native_resolution',
            requestId: traceId,
            durationMs: timer.elapsedMilliseconds,
            count: addresses.length,
          ),
        );
        return addresses;
      } catch (error) {
        unawaited(
          DiagnosticLog.recordFailure(
            area: 'api_transport',
            event: 'native_resolution_failed',
            error: error,
            stage: 'native_resolution',
            requestId: traceId,
            durationMs: timer.elapsedMilliseconds,
          ),
        );
        if (generation == _addressGeneration) invalidateBootstrapCache();
        throw ApiException._resolverFailure(error);
      }
    }();
    _addressAge = Stopwatch()..start();
    _addressResolution = resolving;
    return resolving;
  }

  Future<AuthSession> login({
    required String email,
    required String password,
  }) async {
    final response = await _request(
      'POST',
      '/v1/auth/login',
      body: {'email': email, 'password': password},
    );
    final body = await _readJsonObject(response);
    return AuthSession.fromJson(body);
  }

  /// Exchanges a one-use browser code for the same account session used by
  /// email sign-in. The request has no bearer, cookies or client secret.
  Future<AuthSession> exchangeWindowsBrowserCode({
    required String code,
    required Uri redirectUri,
    required String codeVerifier,
  }) async {
    var canonicalCode = false;
    try {
      canonicalCode =
          RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(code) &&
          base64Url.decode('$code=').length == 32 &&
          base64Url.encode(base64Url.decode('$code=')).replaceAll('=', '') ==
              code;
    } on FormatException {
      // Retain no rejected input in the error or diagnostic record.
    }
    if (!canonicalCode ||
        RegExp(r'^[A-Za-z0-9._~-]{43,128}$').stringMatch(codeVerifier) !=
            codeVerifier ||
        redirectUri.scheme != 'http' ||
        redirectUri.host != '127.0.0.1' ||
        redirectUri.userInfo.isNotEmpty ||
        redirectUri.port < 1024 ||
        redirectUri.port > 65535 ||
        redirectUri.path != '/auth/callback' ||
        redirectUri.hasQuery ||
        redirectUri.hasFragment) {
      throw const ApiException(
        statusCode: 400,
        errorCode: 'desktop_auth_invalid_request',
      );
    }
    final response = await _request(
      'POST',
      '/v1/auth/desktop/token',
      body: {
        'client_id': BrandConfig.desktopBrowserClientId,
        'code': code,
        'redirect_uri': redirectUri.toString(),
        'code_verifier': codeVerifier,
      },
    );
    if (response.statusCode != HttpStatus.created) {
      await _readResponseBody(response);
      throw ApiException(
        statusCode: 502,
        errorCode: 'browser_auth_invalid_response',
        observedHttpStatus: response.statusCode,
      );
    }
    try {
      final body = await _readJsonObject(response);
      if (parseApiInstant(body['expires_at']) == null) {
        throw const FormatException('Invalid browser session response.');
      }
      return AuthSession.fromJson(body);
    } on FormatException {
      throw ApiException(
        statusCode: 502,
        errorCode: 'browser_auth_invalid_response',
        observedHttpStatus: response.statusCode,
      );
    } on TypeError {
      throw ApiException(
        statusCode: 502,
        errorCode: 'browser_auth_invalid_response',
        observedHttpStatus: response.statusCode,
      );
    }
  }

  Future<List<Location>> locations() async {
    final response = await _request('GET', '/v1/locations');
    final body = await _readJsonObject(response);
    return (body['locations'] as List)
        .map((item) => Location.fromJson(item as Map<String, dynamic>))
        .where((location) => location.supportedProtocols.isNotEmpty)
        .toList();
  }

  Future<StealthAvailability> getStealth(String token) async {
    final response = await _request('GET', '/v1/me/stealth', token: token);
    return _readProfileObject(
      response,
      statuses: const {HttpStatus.ok},
      errorCode: 'invalid_stealth_availability',
      decode: StealthAvailability.fromJson,
    );
  }

  Future<StealthGrant> requestStealth(
    String token, {
    required String deviceId,
    required String engineVersion,
  }) async {
    if (!validStealthRequest(deviceId, engineVersion)) {
      throw const ApiException(
        statusCode: HttpStatus.badRequest,
        errorCode: 'invalid_stealth_request',
      );
    }
    final response = await _request(
      'POST',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/stealth',
      token: token,
      body: {'transports': stealthTransports, 'engine_version': engineVersion},
    );
    return _readProfileObject(
      response,
      statuses: const {HttpStatus.ok},
      errorCode: 'invalid_stealth_grant',
      decode: (body) => StealthGrant.fromJson(body, expectedDeviceId: deviceId),
    );
  }

  Future<AmneziaWgProfile> createAmneziaWgDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) => _enrollAmneziaWg(
    token: token,
    publicKey: publicKey,
    locationId: locationId,
    name: name,
    dualStack: dualStack,
  );

  Future<AmneziaWgProfile> attachAmneziaWgProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    required String locationId,
    bool dualStack = false,
  }) => _enrollAmneziaWg(
    token: token,
    publicKey: publicKey,
    locationId: locationId,
    deviceId: deviceId,
    dualStack: dualStack,
  );

  Future<AmneziaWgProfile> _enrollAmneziaWg({
    required String token,
    required String publicKey,
    required String locationId,
    required bool dualStack,
    String? deviceId,
    String? name,
  }) async {
    if (!isAmneziaWgKey(publicKey)) {
      throw const ApiException(
        statusCode: HttpStatus.badRequest,
        errorCode: 'invalid_device',
      );
    }
    final response = await _request(
      'POST',
      deviceId == null ? '/v1/devices' : _amneziaWgProfilePath(deviceId),
      token: token,
      body: {
        if (name != null) 'name': name,
        if (deviceId == null) ...{
          'protocol': 'amneziawg',
          'location_id': locationId,
        },
        'public_key': publicKey,
        'protocol_version': amneziaWgProtocolVersion,
        'ip_families': dualStack
            ? amneziaWgDualStackIpFamilies
            : const [amneziaWgIpFamily],
      },
    );
    return _readAmneziaWgProfile(
      response,
      expectedDeviceId: deviceId,
      expectedLocationId: locationId,
      enrolling: true,
    );
  }

  Future<AmneziaWgProfile> getAmneziaWgProfile({
    required String token,
    required String deviceId,
    String? locationId,
  }) async {
    final response = await _request(
      'GET',
      _amneziaWgProfilePath(deviceId),
      token: token,
    );
    return _readAmneziaWgProfile(
      response,
      expectedDeviceId: deviceId,
      expectedLocationId: locationId,
    );
  }

  Future<void> revokeAmneziaWgProfile({
    required String token,
    required String deviceId,
  }) async {
    final response = await _request(
      'DELETE',
      _amneziaWgProfilePath(deviceId),
      token: token,
    );
    await _readResponseBody(response);
    if (response.statusCode != HttpStatus.noContent ||
        !_hasNoStore(response)) {
      throw _invalidProfileResponse(response, 'invalid_amneziawg_profile');
    }
  }

  static String _amneziaWgProfilePath(String deviceId) =>
      '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/amneziawg';

  Future<AmneziaWgProfile> _readAmneziaWgProfile(
    HttpClientResponse response, {
    required String? expectedDeviceId,
    required String? expectedLocationId,
    bool enrolling = false,
  }) async {
    return _readProfileObject(
      response,
      statuses: enrolling
          ? const {HttpStatus.ok, HttpStatus.created, HttpStatus.accepted}
          : const {HttpStatus.ok},
      errorCode: 'invalid_amneziawg_profile',
      decode: (body) {
        final retryAfter = ApiException._retryAfter(
          response.headers.value(HttpHeaders.retryAfterHeader),
          now: _retryAfterNow(response),
        );
        final profile = AmneziaWgProfile.fromJson(
          body,
          expectedDeviceId: expectedDeviceId,
          expectedLocationId: expectedLocationId,
          retryAfterSeconds: retryAfter ?? 2,
          createdByRequest:
              enrolling && response.statusCode == HttpStatus.created,
        );
        if (response.statusCode == HttpStatus.accepted) {
          if (profile.ready ||
              retryAfter == null ||
              response.headers.value(HttpHeaders.locationHeader) !=
                  _amneziaWgProfilePath(profile.deviceId)) {
            throw const FormatException();
          }
        } else if (enrolling && !profile.ready) {
          throw const FormatException();
        }
        return profile;
      },
    );
  }

  Future<T> _readProfileObject<T>(
    HttpClientResponse response, {
    required Set<int> statuses,
    required String errorCode,
    required T Function(Map<String, dynamic>) decode,
  }) async {
    try {
      final body = await _readJsonObject(response);
      if (statuses.contains(response.statusCode) && _hasNoStore(response)) {
        return decode(body);
      }
    } on FormatException {
      // Parsing errors must never expose the response or any tunnel secret.
    } on TypeError {
      // A response without a JSON object is equally invalid.
    } on HttpException {
      // Multiple incompatible header values are malformed.
    }
    throw _invalidProfileResponse(response, errorCode);
  }

  static ApiException _invalidProfileResponse(
    HttpClientResponse response,
    String errorCode,
  ) => ApiException(
    statusCode: HttpStatus.badGateway,
    errorCode: errorCode,
    observedHttpStatus: response.statusCode,
  );

  Future<DeviceConfiguration> registerDevice({
    required String token,
    required String name,
    required String publicKey,
    required String locationId,
    List<IpFamily>? ipFamilies,
  }) async {
    final response = await _request(
      'POST',
      '/v1/devices',
      token: token,
      body: {
        'name': name,
        'public_key': publicKey,
        'location_id': locationId,
        if (ipFamilies != null)
          'ip_families': ipFamilies.map((family) => family.apiValue).toList(),
      },
    );
    return _readWireGuardConfiguration(response, ipFamilies: ipFamilies);
  }

  Future<DeviceConfiguration> attachWireGuardProfile({
    required String token,
    required String deviceId,
    required String publicKey,
    List<IpFamily>? ipFamilies,
  }) async {
    final response = await _request(
      'POST',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/wireguard',
      token: token,
      body: {
        'public_key': publicKey,
        if (ipFamilies != null)
          'ip_families': ipFamilies.map((family) => family.apiValue).toList(),
      },
    );
    if ((response.statusCode != HttpStatus.ok &&
            response.statusCode != HttpStatus.created) ||
        !_hasNoStore(response)) {
      await _readResponseBody(response);
      throw const ApiException(
        statusCode: HttpStatus.badGateway,
        errorCode: 'invalid_device_configuration',
      );
    }
    return _readWireGuardConfiguration(
      response,
      ipFamilies: ipFamilies,
      expectedDeviceId: deviceId,
    );
  }

  Future<DeviceConfiguration> _readWireGuardConfiguration(
    HttpClientResponse response, {
    List<IpFamily>? ipFamilies,
    String? expectedDeviceId,
  }) async {
    final body = await _readJsonObject(response);
    try {
      final configuration = DeviceConfiguration.fromJson(body);
      if (expectedDeviceId != null &&
          configuration.deviceId != expectedDeviceId) {
        throw const FormatException('Appareil WireGuard inattendu.');
      }
      if (ipFamilies?.contains(IpFamily.ipv6) == true &&
          !configuration.supportsIpv6) {
        throw const FormatException('Configuration double pile absente.');
      }
      return configuration;
    } on FormatException {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_device_configuration',
      );
    } on TypeError {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_device_configuration',
      );
    }
  }

  Future<DeviceList> devices(String token) async {
    final response = await _request('GET', '/v1/devices', token: token);
    final body = await _readJsonObject(response);
    return DeviceList.fromJson(body);
  }

  Future<void> revokeDevice({
    required String token,
    required String deviceId,
  }) async {
    final response = await _request(
      'DELETE',
      '/v1/devices/${Uri.encodeComponent(deviceId)}',
      token: token,
    );
    await _readResponseBody(response);
  }

  Future<LocationMigration> startLocationMigration({
    required String token,
    required String deviceId,
    required String locationId,
  }) async {
    final response = await _request(
      'POST',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/location-migrations',
      token: token,
      body: {'location_id': locationId},
    );
    if (response.statusCode != HttpStatus.ok &&
        response.statusCode != HttpStatus.accepted) {
      await _readResponseBody(response);
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_migration_response',
      );
    }
    return _readLocationMigration(response, expectedDeviceId: deviceId);
  }

  Future<LocationMigration> getLocationMigration({
    required String token,
    required String deviceId,
    required String migrationId,
  }) async {
    final response = await _request(
      'GET',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/location-migrations/${Uri.encodeComponent(migrationId)}',
      token: token,
    );
    if (response.statusCode != HttpStatus.ok) {
      await _readResponseBody(response);
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_migration_response',
      );
    }
    return _readLocationMigration(response, expectedDeviceId: deviceId);
  }

  Future<LocationMigration> _readLocationMigration(
    HttpClientResponse response, {
    required String expectedDeviceId,
  }) async {
    if (!_hasNoStore(response)) {
      await _readResponseBody(response);
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_migration_response',
      );
    }
    try {
      final decoded = jsonDecode(await _readResponseBody(response));
      if (decoded is! Map<String, dynamic>) {
        throw const FormatException();
      }
      return LocationMigration.fromJson(
        decoded,
        expectedDeviceId: expectedDeviceId,
        retryAfterSeconds: ApiException._retryAfter(
          response.headers.value(HttpHeaders.retryAfterHeader),
          now: _retryAfterNow(response),
        ),
      );
    } on FormatException {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_migration_response',
      );
    } on TypeError {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_migration_response',
      );
    }
  }

  Future<DeviceProfiles> deviceProfiles({
    required String token,
    required String deviceId,
  }) async {
    final response = await _request(
      'GET',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles',
      token: token,
    );
    final body = await _readJsonObject(response);
    return DeviceProfiles.fromJson(body);
  }

  Future<OpenVpnActivation> createOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) => _openVpnActivation(
    path: '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/openvpn',
    token: token,
    csrPem: csrPem,
    expectedDeviceId: deviceId,
    ipFamilies: ipFamilies,
  );

  Future<OpenVpnActivation> renewOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
  }) => _openVpnActivation(
    path: '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/openvpn/renew',
    token: token,
    csrPem: csrPem,
    expectedDeviceId: deviceId,
    ipFamilies: ipFamilies,
  );

  Future<void> revokeOpenVpnProfile({
    required String token,
    required String deviceId,
  }) async {
    final response = await _request(
      'DELETE',
      '/v1/devices/${Uri.encodeComponent(deviceId)}/profiles/openvpn',
      token: token,
    );
    await _readResponseBody(response);
  }

  Future<OpenVpnActivation> _openVpnActivation({
    required String path,
    required String token,
    required String csrPem,
    required String expectedDeviceId,
    List<IpFamily>? ipFamilies,
  }) async {
    final response = await _request(
      'POST',
      path,
      token: token,
      body: {
        'csr_pem': csrPem,
        if (ipFamilies != null)
          'ip_families': ipFamilies.map((family) => family.apiValue).toList(),
      },
    );
    if (response.statusCode != HttpStatus.created ||
        !_hasNoStore(response)) {
      await _readResponseBody(response);
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_activation_response',
      );
    }
    final body = await _readJsonObject(response);
    try {
      final activation = OpenVpnActivation.fromJson(
        body,
        expectedDeviceId: expectedDeviceId,
      );
      if (ipFamilies?.contains(IpFamily.ipv6) == true &&
          !activation.supportsIpv6) {
        throw const FormatException('Activation double pile absente.');
      }
      return activation;
    } on FormatException {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_activation_response',
      );
    } on TypeError {
      throw const ApiException(
        statusCode: 502,
        errorCode: 'invalid_activation_response',
      );
    }
  }

  // Cache-Control is a list, whether sent as one line or several. A comma
  // inside a quoted field-name list does not start a new directive.
  static List<String> _cacheDirectives(HttpClientResponse response) {
    final lines = response.headers[HttpHeaders.cacheControlHeader];
    if (lines == null) return const [];
    final value = lines.join(',').toLowerCase();
    final directives = <String>[];
    var quoted = false;
    var start = 0;
    for (var i = 0; i < value.length; i++) {
      if (quoted && value[i] == '\\') {
        i++; // Quoted pair.
      } else if (value[i] == '"') {
        quoted = !quoted;
      } else if (!quoted && value[i] == ',') {
        directives.add(value.substring(start, i).trim());
        start = i + 1;
      }
    }
    directives.add(value.substring(start).trim());
    return directives;
  }

  static bool _hasNoStore(HttpClientResponse response) =>
      _cacheDirectives(response).contains('no-store');

  /// Converts a classic session ([upgrade], with its access token) or renews
  /// a renewable one (with its refresh token). Every retry of one operation
  /// sends the same [requestId].
  Future<SessionTokens> rotateSession({
    required bool upgrade,
    required String token,
    required String requestId,
  }) async {
    final response = await _request(
      'POST',
      upgrade ? '/v1/auth/session/upgrade' : '/v1/auth/session/refresh',
      token: token,
      body: {'request_id': requestId},
      retryUnauthorized: false,
    );
    try {
      return SessionTokens.fromJson(await _readJsonObject(response));
    } on FormatException {
      throw ApiException(
        statusCode: HttpStatus.badGateway,
        errorCode: 'invalid_api_response',
        observedHttpStatus: response.statusCode,
      );
    } on TypeError {
      throw ApiException(
        statusCode: HttpStatus.badGateway,
        errorCode: 'invalid_api_response',
        observedHttpStatus: response.statusCode,
      );
    }
  }

  /// Ends a renewable session with its refresh token: no body, idempotent.
  Future<void> logout(String refreshToken) async {
    final response = await _request(
      'POST',
      '/v1/auth/logout',
      token: refreshToken,
      retryUnauthorized: false,
    );
    await _readResponseBody(response);
  }

  /// Sends a new confirmation e-mail. An already confirmed account also gets
  /// 204; a recent request gets 429 with the server's waiting time.
  Future<void> resendVerificationEmail(String token) async {
    final response = await _request(
      'POST',
      '/v1/auth/email/resend',
      token: token,
    );
    await _readResponseBody(response);
  }

  Future<UserProfile> me(String token) async {
    final response = await _request('GET', '/v1/me', token: token);
    final body = await _readJsonObject(response);
    // A verified profile becomes the saved device owner, including at launch
    // before the native account validation of an interactive sign-in.
    final id = body['user_id'];
    if (id is! String || !RegExp(r'^[A-Za-z0-9_-]{1,128}$').hasMatch(id)) {
      throw _invalidProfileResponse(response, 'invalid_api_response');
    }
    return UserProfile.fromJson(body);
  }

  Future<DnsFilterSettings> dnsFilter(String token) async {
    final response = await _request('GET', '/v1/me/dns-filter', token: token);
    return DnsFilterSettings.fromJson(await _readJsonObject(response));
  }

  /// Idempotent. The answer has the same form as [dnsFilter].
  Future<DnsFilterSettings> setAdBlocking({
    required String token,
    required bool enabled,
  }) async {
    final response = await _request(
      'PUT',
      '/v1/me/dns-filter',
      token: token,
      body: {'ad_blocking': enabled},
    );
    return DnsFilterSettings.fromJson(await _readJsonObject(response));
  }

  Future<Subscription> subscription(String token) async {
    final response = await _request(
      'GET',
      '/v1/billing/subscription',
      token: token,
    );
    try {
      return Subscription.fromJson(await _readJsonObject(response));
    } on FormatException {
      throw const ApiException(
        statusCode: HttpStatus.badGateway,
        errorCode: 'subscription_response_invalid',
      );
    } on TypeError {
      throw const ApiException(
        statusCode: HttpStatus.badGateway,
        errorCode: 'subscription_response_invalid',
      );
    }
  }

  Future<DiagnosticReceipt> submitDiagnostic({
    required String token,
    required FrozenDiagnosticReport report,
    DiagnosticRequestCancellation? cancellation,
  }) async {
    final cancel = cancellation ?? DiagnosticRequestCancellation();
    cancel.check();
    if (token.isEmpty) {
      throw const DiagnosticsFailure('diagnostic_session_required');
    }
    try {
      final response = await _request(
        'POST',
        '/v1/diagnostics',
        token: token,
        bodyBytes: report.bytes,
        cancellation: cancel,
      );
      final body = await _readJsonObject(response, cancellation: cancel);
      cancel.check();
      return DiagnosticReceipt.fromJson(
        body,
        expectedClientId: report.reportId,
        httpStatus: response.statusCode,
      );
    } catch (_) {
      cancel.check();
      rethrow;
    } finally {
      cancel._abort = null;
    }
  }

  Future<HttpClientResponse> _request(
    String method,
    String path, {
    String? token,
    Map<String, dynamic>? body,
    Uint8List? bodyBytes,
    DiagnosticRequestCancellation? cancellation,
    String cacheControl = 'no-store',
    String? ifNoneMatch,
    bool allowNotModified = false,
    bool retryUnauthorized = true,
  }) {
    final traceId = DiagnosticLog.nextRequestId();
    final timer = Stopwatch()..start();
    // A fixed route category identifies the operation without exposing paths,
    // query parameters, device/account identifiers or authentication data.
    final category = switch (path.split('?').first) {
      '/v1/locations' => 'locations',
      '/v1/updates/windows/latest' => 'update_manifest',
      '/v1/billing/subscription' => 'subscription',
      '/v1/auth/login' => 'login',
      '/v1/auth/desktop/token' => 'browser_auth_token',
      '/v1/me' => 'account',
      '/v1/devices' => 'devices',
      '/v1/diagnostics' => 'diagnostic_report',
      final route when route.startsWith('/v1/devices/') => 'device_operation',
      _ => 'other',
    };
    return runZoned(() async {
      unawaited(
        DiagnosticLog.record(
          area: 'api_request',
          event: 'started',
          code: category,
          stage: 'request',
          requestId: traceId,
        ),
      );
      Future<HttpClientResponse> attempt(String? bearer) => _requestImpl(
        method,
        path,
        token: bearer,
        body: body,
        bodyBytes: bodyBytes,
        cancellation: cancellation,
        cacheControl: cacheControl,
        ifNoneMatch: ifNoneMatch,
        allowNotModified: allowNotModified,
      );
      Future<HttpClientResponse> send(String? bearer) async {
        try {
          return await attempt(bearer);
        } on HttpException catch (error) {
          // dart:io reports this when a kept-alive connection is closed under
          // the request, as happens to one opened before a tunnel changed the
          // routes. That connection is gone, and a read is safe to repeat:
          // once. A request that changes state is never sent twice.
          if (method != 'GET') rethrow;
          cancellation?.check();
          unawaited(
            DiagnosticLog.recordFailure(
              area: 'api_request',
              event: 'attempt_failed',
              error: error,
              stage: 'request',
              requestId: traceId,
              durationMs: timer.elapsedMilliseconds,
            ),
          );
          return attempt(bearer);
        }
      }

      try {
        HttpClientResponse response;
        try {
          response = await send(token);
        } on ApiException catch (error) {
          final retryToken = retryUnauthorized
              ? retryTokenAfterUnauthorized
              : null;
          final retry =
              token != null &&
                  retryToken != null &&
                  error.isUnauthorized &&
                  error.observedHttpStatus == HttpStatus.unauthorized
              ? await retryToken(token)
              : null;
          if (retry == null) rethrow;
          response = await send(retry);
        }
        unawaited(
          DiagnosticLog.record(
            area: 'api_request',
            event: 'headers_completed',
            stage: 'response_headers',
            requestId: traceId,
            durationMs: timer.elapsedMilliseconds,
            httpStatus: response.statusCode,
          ),
        );
        return response;
      } catch (error) {
        if (error is DiagnosticsFailure &&
            error.code == 'diagnostic_cancelled') {
          unawaited(
            DiagnosticLog.record(
              area: 'api_request',
              event: 'cancelled',
              code: 'diagnostic_cancelled',
              stage: 'request',
              requestId: traceId,
              durationMs: timer.elapsedMilliseconds,
            ),
          );
        } else {
          unawaited(
            DiagnosticLog.recordFailure(
              area: 'api_request',
              event: 'failed',
              error: error,
              stage: 'request',
              requestId: traceId,
              durationMs: timer.elapsedMilliseconds,
            ),
          );
        }
        rethrow;
      }
    }, zoneValues: {_apiTraceZoneKey: traceId});
  }

  Future<HttpClientResponse> _requestImpl(
    String method,
    String path, {
    String? token,
    Map<String, dynamic>? body,
    Uint8List? bodyBytes,
    DiagnosticRequestCancellation? cancellation,
    String cacheControl = 'no-store',
    String? ifNoneMatch,
    bool allowNotModified = false,
  }) async {
    assert(body == null || bodyBytes == null);
    cancellation?.check();
    HttpClientRequest? request;
    if (cancellation != null) cancellation._abort = () => request?.abort();
    final clock = Stopwatch()..start();
    Duration remaining() {
      final value = _requestTimeout - clock.elapsed;
      if (value <= Duration.zero) throw _timeoutException();
      return value;
    }

    var openingExpired = false;
    final traceId = Zone.current[_apiTraceZoneKey] as int?;
    unawaited(
      DiagnosticLog.record(
        area: 'api_request',
        event: 'open_started',
        stage: 'open_connection',
        requestId: traceId,
      ),
    );
    try {
      final opening = _open(method, _baseUri.resolve(path));
      // Future.timeout does not cancel openUrl. Abort a request that arrives
      // after its caller has timed out, before adding any credentials.
      unawaited(
        opening.then<void>((lateRequest) {
          if (openingExpired) lateRequest.abort();
        }, onError: (Object _, StackTrace _) {}),
      );
      final pending = opening.timeout(remaining());
      // Closed below once its headers are set, or aborted on any failure.
      // ignore: close_sinks
      final activeRequest = await (cancellation?.wait(pending) ?? pending);
      request = activeRequest;
      cancellation?.check();
      unawaited(
        DiagnosticLog.record(
          area: 'api_request',
          event: 'open_completed',
          stage: 'open_connection',
          requestId: traceId,
          durationMs: clock.elapsedMilliseconds,
        ),
      );
      // API responses must never redirect a request carrying a bearer token.
      // Handle redirects as errors instead of allowing dart:io to follow them
      // automatically, including to a subdomain of the API host.
      activeRequest.followRedirects = false;
      activeRequest.headers.contentType = ContentType.json;
      activeRequest.headers.set(HttpHeaders.cacheControlHeader, cacheControl);
      if (ifNoneMatch != null) {
        activeRequest.headers.set(HttpHeaders.ifNoneMatchHeader, ifNoneMatch);
      }
      if (token != null) {
        activeRequest.headers.set(
          HttpHeaders.authorizationHeader,
          'Bearer $token',
        );
      }
      if (body != null) {
        activeRequest.write(jsonEncode(body));
      }
      if (bodyBytes != null) {
        activeRequest.contentLength = bodyBytes.length;
        activeRequest.add(bodyBytes);
      }
    } on TimeoutException {
      openingExpired = true;
      request?.abort();
      throw _timeoutException();
    } catch (_) {
      openingExpired = true;
      request?.abort();
      rethrow;
    }

    late final HttpClientResponse response;
    final activeRequest = request;
    unawaited(
      DiagnosticLog.record(
        area: 'api_request',
        event: 'send_started',
        stage: 'send_request',
        requestId: traceId,
      ),
    );
    try {
      final closing = activeRequest.close().timeout(remaining());
      response = await (cancellation?.wait(closing) ?? closing);
    } on TimeoutException {
      activeRequest.abort();
      throw _timeoutException();
    } catch (_) {
      activeRequest.abort();
      rethrow;
    }
    _noteServerClock(response);
    _responseDates[response] = _serverTime;
    _responseClocks[response] = clock;
    _responseRequestIds[response] = traceId;
    if (path == '/v1/locations') {
      final observe = Zone.current[_locationsStatusKey];
      if (observe is void Function(int)) observe(response.statusCode);
    }
    unawaited(
      DiagnosticLog.record(
        area: 'api_request',
        event: 'response_received',
        stage: 'response_headers',
        requestId: traceId,
        durationMs: clock.elapsedMilliseconds,
        httpStatus: response.statusCode,
      ),
    );
    if ((response.statusCode < 200 || response.statusCode >= 300) &&
        !(allowNotModified && response.statusCode == HttpStatus.notModified)) {
      final retryAfter = response.headers[HttpHeaders.retryAfterHeader]?.join(
        ',',
      );
      final reading = _readResponseBody(response, cancellation: cancellation);
      String errorBody;
      try {
        errorBody = await (cancellation?.wait(reading) ?? reading);
      } catch (_) {
        // These decisions depend on headers alone, even for an old API's
        // HTML error page or an oversized intermediary response.
        cancellation?.check();
        final status = response.statusCode;
        final stealth =
            path.endsWith('/stealth') &&
            (status == HttpStatus.notFound ||
                status == HttpStatus.tooManyRequests);
        final delayed =
            (status == HttpStatus.tooManyRequests ||
                status == HttpStatus.requestTimeout ||
                status >= 500) &&
            ApiException._retryAfter(
                  retryAfter,
                  now: _retryAfterNow(response),
                ) !=
                null;
        if (!stealth && !delayed) rethrow;
        errorBody = '';
      }
      throw ApiException.fromResponse(
        statusCode: response.statusCode,
        body: errorBody,
        retryAfterHeader: retryAfter,
        // A pending diagnostic report expires after one day.
        maxRetryAfterSeconds: path == '/v1/diagnostics'
            ? 86400
            : maxServerRetrySeconds,
        keepServerRequestId:
            path.endsWith('/amneziawg') ||
            (path == '/v1/devices' && body?['protocol'] == 'amneziawg'),
        now: _retryAfterNow(response),
      );
    }
    return response;
  }

  void _noteServerClock(HttpClientResponse response) {
    // An answer kept by a cache still carries the date it was made. (value()
    // would throw if two caches each added their header.)
    if (response.headers[HttpHeaders.ageHeader] != null ||
        response.headers[HttpHeaders.dateHeader]?.length != 1) {
      return;
    }
    final date = response.headers.date;
    if (date == null) return;
    _serverTime = (at: date, age: Stopwatch()..start());
    final offset = _serverClockOffset = date.difference(_retryAfterClock());
    _noteClock(wrong: offset.abs() > const Duration(minutes: 5));
  }

  DateTime _retryAfterNow(HttpClientResponse response) {
    final reference = _responseDates[response];
    return reference == null
        ? _retryAfterClock()
        : reference.at.add(reference.age.elapsed);
  }

  Future<Map<String, dynamic>> _readJsonObject(
    HttpClientResponse response, {
    DiagnosticRequestCancellation? cancellation,
  }) async {
    final text = await _readResponseBody(response, cancellation: cancellation);
    final timer = Stopwatch()..start();
    final traceId = _responseRequestIds[response];
    unawaited(
      DiagnosticLog.record(
        area: 'api_request',
        event: 'json_started',
        stage: 'decode_response',
        requestId: traceId,
      ),
    );
    try {
      final result = jsonDecode(text) as Map<String, dynamic>;
      unawaited(
        DiagnosticLog.record(
          area: 'api_request',
          event: 'json_completed',
          stage: 'decode_response',
          requestId: traceId,
          durationMs: timer.elapsedMilliseconds,
        ),
      );
      return result;
    } catch (error) {
      unawaited(
        DiagnosticLog.recordFailure(
          area: 'api_request',
          event: 'json_failed',
          error: error,
          stage: 'decode_response',
          requestId: traceId,
          durationMs: timer.elapsedMilliseconds,
        ),
      );
      rethrow;
    }
  }

  Future<String> _readResponseBody(
    HttpClientResponse response, {
    DiagnosticRequestCancellation? cancellation,
  }) async {
    final iterator = StreamIterator<List<int>>(response);
    var startedReading = false;
    final bytes = BytesBuilder(copy: false);
    final clock = _responseClocks[response]!;
    final traceId = _responseRequestIds[response];
    final timer = Stopwatch()..start();
    unawaited(
      DiagnosticLog.record(
        area: 'api_request',
        event: 'body_started',
        stage: 'read_response',
        requestId: traceId,
      ),
    );
    try {
      if (response.contentLength > _maxResponseBytes) {
        throw _responseTooLargeException();
      }
      while (true) {
        final remaining = _requestTimeout - clock.elapsed;
        if (remaining <= Duration.zero) throw _timeoutException();

        late final bool hasNext;
        try {
          final next = iterator.moveNext().timeout(remaining);
          startedReading = true;
          hasNext = await (cancellation?.wait(next) ?? next);
        } on TimeoutException {
          throw _timeoutException();
        }
        if (!hasNext) break;

        final chunk = iterator.current;
        if (chunk.length > _maxResponseBytes - bytes.length) {
          throw _responseTooLargeException();
        }
        bytes.add(chunk);
      }
      final length = bytes.length;
      final text = utf8.decode(bytes.takeBytes());
      unawaited(
        DiagnosticLog.record(
          area: 'api_request',
          event: 'body_completed',
          stage: 'read_response',
          requestId: traceId,
          durationMs: timer.elapsedMilliseconds,
          bytes: length,
        ),
      );
      return text;
    } catch (error) {
      unawaited(
        DiagnosticLog.recordFailure(
          area: 'api_request',
          event: 'body_failed',
          error: error,
          stage: 'read_response',
          requestId: traceId,
          durationMs: timer.elapsedMilliseconds,
        ),
      );
      rethrow;
    } finally {
      if (startedReading) {
        await iterator.cancel();
      } else {
        // StreamIterator subscribes only on moveNext. A rejection at the
        // headers must also release the socket, even for a silent server.
        await response.listen(null).cancel();
      }
    }
  }

  static ApiException _timeoutException() => const ApiException(
    statusCode: HttpStatus.requestTimeout,
    errorCode: 'request_timeout',
  );

  static ApiException _responseTooLargeException() => const ApiException(
    statusCode: HttpStatus.badGateway,
    errorCode: 'response_too_large',
  );
}

/// A cancellable connection attempt. The factory returns its task immediately
/// so HttpClient's own deadline also covers native DNS resolution and TLS.
class _ResolvedApiConnection {
  _ResolvedApiConnection({
    required this.uri,
    required this.resolve,
    required this.resolvedBefore,
    required this.context,
    required this.timeout,
    required this.onFailure,
    required this.now,
    required this.onDateRejected,
    this.recoverTlsTrust,
  });

  final Uri uri;
  final Future<List<_ApiEndpoint>> Function() resolve;

  /// [resolve] gives an answer kept from an earlier request.
  final bool resolvedBefore;
  final SecurityContext? context;
  final Duration timeout;
  final void Function() onFailure;
  final DateTime Function() now;
  final void Function() onDateRejected;
  final Future<SecurityContext?> Function(Uint8List)? recoverTlsTrust;
  bool _cancelled = false;
  final _cancellation = Completer<void>();
  ConnectionTask<RawSocket>? _task;
  RawSocket? _transport;
  Socket? _socket;

  void cancel() {
    _cancelled = true;
    if (!_cancellation.isCompleted) _cancellation.complete();
    _task?.cancel();
    _socket?.destroy();
    _closeTransport();
  }

  void _closeTransport() {
    final transport = _transport;
    _transport = null;
    if (transport != null) {
      unawaited(() async {
        try {
          await transport.close();
        } catch (_) {}
      }());
    }
  }

  void _checkCancelled() {
    if (_cancelled) throw const SocketException('API connection cancelled.');
  }

  Future<Socket> connect() async {
    final traceId = Zone.current[_apiTraceZoneKey] as int?;
    final timer = Stopwatch()..start();
    var stage = 'resolution';
    var attempt = 0;
    var recoveryAttempted = false;
    var activeContext = context;
    String? family;
    unawaited(
      DiagnosticLog.record(
        area: 'api_transport',
        event: 'connection_started',
        stage: stage,
        requestId: traceId,
        connectionId: traceId,
      ),
    );
    try {
      final addresses = await resolve();
      unawaited(
        DiagnosticLog.record(
          area: 'api_transport',
          event: 'resolution_completed',
          stage: stage,
          requestId: traceId,
          count: addresses.length,
          durationMs: timer.elapsedMilliseconds,
        ),
      );
      _checkCancelled();
      Object? lastError;
      final endpoints = <_ApiEndpoint?>[
        if (addresses.isEmpty) null else ...addresses,
      ];
      // The macOS extension closes its relay as soon as a tunnel is up, also
      // when it resumes one by itself: a relay kept from an earlier request
      // may lead nowhere, and only a new answer tells the path to take.
      var mayAskAgain =
          resolvedBefore && addresses.any((endpoint) => endpoint.port != null);
      for (var index = 0; index < endpoints.length; index++) {
        final endpoint = endpoints[index];
        // No endpoint: the runner confirmed that no runtime exists, so the
        // system resolver is safe for the original host.
        final Object address = endpoint?.address ?? uri.host;
        // A relay endpoint carries its own loopback port; TLS and SNI still
        // authenticate the original host below.
        final port = endpoint?.port ?? uri.port;
        var retryAddress = false;
        do {
          retryAddress = false;
          attempt++;
          Uint8List? rejectedCertificate;
          var dateRejected = false;
          family = address is InternetAddress
              ? (address.type == InternetAddressType.IPv6 ? 'ipv6' : 'ipv4')
              : 'system';
          stage = address is InternetAddress
              ? 'tcp_connect'
              : 'system_dns_and_tcp';
          timer.reset();
          _checkCancelled();
          try {
            unawaited(
              DiagnosticLog.record(
                area: 'api_transport',
                event: 'tcp_started',
                stage: stage,
                requestId: traceId,
                attempt: attempt,
                family: family,
              ),
            );
            _task = await RawSocket.startConnect(address, port);
            _checkCancelled();
            _transport = await _task!.socket.timeout(timeout);
            unawaited(
              DiagnosticLog.record(
                area: 'api_transport',
                event: 'tcp_completed',
                stage: stage,
                requestId: traceId,
                attempt: attempt,
                family: family,
                durationMs: timer.elapsedMilliseconds,
              ),
            );
            _checkCancelled();
            final transport = _transport!;
            final token = endpoint?.relayToken;
            if (token != null) {
              // Sent at once, and ahead of the TLS handshake: a fresh socket
              // has room for it.
              transport.setOption(SocketOption.tcpNoDelay, true);
              if (transport.write(token) != token.length) {
                throw const SocketException('API relay unavailable.');
              }
            }
            stage = 'tls_handshake';
            timer.reset();
            unawaited(
              DiagnosticLog.record(
                area: 'api_transport',
                event: 'tls_started',
                stage: stage,
                requestId: traceId,
                attempt: attempt,
                family: family,
              ),
            );
            final handshake = RawSecureSocket.secure(
              transport,
              host: uri.host,
              context: activeContext,
              onBadCertificate: (certificate) {
                // macOS reports every rejection as the same failure: only
                // the certificate tells a wrong date.
                final date = now();
                if (date.isBefore(certificate.startValidity) ||
                    date.isAfter(certificate.endValidity)) {
                  dateRejected = true;
                }
                final der = certificate.der;
                if (der.isNotEmpty && der.length <= 65536) {
                  rejectedCertificate ??= Uint8List.fromList(der);
                }
                // Inspection never accepts the rejected certificate.
                return false;
              },
            );
            // Keep the raw transport while TLS negotiates: Socket.secure would
            // detach its public TCP wrapper, making destroy() a no-op until the
            // handshake finishes. A late success must also be closed explicitly.
            unawaited(
              handshake.then<void>((secure) {
                if (_cancelled || !identical(_transport, transport)) {
                  unawaited(() async {
                    try {
                      await secure.close();
                    } catch (_) {}
                  }());
                }
              }, onError: (Object _, StackTrace _) {}),
            );
            final secure = await handshake.timeout(timeout);
            unawaited(
              DiagnosticLog.record(
                area: 'api_transport',
                event: 'tls_completed',
                stage: stage,
                requestId: traceId,
                attempt: attempt,
                family: family,
                durationMs: timer.elapsedMilliseconds,
              ),
            );
            _socket = _ApiSecureSocket(secure);
            _checkCancelled();
            return _socket!;
          } catch (error) {
            unawaited(
              DiagnosticLog.recordFailure(
                area: 'api_transport',
                event: 'attempt_failed',
                error: error,
                stage: stage,
                requestId: traceId,
                attempt: attempt,
                family: family,
                durationMs: timer.elapsedMilliseconds,
              ),
            );
            lastError = error;
            _task?.cancel();
            _socket?.destroy();
            _socket = null;
            _closeTransport();
            if (error is TlsException &&
                (dateRejected ||
                    const {
                      'certificate_expired',
                      'certificate_not_yet_valid',
                    }.contains(DiagnosticLog.tlsFailureReason(error)))) {
              onDateRejected();
            }
            if (!recoveryAttempted &&
                error is TlsException &&
                DiagnosticLog.tlsFailureReason(error) ==
                    'certificate_issuer_missing' &&
                rejectedCertificate != null &&
                recoverTlsTrust != null) {
              recoveryAttempted = true;
              _checkCancelled();
              final refreshed = await Future.any<SecurityContext?>([
                recoverTlsTrust!(rejectedCertificate!).timeout(timeout),
                _cancellation.future.then<SecurityContext?>(
                  (_) =>
                      throw const SocketException('API connection cancelled.'),
                ),
              ]);
              _checkCancelled();
              if (refreshed != null) {
                activeContext = refreshed;
                retryAddress = true;
                unawaited(
                  DiagnosticLog.record(
                    area: 'api_transport',
                    event: 'tls_retry_started',
                    stage: 'tls_handshake',
                    requestId: traceId,
                    attempt: attempt,
                    family: family,
                  ),
                );
              }
            }
          }
        } while (retryAddress);
        if (index == endpoints.length - 1 && mayAskAgain) {
          mayAskAgain = false;
          onFailure();
          final latest = await resolve();
          _checkCancelled();
          endpoints.addAll(latest.isEmpty ? [null] : latest);
        }
      }
      throw lastError ?? const SocketException('API connection unavailable.');
    } catch (error) {
      unawaited(
        DiagnosticLog.recordFailure(
          area: 'api_transport',
          event: 'connection_failed',
          error: error,
          stage: stage,
          requestId: traceId,
          attempt: attempt == 0 ? null : attempt,
          family: family,
          durationMs: timer.elapsedMilliseconds,
        ),
      );
      onFailure();
      rethrow;
    }
  }
}

/// Public Socket/IOSink adapter for RawSecureSocket. Retaining the raw TCP
/// transport lets the connection task abort even a silent TLS peer. The
/// adapter observes read pauses and writes only after native write readiness.
class _ApiSecureSocket extends Stream<Uint8List> implements SecureSocket {
  _ApiSecureSocket(this._raw) {
    _incoming = StreamController<Uint8List>(
      sync: true,
      onListen: () => _raw.readEventsEnabled = true,
      onPause: () => _raw.readEventsEnabled = false,
      onResume: () => _raw.readEventsEnabled = true,
      onCancel: destroy,
    );
    _sink = IOSink(_ApiSocketConsumer(this));
    unawaited(
      _sink.done.then<void>(
        (_) {
          if (!_done.isCompleted) _done.complete();
        },
        onError: (Object error, StackTrace stack) {
          if (!_done.isCompleted) _done.completeError(error, stack);
        },
      ),
    );
    unawaited(
      _done.future.then<void>((_) {}, onError: (Object _, StackTrace _) {}),
    );
    _raw.listen(_event, onError: _error, onDone: _remoteClosed);
    _raw.readEventsEnabled = false;
    _raw.writeEventsEnabled = false;
  }

  final RawSecureSocket _raw;
  // A persistent socket can serve later requests. Its creation identifier is
  // a connection reference, never evidence of the currently active request.
  final int? _connectionTraceId = Zone.current[_apiTraceZoneKey] as int?;
  late final StreamController<Uint8List> _incoming;
  late final IOSink _sink;
  final Completer<void> _done = Completer<void>();
  StreamIterator<List<int>>? _outgoing;
  Completer<void>? _writeReady;
  bool _destroyed = false;

  void _event(RawSocketEvent event) {
    if (_destroyed) return;
    if (event == RawSocketEvent.read) {
      while (!_destroyed && !_incoming.isClosed && !_incoming.isPaused) {
        final data = _raw.read();
        if (data == null) break;
        _incoming.add(data);
      }
    } else if (event == RawSocketEvent.write) {
      _raw.writeEventsEnabled = false;
      final ready = _writeReady;
      _writeReady = null;
      ready?.complete();
    } else if (event == RawSocketEvent.readClosed) {
      _remoteClosed();
    } else if (event == RawSocketEvent.closed) {
      destroy();
    }
  }

  void _remoteClosed() {
    if (!_incoming.isClosed) unawaited(_incoming.close());
  }

  void _error(Object error, StackTrace stack) {
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'api_transport',
        event: 'socket_failed',
        error: error,
        stage: 'socket_read',
        connectionId: _connectionTraceId,
      ),
    );
    if (!_incoming.isClosed) _incoming.addError(error, stack);
    destroy();
  }

  Future<void> _write(Stream<List<int>> stream) async {
    if (_destroyed) throw const SocketException('API socket closed.');
    final iterator = StreamIterator<List<int>>(stream);
    _outgoing = iterator;
    try {
      while (await iterator.moveNext()) {
        final data = iterator.current;
        var offset = 0;
        while (offset < data.length) {
          if (_destroyed) throw const SocketException('API socket closed.');
          offset += _raw.write(data, offset, data.length - offset);
          if (offset < data.length) {
            final ready = Completer<void>();
            _writeReady = ready;
            _raw.writeEventsEnabled = true;
            await ready.future;
          }
        }
      }
      if (_destroyed) throw const SocketException('API socket closed.');
    } catch (error) {
      unawaited(
        DiagnosticLog.recordFailure(
          area: 'api_transport',
          event: 'socket_failed',
          error: error,
          stage: 'socket_write',
          connectionId: _connectionTraceId,
        ),
      );
      rethrow;
    } finally {
      if (identical(_outgoing, iterator)) _outgoing = null;
      await iterator.cancel();
    }
  }

  @override
  void destroy() {
    if (_destroyed) return;
    _destroyed = true;
    final ready = _writeReady;
    _writeReady = null;
    ready?.completeError(const SocketException('API socket closed.'));
    final outgoing = _outgoing;
    if (outgoing != null) {
      unawaited(() async {
        try {
          await outgoing.cancel();
        } catch (_) {}
      }());
    }
    if (!_done.isCompleted) _done.complete();
    unawaited(() async {
      try {
        await _raw.close();
      } catch (_) {}
    }());
    _remoteClosed();
  }

  @override
  StreamSubscription<Uint8List> listen(
    void Function(Uint8List)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) => _incoming.stream.listen(
    onData,
    onError: onError,
    onDone: onDone,
    cancelOnError: cancelOnError,
  );

  @override
  void add(List<int> data) => _sink.add(data);
  @override
  Future<void> addStream(Stream<List<int>> stream) => _sink.addStream(stream);
  @override
  void addError(Object error, [StackTrace? stackTrace]) =>
      throw UnsupportedError('Socket sinks do not support addError.');
  @override
  void write(Object? object) => _sink.write(object);
  @override
  void writeAll(Iterable<Object?> objects, [String separator = '']) =>
      _sink.writeAll(objects, separator);
  @override
  void writeln([Object? object = '']) => _sink.writeln(object);
  @override
  void writeCharCode(int charCode) => _sink.writeCharCode(charCode);
  @override
  Future<void> flush() => _sink.flush();
  @override
  Future<void> close() {
    unawaited(_sink.close());
    return done;
  }

  @override
  Future<void> get done => _done.future;
  @override
  Encoding get encoding => _sink.encoding;
  @override
  set encoding(Encoding value) => _sink.encoding = value;
  @override
  InternetAddress get address => _raw.address;
  @override
  InternetAddress get remoteAddress => _raw.remoteAddress;
  @override
  int get port => _raw.port;
  @override
  int get remotePort => _raw.remotePort;
  @override
  bool setOption(SocketOption option, bool enabled) =>
      _raw.setOption(option, enabled);
  @override
  Uint8List getRawOption(RawSocketOption option) => _raw.getRawOption(option);
  @override
  void setRawOption(RawSocketOption option) => _raw.setRawOption(option);
  @override
  X509Certificate? get peerCertificate => _raw.peerCertificate;
  @override
  String? get selectedProtocol => _raw.selectedProtocol;
  // SecureSocket documents renegotiate as an unimplemented no-op. Keep that
  // contract without invoking the deprecated RawSecureSocket stub.
  @override
  @Deprecated('Not implemented')
  void renegotiate({
    bool useSessionCache = true,
    bool requestClientCertificate = false,
    bool requireClientCertificate = false,
  }) {}

  // Socket has a dart:io-private upgrade hook. This is already a secure,
  // direct connection: proxy upgrades are rejected by the factory above.
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _ApiSocketConsumer implements StreamConsumer<List<int>> {
  _ApiSocketConsumer(this.socket);
  final _ApiSecureSocket socket;
  @override
  Future<void> addStream(Stream<List<int>> stream) => socket._write(stream);
  @override
  Future<void> close() async {
    if (!socket._destroyed) socket._raw.shutdown(SocketDirection.send);
  }
}

/// One API address from the native resolver: a public IP for the API port,
/// or the macOS network extension's loopback relay with its own port
/// (`127.0.0.1:<port>`), which forwards the bytes to the API addresses the
/// extension resolved itself. TLS and its hostname check are end to end in
/// both cases.
final class _ApiEndpoint {
  const _ApiEndpoint(this.address, [this.port, this.relayToken]);

  final InternetAddress address;

  /// Null for the API URI's own port.
  final int? port;

  /// First bytes of every connection to the macOS relay, which serves this
  /// application only. A secret: never logged.
  final Uint8List? relayToken;

  String get key => port == null ? address.address : '${address.address}:$port';

  static final _token = RegExp(r'^[0-9a-f]{64}$');

  static _ApiEndpoint? tryParse(String value) {
    final plain = InternetAddress.tryParse(value);
    if (plain != null) return _ApiEndpoint(plain);
    // Only an IPv4 loopback host with an explicit port is a relay. IPv6 and
    // public addresses never carry a port: anything else is invalid. An
    // extension not updated yet gives no token.
    final slash = value.indexOf('/');
    final relay = slash < 0 ? value : value.substring(0, slash);
    Uint8List? token;
    if (slash >= 0) {
      final text = value.substring(slash + 1);
      if (!_token.hasMatch(text)) return null;
      token = Uint8List.fromList([
        for (var i = 0; i < text.length; i += 2)
          int.parse(text.substring(i, i + 2), radix: 16),
      ]);
    }
    final separator = relay.lastIndexOf(':');
    if (separator <= 0 || separator == relay.length - 1) return null;
    final host = InternetAddress.tryParse(relay.substring(0, separator));
    final portText = relay.substring(separator + 1);
    if (host == null ||
        host.type != InternetAddressType.IPv4 ||
        !host.isLoopback ||
        portText.length > 5 ||
        portText.codeUnits.any((unit) => unit < 48 || unit > 57)) {
      return null;
    }
    final port = int.parse(portText);
    if (port < 1 || port > 65535) return null;
    return _ApiEndpoint(host, port, token);
  }
}
