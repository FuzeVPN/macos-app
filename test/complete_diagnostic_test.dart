// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/diagnostic_log.dart';
import 'package:fuzevpn_macos/core/diagnostics_bridge.dart';
import 'package:fuzevpn_macos/core/diagnostics_controller.dart';
import 'package:fuzevpn_macos/core/diagnostics_models.dart';
import 'package:fuzevpn_macos/core/diagnostics_support.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/runtime_storage_diagnostics.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/backend_support_vocabulary.dart';

Map<String, Object?> nativeEvidence() => {
  'schema_version': 1,
  'environment': {
    'installation_mode': 'installed',
    'binary_version': '1.0.7.1',
    'service_executable_present': true,
    'tunnel_executable_present': false,
  },
  'service': {
    'name': 'FuzeVPNService',
    'state': 'stopped',
    'query_stage': 'completed',
    'win32_exit_code': 50,
    'service_exit_code': 123,
    'process_present': false,
    'binary_version': '1.0.6.1',
    'service_binary_matches_application': false,
  },
  'runtime': {'presence': 'absent', 'detection_failed': false},
  'native_log': {
    'status': 'ok',
    'truncated': false,
    'discarded_lines': 0,
    'events': [
      {
        'timestamp': '2026-10-05T20:12:11.932Z',
        'area': 'broker',
        'event': 'connection_failed',
        'code': 50,
      },
    ],
  },
};

class _Bridge extends DiagnosticsBridge {
  int nativeCalls = 0;
  bool fail = false;
  Object? failure;
  Map<String, Object?>? evidence;
  Completer<void>? gate;
  @override
  Future<Map<String, Object?>> collectSnapshot() async => {
    'runtime': {'presence': 'absent'},
    'checks': [
      {'id': 'service_availability', 'result': 'unknown'},
    ],
  };
  @override
  Future<Map<String, Object?>> collectLocalDiagnostics() async {
    nativeCalls++;
    await gate?.future;
    if (fail) throw PlatformException(code: 'native_bridge_unavailable');
    if (failure != null) throw failure!;
    return evidence ?? nativeEvidence();
  }
}

class _Delivery extends DiagnosticsController {
  _Delivery({this.consent = true});
  final sent = <FrozenDiagnosticReport>[];
  bool consent;
  bool receive = true;
  @override
  bool get automaticConsent => consent;
  @override
  Future<Map<String, Object?>?> runChecks() async => {
    'protocol': 'wireguard',
    'state': 'disconnected',
    'checks': [
      {'id': 'api_reachability', 'result': 'passed'},
    ],
  };
  @override
  Future<bool> sendPreparedReport(FrozenDiagnosticReport report) async {
    sent.add(FrozenDiagnosticReport.fromBytes(report.bytes));
    return receive;
  }
}

const _localOnlyMessage =
    'Diagnostic complet collecté sur cet appareil. Vous pouvez le copier ou l’envoyer à l’assistance.';

class _BusyController extends AppController {
  _BusyController(_Bridge bridge, _Delivery delivery)
    : super(
        api: fixtures.ProbeApi(),
        store: fixtures.ProbeStore(),
        wireguard: fixtures.ProbeWireGuard(),
        openVpn: fixtures.ProbeOpenVpn(),
        window: fixtures.ProbeWindow(),
        diagnosticsBridge: bridge,
        diagnostics: delivery,
        now: () => DateTime.utc(2026, 10, 5, 22),
      );
  @override
  bool get isConnectionBusy => true;
}

Map<String, Object?> supportOf(FrozenDiagnosticReport report) =>
    Map<String, Object?>.from(
      (report.json['windows'] as Map)['support'] as Map,
    );

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  AppController app(
    _Bridge bridge, {
    _Delivery? delivery,
    bool signedIn = false,
  }) {
    final result = AppController(
      api: fixtures.ProbeApi(),
      store: fixtures.ProbeStore(),
      wireguard: fixtures.ProbeWireGuard(),
      openVpn: fixtures.ProbeOpenVpn(),
      window: fixtures.ProbeWindow(),
      diagnosticsBridge: bridge,
      diagnostics: delivery,
      now: () => DateTime.utc(2026, 10, 5, 22),
    );
    if (signedIn) result.profile = fixtures.account;
    addTearDown(result.dispose);
    return result;
  }

  test('only supported timeline entries survive copy and delivery', () async {
    final observation = nativeEvidence();
    final log = observation['native_log']! as Map;
    final events = log['events'] as List;
    final attempt = <String, Object>{
      'timestamp': '2026-10-05T20:12:11.933Z',
      'area': 'wireguard',
      'event': 'connection_attempt_snapshot',
      'candidates': 1,
      'candidate_index': 0,
      'stage': 'peer_ready',
      'success': 0,
      'tx_bytes': 123,
      'elapsed_ms': 1000,
    };
    events.addAll(<Map<String, Object>>[
      attempt,
      {...attempt, 'success': 1},
      {...attempt, 'area': 'openvpn', 'event': 'connect_succeeded'},
      {...attempt, 'area': 'split_tunnel_domains', 'event': 'attach_failed'},
    ]);
    final bridge = _Bridge()
      ..evidence = DiagnosticSupport.nativeObservation(observation);
    final delivery = _Delivery();
    final controller = app(bridge, delivery: delivery, signedIn: true);
    await DiagnosticLog.record(area: 'amneziawg', event: 'connection_started');
    await controller.runCompleteDiagnostic();
    final report = controller.preparedDiagnosticReport!;
    final support = supportOf(report);
    final timeline = support['timeline'] as List;
    expect(timeline, contains(containsPair('event', 'connect_failed')));
    expect(timeline, isNot(contains(containsPair('area', 'amneziawg'))));
    for (final event in timeline) {
      expect(
        backendSupportViolations(Map<String, Object?>.from(event as Map)),
        isEmpty,
      );
    }
    final collection = support['collection'] as Map;
    expect((collection['native_log'] as Map)['discarded_lines'], 3);
    expect(delivery.sent, isEmpty);
    await controller.sendCompleteDiagnostic();
    expect(delivery.sent.single.bytes, report.bytes);
  });

  test('precise storage steps stay local and v1 keeps the category and Windows error', () async {
    for (final stage in runtimeStorageStages) {
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'native_connect_failed',
        error: PlatformException(
          code: 'storage_failure',
          message: 'private message',
          details: {
            'stage': stage,
            'win32_error': 32,
            'path': r'C:\private\FuzeVPN.conf',
            'private_key': 'private-key-test',
          },
        ),
      );
    }
    await DiagnosticLog.recordFailure(
      area: 'wireguard',
      event: 'native_connect_failed',
      error: PlatformException(
        code: 'storage_failure',
        details: {'stage': r'C:\private\FuzeVPN.conf', 'win32_error': 5},
      ),
    );
    final controller = app(_Bridge());
    await controller.runCompleteDiagnostic();
    final report = controller.preparedDiagnosticReport!;
    final timeline = supportOf(report)['timeline'] as List;
    for (final stage in runtimeStorageStages) {
      expect(
        DiagnosticLog.recentLines.any((line) => line.contains('stage=$stage ')),
        isTrue,
      );
      expect(timeline, isNot(contains(containsPair('stage', stage))));
    }
    for (final event in timeline) {
      expect(
        backendSupportViolations(Map<String, Object?>.from(event as Map)),
        isEmpty,
      );
    }
    expect(
      timeline,
      contains(
        allOf(
          containsPair('code', 'storage_failure'),
          containsPair('stage', 'storage'),
          containsPair('windows_error', 32),
        ),
      ),
    );
    final encoded = jsonEncode(report.json);
    for (final secret in [
      'private message',
      r'C:\private',
      'private-key-test',
      'private_key',
    ]) {
      expect(encoded, isNot(contains(secret)));
    }
  });

  test(
    'bad native log preserves service evidence and reports partial rejection',
    () async {
      final observation = DiagnosticSupport.nativeObservation({
        ...nativeEvidence(),
        'native_log': {'events': 'private malformed log'},
      });
      final controller = app(_Bridge()..evidence = observation);
      await controller.runCompleteDiagnostic();
      final support = supportOf(controller.preparedDiagnosticReport!);
      expect((support['service'] as Map)['win32_exit_code'], 50);
      expect((support['environment'] as Map)['installation_mode'], 'installed');
      // W-CET: a missing WireGuard tunnel host is visible in the evidence.
      expect(
        (support['environment'] as Map)['tunnel_executable_present'],
        isFalse,
      );
      final collection = support['collection'] as Map;
      expect((collection['native'] as Map)['status'], 'rejected');
      expect((collection['native_log'] as Map)['status'], 'rejected');
      expect(jsonEncode(support), isNot(contains('private malformed log')));
    },
  );

  test(
    'invalid native envelope is distinguished from unavailable bridge',
    () async {
      final controller = app(
        _Bridge()..failure = const FormatException('private'),
      );
      await controller.runCompleteDiagnostic();
      final collection =
          supportOf(controller.preparedDiagnosticReport!)['collection'] as Map;
      expect((collection['native'] as Map)['status'], 'rejected');
    },
  );

  test('one action sends checks, app stages, native Windows50 and SCM state together', () async {
    final bridge = _Bridge(), delivery = _Delivery();
    final controller = app(bridge, delivery: delivery, signedIn: true);
    await DiagnosticLog.record(
      area: 'startup',
      event: 'begin',
      stage: 'initialize',
    );
    await controller.runCompleteDiagnostic();
    // Even with automatic consent, the complete report (tagged "manual")
    // waits for the user's explicit send.
    expect(delivery.sent, isEmpty);
    expect(controller.diagnosticMessage, _localOnlyMessage);
    expect(controller.hasUnsentCompleteDiagnostic, isTrue);
    await controller.sendCompleteDiagnostic();
    expect(delivery.sent, hasLength(1));
    final report = delivery.sent.single;
    expect(report.manual, isTrue);
    final release = RegExp(
      r'^version:\s*(\d+\.\d+\.\d+)',
      multiLine: true,
    ).firstMatch(File('pubspec.yaml').readAsStringSync())!;
    expect(report.json['app_version'], release.group(1));
    expect(((report.json['checks'] as List).single as Map)['result'], 'passed');
    final support = supportOf(report);
    expect((support['service'] as Map)['state'], 'stopped');
    expect((support['service'] as Map)['win32_exit_code'], 50);
    expect((support['service'] as Map)['service_exit_code'], 123);
    expect(
      (support['service'] as Map)['service_binary_matches_application'],
      false,
    );
    final timeline = (support['timeline'] as List)
        .cast<Map<Object?, Object?>>();
    expect(
      timeline.any(
        (e) => e['source'] == 'application' && e['stage'] == 'initialize',
      ),
      true,
    );
    expect(
      timeline.any((e) => e['source'] == 'native' && e['code'] == 50),
      true,
    );
    expect(jsonDecode(controller.diagnosticLocalExport), report.json);
    expect(
      controller.diagnosticMessage,
      'Diagnostic complet transmis à l’assistance.',
    );
    expect(bridge.nativeCalls, 1);
    // Sent once: no explicit send remains.
    expect(controller.hasUnsentCompleteDiagnostic, isFalse);
    await controller.sendCompleteDiagnostic();
    expect(delivery.sent, hasLength(1));
  });

  test('without automatic consent the complete diagnostic stays local until one explicit send', () async {
    final delivery = _Delivery(consent: false);
    final controller = app(_Bridge(), delivery: delivery, signedIn: true);
    await controller.runCompleteDiagnostic();
    final first = controller.preparedDiagnosticReport!;
    expect(delivery.sent, isEmpty);
    expect(controller.diagnostics.pendingReports, isEmpty);
    expect(controller.diagnosticMessage, _localOnlyMessage);
    expect(controller.hasUnsentCompleteDiagnostic, isTrue);
    expect(controller.canSendCompleteDiagnostic, isTrue);
    expect(jsonDecode(controller.diagnosticLocalExport), first.json);

    await controller.sendCompleteDiagnostic();
    expect(delivery.sent.single.reportId, first.reportId);
    expect(delivery.sent.single.json, first.json);
    expect(
      controller.diagnosticMessage,
      'Diagnostic complet transmis à l’assistance.',
    );
    expect(controller.diagnosticSendRunning, isFalse);
    expect(controller.hasUnsentCompleteDiagnostic, isFalse);
    await controller.sendCompleteDiagnostic();
    expect(delivery.sent, hasLength(1));

    await controller.runCompleteDiagnostic();
    final second = controller.preparedDiagnosticReport!;
    expect(second.reportId, isNot(first.reportId));
    expect(delivery.sent, hasLength(1));
    expect(controller.diagnosticMessage, _localOnlyMessage);
    expect(controller.hasUnsentCompleteDiagnostic, isTrue);
    await controller.sendCompleteDiagnostic();
    expect(delivery.sent.map((report) => report.reportId), [
      first.reportId,
      second.reportId,
    ]);
  });

  test('an explicit send keeps the delivery outcome messages and is not offered again', () async {
    final delivery = _Delivery(consent: false)..receive = false;
    final controller = app(_Bridge(), delivery: delivery, signedIn: true);
    await controller.runCompleteDiagnostic();
    await controller.sendCompleteDiagnostic();
    expect(delivery.sent, hasLength(1));
    expect(
      controller.diagnosticMessage,
      'Le diagnostic complet n’a pas pu être transmis. Consultez le code d’erreur.',
    );
    expect(controller.hasUnsentCompleteDiagnostic, isFalse);
    await controller.sendCompleteDiagnostic();
    expect(delivery.sent, hasLength(1));
  });

  test(
    'signed-out collection and account changes never offer an explicit send',
    () async {
      final delivery = _Delivery();
      final signedOut = app(_Bridge(), delivery: delivery);
      await signedOut.runCompleteDiagnostic();
      expect(signedOut.preparedDiagnosticReport, isNotNull);
      expect(
        signedOut.diagnosticMessage,
        'Diagnostic complet collecté. Connectez-vous à votre compte pour l’envoyer.',
      );
      expect(signedOut.hasUnsentCompleteDiagnostic, isFalse);
      await signedOut.sendCompleteDiagnostic();
      expect(delivery.sent, isEmpty);

      final local = _Delivery(consent: false);
      final switched = app(_Bridge(), delivery: local, signedIn: true);
      await switched.runCompleteDiagnostic();
      expect(switched.hasUnsentCompleteDiagnostic, isTrue);
      switched.profile = const UserProfile(
        userId: 'second-synthetic-account',
        email: 'second@example.invalid',
        firstName: 'Second',
        emailVerified: true,
      );
      expect(switched.hasUnsentCompleteDiagnostic, isFalse);
      await switched.sendCompleteDiagnostic();
      expect(local.sent, isEmpty);
    },
  );

  test('broker-independent collection remains available during a stuck VPN operation', () async {
    final bridge = _Bridge(), delivery = _Delivery();
    final controller = _BusyController(bridge, delivery)
      ..profile = fixtures.account
      ..vpnStatus = VpnStatus.connecting;
    addTearDown(controller.dispose);
    expect(controller.canRunDiagnostic, false);
    expect(controller.canRunCompleteDiagnostic, true);
    await controller.runCompleteDiagnostic();
    // Kept on this device until the explicit send.
    expect(delivery.sent, isEmpty);
    final support = supportOf(controller.preparedDiagnosticReport!);
    expect((support['collection'] as Map)['report'], 'busy');
    expect((support['service'] as Map)['win32_exit_code'], 50);
    expect(controller.vpnStatus, VpnStatus.connecting);
  });

  test(
    'native collection failure preserves checks and app chronology explicitly',
    () async {
      final controller = app(_Bridge()..fail = true);
      await controller.runCompleteDiagnostic();
      final support = supportOf(controller.preparedDiagnosticReport!);
      expect(
        ((support['collection'] as Map)['native'] as Map)['status'],
        'unavailable',
      );
      expect(controller.preparedDiagnosticReport!.json['checks'], isNotEmpty);
      expect(
        controller.diagnosticMessage,
        'Diagnostic complet collecté. Connectez-vous à votre compte pour l’envoyer.',
      );
      expect(controller.diagnostics.pendingReports, isEmpty);
    },
  );

  test(
    'overlapping complete actions coalesce and do not send two reports',
    () async {
      final bridge = _Bridge()..gate = Completer<void>();
      final delivery = _Delivery();
      final controller = app(bridge, delivery: delivery, signedIn: true);
      final first = controller.runCompleteDiagnostic();
      await Future<void>.delayed(Duration.zero);
      await controller.runCompleteDiagnostic();
      bridge.gate!.complete();
      await first;
      expect(bridge.nativeCalls, 1);
      // Nothing leaves without the explicit send, which sends one report.
      expect(delivery.sent, isEmpty);
      await controller.sendCompleteDiagnostic();
      await controller.sendCompleteDiagnostic();
      expect(delivery.sent, hasLength(1));
    },
  );

  test('complete report validator rejects secret fields and unknown native values after serialization', () async {
    final controller = app(_Bridge());
    await controller.runCompleteDiagnostic();
    final report = controller.preparedDiagnosticReport!;
    final support = supportOf(report);
    for (final mutation in <Map<String, Object?>>[
      {...support, 'collected_at': '2026-10-32T20:12:11.932Z'},
      {...support, 'path': r'C:\Users\private\secret'},
      {
        ...support,
        'service': {...support['service'] as Map, 'bin_path': 'private'},
      },
      {
        ...support,
        'collection': {
          ...support['collection'] as Map,
          'application_log': {
            'status': 'ok',
            'truncated': false,
            'discarded_lines': 0,
            'events': ['private-token'],
          },
        },
      },
      {
        ...support,
        'timeline': [
          {
            'source': 'native',
            'timestamp': '2026-10-05T20:12:11.932Z',
            'area': 'broker',
            'event': 'connection_failed',
            'code': 'private-token',
          },
        ],
      },
    ]) {
      expect(() => DiagnosticSupport.validate(mutation), throwsFormatException);
      expect(
        () => FrozenDiagnosticReport.create(
          appVersion: '1.0.7',
          createdAt: DateTime.utc(2026, 10, 5),
          manual: true,
          full: true,
          state: 'disconnected',
          fragments: {
            'windows': {'support': mutation},
          },
        ),
        throwsFormatException,
      );
    }
  });

  test('bridge polls pending observations without invoking VPN or maintenance channels', () async {
    const channel = MethodChannel('com.fuzevpn/windows_diagnostics');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final ids = <int>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'collectLocalDiagnostics');
      ids.add(call.arguments as int);
      return ids.length == 1
          ? {'schema_version': 1, 'collection_pending': true}
          : nativeEvidence();
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final result = await DiagnosticsBridge().collectLocalDiagnostics();
    expect(ids, hasLength(2));
    expect(ids.first, greaterThan(0));
    expect(ids.first, ids.last);
    await DiagnosticsBridge().collectLocalDiagnostics();
    expect(ids.last, isNot(ids.first));
    expect((result['service'] as Map)['win32_exit_code'], 50);
  });
}
