// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/diagnostics_bridge.dart';
import 'package:fuzevpn_macos/core/diagnostics_support.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/secure_store.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

enum _Plan { unconfirmed, partial, blocked }

class _Engine extends fixtures.ProbeWireGuard {
  _Engine(this.plan);
  final _Plan plan;

  @override
  Future<NetworkProtectionStatus> networkProtectionStatus() async =>
      NetworkProtectionStatus(
        active: true,
        killSwitch: true,
        phase: connected ? 'tunnel' : 'prepared',
        killSwitchVerified: plan != _Plan.unconfirmed,
        sessionGeneration: 'session',
        hasRouteExceptions: plan == _Plan.unconfirmed
            ? null
            : plan == _Plan.partial,
        appliedSplitMode: switch (plan) {
          _Plan.unconfirmed => null,
          _Plan.partial => 'exclude',
          _Plan.blocked => 'off',
        },
      );
}

class _Store extends fixtures.ProbeStore {
  @override
  Future<String?> menuBarIcon() async => null;
  @override
  Future<SecuritySettings> securitySettings() async => SecuritySettings(
    killSwitch: true,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: false,
  );
}

class _Session extends DiagnosticsBridge {
  _Session(this.plan, {this.other = false, this.cached = false});
  final _Plan plan;
  final bool? other;
  final bool cached;

  @override
  Future<Map<String, Object?>> collectSnapshot() async => {
    'runtime': {
      'presence': 'present',
      'protocol': 'unknown',
      'owned_by_another_user': ?other,
    },
    'snapshot': {
      'kill_switch_requested': true,
      'kill_switch_verified': plan != _Plan.unconfirmed,
      if (plan != _Plan.unconfirmed) 'traffic_blocked': plan == _Plan.blocked,
    },
    'checks': [
      {'id': 'tunnel_connection', 'result': 'failed'},
      {
        'id': 'kill_switch',
        'result': plan == _Plan.unconfirmed ? 'unknown' : 'passed',
      },
    ],
  };

  @override
  Future<Map<String, Object?>> collectLocalDiagnostics() async =>
      DiagnosticSupport.nativeObservation({
        'schema_version': 1,
        'environment': {'installation_mode': 'installed'},
        'runtime': {'presence': 'present', 'detection_failed': false},
        'native_log': {
          'status': 'ok',
          'truncated': false,
          'discarded_lines': 0,
          'refresh': cached ? 'timeout' : 'updated',
          'origin': cached ? 'cache' : 'live',
          'events': [
            {
              'timestamp': '2026-12-23T09:00:00.000Z',
              'area': 'wireguard',
              'event': 'connection_attempt_snapshot',
              'tx_bytes': 12345,
              'rx_bytes': 54321,
              'stats_reads': 7,
              'success': 1,
            },
          ],
        },
      });
}

class _App extends AppController {
  _App(_Session session, {bool connected = false, bool wrongClock = false})
    : super(
        api: fixtures.ProbeApi(),
        store: _Store(),
        wireguard: _Engine(session.plan)..connected = connected,
        openVpn: fixtures.ProbeOpenVpn(),
        window: fixtures.ProbeWindow(),
        diagnosticsBridge: session,
        now: () =>
            wrongClock ? DateTime.utc(1970) : DateTime.utc(2026, 12, 23, 9, 1),
      );

  bool busy = false;
  @override
  bool get isConnectionBusy => busy || super.isConnectionBusy;
}

void _expectProtectionExport(Map document, _Plan plan) {
  final snapshot = document['snapshot'] as Map;
  expect(snapshot['kill_switch_requested'], isTrue);
  expect(snapshot['kill_switch_verified'], plan != _Plan.unconfirmed);
  expect(
    snapshot['traffic_blocked'],
    plan == _Plan.unconfirmed ? null : plan == _Plan.blocked,
  );
  final checks = (document['checks'] as List).cast<Map>();
  final killSwitch = checks.singleWhere((item) => item['id'] == 'kill_switch');
  expect(
    killSwitch['result'],
    plan == _Plan.unconfirmed ? 'unknown' : 'passed',
  );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  test(
    'standby after the last poll can leave only the API reachable',
    () async {
      final app = _App(_Session(_Plan.blocked), connected: true);
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.vpnStatus, VpnStatus.connected);
      // The engine has stopped since the window last queried its status.
      // The new snapshot confirms standby and the API relay still answers.
      await app.runCompleteDiagnostic();
      final document = jsonDecode(app.diagnosticLocalExport) as Map;
      expect(document['state'], 'degraded');
      _expectProtectionExport(document, _Plan.blocked);
      final exported = {
        for (final item in (document['checks'] as List).cast<Map>())
          item['id']: item['result'],
      };
      expect(exported['tunnel_connection'], 'failed');
      expect(exported['api_reachability'], 'passed');
      expect(exported['connectivity'], 'skipped');
      final internet = app.diagnosticChecks.singleWhere(
        (check) => check.id == 'connectivity',
      );
      expect(internet.note, 'Trafic bloqué par le kill switch');
      expect(app.vpnStatus, VpnStatus.connected);
    },
  );

  for (final plan in _Plan.values) {
    test('a skipped probe describes only the measured block ($plan)', () async {
      final app = _App(_Session(plan));
      addTearDown(app.dispose);
      await app.initialize();
      expect(app.requiresExplicitDisconnect, isTrue);
      expect(app.confirmedBlockingProtection, plan == _Plan.blocked);
      await app.runCompleteDiagnostic();
      _expectProtectionExport(
        jsonDecode(app.diagnosticLocalExport) as Map,
        plan,
      );
      final check = app.diagnosticChecks.singleWhere(
        (value) => value.id == 'connectivity',
      );
      expect(check.result, 'skipped');
      expect(
        check.note,
        plan == _Plan.blocked ? 'Trafic bloqué par le kill switch' : null,
      );
    });

    test(
      'a local copy with a wrong clock keeps the measured plan ($plan)',
      () async {
        final app = _App(_Session(plan), wrongClock: true);
        addTearDown(app.dispose);
        await app.initialize();
        await app.runCompleteDiagnostic();
        final document = jsonDecode(app.diagnosticLocalExport) as Map;
        expect(document['status'], 'unreliable_clock');
        _expectProtectionExport(document, plan);
      },
    );
  }

  for (final (other, cached, busy) in [
    (true, false, false),
    (null, false, false),
    (false, true, false),
    (false, false, true),
  ]) {
    test('shared trace has no byte totals ($other, $cached, $busy)', () async {
      final app = _App(_Session(_Plan.partial, other: other, cached: cached))
        ..busy = busy;
      addTearDown(app.dispose);
      await app.runCompleteDiagnostic();
      final document = jsonDecode(app.diagnosticLocalExport) as Map;
      final support = (document['windows'] as Map)['support'] as Map;
      final events = (support['timeline'] as List).whereType<Map>();
      final event = events.singleWhere(
        (entry) => entry['event'] == 'connection_attempt_snapshot',
      );
      expect(event['source'], 'native');
      expect(event['stats_reads'], 7);
      expect(event['success'], 1);
      expect(event, isNot(contains('tx_bytes')));
      expect(event, isNot(contains('rx_bytes')));
    });
  }
}
