// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/diagnostics_bridge.dart';
import 'package:fuzevpn_macos/core/diagnostics_support.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/audit_fixtures.dart' as fixtures;
import 'support/desktop_platforms.dart';

class _Session extends DiagnosticsBridge {
  _Session({this.other = false, this.refresh = 'updated'});
  final bool? other;
  final String refresh;

  @override
  Future<Map<String, Object?>> collectSnapshot() async => {
    'runtime': {
      'presence': 'present',
      'protocol': other == true ? 'openvpn' : 'unknown',
      'owned_by_another_user': ?other,
    },
    'snapshot': {
      'kill_switch_requested': false,
      'kill_switch_verified': false,
      'bytes_sent': 23,
      'bytes_received': 54,
    },
    'checks': [
      {'id': 'kill_switch', 'result': 'skipped'},
    ],
  };

  Map<String, Object?> observation() => {
    'schema_version': 1,
    'environment': {'installation_mode': 'installed'},
    'runtime': {'presence': 'present', 'detection_failed': false},
    'native_log': {
      'status': 'ok',
      'truncated': false,
      'discarded_lines': 0,
      'refresh': refresh,
      'origin': refresh == 'updated' ? 'live' : 'cache',
      'age_ms': 60000,
      'events': [
        {
          'timestamp': '2026-12-23T09:00:00.000Z',
          'area': 'broker',
          'event': 'restore_started',
        },
      ],
    },
  };

  @override
  Future<Map<String, Object?>> collectLocalDiagnostics() async =>
      DiagnosticSupport.nativeObservation(observation());
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => withHostPlatform(HostPlatform.macos));

  Future<Map<String, Object?>> report(_Session session) async {
    final controller =
        AppController(
            api: fixtures.ProbeApi(),
            store: fixtures.ProbeStore(),
            wireguard: fixtures.ProbeWireGuard(),
            openVpn: fixtures.ProbeOpenVpn(),
            window: fixtures.ProbeWindow(),
            diagnosticsBridge: session,
            now: () => DateTime.utc(2026, 12, 23, 9, 1),
          )
          ..killSwitchEnabled = true
          ..activeProtocol = VpnProtocol.wireGuard
          ..vpnStatus = VpnStatus.connected;
    addTearDown(controller.dispose);
    await controller.runCompleteDiagnostic();
    return controller.preparedDiagnosticReport!.json;
  }

  for (final other in [true, false, null]) {
    test('session measurements retain their owner ($other)', () async {
      final document = await report(_Session(other: other));
      final snapshot = document['snapshot'] as Map;
      expect(document['protocol'], other == true ? 'openvpn' : 'unknown');
      expect(snapshot['local_kill_switch_requested'], isTrue);
      expect(snapshot['kill_switch_requested'], isFalse);
      expect(snapshot['kill_switch_verified'], isFalse);
      expect(snapshot['traffic_blocked'], isNull);
      expect(snapshot['owned_by_another_user'], other);
      expect(snapshot['bytes_sent'], other == false ? 23 : null);
      expect(snapshot['bytes_received'], other == false ? 54 : null);
    });
  }

  for (final result in ['updated', 'no_session', 'timeout', 'write_failed']) {
    test('the native mirror records its source and age ($result)', () async {
      final document = await report(_Session(refresh: result));
      final support = (document['windows'] as Map)['support'] as Map;
      final log = (support['collection'] as Map)['native_log'] as Map;
      expect(log['refresh'], result);
      expect(log['origin'], result == 'updated' ? 'live' : 'cache');
      expect(log['age_ms'], 60000);
      expect(
        (support['timeline'] as List).whereType<Map>(),
        contains(containsPair('event', 'restore_started')),
      );
    });
  }

  test('invalid cache metadata is confined to the native log', () {
    for (final invalid in [
      {'refresh': 'untrusted text'},
      {'origin': 'live'},
      {'age_ms': -1},
    ]) {
      final raw = _Session(refresh: 'timeout').observation();
      (raw['native_log'] as Map).addAll(invalid);
      final sanitized = DiagnosticSupport.nativeObservation(raw);
      expect(sanitized['native_log'], containsPair('status', 'rejected'));
      expect(sanitized['runtime'], containsPair('presence', 'present'));
    }
  });
}
