// SPDX-License-Identifier: MPL-2.0
// The native trace of macOS goes through three programs: the network
// extension writes it (LocalTrace), the runner keeps a mirror and parses it
// (NativeTrace), Dart puts it in the diagnostic (DiagnosticSupport). The Swift
// halves share NativeTraceVocabulary (macos/Shared/TunnelIPC.swift). This test
// reads it and walks over everything the extension writes, so that no event,
// code or step is lost on the way. The sources are read as text.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/diagnostics_support.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/backend_support_vocabulary.dart';
import 'support/desktop_platforms.dart';

String _read(String path) => File(path)
    .readAsStringSync()
    .replaceAll('\r\n', '\n')
    // Comments quote words too.
    .replaceAllMapped(
      RegExp(r'("(?:[^"\\\n]|\\.)*")|//[^\n]*'),
      (match) => match[1] ?? '',
    );

final _shared = _read('macos/Shared/TunnelIPC.swift');
final _constants = {
  for (final match in RegExp(r'static let (\w+) = "(\w+)"').allMatches(_shared))
    match[1]!: match[2]!,
};

/// The words of `static let [name]: Set<String>` of NativeTraceVocabulary.
Set<String> _set(String name) {
  final start = _shared.indexOf(
    'static let $name: Set<String> =',
    _shared.indexOf('enum NativeTraceVocabulary {'),
  );
  expect(start, isNonNegative, reason: name);
  final list = _shared.substring(start, _shared.indexOf(']', start));
  final union = RegExp(r'= (\w+)\.union\(').firstMatch(list);
  return {
    if (union != null) ..._set(union[1]!),
    for (final match in RegExp(r'"(\w+)"').allMatches(list)) match[1]!,
    for (final match in RegExp(r'RestorePolicy\.(\w+)').allMatches(list))
      _constants[match[1]]!,
  };
}

final _codes = _set('failureCodes');
final _stages = {..._set('attemptStages'), ..._set('failureStages')};
final _operations = _set('engineOperations');
final _events = <String, Set<String>>{
  'broker': _set('brokerEvents'),
  'runtime': _set('runtimeEvents'),
  for (final area in const ['wireguard', 'openvpn'])
    area: {
      ..._set('engineEvents'),
      if (area == 'openvpn') 'cleanup_snapshot',
      for (final operation in _operations)
        for (final state in _set('operationStates')) '${operation}_$state',
    },
};

/// The sources of the extension, C++ included.
final _extension = {
  for (final file in Directory('macos/PacketTunnel').listSync(recursive: true))
    if (file is File && RegExp(r'\.(swift|mm|cpp|hpp|h)$').hasMatch(file.path))
      file.path.replaceAll(r'\', '/'): _read(file.path),
};
final _swift = {
  for (final MapEntry(key: path, value: source) in _extension.entries)
    if (path.endsWith('.swift')) path: source,
};

String _file(String name) =>
    _extension.entries.singleWhere((e) => e.key.endsWith('/$name')).value;

Iterable<String> _all(String source, String pattern) =>
    RegExp(pattern).allMatches(source).map((match) => match[1]!);

/// The fields of connection_attempt_snapshot, as the extension writes them.
final _snapshotFields = _all(
  _file('WireGuardConnect.swift'),
  r'\("(\w+)", (?:String\(|stage\)|\w[^\n]*\? "1" : "0"\))',
).toSet();

/// The events of OpenVPN 3 Core that a snapshot names.
final _coreEvents = () {
  final source = _file('FZOpenVPNFailure.hpp');
  final start = source.indexOf(
    'known : {',
    source.indexOf('class OpenVpnDiagnosticState'),
  );
  return _all(
    source.substring(start, source.indexOf('})', start)),
    r'"(\w+)"',
  ).toSet();
}();

const _base = {'timestamp': '2026-12-23T10:00:00.000Z'};

void main() {
  test('the vocabulary keeps the words of the Windows trace', () {
    final windows =
        (jsonDecode(
              File('test/fixtures/native_channel_contract.json')
                  .readAsStringSync(),
            ) as Map)['nativeTrace']
            as Map;
    Set<String> words(Object? list) => (list! as List).cast<String>().toSet();
    expect(_events['broker'], containsAll(words(windows['brokerEvents'])));
    expect(_events['runtime'], words(windows['runtimeEvents']));
    expect(_operations, containsAll(words(windows['engineOperations'])));
    expect(_set('operationStates'), words(windows['engineOperationSuffixes']));
    for (final area in ['wireguard', 'openvpn']) {
      expect(_events[area], containsAll(words(windows['engineEvents'])));
    }
    expect(
      _codes,
      containsAll({
        ...words(windows['codes']),
        ...words(windows['openVpnFailureCodes']),
      }),
    );
  });

  group('the extension writes only words of the vocabulary', () {
    // `self.host` and `host` name the provider, which forwards to its trace.
    const writer =
        r'(?:localTrace\.record|services\.trace\.record|host\.trace)\(';

    test('events', () {
      final seen = <(String, String)>{};
      for (final MapEntry(key: path, value: source) in _swift.entries) {
        for (final call in RegExp(writer).allMatches(source)) {
          final event = RegExp(r'\s*area: "(\w+)",\s*event: "(\w+)"')
              .matchAsPrefix(source, call.end);
          if (event == null) {
            expect(
              source.startsWith('area: area, event: event, code: ', call.end),
              isTrue,
              reason: '$path: ${source.substring(call.start, call.end + 60)}',
            );
            continue;
          }
          seen.add((event[1]!, event[2]!));
          expect(_events[event[1]], contains(event[2]), reason: path);
        }
      }
      expect(
        seen,
        containsAll([
          ('broker', 'start_refused'),
          ('broker', 'restore_started'),
          ('broker', 'standby_failed'),
          ('wireguard', 'engine_stopped'),
          ('wireguard', 'domain_routes_failed'),
          ('openvpn', 'engine_stopped'),
          ('openvpn', 'domain_routes_failed'),
          ('openvpn', 'connect_failed'),
        ]),
      );
    });

    test('steps of a request and of the session', () {
      final steps = <String>{
        for (final source in _swift.values)
          for (final step in _all(source, r'localTrace\.stage\("([^\n]*)"\)'))
            for (final family in ['wireguard', 'openvpn'])
              step.replaceAll(r'\(family)', family),
      };
      expect(steps, containsAll(['broker_ready', 'openvpn_dispatch']));
      expect(steps.difference(_set('brokerStages')), isEmpty);
    });

    test('every operation of the engines, except the polled reads', () {
      for (final (file, area) in [
        ('WireGuardController.swift', 'wireguard'),
        ('OpenVpnController.swift', 'openvpn'),
      ]) {
        final source = _file(file);
        final start = source.indexOf('func handle(_ request: TunnelRequest');
        final body = source.substring(
          start,
          source.indexOf('\n    }\n', start),
        );
        final methods = {
          for (final line in _all(body, r'\n        case ([^\n]*):'))
            ..._all(line, r'"(\w+)"'),
        }..removeAll({'trafficStatistics', 'isConnected', 'cancelConnect'});
        expect(methods, contains('reconnect'), reason: area);
        expect(methods.difference(_operations), isEmpty, reason: area);
      }
      final served = _all(
        _file('PacketTunnelProvider+Messages.swift'),
        r'"(?:wireguard|openvpn)\.(\w+)"',
      ).toSet();
      expect(served, containsAll(['connectAmneziaWg', 'connectStealth']));
      expect(served.difference(_operations), isEmpty);
    });

    test('failure codes', () {
      final codes = <String>{
        for (final source in [..._swift.values, _shared]) ...[
          ..._all(source, r'TunnelError(?:\.stage)?\(\s*"(\w+)"'),
          ..._all(source, r'OpenVpnReply\.error\("(\w+)"'),
          ..._all(source, r'(?<![\w.])error\("(\w+)", stage:'),
          ..._all(source, r'\bcode: "(\w+)"'),
        ],
        ..._all(_file('WireGuardFailure.swift'), r'return \("(\w+)"'),
        for (final MapEntry(key: path, value: source) in _extension.entries)
          if (path.contains('/FZOpenVPN'))
            ..._all(
              source,
              r'"((?:openvpn|certificate|connection|network)_\w+)"',
            ),
      };
      expect(
        codes,
        containsAll([
          'wireguard_ipv4_unavailable',
          'stealth_transport_failed',
          'openvpn_no_server_response',
          'openvpn_core_stalled',
          'openvpn_profile_rejected',
          'broker_busy',
        ]),
      );
      codes
        // Written under its reportable name (NativeTraceVocabulary.code).
        ..remove('openvpn_client_certificate_rejected')
        // A step.
        ..remove('openvpn_native_exception');
      expect(
        codes.difference(_codes),
        isEmpty,
        reason:
            'these would be traced as unknown_error: add them to '
            'NativeTraceVocabulary.failureCodes',
      );
    });

    test('steps of a failure', () {
      final steps = <String>{
        for (final source in _extension.values)
          for (final pattern in [
            r'TunnelError\.stage\(\s*"\w+",\s*"(\w+)"',
            r'"stage":\s*\.string\("(\w+)"',
            r'(?<!\w)error\([^)]*stage:\s*"(\w+)"',
            r'stage:@"(\w+)"',
          ])
            ..._all(source, pattern),
      };
      final failure = _file('WireGuardFailure.swift');
      final start = failure.indexOf('var amneziaWgStage: String? {');
      steps.addAll(
        _all(
          failure.substring(start, failure.indexOf('\n    }', start)),
          r'return "(\w+)"',
        ),
      );
      expect(
        steps,
        containsAll([
          'network_settings',
          'split_domains',
          'server_authorization',
          'openvpn_native_exception',
          'handshake',
        ]),
      );
      // A start request that cannot be read fails before anything is traced.
      steps.remove('start_options');
      expect(steps.difference(_set('failureStages')), isEmpty);
    });

    test('attempt snapshots', () {
      expect(_snapshotFields, {
        'candidates',
        'candidate_index',
        'stage',
        'handshake',
        'success',
        'elapsed_ms',
        'budget_ms',
        'service_start_ms',
        'handshake_wait_ms',
        'stop_ms',
        'stats_reads',
      });
      final reader = _read('macos/Runner/Platform/NativeTrace.swift');
      Set<String> known(String name) {
        final start = reader.indexOf('let $name: Set<String> = [');
        final list = reader.indexOf('[', start);
        return _all(
          reader.substring(list, reader.indexOf(']', list)),
          r'"(\w+)"',
        ).toSet();
      }

      final numbers = known('numericKeys');
      expect(_snapshotFields.difference(numbers), {'stage'});
      expect(numbers.intersection({'tx_bytes', 'rx_bytes'}), isEmpty);
      final attempt = _file('WireGuardConnect.swift');
      expect(
        _all(attempt, r'\bstage = "(\w+)"').toSet(),
        allOf(contains('peer_ready'), everyElement(isIn(_stages))),
      );

      expect(_coreEvents, hasLength(greaterThan(20)));
      expect(known('coreEvents'), {'none', ..._coreEvents});
    });
  });

  Iterable<Map<String, Object?>> everyEvent() sync* {
    for (final MapEntry(key: area, value: events) in _events.entries) {
      for (final event in events) {
        yield {..._base, 'area': area, 'event': event};
      }
    }
    const failure = {..._base, 'area': 'wireguard', 'event': 'native_error'};
    for (final code in _codes) {
      yield {...failure, 'code': code};
    }
    for (final stage in _stages) {
      yield {...failure, 'code': 'tunnel_failure', 'stage': stage};
    }
    yield {
      ..._base,
      'area': 'wireguard',
      'event': 'connection_attempt_snapshot',
      for (final field in _snapshotFields)
        field: field == 'stage' ? 'peer_ready' : 0,
    };
    const attempt = {
      ..._base,
      'area': 'openvpn',
      'event': 'connection_attempt_snapshot',
    };
    for (final code in _codes) {
      yield {
        ...attempt,
        'first_error': code,
        'last_error': code,
        'failure_before_stop': code,
      };
    }
    for (final event in _coreEvents) {
      yield {...attempt, 'stage': 'tls_active', 'last_event': event};
    }
  }

  test('the macOS diagnostic keeps every event as it was written', () {
    withHostPlatform(HostPlatform.macos);
    for (final event in everyEvent()) {
      expect(DiagnosticSupport.sanitizeLocalNativeEvent(event), event);
      expect(DiagnosticSupport.sanitizeNativeEvent(event), event);
    }
    expect(
      DiagnosticSupport.sanitizeNativeEvent({
        ..._base,
        'area': 'wireguard',
        'event': 'native_error',
        'code': 'user@example.invalid',
        'stage': '198.51.100.7',
        'endpoint': '198.51.100.7:51820',
      }),
      {..._base, 'area': 'wireguard', 'event': 'native_error'},
    );
    for (final (area, event) in [
      ('broker', 'user@example.invalid'),
      ('session', 'native_error'),
      ('broker', 'connect_failed'),
      ('wireguard', 'start_refused'),
    ]) {
      expect(
        DiagnosticSupport.sanitizeNativeEvent({
          ..._base,
          'area': area,
          'event': event,
        }),
        isNull,
        reason: '$area/$event',
      );
    }
  });

  test('a report that can be sent keeps the version-1 words', () {
    for (final event in everyEvent()) {
      final reported = DiagnosticSupport.sanitizeNativeEvent(event);
      if (reported == null) continue;
      expect(
        backendSupportViolations({'source': 'native', ...reported}),
        isEmpty,
        reason: '$event',
      );
      // A queued report is validated again when it is read.
      expect(DiagnosticSupport.sanitizeNativeEvent(reported), reported);
    }
  });
}
