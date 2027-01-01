// SPDX-License-Identifier: MPL-2.0
// The local trace has one closed vocabulary, for its writer and its reader. A
// word written without being in it makes the reader reject the line, and the
// whole trace then looks altered to the support. This test walks over:
//
// - every call in lib/ that writes the trace, helpers included;
// - every value DiagnosticLog can write, read back through the reader;
// - the failures the Swift sources send, whose code and stage reach the trace;
// - the conversion of every word to the version-1 support vocabulary.
//
// The sources are read as text: a value is a literal of the call, a variable
// whose assignments in the same file are followed, a parameter of a helper
// whose own calls are walked, or an entry of [_reviewed], which says where the
// value comes from.
import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/api_client.dart';
import 'package:fuzevpn_macos/core/diagnostic_log.dart';
import 'package:fuzevpn_macos/core/diagnostic_trace_vocabulary.dart';
import 'package:fuzevpn_macos/core/diagnostics_models.dart';
import 'package:fuzevpn_macos/core/local_diagnostic_trace.dart';
import 'package:fuzevpn_macos/core/models.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/core/windows_update_models.dart';

import 'support/backend_support_vocabulary.dart';
import 'support/desktop_platforms.dart';

typedef _Vocabulary = DiagnosticTraceVocabulary;

/// Functions that write the trace, with the field of each positional
/// parameter (null: not a trace value).
const _writers = <String, List<String?>>{
  'DiagnosticLog.record': [],
  'DiagnosticLog.recordFailure': [],
  'traceControllerPhase': ['area', 'stage', 'event'],
  'traceControllerFailure': ['area', 'stage'],
  'traceOptionalLoad': [null],
  '_traceControllerPhase': ['area', 'stage', 'event'],
  '_traceControllerFailure': ['area', 'stage'],
  '_traceOptionalLoad': [null],
  '_traceNativeState': ['runtime_stage'],
  '_traceNativeStateFailure': ['runtime_stage'],
  '_readNativeState': [null],
  '_readProtectionStatus': [null],
  '_traceSavedSessionVerification': ['event'],
  'traceVerification': ['event'],
  'AccountSession.traceVerification': ['event'],
  '_recordAmneziaWgApiFailure': ['event'],
  '_settleCancelledConnect': [null],
  '_requestOpenVpnRenewal': [],
  // WindowsUpdateController.
  '_traceSuccessfulCheck': ['code'],
  '_trace': ['event'],
  '_tracePhase': ['update_phase', 'stage'],
};

/// Named parameters of the [_writers] that carry a trace value.
const _namedFields = <String, String>{
  'area': 'area',
  'event': 'event',
  'code': 'code',
  'completedCode': 'code',
  'trigger': 'code',
  'fallback': 'code',
  'stage': 'stage',
  'traceStage': 'runtime_stage',
  'tracePrefix': 'protection_prefix',
  'family': 'family',
  'errorKind': 'error_kind',
  'reason': 'reason',
};

/// Values whose words the sources do not show, and why the trace accepts them.
const _reviewed = <String, String>{
  'null': 'no value',
  // Closed enumerations, checked below.
  'protocol.diagnosticArea': 'VpnProtocol.diagnosticArea',
  'vpnProtocol.diagnosticArea': 'VpnProtocol.diagnosticArea',
  'failure.stage': 'WindowsUpdateFailure.diagnosticStages',
  'failure?.stage ?? stage': 'WindowsUpdateFailure.diagnosticStages',
  'failure?.tlsReason': 'DiagnosticLog.tlsFailureReasons',
  'value.arch': 'x64 or arm64, tested by the same expression',
  '_openVpnRenewalTrigger(deviceId)': 'read in its own test',
  '_openVpnCertificateRefusals[code]': 'read in its own test',
  // Codes received from elsewhere: DiagnosticLog writes one it does not know
  // as unknown_error.
  'error.code': 'a native code',
  'error.diagnosticFailureCode': 'a server code',
  'error.diagnosticErrorCode': 'a server code',
  'failure.code': 'an update code',
  'failure?.code ?? code': 'an update code',
};

/// Interpolated words, and the values they can take.
final _templates = <String, Iterable<String>>{
  r'${stage}_failed': _Vocabulary.runtimeStages.map((s) => '${s}_failed'),
  r'${phase}_started': _Vocabulary.updatePhases.map((p) => '${p}_started'),
  r'${phase}_completed': _Vocabulary.updatePhases.map((p) => '${p}_completed'),
  r'${phase}_failed': _Vocabulary.updatePhases.map((p) => '${p}_failed'),
  r'${tracePrefix}_snapshot': [
    for (final prefix in _protectionPrefixes) '${prefix}_snapshot',
  ],
  r'${tracePrefix}_fallback': [
    for (final prefix in _protectionPrefixes) '${prefix}_fallback',
  ],
};
const _protectionPrefixes = [
  'startup_wireguard_protection',
  'startup_openvpn_protection',
  'recovery_wireguard_protection',
  'recovery_openvpn_protection',
];

bool _accepts(String field, String word) => switch (field) {
  'runtime_stage' => _Vocabulary.runtimeStages.contains(word),
  'update_phase' => _Vocabulary.updatePhases.contains(word),
  'protection_prefix' => _protectionPrefixes.contains(word),
  _ => _Vocabulary.accepts(field, word),
};

Map<String, String> _sources(String root, List<String> suffixes) => {
  for (final file in Directory(root).listSync(recursive: true))
    if (file is File && suffixes.any(file.path.endsWith))
      file.path.replaceAll(r'\', '/'): _withoutComments(
        file.readAsStringSync(),
      ),
};

final _dartString = RegExp(r"'((?:[^'\\]|\\.)*)'");
final _swiftString = RegExp(r'"((?:[^"\\\n]|\\.)*)"');

/// The source without its line comments and block comments; the strings stay.
String _withoutComments(String source) => source.replaceAllMapped(
  RegExp(
    r"""('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")|//[^\n]*|/\*[\s\S]*?\*/""",
  ),
  (match) => match[1] ?? '',
);

/// The index after the bracket that closes the one before [start].
int _closing(String source, int start) {
  var depth = 1;
  for (var i = start; i < source.length; i++) {
    final char = source[i];
    if (char == "'") {
      i = _dartString.matchAsPrefix(source, i)!.end - 1;
    } else if ('([{'.contains(char)) {
      depth++;
    } else if (')]}'.contains(char)) {
      if (--depth == 0) return i;
    }
  }
  fail('unbalanced brackets after offset $start');
}

/// The arguments of a call, split at its own commas.
List<String> _arguments(String text) {
  final result = <String>[];
  var start = 0;
  for (var i = 0; i < text.length; i++) {
    final char = text[i];
    if (char == "'") {
      i = _dartString.matchAsPrefix(text, i)!.end - 1;
    } else if ('([{'.contains(char)) {
      i = _closing(text, i + 1);
    } else if (char == ',') {
      result.add(text.substring(start, i).trim());
      start = i + 1;
    }
  }
  result.add(text.substring(start).trim());
  return result.where((argument) => argument.isNotEmpty).toList();
}

/// The values an expression can take: the branches of its conditions.
List<String> _branches(String expression) {
  if (expression.startsWith('(') &&
      _closing(expression, 1) == expression.length - 1) {
    return _branches(expression.substring(1, expression.length - 1).trim());
  }
  int? question;
  var nested = 0;
  for (var i = 0; i < expression.length; i++) {
    final char = expression[i];
    if (char == "'") {
      i = _dartString.matchAsPrefix(expression, i)!.end - 1;
    } else if ('([{'.contains(char)) {
      i = _closing(expression, i + 1);
    } else if (expression.startsWith(' ? ', i)) {
      question == null ? question = i : nested++;
    } else if (expression.startsWith(' : ', i) && question != null) {
      if (nested-- > 0) continue;
      return [
        ..._branches(expression.substring(question + 3, i)),
        ..._branches(expression.substring(i + 3)),
      ];
    }
  }
  return [expression.trim()];
}

/// The literals a switch expression yields, not those it matches.
Set<String> _yielded(String expression) => {
  for (final match in RegExp(
    "=>\\s*'((?:[^'\\\\]|\\\\.)*)'",
  ).allMatches(expression))
    match[1]!,
};

/// The class member of [source] around [offset], for its local variables.
String _member(String source, int offset) {
  final start = source.lastIndexOf('\n  }\n', offset);
  final end = source.indexOf('\n  }\n', offset);
  return source.substring(start < 0 ? 0 : start, end < 0 ? null : end);
}

/// The expressions assigned to the variable [name] in [source].
Iterable<String> _assigned(String source, String name) sync* {
  for (final match in RegExp(
    '(?<![\\w.])${RegExp.escape(name)}\\s*(?:\\?\\?)?=(?![=>])',
  ).allMatches(source)) {
    var end = match.end;
    for (; end < source.length && !';,)}'.contains(source[end]); end++) {
      final char = source[end];
      if (char == "'") {
        end = _dartString.matchAsPrefix(source, end)!.end - 1;
      } else if ('([{'.contains(char)) {
        end = _closing(source, end + 1);
      }
    }
    yield source.substring(match.end, end).replaceAll(_spaces, ' ').trim();
  }
}

final _spaces = RegExp(r'\s+');

/// Every word [expression] can give in the class member [source], among the
/// sources [all]. [unknown] receives the values whose origin they do not show.
Set<String> _words(
  Map<String, String> all,
  String source,
  String expression,
  Set<String> parameters,
  List<String> unknown, [
  int depth = 0,
]) {
  final words = <String>{};
  for (final value in _branches(expression)) {
    if (_reviewed.containsKey(value) ||
        parameters.contains(value) ||
        value.startsWith('WindowsUpdateTraceCodes.')) {
      continue;
    }
    final literal = _dartString.matchAsPrefix(value);
    if (literal != null && literal.end == value.length) {
      words.addAll(_templates[literal[1]] ?? [literal[1]!]);
    } else if (value.startsWith('switch (')) {
      words.addAll(_yielded(value));
    } else {
      final assigned = !RegExp(r'^\w+$').hasMatch(value) || depth == 3
          ? const <String>[]
          : value.startsWith('_')
          // A field, that any part of its library may assign.
          ? all.values.expand((part) => _assigned(part, value)).toList()
          : _assigned(source, value).toList();
      if (assigned.isEmpty) unknown.add(value);
      for (final other in assigned) {
        words.addAll(_words(all, source, other, const {}, unknown, depth + 1));
      }
    }
  }
  return words;
}

/// Reads back [lines] as the export does.
Future<Map<String, Object?>> _collect(List<String> lines) async {
  final directory = await Directory.systemTemp.createTemp('fuzevpn-words-');
  addTearDown(() => directory.delete(recursive: true));
  return LocalDiagnosticTrace.collect(
    path: '${directory.path}${Platform.pathSeparator}diagnostic.log',
    currentLines: lines,
  );
}

/// The lines written by [write], which must stay under the 1024 kept.
List<String> _written(void Function() write) {
  final before = DiagnosticLog.recentLines.toSet();
  write();
  return DiagnosticLog.recentLines
      .where((line) => !before.contains(line))
      .toList();
}

Future<List<Map<Object?, Object?>>> _accepted(List<String> lines) async {
  final collected = await _collect(lines);
  expect(collected['discarded_lines'], 0, reason: lines.join('\n'));
  expect(collected['status'], isNot('rejected'));
  return (collected['events'] as List).cast<Map<Object?, Object?>>();
}

void main() {
  group('the application writes only words the reader accepts', () {
    final sources = _sources('lib', ['.dart'])
      ..remove('lib/core/diagnostic_log.dart');
    final names = _writers.keys.map(RegExp.escape).join('|');
    final call = RegExp('(?<![\\w.])($names)(?:<[^>()]*>)?\\(');

    for (final MapEntry(key: path, value: source) in sources.entries) {
      final matches = call.allMatches(source).toList();
      if (matches.isEmpty) continue;
      test(path, () {
        // Declarations of helpers: the end of their body and their parameters.
        final helpers = <({int start, int end, Set<String> parameters})>[];
        final calls = <RegExpMatch>[];
        for (final match in matches) {
          final end = _closing(source, match.end);
          final body = RegExp(r'\s*(?:async\s*)?(\{|=>)')
              .matchAsPrefix(source, end + 1);
          if (body == null) {
            calls.add(match);
            continue;
          }
          // The word a helper writes when its caller names none.
          for (final parameter in RegExp(
            r"(\w+)\s*=\s*'(\w+)'",
          ).allMatches(source.substring(match.end, end))) {
            final field = _namedFields[parameter[1]];
            expect(
              field == null || _accepts(field, parameter[2]!),
              isTrue,
              reason: 'default of ${match[1]}: ${parameter[0]}',
            );
          }
          helpers.add((
            start: match.start,
            end: body[1] == '{'
                ? _closing(source, body.end)
                : source.indexOf(';', body.end),
            parameters: {
              for (final parameter in RegExp(
                r'(\w+)\s*(?:=[^,}]*)?(?=[,}]|$)',
              ).allMatches(source.substring(match.end, end)))
                parameter[1]!,
            },
          ));
        }
        for (final match in calls) {
          final end = _closing(source, match.end);
          final text = source.substring(match.start, end + 1);
          final parameters = {
            for (final helper in helpers)
              if (match.start > helper.start && match.start < helper.end)
                ...helper.parameters,
          };
          var position = 0;
          for (final argument in _arguments(source.substring(match.end, end))) {
            final named = RegExp(r'^(\w+)\s*:(?!:)\s*').firstMatch(argument);
            final positional = _writers[match[1]]!;
            final field = named != null
                ? _namedFields[named[1]]
                : position < positional.length
                ? positional[position]
                : null;
            if (named == null) position++;
            if (field == null) continue;
            final unknown = <String>[];
            final words = _words(
              sources,
              _member(source, match.start),
              argument.substring(named?.end ?? 0).replaceAll(_spaces, ' '),
              parameters,
              unknown,
            );
            expect(
              unknown,
              isEmpty,
              reason: 'which $field words can this give? See _reviewed. $text',
            );
            for (final word in words) {
              expect(
                _accepts(field, word),
                isTrue,
                reason:
                    '$field=$word is not in DiagnosticTraceVocabulary: $text',
              );
            }
          }
        }
      });
    }

    test('the reasons of a certificate renewal are in the vocabulary', () {
      final source = sources['lib/app_controller.dart']!;
      String body(String declaration) {
        final start = source.indexOf(declaration) + declaration.length;
        return source.substring(start, _closing(source, start));
      }

      final words = {
        for (final match in RegExp(r"(?::|return) '(\w+)'").allMatches(
          body('_openVpnCertificateRefusals = {') +
              body('String? _openVpnRenewalTrigger(String deviceId) {'),
        ))
          match[1]!,
      };
      expect(words, contains('automatic'));
      expect(words, contains('certificate_invalid'));
      expect(words.where((word) => !_accepts('code', word)), isEmpty);
    });

    test('the closed enumerations behind variables are in the vocabulary', () {
      for (final protocol in VpnProtocol.values) {
        expect(_accepts('area', protocol.diagnosticArea), isTrue);
      }
      for (final stage in WindowsUpdateFailure.diagnosticStages) {
        expect(_accepts('stage', stage), isTrue, reason: stage);
      }
    });
  });

  group('the reader accepts everything DiagnosticLog can write', () {
    for (final MapEntry(key: field, value: words)
        in _Vocabulary.identifiers.entries) {
      test('$field words', () async {
        final lines = _written(() {
          for (final word in words) {
            unawaited(
              DiagnosticLog.record(
                area: field == 'area' ? word : 'storage',
                event: field == 'event' ? word : 'failed',
                code: field == 'code' ? word : null,
                stage: field == 'stage' ? word : null,
                family: field == 'family' ? word : null,
                errorKind: field == 'error_kind' ? word : null,
                reason: field == 'reason' ? word : null,
              ),
            );
          }
        });
        expect(lines, hasLength(words.length));
        final events = await _accepted(lines);
        expect(events.map((event) => event[field]).toSet(), words);
      });
    }

    desktopPlatforms(() {
      test('numbers, the system error and the server reference', () async {
        final lines = _written(
          () => DiagnosticLog.record(
            area: 'api_request',
            event: 'failed',
            durationMs: 86400000,
            windowsError: -25293,
            tlsError: -1,
            trustStatus: 0xffffffff,
            httpStatus: 500,
            requestId: 0x7fffffff,
            serverRequestId: 'req_Ab-1.2',
            connectionId: 1,
            attempt: 32,
            count: 0,
            bytes: 0x7fffffff,
          ),
        );
        expect(lines.single, contains(' server_request_id=req_Ab-1.2 '));
        final event = (await _accepted(lines)).single;
        final system = PlatformFeatures.isMacOS ? 'os_error' : 'windows_error';
        expect(event[system], -25293);
        expect(
          event.keys.toSet(),
          {'timestamp', 'area', 'event', system, ..._Vocabulary.numbers.keys}
            ..remove(PlatformFeatures.isMacOS ? 'windows_error' : 'os_error'),
          reason: 'the server reference stays in the trace file',
        );
      });
    });

    test(
      'a value outside the vocabulary costs the value, not the line',
      () async {
        final lines = _written(() {
          unawaited(
            DiagnosticLog.record(
              area: 'openvpn',
              event: 'disconnect_failed',
              code: 'some_future_native_code',
              stage: 'some_future_stage',
              errorKind: 'Free text',
              reason: 'some_future_reason',
              family: 'some_future_family',
            ),
          );
          unawaited(
            DiagnosticLog.record(area: '10.0.0.1:80', event: 'Free text'),
          );
        });
        final events = await _accepted(lines);
        expect(events, hasLength(2));
        expect(lines.join('\n'), isNot(contains('some_future')));
        final failure = events.singleWhere((e) => e['area'] == 'openvpn');
        expect(failure['code'], 'unknown_error');
        expect(failure['stage'], 'redacted');
        expect(failure['reason'], 'redacted');
        expect(failure.containsKey('family'), isFalse);
      },
    );

    test('every kind of failure keeps its own words', () async {
      const os = OSError('private', 5);
      final kinds = <Object, String>{
        const HandshakeException('private', os): 'tls',
        const SocketException('private', osError: os): 'socket',
        TimeoutException('private'): 'timeout',
        const HttpException('private'): 'http_transport',
        MissingPluginException('private'): 'native_bridge',
        PlatformException(code: 'private'): 'native_bridge',
        const FormatException('private'): 'format',
        const FileSystemException('private', null, os): 'storage',
        StateError('private'): 'unexpected',
      };
      final lines = _written(() {
        for (final error in kinds.keys) {
          unawaited(
            DiagnosticLog.recordFailure(
              area: 'storage',
              event: 'failed',
              error: error,
            ),
          );
        }
      });
      expect(lines.join('\n'), isNot(contains('private')));
      final events = await _accepted(lines);
      expect(
        events.map((event) => event['error_kind']),
        unorderedEquals(kinds.values),
      );
      for (final event in events) {
        expect(event['code'], isNot(anyOf('redacted', 'unknown_error')));
        expect(event['reason'], isNot('redacted'));
      }
    });

    test('an AmneziaWG server failure with its reference', () async {
      final error = ApiException.fromResponse(
        statusCode: 500,
        body: '{"error":"server_error","request_id":"abc_123"}',
        keepServerRequestId: true,
      );
      final events = await _accepted(
        _written(() {
          for (final event in [
            'api_enrollment_failed',
            'profile_read_failed',
            'profile_revocation_failed',
          ]) {
            unawaited(
              DiagnosticLog.record(
                area: 'amneziawg',
                event: event,
                httpStatus: 500,
                serverRequestId: error.serverRequestId,
              ),
            );
          }
        }),
      );
      expect(events, hasLength(3));
      expect(events.first.containsKey('server_request_id'), isFalse);
    });

    test('a malformed server reference is still a foreign line', () async {
      final collected = await _collect([
        '2026-12-22T10:00:00Z area=amneziawg event=failed '
            'server_request_id=${'a' * 65}',
        '2026-12-22T10:00:00Z area=amneziawg event=failed '
            'server_request_id=user@example.invalid',
      ]);
      expect(collected['status'], 'rejected');
      expect(collected['discarded_lines'], 2);
    });
  });

  group('native failures', () {
    Future<Map<Object?, Object?>> readBack(
      String code,
      Map<String, Object?> details, {
      String? stage,
    }) async => (await _accepted(
      _written(
        () => DiagnosticLog.recordFailure(
          area: 'wireguard',
          event: 'native_connect_failed',
          stage: stage,
          error: PlatformException(code: code, details: details),
        ),
      ),
    )).single;

    test('each macOS step gives its own line', () async {
      withHostPlatform(HostPlatform.macos);
      final seen = <Object?>{};
      for (final stage in _Vocabulary.macOSFailureStages) {
        final event = await readBack('network_protection_failed', {
          'stage': stage,
          'os_error': 5,
        }, stage: 'network_protection_prepare');
        expect(event['stage'], stage);
        expect(event['os_error'], 5);
        seen.add(event['stage']);
      }
      expect(seen, hasLength(_Vocabulary.macOSFailureStages.length));
    });

    test('a Keychain refusal keeps its step and its status', () async {
      withHostPlatform(HostPlatform.macos);
      final locked = await readBack('storage_failure', {
        'stage': 'keychain',
        'os_error': -25308,
      });
      expect(locked['stage'], 'keychain');
      expect(locked['os_error'], -25308);
      final write = await readBack('storage_error', {
        'stage': 'secure_store_write',
        'os_status': -34018,
        'attempts': 3,
      }, stage: 'device_binding_storage');
      expect(write['stage'], 'secure_store_write');
      expect(write['os_error'], -34018);
      expect(write['attempt'], 3);
    });

    test('a refused server configuration keeps its reason', () async {
      for (final reason in DiagnosticLog.serverAuthorizationReasons) {
        final event = await readBack('invalid_configuration', {
          'stage': 'server_authorization',
          'reason': reason,
        });
        expect(event['stage'], 'server_authorization');
        expect(event['reason'], reason);
      }
    });

    test('the refusals of the network extension stay distinct; their '
        'observers get the reportable category', () async {
      withHostPlatform(HostPlatform.macos);
      final observed = <String?>[];
      final cancel = DiagnosticLog.observe((_, _, code) => observed.add(code));
      addTearDown(cancel);
      for (final code in {
        ...macOSExtensionTraceCodes,
        ...nativeTunnelTraceCodes,
      }) {
        expect((await readBack(code, const {}))['code'], code);
        expect(observed.last, diagnosticCode(code));
        expect(diagnosticCodes, contains(observed.last));
      }
    });
  });

  group('the Swift sources', () {
    final swift = {
      for (final root in ['Runner', 'Shared', 'PacketTunnel'])
        ..._sources('macos/$root', ['.swift', '.mm']),
    };
    Set<String> literals(String text) => {
      for (final match in _swiftString.allMatches(text)) match[1]!,
    };

    test('name only failure steps the trace knows', () {
      final stages = <String>{};
      for (final source in swift.values) {
        for (final pattern in [
          r'TunnelError\.stage\(\s*"\w+",\s*"(\w+)"',
          r'"stage":\s*(?:\.string\()?"(\w+)"',
          r'(?:TunnelError|OpenVpnReply)\.error\([^)]*stage:\s*"(\w+)"',
          r'(?<![\w.])error\("\w+", stage: "(\w+)"',
          r'(?:loaded|manager), stage: "(\w+)"',
          r'configurationError\(\w+, stage: "(\w+)"',
          r'Failure\(stage: "(\w+)"',
          // SecureStore passes the caller's stage through its retry loop.
          r'\bretry\(stage:\s*"(\w+)"',
          r'stage:@"(\w+)"',
        ]) {
          stages.addAll(
            RegExp(pattern).allMatches(source).map((match) => match[1]!),
          );
        }
        if (source.contains('"stage": .string(stage)')) {
          for (final match in RegExp(
            r'let stage = [^\n]*\?[^\n]*',
          ).allMatches(source)) {
            stages.addAll(literals(match[0]!));
          }
        }
        final amneziaWg = source.indexOf('var amneziaWgStage: String? {');
        if (amneziaWg >= 0) {
          stages.addAll(
            literals(
              source.substring(amneziaWg, source.indexOf('\n    }', amneziaWg)),
            ),
          );
        }
      }
      // Proof that the patterns still find the steps.
      expect(
        stages,
        containsAll([
          'vpn_configuration',
          'session_start',
          'on_demand_disable',
          'keychain',
          'split_domains',
          'network_settings',
          'message_size',
          'secure_store_write',
          'secure_store_delete',
          'server_authorization',
          'openvpn_native_exception',
          'routes_apply',
        ]),
      );
      expect(
        stages.difference({
          ..._Vocabulary.nativeFailureStages,
          // The adapter creation step, still under way (recordFailure).
          'adapter_pending',
          // An API address resolution: the caller's step says as much.
          'resolution',
        }),
        isEmpty,
        reason:
            'add these steps to DiagnosticTraceVocabulary.macOSFailureStages',
      );
      expect(
        _Vocabulary.macOSFailureStages.difference(stages),
        isEmpty,
        reason: 'no Swift source names these steps any more',
      );
    });

    test('fail only with codes the trace knows', () {
      final codes = <String>{
        for (final source in swift.values)
          for (final match in RegExp(
            r'TunnelError(?:\.stage)?\(\s*"([a-z0-9_]+)"',
          ).allMatches(source))
            match[1]!,
      };
      final failure = swift.entries
          .singleWhere((e) => e.key.endsWith('/WireGuardFailure.swift'))
          .value;
      codes.addAll(
        RegExp(r'return \("([a-z0-9_]+)"')
            .allMatches(failure)
            .map((m) => m[1]!),
      );
      expect(codes, contains('wireguard_ipv4_unavailable'));
      expect(codes, contains('extension_approval_required'));
      expect(
        codes.difference(_Vocabulary.failureCodes),
        isEmpty,
        reason: 'these codes would be traced as native_operation_failed',
      );
    });

    test('refuse a server configuration for the reasons the trace knows', () {
      final source = swift.entries
          .singleWhere((e) => e.key.endsWith('/ServerAuthorization.swift'))
          .value;
      final reasons = RegExp(r'case \w+ = "([a-z_]+)"')
          .allMatches(source)
          .map((match) => match[1]!)
          .toSet();
      expect(reasons, contains('hostile_endpoint'));
      expect(
        reasons.difference(DiagnosticLog.serverAuthorizationReasons),
        isEmpty,
      );
    });
  });

  group('the complete diagnostic', () {
    Iterable<Map<String, Object?>> everyEvent() sync* {
      const base = {
        'timestamp': '2026-12-22T10:00:00.000Z',
        'area': 'storage',
        'event': 'failed',
      };
      for (final MapEntry(key: field, value: words)
          in _Vocabulary.identifiers.entries) {
        for (final word in words) {
          yield {...base, field: word};
        }
      }
      for (final MapEntry(key: field, value: range)
          in _Vocabulary.numbers.entries) {
        yield {...base, field: range.$1};
        yield {...base, field: range.$2};
      }
    }

    test('converts every local word for a report that can be sent', () {
      for (final event in everyEvent()) {
        final reported = LocalDiagnosticTrace.supportEvent(event);
        if (reported == null) continue;
        expect(
          backendSupportViolations({'source': 'application', ...reported}),
          isEmpty,
          reason: '$event',
        );
        // A queued report is validated again when it is read.
        expect(LocalDiagnosticTrace.supportEvent(reported), reported);
      }
      for (final (event, reported) in [
        (
          {
            'area': 'app',
            'event': 'uncaught_error',
            'stage': 'flutter_framework',
          },
          {'area': 'runtime_state', 'event': 'error'},
        ),
        (
          {'area': 'account', 'event': 'finished', 'code': 'settled'},
          {'area': 'account', 'event': 'completed', 'code': 'settled'},
        ),
        (
          {
            'area': 'wireguard',
            'event': 'native_connect_failed',
            'code': 'invalid_configuration',
            'stage': 'server_authorization',
            'reason': 'hostile_endpoint',
          },
          {
            'area': 'wireguard',
            'event': 'native_connect_failed',
            'code': 'invalid_configuration',
          },
        ),
        (
          {'area': 'account', 'event': 'failed', 'code': 'tunnel_active'},
          {
            'area': 'account',
            'event': 'failed',
            'code': 'login_requires_disconnect',
          },
        ),
      ]) {
        const time = {'timestamp': '2026-12-22T10:00:00.000Z'};
        expect(LocalDiagnosticTrace.supportEvent({...time, ...event}), {
          ...time,
          ...reported,
        });
      }
    });

    test('keeps the exact local words when it cannot be sent', () {
      withHostPlatform(HostPlatform.macos);
      for (final event in everyEvent()) {
        final kept = LocalDiagnosticTrace.supportEvent(event);
        expect(kept, event['area'] == 'amneziawg' ? isNull : event);
      }
    });
  });
}
