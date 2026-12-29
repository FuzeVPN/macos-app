// SPDX-License-Identifier: MPL-2.0
// The Dart/native platform contract has one source of truth,
// test/fixtures/native_channel_contract.json: the Windows channels, and the
// macOS half under "macos". This test checks the Dart side of both halves so
// that neither can drift silently: MethodChannel declarations resolved in
// each platform mode, invoked methods, handled native-to-Dart calls, and
// error-code handling, executed where Dart maps codes to messages. The
// Windows runner sources stay with the Windows application; the Swift
// sources named by the macOS half are checked by the macOS native contract
// test. A failure prints the exact difference: update the contract, and the
// side that is missing, in the same change.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/diagnostics_support.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';

import 'support/backend_support_vocabulary.dart';

const _contractPath = 'test/fixtures/native_channel_contract.json';

final Map<String, Object?> _contract =
    jsonDecode(File(_contractPath).readAsStringSync()) as Map<String, Object?>;

List<Map<String, Object?>> get _channels =>
    (_contract['channels']! as List).cast<Map<String, Object?>>();

Map<String, Object?> get _groups =>
    _contract['errorSourceGroups']! as Map<String, Object?>;

Set<String> _strings(Object? value) =>
    value == null ? <String>{} : (value as List).cast<String>().toSet();

Map<String, String> _reasons(Object? value) =>
    value == null ? <String, String>{} : (value as Map).cast<String, String>();

final _codeShape = RegExp(r'^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$');

/// Source text without comments; string and character literals are kept.
String _withoutComments(String source) {
  final out = StringBuffer();
  var i = 0;
  while (i < source.length) {
    if (source.startsWith('//', i)) {
      final end = source.indexOf('\n', i);
      i = end < 0 ? source.length : end;
    } else if (source.startsWith('/*', i)) {
      final end = source.indexOf('*/', i + 2);
      i = end < 0 ? source.length : end + 2;
    } else if (source[i] == '"' || source[i] == "'") {
      final quote = source[i];
      final start = i++;
      while (i < source.length && source[i] != quote && source[i] != '\n') {
        if (source[i] == r'\') i++;
        i++;
      }
      i = (i + 1).clamp(0, source.length);
      out.write(source.substring(start, i));
    } else {
      out.write(source[i++]);
    }
  }
  return out.toString();
}

final _sourceCache = <String, String>{};
String _source(String path) => _sourceCache.putIfAbsent(path, () {
  final file = File(path);
  expect(file.existsSync(), isTrue, reason: '$path named by $_contractPath');
  return _withoutComments(file.readAsStringSync());
});

Set<String> _literals(String text) => {
  for (final match in RegExp(r'"((?:[^"\\\n]|\\.)*)"').allMatches(text))
    match[1]!,
};

final _dartChannel = RegExp(r"""(\w+)\s*=\s*MethodChannel\(\s*'([^']+)'""");

/// A bridge channel named per platform (PlatformFeatures.nativeChannel).
final _platformChannel = RegExp(
  r"""(\w+)\s*=>\s*MethodChannel\(\s*PlatformFeatures\.nativeChannel\(\s*'([a-z_]+)'\s*\)\s*,?\s*\)""",
);

/// The channel declarations of a Dart source as (variable, name) pairs, a
/// platform channel resolved for [host].
List<(String, String)> _dartChannels(String text, HostPlatform host) => [
  for (final match in _dartChannel.allMatches(text)) (match[1]!, match[2]!),
  for (final match in _platformChannel.allMatches(text))
    (
      match[1]!,
      host == HostPlatform.macos
          ? 'com.fuzevpn/${match[2]}'
          : 'com.fuzevpn/windows_${match[2]}',
    ),
];

/// Methods each Dart file invokes, per channel name resolved for [host],
/// attributed through the constant or getter holding that channel.
Map<String, Set<String>> _dartInvocations(
  String text, [
  HostPlatform host = HostPlatform.windows,
]) {
  final result = <String, Set<String>>{};
  for (final (name, channel) in _dartChannels(text, host)) {
    final variable = RegExp.escape(name);
    final methods = result.putIfAbsent(channel, () => <String>{});
    for (final call in RegExp(
      '\\b$variable\\s*\\.\\s*invoke(?:Map|List)?Method\\s*'
      r"(?:<[^(]*?>)?\s*\(\s*'([A-Za-z][A-Za-z0-9]*)'",
    ).allMatches(text)) {
      methods.add(call[1]!);
    }
  }
  return result;
}

Set<String> _dartHandledNativeCalls(String text) => {
  for (final match in RegExp(
    r"case\s+'([A-Za-z][A-Za-z0-9]*)'\s*:",
  ).allMatches(text))
    match[1]!,
};

Iterable<File> _files(String root, bool Function(String path) accept) =>
    Directory(root)
        .listSync(recursive: true)
        .whereType<File>()
        .where((file) => accept(file.path.replaceAll(r'\', '/')));

void _expectSame(Set<String> actual, Set<String> expected, String what) {
  final missing = expected.difference(actual).toList()..sort();
  final unexpected = actual.difference(expected).toList()..sort();
  expect(
    missing.isEmpty && unexpected.isEmpty,
    isTrue,
    reason:
        '$what differs from $_contractPath.\n'
        '  in the contract, not found: $missing\n'
        '  found, not in the contract: $unexpected',
  );
}

Set<String> _groupCodes(Map<String, Object?> channel) => {
  for (final group in _strings(channel['errorSourceGroups']))
    ..._strings((_groups[group]! as Map)['codes']),
};

/// Every code Dart may receive on [channel]: its own and its groups'.
Set<String> _channelCodes(Map<String, Object?> channel) => {
  ..._strings(channel['errorCodes']),
  ..._groupCodes(channel),
}.difference(_reasons(channel['notEmittedOnChannel']).keys.toSet());

Map<String, Object?> get _macOS => _contract['macos']! as Map<String, Object?>;

List<Map<String, Object?>> get _macOSChannels =>
    (_macOS['channels']! as List).cast<Map<String, Object?>>();

Map<String, Object?>? _macOSCounterpart(String windowsName) {
  for (final channel in _macOSChannels) {
    if (channel['windowsName'] == windowsName) return channel;
  }
  return null;
}

/// Every channel name the Dart sources of lib/ declare, resolved for [host].
Set<String> _declaredChannels(HostPlatform host) => {
  for (final file in _files('lib', (path) => path.endsWith('.dart')))
    for (final (_, name) in _dartChannels(
      _withoutComments(file.readAsStringSync()),
      host,
    ))
      name,
};

void main() {
  group('channels', () {
    test('every channel is declared in Dart under its contract name', () {
      final names = {
        for (final channel in _channels) channel['name']! as String,
      };
      for (final channel in _channels) {
        final name = channel['name']! as String;
        final declared = _strings(channel['dart'])
            .where((path) => _dartInvocations(_source(path)).containsKey(name));
        expect(
          declared.toSet(),
          _strings(channel['dart']),
          reason: 'each Dart file listed for $name declares that channel',
        );
      }
      // No channel outside the contract.
      _expectSame(
        _declaredChannels(HostPlatform.windows),
        names,
        'MethodChannel names declared in lib/',
      );
    });

    for (final channel in _channels) {
      final name = channel['name']! as String;
      group(name, () {
        test('Dart invokes exactly the contract methods', () {
          final invoked = <String>{
            for (final path in _strings(channel['dart']))
              ...?_dartInvocations(_source(path))[name],
          };
          // Calls only made in macOS mode (WindowBridge gates them).
          final macOSOnly = _strings(_macOSCounterpart(name)?['macOSOnly']);
          _expectSame(
            invoked.difference(macOSOnly),
            _strings(channel['methods']),
            '$name Dart calls',
          );
        });

        test('native-to-Dart calls are handled by the Dart bridge', () {
          final expected = _strings(channel['nativeToDart']);
          final handled = <String>{
            for (final path in _strings(channel['dart']))
              ..._dartHandledNativeCalls(_source(path)),
          };
          expect(
            handled.containsAll(expected),
            isTrue,
            reason: '$name: Dart handles ${expected.difference(handled)}?',
          );
        });

        test('Dart handles every error code it may receive', () {
          final codes = _channelCodes(channel);
          final generic = _reasons(channel['genericErrorCodes']);
          final elsewhere = _reasons(channel['handledElsewhere']);
          expect(
            codes.containsAll(generic.keys),
            isTrue,
            reason:
                '$name: stale genericErrorCodes '
                '${generic.keys.toSet().difference(codes)}',
          );
          for (final entry in elsewhere.entries) {
            expect(
              _literals(_source(entry.value).replaceAll("'", '"')),
              contains(entry.key),
              reason: '$name: ${entry.value} handles ${entry.key}',
            );
          }
          final mapping = channel['dartErrorMapping'] as String?;
          final pattern = channel['dartErrorPattern'] as Map?;
          final handlers = <String>{
            for (final path in _strings(channel['dartErrorHandlers']))
              ..._literals(_source(path).replaceAll("'", '"')),
          };
          if (pattern != null) {
            expect(
              _source(pattern['file'] as String),
              contains(pattern['pattern'] as String),
              reason: '$name: ${pattern['file']} maps ${pattern['pattern']}',
            );
          }
          final unhandled = <String>[];
          for (final code in codes) {
            if (generic.containsKey(code) || elsewhere.containsKey(code)) {
              continue;
            }
            final handled = switch (mapping) {
              'wireguard' =>
                wireGuardPlatformErrorMessage(code) !=
                    wireGuardUnidentifiedErrorMessage,
              'openvpn' =>
                openVpnPlatformErrorMessage(code) !=
                    openVpnUnidentifiedErrorMessage,
              _ =>
                handlers.contains(code) ||
                    (pattern != null &&
                        RegExp(pattern['pattern'] as String).hasMatch(code)),
            };
            if (!handled) unhandled.add(code);
          }
          expect(
            unhandled..sort(),
            isEmpty,
            reason:
                '$name: codes the runner returns that Dart shows as a '
                'generic error. Map them, or list them under '
                'genericErrorCodes with the reason.',
          );
        });
      });
    }

    test('every error source group lists well-formed codes', () {
      for (final entry in _groups.entries) {
        for (final code in _strings((entry.value! as Map)['codes'])) {
          expect(_codeShape.hasMatch(code), isTrue, reason: code);
        }
      }
    });
  });

  group('macOS channels', () {
    setUp(() {
      final previous = PlatformFeatures.debugOverride;
      PlatformFeatures.debugOverride = HostPlatform.macos;
      addTearDown(() => PlatformFeatures.debugOverride = previous);
    });

    test('each bridge resolves its macOS channel name', () {
      for (final channel in _macOSChannels) {
        final windowsName = channel['windowsName']! as String;
        final name = channel['name']! as String;
        expect(
          _channels.map((c) => c['name']),
          contains(windowsName),
          reason: '$name pairs with a Windows channel',
        );
        if (windowsName.startsWith('com.fuzevpn/windows_')) {
          final area = windowsName.substring('com.fuzevpn/windows_'.length);
          expect(PlatformFeatures.nativeChannel(area), name);
          expect(name, 'com.fuzevpn/$area');
        } else {
          expect(name, windowsName, reason: 'fuzevpn/* names are shared');
        }
      }
      // Every Windows channel has a macOS counterpart or is Windows-only.
      final windowsOnly = _reasons(_macOS['windowsOnlyChannels']);
      for (final channel in _channels) {
        final name = channel['name']! as String;
        expect(
          _macOSCounterpart(name) != null || windowsOnly.containsKey(name),
          isTrue,
          reason: '$name has no macOS counterpart and is not Windows-only',
        );
        expect(
          _macOSCounterpart(name) != null && windowsOnly.containsKey(name),
          isFalse,
          reason: name,
        );
      }
      final windowsOnlyNames = {
        for (final name in windowsOnly.keys)
          if (name.startsWith('com.fuzevpn/windows_'))
            'com.fuzevpn/${name.substring('com.fuzevpn/windows_'.length)}'
          else
            name,
      };
      _expectSame(
        _declaredChannels(HostPlatform.macos).difference(windowsOnlyNames),
        {for (final channel in _macOSChannels) channel['name']! as String},
        'MethodChannel names declared in lib/ (macOS mode)',
      );
      // The Windows-only TLS trust recovery is never enabled on macOS.
      expect(PlatformFeatures.nativeTlsTrustRecovery, isFalse);
    });

    test('Swift sources are named for every channel', () {
      for (final channel in _macOSChannels) {
        final native = _strings(channel['native']);
        expect(native, isNotEmpty, reason: '${channel['name']}');
        for (final path in native) {
          expect(
            RegExp(r'^macos/Runner/[A-Za-z/*]+\.swift$').hasMatch(path),
            isTrue,
            reason: path,
          );
        }
      }
    });

    for (final channel in _macOSChannels) {
      final name = channel['name']! as String;
      final windows = _channels.firstWhere(
        (c) => c['name'] == channel['windowsName'],
      );
      group(name, () {
        test('Dart calls are the macOS methods and the gated ones', () {
          final methods = _strings(channel['methods']);
          final windowsOnly = _strings(channel['windowsOnly']);
          final macOSOnly = _strings(channel['macOSOnly']);
          expect(methods.intersection(windowsOnly), isEmpty);
          expect(macOSOnly.difference(methods), isEmpty);
          // Same Windows set, minus the Windows-only calls.
          _expectSame(
            methods.union(windowsOnly).difference(macOSOnly),
            _strings(windows['methods']),
            '$name methods against the Windows half',
          );
          final invoked = <String>{
            for (final path in _strings(windows['dart']))
              ...?_dartInvocations(_source(path), HostPlatform.macos)[name],
          };
          _expectSame(
            invoked,
            methods.union(windowsOnly),
            '$name Dart calls (macOS mode)',
          );
          // Same Windows set, plus the calls only the macOS runner sends,
          // which Dart handles too.
          final macOSOnlyCalls = _strings(channel['macOSOnlyNativeToDart']);
          _expectSame(
            _strings(channel['nativeToDart']).difference(macOSOnlyCalls),
            _strings(windows['nativeToDart']),
            '$name native-to-Dart calls',
          );
          expect(
            macOSOnlyCalls.difference({
              for (final path in _strings(windows['dart']))
                ..._dartHandledNativeCalls(_source(path)),
            }),
            isEmpty,
            reason: '$name: macOS calls no Dart case handles',
          );
        });

        test('Dart maps every macOS-only error code', () {
          final mapping = channel['dartErrorMapping'] as String?;
          final codes = _strings(channel['errorCodes']);
          if (codes.isEmpty) {
            markTestSkipped('No macOS-only error codes on $name.');
            return;
          }
          for (final code in codes) {
            expect(_codeShape.hasMatch(code), isTrue, reason: code);
            if (mapping == null) continue;
            final message = mapping == 'wireguard'
                ? wireGuardPlatformErrorMessage(code)
                : openVpnPlatformErrorMessage(code);
            expect(
              message,
              isNot(
                mapping == 'wireguard'
                    ? wireGuardUnidentifiedErrorMessage
                    : openVpnUnidentifiedErrorMessage,
              ),
              reason: '$name: $code is shown as a generic error',
            );
          }
        });
      });
    }
  });

  group('native trace vocabulary', () {
    final trace = _contract['nativeTrace']! as Map<String, Object?>;
    final areaEvents = (trace['engineAreaEvents']! as Map).map(
      (area, events) => MapEntry(area as String, _strings(events)),
    );
    final operations = _strings(trace['engineOperations']);
    final suffixes = _strings(trace['engineOperationSuffixes']);
    final localOnlyEvents = _reasons(trace['localOnlyEvents']);

    test('the native reader and the v1 export respect both vocabularies', () {
      final events = <(String, String)>[
        for (final event in _strings(trace['brokerEvents'])) ('broker', event),
        for (final event in _strings(trace['runtimeEvents']))
          ('runtime', event),
        for (final area in const ['wireguard', 'openvpn']) ...[
          for (final event in _strings(trace['engineEvents'])) (area, event),
          for (final operation in operations)
            for (final suffix in suffixes) (area, '${operation}_$suffix'),
          for (final event in areaEvents[area] ?? const <String>{})
            (area, event),
        ],
      ];
      for (final (area, event) in events) {
        final raw = {
          'timestamp': '2026-12-05T10:00:00.000Z',
          'area': area,
          'event': event,
        };
        final kept = DiagnosticSupport.sanitizeLocalNativeEvent(raw);
        if (localOnlyEvents.containsKey('$area/$event')) {
          expect(kept, isNull, reason: '$area/$event is local-only');
        } else {
          expect(kept, isNotNull, reason: '$area/$event is dropped by Dart');
          expect(kept!['event'], event);
        }
        final exported = DiagnosticSupport.sanitizeNativeEvent(raw);
        if (backendNativeEvents[area]?.contains(event) == true) {
          expect(exported, raw, reason: '$area/$event must survive in v1');
        } else {
          expect(exported, isNull, reason: '$area/$event is outside v1');
        }
      }
    });

    test('the support reader keeps every native code in a reportable form', () {
      final reportedAs = _reasons(trace['reportedAs']);
      final localOnly = _reasons(trace['localOnlyCodes']);
      for (final code in {
        ..._strings(trace['codes']),
        ..._strings(trace['openVpnFailureCodes']),
      }) {
        final kept = DiagnosticSupport.sanitizeNativeEvent({
          'timestamp': '2026-12-05T10:00:00.000Z',
          'area': 'wireguard',
          'event': 'connect_failed',
          'code': code,
        });
        expect(kept, isNotNull, reason: 'an event carrying $code survives');
        expect(
          backendSupportViolations({'source': 'native', ...kept!}),
          isEmpty,
          reason: code,
        );
        if (localOnly.containsKey(code)) {
          expect(kept.containsKey('code'), isFalse, reason: code);
        } else {
          expect(kept['code'], reportedAs[code] ?? code, reason: code);
        }
      }
    });
  });
}
