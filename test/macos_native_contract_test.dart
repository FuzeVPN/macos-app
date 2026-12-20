// SPDX-License-Identifier: MPL-2.0
// The Swift half of the macOS platform contract. The "macos" section of
// test/fixtures/native_channel_contract.json names, for every channel, the
// Swift sources that register it; this test reads those sources and checks
// that they really serve the contract:
//
// - the channel name is registered with FlutterMethodChannel;
// - every method Dart may call is a case of the handler's
//   `switch call.method`, and that switch dispatches nothing the contract
//   does not list;
// - every native-to-Dart call the Swift side sends is one Dart handles;
// - every macOS-only error code is produced somewhere in the app;
// - the networkProtectionStatus reply carries the contract keys, and the
//   prepare and connect methods that take `automaticResume` read it;
// - the packet tunnel keeps the restore record of a restart and refuses a
//   start without the application after a stop made outside it.
//
// Swift cannot be compiled on every development host, so these are textual
// checks of the sources, kept deliberately strict about where they look.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

const _contractPath = 'test/fixtures/native_channel_contract.json';

final Map<String, Object?> _macOS =
    (jsonDecode(File(_contractPath).readAsStringSync())
            as Map<String, Object?>)['macos']!
        as Map<String, Object?>;

List<Map<String, Object?>> get _channels =>
    (_macOS['channels']! as List).cast<Map<String, Object?>>();

Set<String> _strings(Object? value) =>
    value == null ? <String>{} : (value as List).cast<String>().toSet();

Map<String, String> _reasons(Object? value) =>
    value == null ? <String, String>{} : (value as Map).cast<String, String>();

/// Swift source without comments. String literals are kept, including
/// multi-line ones; block comments nest as they do in Swift.
String _withoutComments(String source) {
  final out = StringBuffer();
  var i = 0;
  while (i < source.length) {
    if (source.startsWith('//', i)) {
      final end = source.indexOf('\n', i);
      i = end < 0 ? source.length : end;
    } else if (source.startsWith('/*', i)) {
      var depth = 1;
      i += 2;
      while (i < source.length && depth > 0) {
        if (source.startsWith('/*', i)) {
          depth++;
          i += 2;
        } else if (source.startsWith('*/', i)) {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
    } else if (source.startsWith('"""', i)) {
      final end = source.indexOf('"""', i + 3);
      final stop = end < 0 ? source.length : end + 3;
      out.write(source.substring(i, stop));
      i = stop;
    } else if (source[i] == '"') {
      final start = i++;
      while (i < source.length && source[i] != '"' && source[i] != '\n') {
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

/// The files a contract path names: a plain path, or a `dir/*.swift` glob.
List<File> _resolve(String path) {
  final star = path.indexOf('*');
  if (star < 0) {
    final file = File(path);
    expect(file.existsSync(), isTrue, reason: '$path named by $_contractPath');
    return [file];
  }
  final slash = path.lastIndexOf('/', star);
  final directory = Directory(path.substring(0, slash));
  final suffix = path.substring(star + 1);
  expect(
    path.substring(slash + 1, star),
    isEmpty,
    reason: 'only dir/*<suffix> globs are supported: $path',
  );
  expect(directory.existsSync(), isTrue, reason: path);
  final files =
      directory
          .listSync()
          .whereType<File>()
          .where((file) => file.path.endsWith(suffix))
          .toList()
        ..sort((a, b) => a.path.compareTo(b.path));
  expect(files, isNotEmpty, reason: path);
  return files;
}

final _sourceCache = <String, String>{};
String _source(File file) => _sourceCache.putIfAbsent(
  file.path,
  () => _withoutComments(file.readAsStringSync()),
);

Set<String> _literals(String text) => {
  for (final match in RegExp(r'"((?:[^"\\\n]|\\.)*)"').allMatches(text))
    match[1]!,
};

/// Index just past the brace that closes the block opening at [open].
/// String literals are skipped so braces inside them do not count.
int _blockEnd(String text, int open) {
  var depth = 0;
  var i = open;
  while (i < text.length) {
    final c = text[i];
    if (c == '"') {
      i++;
      while (i < text.length && text[i] != '"') {
        if (text[i] == r'\') i++;
        i++;
      }
    } else if (c == '{') {
      depth++;
    } else if (c == '}') {
      depth--;
      if (depth == 0) return i + 1;
    }
    i++;
  }
  fail('unbalanced braces after offset $open');
}

/// The method names [text] dispatches on: the string cases of every
/// `switch call.method { … }` or `switch job.method { … }`, taken only at the
/// switch's own level (a nested switch does not contribute), and the names
/// compared with `method == "…"` or `method != "…"`.
Set<String> _dispatchedMethods(String text) {
  final methods = <String>{
    for (final match in RegExp(
      r'\bmethod\s*[!=]=\s*"([A-Za-z]+)"',
    ).allMatches(text))
      match[1]!,
  };
  for (final match in RegExp(
    r'switch\s+(?:call|job)\.method\s*\{',
  ).allMatches(text)) {
    final open = match.end - 1;
    final end = _blockEnd(text, open);
    final body = text.substring(open + 1, end - 1);
    // Blank out nested blocks so only this switch's labels remain.
    final flat = StringBuffer();
    var i = 0;
    while (i < body.length) {
      if (body[i] == '"') {
        final start = i++;
        while (i < body.length && body[i] != '"') {
          if (body[i] == r'\') i++;
          i++;
        }
        i++;
        flat.write(body.substring(start, i.clamp(0, body.length)));
      } else if (body[i] == '{') {
        i = _blockEnd(body, i);
        flat.write(' ');
      } else {
        flat.write(body[i++]);
      }
    }
    for (final label in RegExp(
      r'(?:^|\n)\s*case\s+((?:"[^"\n]*"\s*,\s*)*"[^"\n]*")\s*:',
    ).allMatches(flat.toString())) {
      methods.addAll(_literals(label[1]!));
    }
  }
  return methods;
}

/// The files among [files] that register [channel].
List<File> _registering(List<File> files, String channel) => [
  for (final file in files)
    if (_literals(_source(file)).contains(channel) &&
        _source(file).contains('FlutterMethodChannel('))
      file,
];

/// Every Swift source of the app target, and the code shared with the
/// extension, where error codes may be produced.
List<File> get _appSources => [
  for (final root in ['macos/Runner', 'macos/Shared'])
    ...Directory(root)
        .listSync(recursive: true)
        .whereType<File>()
        .where((file) => file.path.endsWith('.swift')),
];

/// Method names passed to `notify("…")` or `invokeMethod("…"` in [text].
Set<String> _sentToDart(String text) => {
  for (final match in RegExp(
    r'\b(?:notify|invokeMethod)\(\s*"([A-Za-z]+)"',
  ).allMatches(text))
    match[1]!,
};

/// The body of the function whose declaration starts with [signature] in
/// [path] (comments removed).
String _functionBody(String path, String signature) {
  final text = _source(File(path));
  final start = text.indexOf(signature);
  expect(start, isNonNegative, reason: '$signature in $path');
  final open = text.indexOf('{', start + signature.length);
  return text.substring(open, _blockEnd(text, open));
}

const _provider = 'macos/PacketTunnel/Core/PacketTunnelProvider.swift';
const _providerMessages =
    'macos/PacketTunnel/Core/PacketTunnelProvider+Messages.swift';

void main() {
  test('the macOS contract names Swift sources for every channel', () {
    expect(_channels, isNotEmpty);
    for (final channel in _channels) {
      expect(_strings(channel['native']), isNotEmpty, reason: '$channel');
    }
  });

  for (final channel in _channels) {
    final name = channel['name']! as String;
    group(name, () {
      late final List<File> files = [
        for (final path in _strings(channel['native'])) ..._resolve(path),
      ];
      late final List<File> registering = _registering(files, name);

      test('is registered by exactly one Swift source', () {
        expect(
          registering.map((file) => file.path).toList(),
          hasLength(1),
          reason: '$name must be registered once in ${channel['native']}',
        );
      });

      test('dispatches the contract methods and nothing else', () {
        final methods = _strings(channel['methods']);
        final windowsOnly = _strings(channel['windowsOnly']);
        final nativeOnly = _reasons(channel['nativeOnly']).keys.toSet();
        final dispatched = {
          for (final file in registering) ..._dispatchedMethods(_source(file)),
        };
        final missing = methods.difference(dispatched);
        expect(
          missing,
          isEmpty,
          reason: '$name: Dart may call $missing, which no Swift case handles',
        );
        final unexpected = dispatched
            .difference(methods)
            .difference(windowsOnly)
            .difference(nativeOnly);
        expect(
          unexpected,
          isEmpty,
          reason:
              '$name: Swift dispatches $unexpected, which the contract does '
              'not list (add them to "nativeOnly" with a reason, or remove '
              'them)',
        );
        // A channel with no Dart methods answers every call with its error.
        if (methods.isEmpty) {
          expect(dispatched.difference(nativeOnly), isEmpty);
        }
      });

      test('sends Dart only the calls Dart handles', () {
        final handled = _strings(channel['nativeToDart']);
        final sent = {
          for (final file in registering) ..._sentToDart(_source(file)),
        };
        expect(
          sent.difference(handled),
          isEmpty,
          reason: '$name: Swift sends ${sent.difference(handled)}',
        );
      });

      test('produces every macOS-only error code', () {
        final codes = _strings(channel['errorCodes']);
        if (codes.isEmpty) return;
        final literals = {
          for (final file in _appSources) ..._literals(_source(file)),
        };
        final missing = codes.difference(literals);
        expect(
          missing,
          isEmpty,
          reason: '$name: no Swift source produces $missing',
        );
      });
    });
  }

  test('only the contract channels are registered in Swift', () {
    final names = {for (final channel in _channels) channel['name']! as String};
    final registered = <String>{};
    for (final file in _appSources) {
      final text = _source(file);
      if (!text.contains('FlutterMethodChannel(')) continue;
      for (final literal in _literals(text)) {
        if (RegExp(r'^(?:com\.)?fuzevpn/[a-z_]+$').hasMatch(literal)) {
          registered.add(literal);
        }
      }
    }
    expect(registered.difference(names), isEmpty);
    expect(names.difference(registered), isEmpty);
  });

  group('networkProtectionStatus', () {
    final contract = _macOS['networkProtectionStatus']! as Map<String, Object?>;
    final keys = _strings(contract['keys']);
    final macOSOnly = _strings(contract['macOSOnlyKeys']);
    late final String body = _functionBody(
      contract['native']! as String,
      'func networkProtectionStatus(',
    );

    test('the Swift reply carries exactly the contract keys', () {
      const declaration = 'let inactive: [String: JSONValue] = [';
      final open = body.indexOf(declaration);
      expect(open, isNonNegative);
      final literal = body.substring(
        open,
        body.indexOf(']', open + declaration.length),
      );
      final replied = {
        for (final match in RegExp(r'"(\w+)":\s*\.').allMatches(literal))
          match[1]!,
      };
      expect(replied, keys);
      final assigned = {
        for (final match in RegExp(r'reply\["(\w+)"\]\s*=').allMatches(body))
          match[1]!,
      };
      expect(assigned.difference(keys), isEmpty);
    });

    test('macOS-only keys are reply keys', () {
      expect(keys.containsAll(macOSOnly), isTrue);
    });

    test('Dart reads every reply key', () {
      final dart = File(contract['dart']! as String).readAsStringSync();
      for (final key in keys) {
        expect(dart, contains("value['$key']"), reason: key);
      }
      // Windows never sends the macOS-only keys: they default to false.
      for (final key in macOSOnly) {
        expect(dart, contains("value['$key'] ?? false"), reason: key);
      }
    });
  });

  test('the methods taking automaticResume read it', () {
    final contract = _macOS['automaticResume']! as Map<String, Object?>;
    final methods = (contract['methods']! as Map).cast<String, Object?>();
    expect(methods, isNotEmpty);
    for (final entry in methods.entries) {
      final name = entry.key;
      final channel = _channels.singleWhere((c) => c['name'] == name);
      expect(
        _strings(channel['methods']).containsAll(_strings(entry.value)),
        isTrue,
        reason: name,
      );
      final sources = [
        for (final path in _strings(channel['native'])) ..._resolve(path),
      ];
      expect(
        sources.any(
          (file) => _literals(_source(file)).contains('automaticResume'),
        ),
        isTrue,
        reason: '$name does not read automaticResume',
      );
    }
  });

  group('restore policy of the packet tunnel', () {
    test('a stop seals, cancels and keeps the record of a restart', () {
      final body = _functionBody(_provider, 'override func stopTunnel(');
      expect(body, contains('restoreRecord.seal()'));
      expect(body, contains('ledger.seal('));
      expect(body, contains('cancellation.shutdown()'));
      expect(body, contains('RestorePolicy.releasesAtStop'));
      // A restart stops with a user or session reason too: no reason
      // deletes the record by itself, only the policy's release does.
      expect(body, isNot(contains('switch reason')));
      expect(body, isNot(contains(RegExp(r'case\s+\.user'))));
      expect(body, isNot(contains(RegExp(r'reason\s*[!=]='))));
    });

    test('a start without a request is decided before anything runs', () {
      final body = _functionBody(_provider, 'override func startTunnel(');
      final decided = body.indexOf('RestorePolicy.onDemandStart(');
      expect(decided, isNonNegative);
      for (final step in [
        'FuzeEngine.installLogger()',
        'localTrace.stage("broker_ready")',
        'pathObserver.start',
      ]) {
        expect(body.indexOf(step), greaterThan(decided), reason: step);
      }
    });

    test('nothing starts once the session stops', () {
      final body = _functionBody(_providerMessages, 'func processSerial(');
      expect(body.substring(1).trimLeft(), startsWith('if isStopping'));
    });
  });
}
