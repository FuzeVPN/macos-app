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
// - the Swift side sends every native-to-Dart call it must, wherever in the
//   application it does, and no other;
// - every macOS-only error code is produced somewhere in the app;
// - the networkProtectionStatus reply carries the contract keys, and the
//   prepare and connect methods that take `automaticResume` read it;
// - the packet tunnel keeps the restore record of a restart and refuses a
//   start without the application after a stop made outside it;
// - an OpenVPN session is over before anything of the next one starts, and
//   Core never ends an established one by itself because of the network.
//
// Swift cannot be compiled on every development host, so these are textual
// checks of the sources, kept deliberately strict about where they look. The
// decisions themselves are executed by macos/RunnerTests and
// macos/TunnelTests on a Mac.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';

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

/// Method names passed to `notify("…")` or `invokeMethod("…"` in [text],
/// with [receiver] only those of `Receiver.shared?.notify("…")`.
Set<String> _sentToDart(String text, {String? receiver}) => {
  for (final match in RegExp(
    '${receiver == null ? r'\b' : '\\b$receiver\\.shared[?!]?\\.'}'
    r'(?:notify|invokeMethod)\(\s*"([A-Za-z]+)"',
  ).allMatches(text))
    match[1]!,
};

/// Every call the application sends to Dart on the channel that [registering]
/// registers: those of that file, and those the other sources make through
/// the class it declares.
Set<String> _sentThrough(File registering) {
  final text = _source(registering);
  final type = RegExp(r'\bfinal class (\w+)').firstMatch(text)![1]!;
  return {
    ..._sentToDart(text),
    for (final file in _appSources)
      ..._sentToDart(_source(file), receiver: type),
  };
}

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
const _controller = 'macos/Runner/VPN/TunnelController.swift';
const _openVpnCore = 'macos/PacketTunnel/OpenVPN/FZOpenVPNCore.cpp';
const _openVpnClient = 'macos/PacketTunnel/OpenVPN/FZOpenVPNClient.mm';
const _openVpnController = 'macos/PacketTunnel/OpenVPN/OpenVpnController.swift';
const _openVpnFailure = 'macos/PacketTunnel/OpenVPN/FZOpenVPNFailure.hpp';
const _wireguardConnect = 'macos/PacketTunnel/WireGuard/WireGuardConnect.swift';
const _wireguardController =
    'macos/PacketTunnel/WireGuard/WireGuardController.swift';

void main() {
  test('the macOS contract names Swift sources for every channel', () {
    expect(_channels, isNotEmpty);
    for (final channel in _channels) {
      expect(_strings(channel['native']), isNotEmpty, reason: '$channel');
      expect(channel['errorCodes'], isA<List>(), reason: '${channel['name']}');
      if (channel['dartErrorMapping'] != null) {
        expect(_strings(channel['errorCodes']), isNotEmpty, reason: '$channel');
      }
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

      test('sends Dart exactly the calls Dart handles', () {
        final windowsOnly = _reasons(channel['nativeToDartWindowsOnly']).keys;
        final handled = _strings(channel['nativeToDart']);
        expect(handled, containsAll(windowsOnly));
        expect({
          for (final file in registering) ..._sentThrough(file),
        }, handled.difference(windowsOnly.toSet()));
      });

      test('produces every macOS-only error code', () {
        final codes = _strings(channel['errorCodes']);
        if (codes.isEmpty) {
          markTestSkipped('No macOS-only error codes on $name.');
          return;
        }
        final literals = {
          for (final file in _appSources) ..._literals(_source(file)),
          // Codes of Core's events, which only the extension sees.
          ..._literals(_source(File(_openVpnFailure))),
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

  test('every call to Dart goes through a contract channel', () {
    final handled = {
      for (final channel in _channels) ..._strings(channel['nativeToDart']),
    };
    for (final file in _appSources) {
      expect(
        _sentToDart(_source(file)).difference(handled),
        isEmpty,
        reason: file.path,
      );
    }
  });

  test('closing the window and quitting ask Dart', () {
    const lifecycle = 'macos/Runner/Platform/AppLifecycle.swift';
    for (final way in ['func shouldTerminate(', 'func windowShouldClose(']) {
      expect(
        _sentToDart(_functionBody(lifecycle, way), receiver: 'WindowChannel'),
        {'closeRequested'},
        reason: way,
      );
    }
  });

  test('App Nap stays away until the next slow reconnection', () {
    final hold = RegExp(r'static let afterSession: TimeInterval = (\d+)')
        .firstMatch(
          File('macos/Runner/Platform/VpnActivityObserver.swift')
              .readAsStringSync(),
        )!
        .group(1)!;
    expect(
      int.parse(hold),
      greaterThan(AppController.slowReconnectDelay.inSeconds + 60),
    );
  });

  test('the contract lists the stages the extension never reports', () {
    const failures = 'macos/PacketTunnel/WireGuard/WireGuardFailure.swift';
    final extension = [
      for (final file in _resolve('macos/PacketTunnel/WireGuard/*.swift'))
        if (!file.path.endsWith('WireGuardFailure.swift')) _source(file),
    ].join('\n');
    final never = {
      for (final match in RegExp(
        r'case \.(\w+): return "(\w+)"',
      ).allMatches(_functionBody(failures, 'var amneziaWgStage: String?')))
        if (!RegExp('\\.${match[1]}\\b').hasMatch(extension)) match[2]!,
    };
    expect(_strings(_macOS['unreportedAmneziaWgStages']), never);
  });

  test('every layer takes as many AmneziaWG resolvers', () {
    int limit(String path, String pattern) => int.parse(
      RegExp(pattern).firstMatch(File(path).readAsStringSync())!.group(1)!,
    );
    final engine = limit(
      'macos/engine/profile.go',
      r'maxAmneziaWGResolver\s*= (\d+)',
    );
    expect(
      limit('lib/core/amneziawg_models.dart', r'dns\.length > (\d+)'),
      engine,
    );
    expect(
      limit(
        'macos/Shared/TunnelIPC.swift',
        r'maximumAmneziaWgResolvers = (\d+)',
      ),
      engine,
    );
    for (final path in [
      'macos/PacketTunnel/WireGuard/WireGuardConfiguration.swift',
      'macos/Runner/VPN/ChannelValidation.swift',
    ]) {
      expect(
        File(path).readAsStringSync(),
        contains('dns.count <= TunnelIPC.maximumAmneziaWgResolvers'),
        reason: path,
      );
    }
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

    test('the request to add the configuration is told until its answer', () {
      final save = _functionBody(
        contract['native']! as String,
        'private func saveConfiguration(',
      );
      final asked = save.indexOf('self.configurationRequestOpen = isNew\n');
      final sent = save.indexOf('self.environment.save(manager) {');
      expect(
        _functionBody(contract['native']! as String, 'struct TunnelEnvironment'),
        contains(r'var save: Save = { $0.saveToPreferences(completionHandler: $1) }'),
      );
      final answered = save.indexOf('self.configurationRequestOpen = false\n');
      expect(asked, isNonNegative);
      expect(sent, greaterThan(asked));
      expect(answered, greaterThan(sent));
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
      final file = _registering([
        for (final path in _strings(channel['native'])) ..._resolve(path),
      ], name).single;
      for (final method in _strings(entry.value)) {
        final handler = RegExp('case "$method": (\\w+)\\(')
            .firstMatch(_source(file));
        expect(handler, isNotNull, reason: '$name $method is not dispatched');
        final body = _functionBody(file.path, 'func ${handler![1]}(');
        // Read once from the arguments, absent meaning a request of the
        // user, and handed as it is to the controller.
        expect(
          RegExp(
            r'let automaticResume = \w+'
            r'(?:\.removeValue\(forKey: "automaticResume"\)|\["automaticResume"\])'
            r'\?\.boolValue \?\? false\n',
          ).allMatches(body),
          hasLength(1),
          reason: '$name $method does not read automaticResume',
        );
        expect(
          RegExp(
            r'\.(?:connect\(\s*request,\s*|admitRequest\()'
            r'automaticResume: automaticResume[,)]',
          ).allMatches(body),
          hasLength(1),
          reason: '$name $method does not pass automaticResume on',
        );
      }
    }
  });

  // The window offers a new identity for key_unavailable only.
  test('a damaged WireGuard identity is one to replace', () {
    expect(
      _functionBody(
        'macos/Runner/VPN/IdentityStore.swift',
        'static func readWireGuard(',
      ),
      allOf(
        contains('TunnelError.stage("key_unavailable", "keychain_item")'),
        contains('.failure(keychainFailure(status))'),
      ),
    );
    // It does not prevent the sign-in that comes before that offer.
    expect(
      _functionBody(
        'macos/Runner/VPN/WireGuardChannel.swift',
        'private func prepareIdentityForAccount(',
      ),
      contains('case .failure(let error) where error.code == "key_unavailable"'),
    );
  });

  test('a key made for a renewal leaves the resume of the active one', () {
    const channel = 'macos/Runner/VPN/OpenVpnChannel.swift';
    // Only the active identity resumes a tunnel.
    expect(
      _functionBody(channel, 'private func reconnect('),
      allOf(
        contains('if !self.reconnectInvalidated,'),
        contains('IdentityStore.readOpenVpn(pending: false)'),
        isNot(contains('pending: true')),
      ),
    );
    final created = _functionBody(channel, 'private func csr(');
    expect(created, contains('IdentityStore.openVpnForCsr(renew: renew)'));
    expect(
      _functionBody(
        'macos/Runner/VPN/IdentityStore.swift',
        'static func openVpnForCsr(',
      ),
      allOf(
        contains('readOpenVpn(pending: renew, items: items)'),
        contains('active == pending'),
        contains('eraseIdentity(openVpnPendingItem, items: items)'),
      ),
    );
    expect(
      RegExp(r'.*reconnectInvalidated.*').allMatches(created).map((m) => m[0]),
      [endsWith(' if !renew { self.reconnectInvalidated = true }')],
    );
  });

  group('automatic resumes', () {
    test('the extension refuses one over a stop, before anything runs', () {
      final body = _functionBody(_provider, 'override func startTunnel(');
      final decided = body.indexOf('RestorePolicy.refusesResume(');
      expect(decided, isNonNegative);
      expect(decided, greaterThan(body.indexOf('TunnelIPC.startResumeKey')));
      expect(decided, lessThan(body.indexOf('FuzeEngine.installLogger()')));
      expect(decided, lessThan(body.indexOf('startWithRequest(')));
    });

    test('the application says which starts are ones', () {
      final start = _functionBody(_controller, 'private func startSession(');
      expect(
        start,
        contains('let resumes = isAutomaticResume && resumesSession\n'),
      );
      expect(
        _functionBody(_controller, 'private func startOnce('),
        contains(
          'if resumes { options[TunnelIPC.startResumeKey] = '
          'NSNumber(value: true) }',
        ),
      );
      // The extension cannot tell the application's own stops from the
      // user's: none of them is held against a later resume.
      expect(
        _functionBody(_controller, 'private func stopSession('),
        contains('resumesSession = false\n'),
      );
    });

    test('nothing automatic uses the session of another account', () {
      expect(
        _functionBody(_controller, 'var providerConfiguration: [String: Any]'),
        contains(
          'TunnelIPC.configurationUserKey: AutomaticResume.currentUser,',
        ),
      );
      for (final (function, refusal, next) in [
        (
          'private func ensureActivatedSession(',
          'self.refusalOfResume(manager)',
          'self.updateRunningSession(',
        ),
        (
          'private func admitNewSession(',
          'self.refusalOfResume(manager)',
          'manager.connection.fetchLastDisconnectError',
        ),
        (
          'func reconnect(',
          'TunnelController.isOfAnotherUser(manager)',
          'let retains =',
        ),
      ]) {
        final body = _functionBody(_controller, function);
        expect(body.indexOf(refusal), isNonNegative, reason: function);
        expect(
          body.indexOf(next),
          greaterThan(body.indexOf(refusal)),
          reason: function,
        );
      }
      expect(
        _functionBody(_controller, 'func networkProtectionStatus('),
        contains('reply["ownedByAnotherUser"] = .bool('),
      );
    });
  });

  group('restore policy of the packet tunnel', () {
    test('a stop seals, cancels and keeps the record of a restart', () {
      final body = _functionBody(_provider, 'override func stopTunnel(');
      var previous = -1;
      for (final step in [
        'restoreRecord.seal()',
        'ledger.seal(kind, released: released)',
        'cancellation.shutdown()',
        'controller.stopEngine',
        'group.wait(',
        'FuzeEngine.stopAll()',
        'restoreRecord.finishStop(released: released)',
        'localTrace.stage("shutdown_complete")',
      ]) {
        expect(step.allMatches(body), hasLength(1), reason: step);
        expect(body.indexOf(step), greaterThan(previous), reason: step);
        previous = body.indexOf(step);
      }
      expect(body.lastIndexOf('completionHandler()'), greaterThan(previous));
      // A restart stops with a user or session reason too. Only a
      // release unconditionally deletes the record.
      expect(
        body,
        contains(
          RegExp(
            r'let released = RestorePolicy\.releasesAtStop\(kind\) '
            r'\|\| persistedRelease\(\)\n',
          ),
        ),
      );
      final deletions = 'restoreRecord.delete()'.allMatches(body);
      expect(deletions, isNotEmpty);
      expect(
        RegExp(r'if released \{\s*restoreRecord\.delete\(\)\s*\}')
            .allMatches(body),
        hasLength(deletions.length),
        reason: 'the record is deleted without a release',
      );
      expect(
        body.indexOf('restoreRecord.delete()'),
        greaterThan(body.indexOf('ledger.seal(')),
      );
      expect(body, isNot(contains('switch reason')));
      expect(body, isNot(contains(RegExp(r'case\s+\.user'))));
      expect(body, isNot(contains(RegExp(r'reason\s*[!=]='))));
    });

    test('a restart by the application is announced, not taken for the '
        'user\'s stop', () {
      final body = _functionBody(_controller, 'private func restartSession(');
      final announced = body.indexOf('TunnelMethod.sessionRestarting');
      expect(announced, isNonNegative);
      // Nothing is stopped when the extension did not hear it.
      expect(
        body.indexOf('completion(.failure(unconfirmed))', announced),
        greaterThan(announced),
      );
      // Told again once the settings are saved: the save can outlast the
      // time an announcement counts.
      final declared = body.indexOf('let restart: () -> Void = {');
      expect(declared, isNonNegative);
      final open = body.indexOf('{', declared);
      final restart = body.substring(open, _blockEnd(body, open));
      final saved = restart.indexOf('self.saveConfiguration(');
      expect(saved, isNonNegative);
      final again = restart.indexOf('announce {', saved);
      expect(again, greaterThan(saved));
      expect(restart.indexOf('self.stopSession('), greaterThan(again));
      expect(
        _functionBody(_providerMessages, 'func isConcurrent('),
        contains('TunnelMethod.sessionRestarting'),
      );
      expect(
        _functionBody(_providerMessages, 'func answerConcurrent('),
        contains('case TunnelMethod.sessionRestarting:'),
      );
      expect(
        _functionBody(_provider, 'override func stopTunnel('),
        contains('RestorePolicy.stopKind(reason, restart: restart)'),
      );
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

    test('a start request is never weaker than the saved configuration', () {
      final body = _functionBody(_provider, 'override func startTunnel(');
      expect(
        body,
        contains('request = strengthened(decoded, by: persistedProtection)'),
      );
      expect(
        _functionBody(_provider, 'func strengthened('),
        contains('asked.atLeast(saved)'),
      );
    });

    test('nothing starts once the session stops', () {
      final body = _functionBody(_providerMessages, 'func processSerial(');
      expect(body.substring(1).trimLeft(), startsWith('if isStopping'));
    });

    test('an engine that stops by itself is settled between two requests', () {
      final body = _functionBody(
        _provider,
        'func engineDidStopUnexpectedly(owner',
      );
      final queued = body.indexOf('workQueue.async');
      expect(queued, isNonNegative);
      for (final step in ['isCurrent()', 'phase == .tunnel', 'settleStopped']) {
        expect(body.indexOf(step), greaterThan(queued), reason: step);
      }
      final settle = _functionBody(_provider, 'func settleStoppedEngine(');
      // Out of the tunnel phase before settings that may be refused, then
      // the restore record.
      final left = settle.indexOf('phase: .standby');
      final standby = settle.indexOf('enterStandbyAndWait()');
      final pending = settle.indexOf('replayPending = true');
      expect(left, isNonNegative);
      expect(standby, greaterThan(left));
      expect(pending, greaterThan(standby));
      expect(settle.indexOf('scheduleRecovery('), greaterThan(pending));
    });

    test('without the kill switch, no standby outlives a tunnel', () {
      final settle = _functionBody(_provider, 'func settleStoppedEngine(');
      // Also with IPv4 only: its standby lets IPv4 out in clear while macOS
      // shows a connected VPN.
      expect(
        settle,
        matches(
          RegExp(
            r'^\{\s*guard options\.current\.killSwitch else \{\s*'
            r'cancelTunnelWithError\(error\.nsError\)\s*return\s*\}',
          ),
        ),
      );
      final reconnect = _functionBody(_controller, 'func reconnect(');
      expect(
        reconnect,
        contains(
          RegExp(
            r'let retains = \(self\.savedProtection [^\n]*\)\.killSwitch\n',
          ),
        ),
      );
      // Ended with an error: the application takes an end without one for a
      // stop of the user.
      expect(
        _functionBody(_provider, 'private func recover('),
        contains(
          RegExp(
            r'case \.endSession:[^}]*cancelTunnelWithError\(TunnelError\(',
          ),
        ),
      );
    });

    test('a request that takes the recovery over ends the replay', () {
      final receive = _functionBody(
        _providerMessages,
        'func receiveAppMessage(',
      );
      expect(
        receive,
        contains(
          RegExp(
            r'if replayInFlight \{\s*replayInterrupted = true\s*'
            r'cancellation\.request\(\)\s*\}',
          ),
        ),
      );
      final route = _functionBody(_providerMessages, 'func route(');
      expect(
        route.indexOf('replayInterrupted { cancellation.request() }'),
        greaterThan(route.indexOf('cancellation.begin()')),
      );
    });

    test('a network change is never dropped by the recovery', () {
      final body = _functionBody(_provider, 'func recoverAfterNetworkChange(');
      expect(body, contains('delayAfterNetworkChange('));
      expect(body, contains('scheduleRecovery(afterMs: delay)'));
      for (final event in ['func startTunnel(', 'func wake(']) {
        expect(
          _functionBody(_provider, event),
          contains('recoverAfterNetworkChange()'),
        );
      }
    });

    test('an attempt keeps the restore record until a connection succeeds', () {
      final prepare = _functionBody(
        _providerMessages,
        'func prepareProtection(',
      );
      expect(prepare, isNot(contains('restoreRecord')));
      // An engine that is gone never passes for a running tunnel.
      expect(prepare, contains('guard !running else { return nil }'));
      final update = _functionBody(
        _providerMessages,
        'func updateRestoreRecord(',
      );
      expect(update, isNot(contains(RegExp(r'[Oo]wner\w* != '))));
    });

    test('a request ends the restore record of its own connection only', () {
      final clear = _functionBody(
        _providerMessages,
        'func clearRestoreRecord(',
      );
      expect(
        clear,
        contains('RestorePolicy.clearsRecord(method, of: record.method)'),
      );
      // Also once the session stops.
      for (final signature in [
        'func processSerial(',
        'func updateRestoreRecord(',
      ]) {
        expect(
          _functionBody(_providerMessages, signature),
          contains(
            RegExp(
              r'endingMethods\.contains\((?:request\.)?method\) \{\s*'
              r'let cleared = clearRestoreRecord\(after: (?:request\.)?method\)',
            ),
          ),
          reason: signature,
        );
        expect(
          _functionBody(_providerMessages, signature),
          contains('TunnelError("storage_failure")'),
          reason: signature,
        );
        expect(
          _functionBody(_providerMessages, signature),
          contains('obsoleteSessionReply(request)'),
          reason: signature,
        );
      }
    });

    test('a resumed connection takes the protection of the session', () {
      const resumed = 'current.resumed(by: ArgumentMap(request.args))';
      for (final (source, signature) in [
        (_providerMessages, 'func restoreFallback('),
        (_wireguardConnect, 'func reconnect('),
        (_openVpnController, 'private func reconnect('),
      ]) {
        final body = _functionBody(source, signature);
        expect(body, contains(resumed), reason: signature);
        expect(body, isNot(contains('protection.ipv4Only =')));
      }
    });

    test('nothing reads the utun once the session stops', () {
      final stop = _functionBody(_provider, 'override func stopTunnel(');
      expect(stop, contains('drain.close()'));
      expect(stop, contains('cachedUtun = -1'));
      final find = _functionBody(_provider, 'func utunFileDescriptor(');
      expect(
        find.indexOf('guard !stopped else { return nil }'),
        allOf(isNonNegative, lessThan(find.indexOf('fz_find_utun_fd()'))),
      );
    });
  });

  group('WireGuard sessions of the packet tunnel', () {
    test('the peer health samples apply in the order they are read', () {
      final source = _source(File(_wireguardController));
      expect('activePeer.observe('.allMatches(source), hasLength(1));
      final observe = _functionBody(
        _wireguardController,
        'private func observeEngine(',
      );
      expect(
        observe,
        matches(
          RegExp(
            r'^\{\s*sampleLock\.lock\(\)\s*defer \{ sampleLock\.unlock\(\) \}',
          ),
        ),
      );
      expect(observe, contains('FuzeEngine.status(handle)'));
      expect(observe, contains('activePeer.observe('));
      expect(observe, contains('host.updatePeerHealth(healthy)'));
    });

    test('an engine that stops by itself touches only what it owns', () {
      final body = _functionBody(
        _wireguardController,
        'private func runtimeTick(',
      );
      // A connection may begin while the engines stop.
      final gate = body.indexOf('let gate = services.domainRoutes.gate');
      final stopped = body.indexOf('stopEngines(ifGeneration: expected)');
      expect(gate, isNonNegative);
      expect(stopped, greaterThan(gate));
      expect(
        body.indexOf('services.domainRoutes.clear(ifGate: gate)'),
        greaterThan(stopped),
      );
      expect(body, isNot(contains('domainRoutes.clear()')));
      expect(body, isNot(contains('updatePeerHealth(')));
    });
  });

  group('OpenVPN sessions of the packet tunnel', () {
    test('every name goes to the VPN resolvers, as with the other protocols', () {
      // RoutePlanner decides alone: no setting of the session and no option of
      // the server gives names back to the physical network.
      final apply = _functionBody(
        _openVpnController,
        'private func applyTunnelPlan(',
      );
      expect(apply, contains('let routePlan = RoutePlanner.tunnelPlan('));
      expect(apply, isNot(contains('dnsProtection')));
      expect(
        _source(File(_openVpnController)),
        isNot(contains('matchDomains')),
      );
    });

    test('the previous session ends before the next one is prepared', () {
      final connect = _functionBody(
        _openVpnCore,
        'Outcome Engine::Impl::Connect(',
      );
      final stopped = connect.indexOf('StopLocked(');
      expect(stopped, isNonNegative);
      expect(connect.indexOf('will_stop()'), isNonNegative);
      expect(connect.indexOf('will_stop()'), lessThan(stopped));
      expect(connect.indexOf('will_start()'), greaterThan(stopped));
      // Nor does it apply settings again while it is being stopped.
      expect(
        _functionBody(_openVpnCore, 'int Engine::Impl::Establish('),
        contains(RegExp(r'if \([^\n]*stopping\.load\(\)\) return -1;')),
      );
    });

    test('a network outage does not end an established session', () {
      expect(
        _functionBody(_openVpnCore, 'Outcome Engine::Impl::Connect('),
        contains('config.connTimeout = 0;'),
      );
      final wake = _functionBody(
        _openVpnController,
        'private func scheduleTransportReconnect(',
      );
      expect(wake, contains('guard let generation = committedGeneration'));
      expect(
        wake,
        contains(
          'if self.committedGeneration == generation { self.clientStorage?.reconnectTransport() }',
        ),
      );
    });

    test('only the Core worker reads live counters and reconnects', () {
      final request = _functionBody(
        _openVpnCore,
        'void Engine::ReconnectTransport(',
      );
      expect(request, contains('impl_->client->RequestReconnect()'));
      expect(request, isNot(contains('->reconnect(')));
      final status = _functionBody(
        _openVpnCore,
        'bool Engine::TrafficStatistics(',
      );
      expect(status, contains('impl_->client->TrafficStatistics('));
      expect(status, isNot(contains('transport_stats(')));
      expect(
        _functionBody(_openVpnCore, 'Outcome Engine::Impl::Connect('),
        contains(RegExp(r'config\.clockTickMS = [1-9]\d*;')),
      );
      final tick = _functionBody(_openVpnCore, 'void clock_tick(');
      expect(tick, contains('if (mailbox_.TakeReconnect()) reconnect(0)'));
      expect(tick, contains('PublishTraffic()'));
      final event = _functionBody(_openVpnCore, 'void event(');
      expect(event, contains('state->clock_tick->detach_from_parent()'));
      final dispose = _functionBody(_openVpnCore, '~CoreClient() override');
      expect(dispose, contains('state->clock_tick.reset()'));
      final stop = _functionBody(_openVpnCore, 'bool Engine::Impl::StopLocked(');
      expect(stop.indexOf('worker.join();'), isNonNegative);
      expect(
        stop.indexOf('finished.reset();'),
        greaterThan(stop.indexOf('worker.join();')),
      );
      expect(event, contains('impl_.PeerHealth(attempt_, *health)'));
      expect(
        event,
        contains('if (!protection_ready || connection_.rejected_option) stop()'),
      );
    });

    test('the end of a session finds its provider', () {
      // macOS releases the provider once stopTunnel is over, while Core can
      // still be stopping: `host` is unowned.
      final stop = _functionBody(_openVpnController, 'func stopEngine(');
      expect(stop, contains('let host = self.host'));
      expect('self.host'.allMatches(stop), hasLength(1));
      expect(
        stop.indexOf('let host = self.host'),
        lessThan(stop.indexOf('.async')),
      );
      expect(
        _functionBody(_openVpnController, 'private func engineEnded('),
        contains('withExtendedLifetime(host)'),
      );
      final provider = _source(File(_provider));
      for (final service in ['DirectResolver(', 'ApiRelay(']) {
        final start = provider.indexOf(service);
        expect(start, isNonNegative, reason: service);
        final call = provider.substring(start, provider.indexOf('\n\n', start));
        expect(call.split('openVpn =').first, isNot(contains('unowned')));
      }
    });

    test('the packets read while Core reconnects wait for it', () {
      expect(
        _functionBody(_openVpnCore, 'void Engine::Impl::Teardown('),
        contains('DetachPacketBridge(false)'),
      );
      // Those of a session that is over never enter the next one.
      for (final signature in [
        'bool Engine::Impl::StopLocked(std::string *code) {',
        'void Engine::Impl::WorkerEnded(std::uint64_t attempt, const char *rejected_option) noexcept {',
      ]) {
        final text = _source(File(_openVpnCore));
        final start = text.indexOf(signature);
        expect(start, isNonNegative, reason: signature);
        final body = text.substring(
          start,
          _blockEnd(text, start + signature.length - 1),
        );
        expect(body, contains('DetachPacketBridge(true)'), reason: signature);
        expect(body, isNot(contains('DetachPacketBridge(false)')));
      }
      final deliver = _functionBody(_openVpnClient, 'bool DeliverToCore(');
      expect(deliver, contains('switch (session_.CompleteRead(session))'));
      expect(
        deliver,
        matches(
          RegExp(
            r'case OpenVpnBridgeSession::Batch::hold:\s*held_packets_ = packets;',
          ),
        ),
      );
      expect(
        deliver,
        matches(
          RegExp(
            r'case OpenVpnBridgeSession::Batch::discard:\s*return fd_ >= 0;',
          ),
        ),
      );
      final drain = _functionBody(_openVpnClient, 'void DrainCore(');
      expect(
        'if (!session_.CurrentSocket(socket)) return;'.allMatches(drain),
        hasLength(2),
      );
    });

    test('the diagnostic receives what Core did in each attempt', () {
      // Read before a failed attempt is stopped, which adds its own events.
      final connect = _functionBody(
        _openVpnCore,
        'Outcome Engine::Impl::Connect(',
      );
      final record = connect.indexOf('record(Failure());');
      expect(record, isNonNegative);
      expect(connect.lastIndexOf('StopLocked('), greaterThan(record));
      expect(connect, contains('record("none");'));
      // The initial code is not the first error of the attempt.
      expect(
        connect,
        matches(
          RegExp(
            r'SetFailure\("openvpn_connection_failed"\);\s*\{[^}]*'
            r'diagnostics = std::make_shared<OpenVpnDiagnosticState>\(\);',
          ),
        ),
      );

      expect(
        _functionBody(_openVpnController, 'private func runConnect('),
        contains('recordAttempt(outcome)'),
      );
      final written = _functionBody(
        _openVpnController,
        'private func recordAttempt(',
      );
      expect(written, contains('"connection_attempt_snapshot"'));
      final fields =
          _literals(
                _functionBody(
                  _openVpnClient,
                  'NSDictionary<NSString *, NSString *> *AttemptFields(',
                ),
              )
              .where(
                (text) =>
                    RegExp(r'^[a-z]+_[a-z_]+$|^stage$|^reconnects$')
                        .hasMatch(text),
              )
              .toSet();
      expect(_literals(written), containsAll(fields));

      // The reader of the application knows every field and every code.
      final reader = {
        for (final file in _appSources) ..._literals(_source(file)),
      };
      expect(reader, containsAll(fields));
      expect(
        reader,
        containsAll(
          _literals(
            _functionBody(
              _openVpnFailure,
              'inline const char *SafeOpenVpnFailure(',
            ),
          ),
        ),
      );
    });

    test('a session that ends by itself touches only what it owns', () {
      final body = _functionBody(
        _openVpnController,
        'private func handleUnexpectedEnd(',
      );
      expect(body, contains('domainRoutes?.clear(ifGate: gate)'));
      expect(body, contains('stop(generation: generation)'));
      expect(body, isNot(contains('tunnelDnsSource')));
    });
  });
}
