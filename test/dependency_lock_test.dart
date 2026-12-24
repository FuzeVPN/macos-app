// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('verrouille le graphe natif et OpenSSL 3.5.10', () {
    final manifest = jsonDecode(
      File('third_party/openvpn3-core/vcpkg.json').readAsStringSync(),
    ) as Map<String, dynamic>;
    expect(
      manifest['builtin-baseline'],
      '7e43e0768a5af180a9cf75d87d692dce1b9da34f',
    );

    final overrides = {
      for (final dependency in manifest['overrides'] as List<dynamic>)
        (dependency as Map<String, dynamic>)['name'] as String: dependency,
    };
    expect(overrides['openssl']?['version'], '3.5.10');
    expect(overrides['asio']?['version'], '1.36.0');
    expect(
      overrides.keys,
      containsAll(<String>[
        'asio',
        'fmt',
        'gtest',
        'jsoncpp',
        'lz4',
        'openssl',
        'xxhash',
      ]),
    );

    final opensslOverlay = jsonDecode(
      File(
        'third_party/openvpn3-core/fuzevpn-vcpkg-overlays/openssl/vcpkg.json',
      ).readAsStringSync(),
    ) as Map<String, dynamic>;
    expect(opensslOverlay['version'], '3.5.10');
    final opensslPort = File(
      'third_party/openvpn3-core/fuzevpn-vcpkg-overlays/openssl/portfile.cmake',
    ).readAsStringSync();
    expect(opensslPort, contains('openssl-3.5.10.tar.gz'));
    expect(
      opensslPort,
      contains(
        'SHA512 49493c3a39e46275140dba404d6f0130a5c9a55523284ac2982954fb4797eeb0'
        '4ae5bccd01efc86f97444cff2416b3a1f684a664be8d7ca098455d9a741987dd',
      ),
    );

    expect(
      _unconditionalConfigureOptions(opensslPort),
      contains('no-autoload-config'),
      reason:
          'OpenSSL runs in the SYSTEM service: no-autoload-config must be '
          'passed for every triplet and feature set, outside any if() block',
    );
    final strippedPort = _stripCMakeComments(opensslPort);
    final autoloadIndex = strippedPort.indexOf(
      'vcpkg_list(APPEND CONFIGURE_OPTIONS no-autoload-config)',
    );
    expect(autoloadIndex, greaterThanOrEqualTo(0));
    for (final platform in const ['windows', 'unix']) {
      final include = strippedPort.indexOf('/$platform/portfile.cmake")');
      expect(
        include,
        greaterThan(autoloadIndex),
        reason: 'the option must be set before the $platform recipe runs',
      );
    }
    const opensslOverlayRoot =
        'third_party/openvpn3-core/fuzevpn-vcpkg-overlays/openssl';
    for (final file
        in Directory(opensslOverlayRoot)
            .listSync(recursive: true)
            .whereType<File>()
            .where((file) => file.path.endsWith('.cmake'))) {
      final text = _stripCMakeComments(file.readAsStringSync());
      expect(
        text,
        isNot(contains('enable-autoload-config')),
        reason: '${file.path} must not re-enable config autoloading',
      );
      expect(
        RegExp(
          r'(REMOVE_ITEM|FILTER)[^)]*CONFIGURE_OPTIONS',
          caseSensitive: false,
        ).hasMatch(text),
        isFalse,
        reason: '${file.path} must not drop entries from CONFIGURE_OPTIONS',
      );
    }
    // Both platform recipes hand the accumulated options to Configure.
    for (final platform in const ['windows', 'unix']) {
      final recipe = _stripCMakeComments(
        File('$opensslOverlayRoot/$platform/portfile.cmake').readAsStringSync(),
      );
      expect(recipe, contains(r'${CONFIGURE_OPTIONS}'));
      expect(
        _resetsConfigureOptions(recipe),
        isFalse,
        reason: '$platform/portfile.cmake must not reset CONFIGURE_OPTIONS',
      );
    }
    // Self-checks of the scanner: every reset form is detected, and a
    // multi-line bracket comment is not scanned as code.
    for (final reset in const [
      'vcpkg_list(SET CONFIGURE_OPTIONS a)',
      'set(CONFIGURE_OPTIONS a)',
      'SET ( CONFIGURE_OPTIONS )',
      'unset(CONFIGURE_OPTIONS)',
    ]) {
      expect(
        _resetsConfigureOptions(_stripCMakeComments(reset)),
        isTrue,
        reason: 'self-check: $reset resets the options',
      );
    }
    expect(
      _resetsConfigureOptions(
        _stripCMakeComments(
          '#[==[ first line\nset(CONFIGURE_OPTIONS a)\n]==]\n'
          'vcpkg_list(APPEND CONFIGURE_OPTIONS b) # set(CONFIGURE_OPTIONS c)\n',
        ),
      ),
      isFalse,
      reason: 'self-check: commented resets are ignored',
    );
    expect(
      _stripCMakeComments('#[[ a\nenable-autoload-config\n]] x\n'),
      ' x\n',
      reason: 'self-check: a bracket comment ends at its closing bracket',
    );
    expect(
      _unconditionalConfigureOptions(
        'vcpkg_list(SET CONFIGURE_OPTIONS a)\n'
        'if(X)\n  vcpkg_list(APPEND CONFIGURE_OPTIONS no-autoload-config)\n'
        'endif()\n',
      ),
      isNot(contains('no-autoload-config')),
      reason: 'self-check: a conditional option is not unconditional',
    );

    final overlay = File(
      'third_party/openvpn3-core/fuzevpn-vcpkg-overlays/asio/portfile.cmake',
    ).readAsStringSync();
    expect(overlay, contains('REF "asio-1-36-0"'));
    expect(overlay, contains('SHA512 d44b35d9'));
  });

  final pins = jsonDecode(
    File('tools/dependency-pins.json').readAsStringSync(),
  ) as Map<String, dynamic>;

  // CI sets FUZEVPN_REQUIRE_NATIVE_DEPENDENCIES to each triplet its native job
  // just built (arm64-osx-fuzevpn, then x64-osx-fuzevpn): the check then never
  // skips and a missing tree fails. Without it (Flutter-only checkouts) the
  // check runs whenever the Apple silicon bootstrap output is present.
  final triplets = ((pins['vcpkg'] as Map<String, dynamic>)['triplets'] as List)
      .cast<String>()
      .toSet();
  final requiredTriplet =
      Platform.environment['FUZEVPN_REQUIRE_NATIVE_DEPENDENCIES'];
  final nativeRoot = Directory(
    'third_party/openvpn3-core/vcpkg_installed/'
    '${requiredTriplet ?? 'arm64-osx-fuzevpn'}',
  );
  test(
    'vérifie les versions des dépendances natives compilées',
    () {
      expect(
        requiredTriplet == null || triplets.contains(requiredTriplet),
        isTrue,
        reason: 'unexpected FUZEVPN_REQUIRE_NATIVE_DEPENDENCIES value',
      );
      expect(nativeRoot.existsSync(), isTrue);
      final opensslVersion = File(
        '${nativeRoot.path}/share/openssl/OpenSSLConfigVersion.cmake',
      ).readAsStringSync();
      expect(opensslVersion, contains('set(PACKAGE_VERSION 3.5.10)'));
      // The built library really was configured with no-autoload-config.
      final opensslConfiguration = File(
        '${nativeRoot.path}/include/openssl/configuration.h',
      ).readAsStringSync();
      expect(
        opensslConfiguration,
        contains('#  define OPENSSL_NO_AUTOLOAD_CONFIG'),
      );
      final asioVersion = File('${nativeRoot.path}/include/asio/version.hpp')
          .readAsStringSync();
      expect(asioVersion, contains('#define ASIO_VERSION 103600'));
    },
    skip: requiredTriplet != null || nativeRoot.existsSync()
        ? false
        : 'Run the native dependency bootstrap to check built artifacts '
              '(CI runs this check after building them).',
  );

  test('la CI vérifie les dépendances natives et les copies modifiées', () {
    final text = File('.github/workflows/ci.yml')
        .readAsStringSync()
        .replaceAll('\r\n', '\n');
    // The step fails when a tree is missing: it names every pinned triplet
    // and tests no condition.
    final step = RegExp(
      r'- name: Check the built native dependency versions\n((?: {8}.*\n)+)',
    ).firstMatch(text)?.group(1);
    expect(step, isNotNull);
    final loop = RegExp(r'for triplet in ([^;\n]+); do').firstMatch(step!);
    expect(loop?.group(1)?.split(' ').toSet(), triplets);
    expect(
      step,
      contains(
        r'FUZEVPN_REQUIRE_NATIVE_DEPENDENCIES="$triplet" '
        'flutter test --no-pub test/dependency_lock_test.dart',
      ),
    );
    expect(step, isNot(matches(RegExp(r'\bif\b|\|\||continue-on-error'))));

    // The copies of upstream code that this repository modifies.
    final archive =
        (pins['tray_manager_upstream'] as Map<String, dynamic>)['name'];
    expect(
      text,
      contains(
        'run: ./third_party/tray_manager/fuzevpn-verify-upstream.ps1 '
        '-Archive .toolchain/downloads/$archive\n',
      ),
    );
    expect(
      text,
      contains(
        'run: ./third_party/openvpn3-core/fuzevpn-patches/verify.ps1\n',
      ),
    );
    expect(text, contains('run: bash tools/test-openvpn-core.sh\n'));
  });

  test('la clé de signature reste hors du job qui compile', () {
    final text = File('.github/workflows/release.yml')
        .readAsStringSync()
        .replaceAll('\r\n', '\n');
    final jobs = {
      for (final match in RegExp(
        r'^  ([a-z]+):\n((?:(?: {4}.*)?\n)+)',
        multiLine: true,
      ).allMatches(text.substring(text.indexOf('\njobs:\n'))))
        match.group(1): match.group(2)!,
    };
    expect(jobs.keys, ['build', 'sign']);
    expect(jobs['build'], isNot(contains('secrets.')));
    expect(jobs['build'], isNot(contains('environment:')));
    expect(jobs['build'], contains('tools/build-macos.sh --unsigned'));
    // The job that holds the key compiles, installs and caches nothing.
    expect(jobs['sign'], contains('environment: release\n'));
    expect(jobs['sign'], contains('tools/sign-macos.sh'));
    for (final build in const [
      'bootstrap-macos.sh',
      'build-macos.sh',
      'build-native.sh',
      'flutter',
      'xcodebuild',
      'actions/cache',
    ]) {
      expect(jobs['sign'], isNot(contains(build)));
    }
  });

  test('les outils et le moteur suivent dependency-pins.json', () {
    expect(pins['platform'], 'macos');
    final flutter = pins['flutter'] as Map<String, dynamic>;
    // pubspec.yaml accepts the pinned SDK (checked exactly below).
    expect(flutter['version'], startsWith('3.47.'));
    expect(flutter['dart_version'], startsWith('3.13.'));
    expect(flutter['commit'], matches(RegExp(r'^[0-9a-f]{40}$')));

    // The engine builds with the pinned Go toolchain and modules.
    final go = pins['go'] as Map<String, dynamic>;
    final modules = pins['go_modules'] as Map<String, dynamic>;
    final goMod = File('${modules['directory']}/go.mod')
        .readAsStringSync()
        .replaceAll('\r\n', '\n');
    expect(goMod, contains('module ${modules['module']}\n'));
    expect(goMod, contains('\ngo ${go['version']}\n'));
    for (final entry in (modules['require'] as Map<String, dynamic>).entries) {
      expect(
        goMod,
        contains('${entry.key} ${entry.value}'),
        reason: 'macos/engine/go.mod requires ${entry.key} ${entry.value}',
      );
    }
    expect(File('${modules['directory']}/go.sum').existsSync(), isTrue);

    // The bootstrap reads the pins and never lets Go fetch a toolchain.
    final bootstrap = File('tools/bootstrap-macos.sh').readAsStringSync();
    expect(bootstrap, contains('tools/dependency-pins.json'));
    expect(bootstrap, contains('GOTOOLCHAIN=local'));

    // A workflow that clones Flutter clones the pinned tag and commit.
    final workflows = Directory('.github/workflows');
    if (workflows.existsSync()) {
      for (final workflow in workflows.listSync().whereType<File>().where(
        (file) => RegExp(r'\.ya?ml$').hasMatch(file.path),
      )) {
        final text = workflow.readAsStringSync();
        if (!text.contains('flutter/flutter.git')) continue;
        expect(
          text,
          contains('--branch ${flutter['tag']} '),
          reason: workflow.path,
        );
        expect(text, contains('${flutter['commit']}'), reason: workflow.path);
      }
    }
  });

  test('épingle les actions GitHub par SHA, suivies par Dependabot', () {
    final workflows = Directory('.github/workflows')
        .listSync()
        .whereType<File>()
        .where((file) => RegExp(r'\.ya?ml$').hasMatch(file.path))
        .toList();
    expect(workflows, isNotEmpty);
    final uses = RegExp(r'^\s*(?:-\s*)?uses:\s*(\S+)(.*)$', multiLine: true);
    var count = 0;
    for (final workflow in workflows) {
      for (final match in uses.allMatches(workflow.readAsStringSync())) {
        count++;
        final reference = match.group(1)!;
        // Local actions (./) and docker:// images are not used; an action
        // reference must be owner/repo[/path]@<40-hex SHA> # <version>.
        expect(
          RegExp(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$')
              .hasMatch(reference),
          isTrue,
          reason: '${workflow.path}: $reference is not pinned to a commit SHA',
        );
        expect(
          match.group(2),
          matches(RegExp(r'^\s+#\s*v\d')),
          reason: '${workflow.path}: $reference needs a # vX version comment',
        );
      }
    }
    expect(count, greaterThan(0));

    // Windows checkouts may convert line endings.
    final dependabot = File('.github/dependabot.yml')
        .readAsStringSync()
        .replaceAll('\r\n', '\n');
    expect(dependabot, contains('version: 2'));
    final actions = RegExp(
      r'- package-ecosystem: github-actions\n(?:    .*\n|\n)*?(?=  - |$)',
    ).firstMatch(dependabot)?.group(0);
    expect(actions, isNotNull);
    expect(actions, contains('directory: /'));
    expect(actions, matches(RegExp(r'cooldown:\n\s+default-days: [1-9]')));
    final pub = RegExp(r'- package-ecosystem: pub\n(?:    .*\n|\n)*?(?=  - |$)')
        .firstMatch(dependabot)
        ?.group(0);
    expect(pub, isNotNull);
    // Exact pins: only security updates, never routine version bumps.
    expect(pub, contains('open-pull-requests-limit: 0'));
  });

  test('verrouille les dépendances et le SDK Flutter', () {
    final pubspec = File('pubspec.yaml').readAsStringSync();
    expect(pubspec, contains("sdk: '>=3.13.7 <3.14.0'"));
    expect(pubspec, contains("flutter: '>=3.47.8 <3.48.0'"));
    expect(pubspec, contains('tray_manager: 0.5.3'));
    expect(pubspec, contains('url_launcher: 6.3.2'));
    expect(pubspec, contains('flutter_lints: 5.0.0'));
    expect(File('pubspec.lock').existsSync(), isTrue);
  });
}

/// Removes CMake line comments (`# ...`) outside quoted and bracket arguments.
String _stripCMakeComments(String source) {
  final output = StringBuffer();
  var quoted = false;
  var bracketEnd = '';
  for (var i = 0; i < source.length; i++) {
    final c = source[i];
    if (bracketEnd.isNotEmpty) {
      if (source.startsWith(bracketEnd, i)) {
        output.write(bracketEnd);
        i += bracketEnd.length - 1;
        bracketEnd = '';
      } else {
        output.write(c);
      }
      continue;
    }
    if (quoted) {
      output.write(c);
      if (c == r'\' && i + 1 < source.length) {
        output.write(source[++i]);
      } else if (c == '"') {
        quoted = false;
      }
      continue;
    }
    final bracket = RegExp(r'\[(=*)\[').matchAsPrefix(source, i);
    if (bracket != null) {
      bracketEnd = ']${bracket.group(1)}]';
      output.write(bracket.group(0));
      i += bracket.group(0)!.length - 1;
    } else if (c == '"') {
      quoted = true;
      output.write(c);
    } else if (c == '#') {
      // `#[[ ... ]]` / `#[==[ ... ]==]` is a bracket comment that may span
      // lines; anything else runs to the end of the line.
      final bracketComment = RegExp(r'#\[(=*)\[').matchAsPrefix(source, i);
      final end = bracketComment != null
          ? source.indexOf(
              ']${bracketComment.group(1)}]',
              i + bracketComment.group(0)!.length,
            )
          : source.indexOf('\n', i);
      if (end < 0) break;
      i = bracketComment != null
          ? end + bracketComment.group(1)!.length + 1
          : end - 1;
    } else {
      output.write(c);
    }
  }
  return output.toString();
}

/// Whether comment-stripped CMake text replaces or clears CONFIGURE_OPTIONS
/// (CMake command names are case-insensitive).
bool _resetsConfigureOptions(String source) => RegExp(
  r'\b(?:vcpkg_list\s*\(\s*SET\s+|set\s*\(\s*|unset\s*\(\s*)CONFIGURE_OPTIONS\b',
  caseSensitive: false,
).hasMatch(source);

/// Returns the CONFIGURE_OPTIONS entries a portfile sets or appends at top
/// level (outside if/foreach/while/function/macro/block), in source order;
/// a top-level `vcpkg_list(SET CONFIGURE_OPTIONS ...)` or `set(...)` resets
/// the list. Arguments with nested parentheses are matched as balanced.
List<String> _unconditionalConfigureOptions(String portfile) {
  final source = _stripCMakeComments(portfile);
  const openers = {'if', 'foreach', 'while', 'function', 'macro', 'block'};
  const closers = {
    'endif',
    'endforeach',
    'endwhile',
    'endfunction',
    'endmacro',
    'endblock',
  };
  final command = RegExp(r'([A-Za-z_][A-Za-z0-9_]*)\s*\(');
  final options = <String>[];
  var depth = 0;
  var position = 0;
  while (true) {
    final match = command.firstMatch(source.substring(position));
    if (match == null) break;
    final name = match.group(1)!.toLowerCase();
    final argumentsStart = position + match.end;
    var nesting = 1;
    var quoted = false;
    var end = argumentsStart;
    for (; end < source.length && nesting > 0; end++) {
      final c = source[end];
      if (quoted) {
        if (c == r'\') {
          end++;
        } else if (c == '"') {
          quoted = false;
        }
      } else if (c == '"') {
        quoted = true;
      } else if (c == '(') {
        nesting++;
      } else if (c == ')') {
        nesting--;
      }
    }
    if (nesting != 0) {
      throw FormatException('Unbalanced CMake command: $name');
    }
    final arguments = source
        .substring(argumentsStart, end - 1)
        .split(RegExp(r'\s+'))
        .where((argument) => argument.isNotEmpty)
        .toList();
    if (openers.contains(name)) {
      depth++;
    } else if (closers.contains(name)) {
      depth--;
      if (depth < 0) throw const FormatException('Unbalanced CMake blocks');
    } else if (depth == 0 && arguments.isNotEmpty) {
      if (name == 'vcpkg_list' &&
          arguments.length >= 2 &&
          arguments[1] == 'CONFIGURE_OPTIONS') {
        if (arguments[0] == 'SET') options.clear();
        if (arguments[0] == 'SET' || arguments[0] == 'APPEND') {
          options.addAll(arguments.skip(2));
        } else {
          // Any other list operation could remove an entry: be conservative.
          options.clear();
        }
      } else if ((name == 'set' || name == 'unset') &&
          arguments[0] == 'CONFIGURE_OPTIONS') {
        options
          ..clear()
          ..addAll(name == 'set' ? arguments.skip(1) : const <String>[]);
      } else if (name == 'list' &&
          arguments.length >= 2 &&
          arguments[1] == 'CONFIGURE_OPTIONS') {
        if (arguments[0] == 'APPEND') {
          options.addAll(arguments.skip(2));
        } else {
          options.clear();
        }
      }
    }
    position = end;
  }
  if (depth != 0) throw const FormatException('Unbalanced CMake blocks');
  return options;
}
