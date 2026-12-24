// SPDX-License-Identifier: MPL-2.0
// A French text missing from the catalogs is shown in French in every
// language, without an error. Each one that lib/ holds is therefore looked
// for in source.json, whatever way it takes to the window: an argument of
// `tr`, a message field, a switch arm, a list, a constant.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/l10n/generated_catalogs.dart';

import 'support/dart_literals.dart';

/// Every word given to them is shown, whatever it looks like.
const _translatingCalls = {'tr', 'text'};

/// Calls whose texts the window never shows. The messages of the application's
/// own exceptions are shown: they are not in this list.
const _hiddenCalls = {
  'ArgumentError',
  'Deprecated',
  'FileSystemException',
  'FormatException',
  'RegExp',
  'SocketException',
  'StateError',
  'TimeoutException',
  'UnsupportedError',
  'contains',
};

/// Sources without any text: the font families.
const _hiddenSources = {'lib/app_theme.dart'};

/// Reviewed texts that need no translation.
const _untranslated = {
  // The font of the letters that replace a missing flag.
  'Segoe UI',
  // A certificate, and a block of the OpenVPN profile.
  '-----BEGIN CERTIFICATE-----\n',
  '-----END CERTIFICATE-----',
  'OpenVPN tls-crypt-v2 client key',
  // The authorization header.
  'Bearer ${DartLiteral.interpolation}',
};

/// Names written alike in every language.
final _names = RegExp(
  r'\b(FuzeVPN|WireGuard|OpenVPN|AmneziaWG|Windows|macOS|Macs?)\b',
);

/// Two words, a word after a value, a letter or a sign that code does not
/// use, or a single word with a capital.
final _readableText = RegExp(
  '\\p{L}{2,}[\\s,:;]+\\p{L}|'
  '${DartLiteral.interpolation} \\p{L}{3,}|'
  '[^\\x00-\\x7F\\P{L}]|[’«»]|'
  '^[A-Z][a-z]+[\\s?!:….${DartLiteral.interpolation}]*\$',
  unicode: true,
);

bool _isTranslated(String text) {
  if (sourceCatalog.containsKey(text)) return true;
  // Some texts hold a value: they are recognized by their form.
  final sample = text.replaceAll(DartLiteral.interpolation, '7');
  return sample != text &&
      AppStrings.forLanguage(AppLanguage.english).text(sample) != sample;
}

/// The texts of [source] that would be shown in French in every language.
List<String> _missingTexts(String source) => [
  for (final literal in dartLiterals(source))
    if (!literal.isCompared &&
        !_hiddenCalls.contains(literal.call) &&
        !_untranslated.contains(literal.text) &&
        !literal.text.startsWith('<!doctype html>') &&
        (_translatingCalls.contains(literal.call)
            ? literal.text.contains(RegExp(r'\p{L}', unicode: true))
            : _readableText.hasMatch(literal.text.replaceAll(_names, ''))) &&
        !_isTranslated(literal.text))
      '${literal.line}: '
          '${literal.text.replaceAll(DartLiteral.interpolation, r'$…')}',
];

void main() {
  test('every text of lib/ is in the catalogs', () {
    final missing = [
      for (final file in Directory(
        'lib',
      ).listSync(recursive: true).whereType<File>())
        if (file.path.replaceAll(r'\', '/') case final path
            when path.endsWith('.dart') &&
                !path.startsWith('lib/l10n/') &&
                !_hiddenSources.contains(path))
          for (final text in _missingTexts(file.readAsStringSync()))
            '$path:$text',
    ];
    expect(
      missing,
      isEmpty,
      reason:
          'add them to lib/l10n/catalogs/ in every language, or to the '
          'reviewed exceptions of this test:\n${missing.join('\n')}',
    );
  });

  group('a missing text is found', () {
    for (final (place, source) in const [
      ('an argument of tr', "f(c) => Text(c.tr('Nouveau'));"),
      ('a lower case word given to tr', "f(c) => c.tr(c.on ? 'actif' : c.b);"),
      ('a switch arm', "f(c) => c.tr(switch (c.a) {'on' => 'Texte neuf'});"),
      ('a field', "f(c) { c.errorMessage = 'Texte neuf.'; }"),
      ('a named argument', "f() => Issue(message: 'Texte neuf.');"),
      ('an exception of the application', "f() => throw Api('Texte neuf.');"),
      ('a constant', "const _message =\n    'Texte '\n    'neuf.';"),
      ('a list', "f(c) => ['Texte neuf.', if (c) 'Fermer'].map(c.tr);"),
      ('a record', "const a = [('id', 'Nouveau')];"),
      ('double quotes', 'const a = "Texte neuf";'),
      ('three quotes', "const a = '''Texte\nneuf ''';"),
      ('an interpolation', "f(c) => '\${c ? 'Texte neuf' : ''} \$c';"),
      ('a text around a value', r"f(n) => 'Encore $n secondes';"),
      ('a word after a value', r"f(n) => '${n.a} secondes';"),
      ('one accented word', "f(c) { c.label = 'relié'; }"),
      ('after an escaped quote', r"const a = ['\'', 'Texte neuf'];"),
      ('after a raw text', r"const a = [r'\', 'Texte neuf'];"),
      ('after a comment', "/* ' /* */ ' */ // l'un\nconst a = 'Texte neuf';"),
    ]) {
      test(place, () => expect(_missingTexts(source), hasLength(1)));
    }

    test('unless nothing shows it or it is translated', () {
      expect(
        _missingTexts(r'''
import 'texte neuf.dart';
// c.tr('Texte neuf')
/// 'Texte neuf'
f(c) {
  if (c.state == 'Nouveau') throw FormatException('Texte neuf.');
  if (c.state != 'Nouveau' || 'Texte neuf' == c.b) return;
  c.id = 'location_changed';
  c.message = 'Réessayez dans ${c.delay} secondes.';
  c.title = 'FuzeVPN — ${c.tr('Fermer')}';
  return c.tr(switch (c.a) {'on' => 'Fermer', _ => c.b});
}
'''),
        isEmpty,
      );
    });
  });
}
