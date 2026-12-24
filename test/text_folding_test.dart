// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/l10n/generated_catalogs.dart';
import 'package:fuzevpn_macos/l10n/text_folding.dart';

List<String> _sorted(AppLanguage language, List<String> names) {
  final strings = AppStrings.forLanguage(language);
  return [...names]..sort(strings.compareNames);
}

void main() {
  test('accents, case and the typographic apostrophe do not matter', () {
    for (final (name, folded) in [
      ('États-Unis', 'etats-unis'),
      ('Grèce', 'grece'),
      ('Côte d’Ivoire', "cote d'ivoire"),
      ('Łotwa', 'lotwa'),
      ('Đan Mạch', 'dan mach'),
      ('Thụy Sĩ', 'thuy si'),
      ('İsveç', 'isvec'),
      ('Ελλάδα', 'ελλαδα'),
      ('Österreich', 'osterreich'),
      ('日本', '日本'),
      ('Россия', 'россия'),
    ]) {
      expect(foldForSearch(name), folded, reason: name);
    }
  });

  test('no accented Latin letter of a country name is left unfolded', () {
    // Latin letters outside ASCII, with their marks.
    final accented = RegExp('[\u00c0-\u024f\u0250-\u02af\u1e00-\u1eff\u0300-\u036f]');
    for (final MapEntry(key: code, value: catalog)
        in translationCatalogs.entries) {
      for (final MapEntry(:key, value: name) in catalog.entries) {
        if (!key.startsWith('@country:')) continue;
        expect(
          accented.hasMatch(foldForSearch(name)),
          isFalse,
          reason: '$code $name',
        );
      }
    }
  });

  test('an accented name is sorted with its base letter', () {
    expect(
      _sorted(AppLanguage.french, [
        'Suisse',
        'Égypte',
        'France',
        'États-Unis',
        'Espagne',
        'Émirats arabes unis',
      ]),
      [
        'Égypte',
        'Émirats arabes unis',
        'Espagne',
        'États-Unis',
        'France',
        'Suisse',
      ],
    );
    expect(_sorted(AppLanguage.polish, ['Niemcy', 'Łotwa', 'Kanada']), [
      'Kanada',
      'Łotwa',
      'Niemcy',
    ]);
  });

  test('Nordic alphabets keep their last letters last', () {
    const names = ['Österrike', 'Zambia', 'Åland', 'Ägypten', 'Oman'];
    expect(_sorted(AppLanguage.swedish, names), [
      'Oman',
      'Zambia',
      'Åland',
      'Ägypten',
      'Österrike',
    ]);
    expect(_sorted(AppLanguage.german, names), [
      'Ägypten',
      'Åland',
      'Oman',
      'Österrike',
      'Zambia',
    ]);
  });

  test('a country is found without its accents', () {
    final strings = AppStrings.forLanguage(AppLanguage.french);
    expect(strings.countryMatches('US', 'etats'), isTrue);
    expect(strings.countryMatches('US', 'ÉTATS'), isTrue);
    expect(strings.countryMatches('GR', 'grece'), isTrue);
    expect(strings.countryMatches('us', 'us'), isTrue);
    expect(strings.countryMatches('FR', 'grece'), isFalse);
  });
}
