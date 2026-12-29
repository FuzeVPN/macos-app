// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/cupertino.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart' show AppSection;
import 'package:fuzevpn_macos/app_theme.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/l10n/date_time_format.dart';
import 'package:fuzevpn_macos/l10n/framework_editing_labels.dart';
import 'package:fuzevpn_macos/l10n/framework_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'support/desktop_platforms.dart';

Locale _locale(String tag) => switch (tag.split('-')) {
  [final language, final script, final country] => Locale.fromSubtags(
    languageCode: language,
    scriptCode: script,
    countryCode: country,
  ),
  [final language, final script] when script.length == 4 => Locale.fromSubtags(
    languageCode: language,
    scriptCode: script,
  ),
  [final language, final country] => Locale(language, country),
  _ => Locale(tag),
};

void main() {
  setUpAll(initializeAppDateFormatting);

  test('languages without Intl data keep readable dates without throwing', () {
    final date = DateTime(2026, 10, 28, 9, 5);
    for (final code in ['ha', 'zz']) {
      expect(formatAppDateTime(date, Locale(code)), '2026-10-28 09:05');
      expect(
        formatAppDateTime(date, Locale(code), accessible: true),
        '2026-10-28 09:05',
      );
    }
    expect(
      formatAppDateTime(date, const Locale('mg')),
      '28 Oktobra 2026 09:05',
    );
  });
  test(
    'requested writing systems and legacy identifiers resolve explicitly',
    () {
      expect(AppLanguage.punjabi.locale!.scriptCode, 'Guru');
      expect(AppLanguage.azerbaijani.locale!.scriptCode, 'Latn');
      expect(AppLanguage.uzbek.locale!.scriptCode, 'Latn');
      expect(AppLanguage.serbian.locale!.scriptCode, 'Cyrl');
      expect(AppLanguageLocale.fromStorage('pa-Guru'), AppLanguage.punjabi);
      expect(AppLanguageLocale.fromStorage('az-Latn'), AppLanguage.azerbaijani);
      expect(AppLanguageLocale.fromStorage('sr-Cyrl'), AppLanguage.serbian);
      expect(AppLanguageLocale.fromStorage('iw'), AppLanguage.hebrew);
      for (final locale in [
        const Locale.fromSubtags(languageCode: 'pa', scriptCode: 'Arab'),
        const Locale.fromSubtags(languageCode: 'az', scriptCode: 'Arab'),
        const Locale.fromSubtags(languageCode: 'uz', scriptCode: 'Cyrl'),
        const Locale.fromSubtags(languageCode: 'sr', scriptCode: 'Latn'),
        const Locale('pa', 'PK'),
      ]) {
        expect(AppStrings.resolveLocale(locale), const Locale('fr'));
      }
      for (final language in AppLanguage.values.where(
        (l) => l.locale != null,
      )) {
        expect(AppLanguageLocale.fromLocale(language.locale), language);
        expect(AppLanguageLocale.fromStorage(language.storageValue), language);
      }
    },
  );

  test('the system language is the first preferred one with a catalogue', () {
    for (final (locales, language) in [
      (const ['ca-ES', 'es-ES', 'en-ES'], AppLanguage.spanish),
      (const ['eu', 'pt-PT', 'fr'], AppLanguage.brazilianPortuguese),
      (const ['sr-Latn', 'zh-Hant-HK'], AppLanguage.traditionalChinese),
      (const ['fr-CA', 'en-CA'], AppLanguage.french),
      (const ['ca', 'gl'], AppLanguage.french),
      (const <String>[], AppLanguage.french),
    ]) {
      expect(
        AppLanguageLocale.fromLocales([
          for (final tag in locales) _locale(tag),
        ]),
        language,
        reason: '$locales',
      );
    }
    expect(AppLanguageLocale.fromLocales(null), AppLanguage.french);
  });

  desktopPlatforms(() {
    testWidgets('the window follows the preferred languages of the user', (
      tester,
    ) async {
      tester.platformDispatcher.localesTestValue = [
        for (final tag in const ['ca-ES', 'es-ES', 'en-ES']) _locale(tag),
      ];
      addTearDown(tester.platformDispatcher.clearLocalesTestValue);
      final app = ConnectionUxController()..language = AppLanguage.system;
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      expect(
        Localizations.localeOf(tester.element(find.byType(Scaffold).first)),
        const Locale('es'),
      );
    });
  });

  test('complex scripts retain joined spacing and Windows font fallback', () {
    for (final code in [
      'bn',
      'ne',
      'si',
      'ta',
      'te',
      'mr',
      'gu',
      'pa',
      'kn',
      'ml',
      'or',
    ]) {
      final theme = AppTheme.light(locale: Locale(code));
      expect(theme.textTheme.headlineLarge!.letterSpacing, 0, reason: code);
      expect(
        theme.textTheme.bodyMedium!.fontFamilyFallback,
        contains('Nirmala UI'),
        reason: code,
      );
    }
    expect(
      AppTheme.light(
        locale: const Locale('my'),
      ).textTheme.bodyMedium!.fontFamilyFallback,
      contains('Myanmar Text'),
    );
    for (final code in ['km', 'lo']) {
      expect(
        AppTheme.light(
          locale: Locale(code),
        ).textTheme.bodyMedium!.fontFamilyFallback,
        contains('Leelawadee UI'),
      );
    }
  });

  for (final (code, open, popup) in const [
    ('ha', 'Buɗe menu na kewayawa', 'Menu mai tasowa'),
    ('mg', 'Sokafy ny menio fitetezana', 'Menio mipoitra'),
    ('so', 'Fur liiska hagidda', 'Liiska soo baxa'),
    ('yo', 'Ṣí àkójọ ìtọ́sọ́nà', 'Àkójọ tó yọ jáde'),
    ('ig', 'Mepee menu njikwa', 'Menu na-apụta'),
    ('rw', 'Fungura menu yo kugendamo', 'Menu yigaragaza'),
  ]) {
    testWidgets('compact navigation and menus speak $code', (tester) async {
      withHostPlatform(HostPlatform.macos);
      await tester.binding.setSurfaceSize(const Size(580, 850));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      final app = ConnectionUxController()
        ..language = AppLanguageLocale.fromStorage(code)
        ..section = AppSection.settings;
      addTearDown(app.dispose);
      await tester.pumpWidget(FuzeVpnApp(controller: app));
      await tester.pumpAndSettle();
      expect(find.byTooltip(open), findsOneWidget);
      expect(find.byTooltip('Open navigation menu'), findsNothing);
      for (final selector in [
        find.byKey(const ValueKey('settings-category-selector')),
        find.byType(DropdownButtonFormField<AppLanguage>),
      ]) {
        await tester.ensureVisible(selector);
        await tester.tap(selector);
        await tester.pumpAndSettle();
        expect(find.bySemanticsLabel(popup), findsOneWidget);
        expect(find.bySemanticsLabel('Popup menu'), findsNothing);
        await tester.binding.handlePopRoute();
        await tester.pumpAndSettle();
      }
    });
  }

  testWidgets('all 70 locales load application and framework controls', (
    tester,
  ) async {
    final languages = AppLanguage.values
        .where((l) => l != AppLanguage.system)
        .toList();
    expect(languages, hasLength(70));
    for (final language in languages) {
      var built = false;
      await tester.pumpWidget(
        MaterialApp(
          key: ValueKey(language),
          locale: language.locale,
          supportedLocales: AppStrings.supportedLocales,
          localizationsDelegates: const [
            AppLocalizations.delegate,
            ...appFrameworkLocalizationsDelegates,
          ],
          theme: AppTheme.light(locale: language.locale),
          home: Builder(
            builder: (context) {
              built = true;
              final material = MaterialLocalizations.of(context);
              expect(AppStrings.hasCompleteCatalog(language), isTrue);
              final cupertino = CupertinoLocalizations.of(context);
              expect(Localizations.localeOf(context), language.locale);
              expect(
                Directionality.of(context),
                language.isRightToLeft ? TextDirection.rtl : TextDirection.ltr,
              );
              expect(
                AppLocalizations.of(context).strings.text('Annuler'),
                AppStrings.forLanguage(language).text('Annuler'),
              );
              expect(material.cancelButtonLabel, isNotEmpty);
              expect(cupertino.cancelButtonLabel, isNotEmpty);
              final editing =
                  frameworkEditingLabels[language.locale!.languageCode];
              if (editing != null &&
                  const {
                    'ha',
                    'mg',
                    'so',
                    'yo',
                    'ig',
                    'rw',
                  }.contains(language.storageValue)) {
                expect(material.copyButtonLabel, editing[1]);
                expect(cupertino.copyButtonLabel, editing[1]);
                expect(
                  material.cancelButtonLabel,
                  AppStrings.forLanguage(language).text('Annuler'),
                );
              }
              if (language == AppLanguage.pashto) {
                expect(
                  cupertino.copyButtonLabel,
                  frameworkEditingLabels['ps']![1],
                );
              }
              return const Scaffold(body: TextField());
            },
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(built, isTrue, reason: language.storageValue);
      expect(tester.takeException(), isNull, reason: language.storageValue);
    }
  });
}
