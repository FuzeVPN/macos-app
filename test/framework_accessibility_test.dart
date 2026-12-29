// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart' show AppSection;
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/l10n/date_time_format.dart';
import 'package:fuzevpn_macos/l10n/framework_localizations.dart';
import 'package:fuzevpn_macos/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;
import 'support/desktop_platforms.dart';

void main() {
  setUpAll(initializeAppDateFormatting);

  for (final (code, closed, opened, expand, collapse, show, hide) in const [
    (
      'ha',
      'An rufe',
      'An buɗe',
      'Danna sau biyu don nuna cikakkun bayanai',
      'Danna sau biyu don ɓoye cikakkun bayanai',
      'Nuna cikakkun bayanai',
      'Ɓoye cikakkun bayanai',
    ),
    (
      'mg',
      'Mihidy',
      'Misokatra',
      'Tsindrio indroa mba hampisehoana ny antsipiriany',
      'Tsindrio indroa mba hanafenana ny antsipiriany',
      'Asehoy ny antsipiriany',
      'Afeno ny antsipiriany',
    ),
    (
      'so',
      'Waa xiran yahay',
      'Waa furan yahay',
      'Laba jeer taabo si aad u muujiso faahfaahinta',
      'Laba jeer taabo si aad u qariso faahfaahinta',
      'Muuji faahfaahinta',
      'Qari faahfaahinta',
    ),
    (
      'yo',
      'Ó ti tì',
      'Ó ti ṣí',
      'Tẹ̀ ẹ́ lẹ́ẹ̀mejì láti fi àwọn àlàyé hàn',
      'Tẹ̀ ẹ́ lẹ́ẹ̀mejì láti fi àwọn àlàyé pamọ́',
      'Fi àwọn àlàyé hàn',
      'Fi àwọn àlàyé pamọ́',
    ),
    (
      'ig',
      'E mechiri ya',
      'E meghere ya',
      'Pịa ugboro abụọ iji gosi nkọwa',
      'Pịa ugboro abụọ iji zoo nkọwa',
      'Gosi nkọwa',
      'Zoo nkọwa',
    ),
    (
      'rw',
      'Birafunze',
      'Birafunguye',
      'Kanda inshuro ebyiri kugira ngo werekane ibisobanuro',
      'Kanda inshuro ebyiri kugira ngo uhishe ibisobanuro',
      'Erekana ibisobanuro',
      'Hisha ibisobanuro',
    ),
  ]) {
    testWidgets(
      'diagnostic panels announce their state and next action in $code',
      (tester) async {
        withHostPlatform(HostPlatform.macos);
        await tester.binding.setSurfaceSize(const Size(580, 850));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        final app = ConnectionUxController()
          ..language = AppLanguageLocale.fromStorage(code)
          ..section = AppSection.help
          ..diagnosticMessage =
              'Diagnostic terminé. Consultez les résultats ci-dessous.'
          ..diagnosticResults = {
            'checks': [
              {'id': 'routing', 'result': 'passed'},
              {'id': 'dns', 'result': 'skipped'},
            ],
          };
        addTearDown(app.dispose);
        await tester.pumpWidget(FuzeVpnApp(controller: app));
        await tester.pumpAndSettle();
        final strings = AppStrings.forLanguage(app.language);
        for (final (key, title, details) in const [
          ('diagnostic-complete-document', 'Diagnostic complet', <String>[]),
          (
            'diagnostic-checks-passed',
            'Vérifications réussies ({count})',
            ['Routes du tunnel', 'Vérifié'],
          ),
          (
            'diagnostic-checks-skipped',
            'Vérifications non exécutées ({count})',
            ['Configuration DNS', 'Non exécuté'],
          ),
        ]) {
          final tile = find.byKey(PageStorageKey(key));
          await tester.ensureVisible(tile);
          await tester.pumpAndSettle();
          final label = strings.text(title).replaceAll('{count}', '1');
          final header = find.descendant(of: tile, matching: find.text(label));
          tester.takeAnnouncements();
          for (final (state, hint, action, next) in [
            (closed, expand, show, opened),
            (opened, collapse, hide, closed),
          ]) {
            final node = tester.getSemantics(header);
            // Text in a check group joins the header when expanded.
            // The complete document has its own selectable text node.
            final spokenLabel = [
              label,
              if (state == opened) ...details.map(strings.text),
            ].join('\n');
            expect(node.label, spokenLabel);
            expect(node.hint, '$state\n $hint');
            expect(node.hintOverrides?.onTapHint, action);
            tester.semantics.tap(find.semantics.byLabel(spokenLabel));
            await tester.pumpAndSettle();
            expect(tester.takeAnnouncements(), [
              isAccessibilityAnnouncement(next),
            ]);
          }
        }
      },
      variant: TargetPlatformVariant.only(TargetPlatform.macOS),
    );
  }

  // Windows supplies an extra route label. On macOS the title is read instead.
  testWidgets(
    'desktop dialog route labels follow the chosen language',
    (tester) async {
      for (final (code, dialog, alert) in const [
        ('ha', 'Tagar tattaunawa', 'Faɗakarwa'),
        ('mg', 'Varavarankelin-dresaka', 'Fanairana'),
        ('so', 'Daaqadda wada hadalka', 'Digniin'),
        ('yo', 'Fèrèsé ìjíròrò', 'Ìkìlọ̀'),
        ('ig', 'Igbe mkparịta ụka', 'Ịdọ aka ná ntị'),
        ('rw', 'Idirishya ry’ikiganiro', 'Iburira'),
      ]) {
        final strings = AppStrings.forLanguage(
          AppLanguageLocale.fromStorage(code),
        );
        for (final (title, label) in [
          (strings.text('Protocole VPN'), dialog),
          (strings.text('Diagnostic'), alert),
        ]) {
          await tester.pumpWidget(
            MaterialApp(
              locale: Locale(code),
              supportedLocales: AppStrings.supportedLocales,
              localizationsDelegates: appFrameworkLocalizationsDelegates,
              home: label == dialog
                  ? SimpleDialog(title: Text(title))
                  : AlertDialog(title: Text(title)),
            ),
          );
          await tester.pumpAndSettle();
          expect(find.bySemanticsLabel(title), findsOneWidget);
          expect(
            find.bySemanticsLabel(label),
            defaultTargetPlatform == TargetPlatform.macOS
                ? findsNothing
                : findsOneWidget,
          );
        }
      }
    },
    variant: const TargetPlatformVariant({
      TargetPlatform.macOS,
      TargetPlatform.windows,
    }),
  );
}
