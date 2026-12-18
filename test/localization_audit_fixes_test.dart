// SPDX-License-Identifier: MPL-2.0
// Synthetic localhost callbacks only; no browser, account API or VPN is used.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/app_controller.dart';
import 'package:fuzevpn_macos/core/browser_auth.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/l10n/generated_catalogs.dart';
import 'package:fuzevpn_macos/main.dart';

import 'connection_ux_test.dart' show ConnectionUxController;

String _secret(int value) =>
    base64Url.encode(List<int>.filled(32, value)).replaceAll('=', '');

class _LoopbackHttpOverrides extends HttpOverrides {}

Future<(int, String)> _get(Uri uri) async {
  expect(uri.host, '127.0.0.1');
  final client = _LoopbackHttpOverrides().createHttpClient(null)
    ..connectionTimeout = const Duration(seconds: 2)
    ..findProxy = (_) => 'DIRECT';
  try {
    final response = await (await client.getUrl(uri)).close();
    return (response.statusCode, await response.transform(utf8.decoder).join());
  } finally {
    client.close(force: true);
  }
}

void main() {
  test('error messages and native dialogs are translated in every app language', () {
    const messages = [
      "Cet appareil n’a pas pu être retiré. Vérifiez votre connexion puis réessayez.",
      "La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.",
      "La session enregistrée n’a pas pu être effacée. Réessayez la déconnexion du compte.",
      "Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.",
      "Le tunnel VPN est toujours actif. Réessayez la déconnexion.",
      "FuzeVPN n’a pas pu démarrer, car son verrou d’instance est indisponible ou aucune fenêtre FuzeVPN existante n’a pu être activée.\n\nAttendez la fin du démarrage de FuzeVPN, puis réessayez.",
      "La mise à jour portable n’a pas pu être appliquée. Votre version précédente se trouve dans son dossier d’origine ou dans la sauvegarde de récupération.",
    ];
    for (final message in messages) {
      expect(sourceCatalog, contains(message));
      for (final language in AppLanguage.values.where(
        (language) => language != AppLanguage.system,
      )) {
        final catalog = translationCatalogs[language.storageValue]!;
        final translated = catalog[message];
        expect(translated, isNotNull, reason: '${language.name}: $message');
        expect(
          AppStrings.forLanguage(language).text(message),
          translated,
          reason: language.name,
        );
        if (language != AppLanguage.french) {
          expect(translated, isNot(message), reason: language.name);
        }
      }
    }
  });

  test('selective protection descriptions preserve their limits in every language', () {
    // While connected, all UDP and TCP and all DNS outside the tunnel are
    // blocked whatever these settings; the DNS one still drives OpenVPN.
    const webRtc =
        'Connecté, tout le trafic UDP et TCP hors du tunnel est bloqué, WebRTC compris, que ce réglage soit activé ou non.';
    const dns =
        'Connecté, le DNS hors du tunnel est toujours bloqué. Ce réglage demande aussi aux serveurs OpenVPN de bloquer le DNS hors du tunnel.';
    for (final language in AppLanguage.values.where(
      (language) => language != AppLanguage.system,
    )) {
      final strings = AppStrings.forLanguage(language);
      final translatedWeb = strings.text(webRtc);
      final translatedDns = strings.text(dns);
      for (final token in ['UDP', 'TCP', 'WebRTC']) {
        expect(translatedWeb, contains(token), reason: language.name);
      }
      for (final token in ['DNS', 'OpenVPN']) {
        expect(translatedDns, contains(token), reason: language.name);
      }
      if (language != AppLanguage.french) {
        expect(translatedWeb, isNot(webRtc), reason: language.name);
        expect(translatedDns, isNot(dns), reason: language.name);
      }
    }
    final english = AppStrings.forLanguage(AppLanguage.english);
    expect(
      english.text(webRtc),
      'While connected, all UDP and TCP traffic outside the tunnel is blocked, WebRTC included, whether this setting is on or off.',
    );
    expect(
      english.text(dns),
      'While connected, DNS outside the tunnel is always blocked. This setting also asks OpenVPN servers to block DNS outside the tunnel.',
    );
  });
  for (final scenario in [
    (
      AppLanguage.french,
      'fr',
      'ltr',
      'Autorisation reçue',
      'Autorisation refusée',
      'Demande invalide',
    ),
    (
      AppLanguage.english,
      'en',
      'ltr',
      'Authorization received',
      'Authorization denied',
      'Invalid request',
    ),
    (
      AppLanguage.arabic,
      'ar',
      'rtl',
      'تم استلام التفويض',
      'تم رفض التفويض',
      'طلب غير صالح',
    ),
  ]) {
    test(
      'callback pages follow ${scenario.$2} for success, denial and invalid input',
      () async {
        final auth = BrowserAuth(
          pageTexts: AppStrings.forLanguage(scenario.$1).browserAuthPageTexts,
        );
        final attempt = await auth.start();
        addTearDown(attempt.dispose);
        final invalid = await _get(attempt.redirectUri);
        expect(invalid.$1, HttpStatus.badRequest);
        expect(invalid.$2, contains('<h1>${scenario.$6}</h1>'));
        final state = attempt.state;
        final verifier = attempt.codeVerifier;
        final code = _secret(7);
        final received = await _get(
          attempt.redirectUri.replace(
            queryParameters: {'state': state, 'code': code},
          ),
        );
        expect(received.$1, HttpStatus.ok);
        expect(await attempt.callback, code);
        expect(received.$2, contains('<h1>${scenario.$4}</h1>'));
        for (final body in [invalid.$2, received.$2]) {
          expect(
            body,
            contains('<html lang="${scenario.$2}" dir="${scenario.$3}">'),
          );
          for (final proof in [state, verifier, code]) {
            expect(body, isNot(contains(proof)));
          }
        }
        final deniedAttempt = await auth.start();
        addTearDown(deniedAttempt.dispose);
        final failure = expectLater(
          deniedAttempt.callback,
          throwsA(
            isA<BrowserAuthException>().having(
              (error) => error.code,
              'code',
              'browser_auth_denied',
            ),
          ),
        );
        final denied = await _get(
          deniedAttempt.redirectUri.replace(
            queryParameters: {
              'state': deniedAttempt.state,
              'error': 'access_denied',
            },
          ),
        );
        await failure;
        expect(denied.$1, HttpStatus.ok);
        expect(denied.$2, contains('<h1>${scenario.$5}</h1>'));
        expect(
          denied.$2,
          contains('<html lang="${scenario.$2}" dir="${scenario.$3}">'),
        );
      },
    );
  }

  test(
    'callback locale is captured before asynchronous listener creation',
    () async {
      final auth = BrowserAuth(
        pageTexts: AppStrings.forLanguage(
          AppLanguage.english,
        ).browserAuthPageTexts,
      );
      final pending = auth.start();
      auth.pageTexts = AppStrings.forLanguage(
        AppLanguage.arabic,
      ).browserAuthPageTexts;
      final attempt = await pending;
      addTearDown(attempt.dispose);
      final response = await _get(attempt.redirectUri);
      expect(response.$2, contains('<html lang="en" dir="ltr">'));
      expect(response.$2, contains('Invalid request'));
      expect(response.$2, isNot(contains('طلب غير صالح')));
    },
  );

  test('localized page text and locale attributes cannot introduce markup', () {
    const texts = BrowserAuthPageTexts(
      languageTag: 'en" onload="bad',
      isRightToLeft: false,
      receivedTitle: '<script>bad()</script>',
      receivedMessage: 'A & B <img src=x>',
      deniedTitle: '<denied>',
      deniedMessage: '<denied-message>',
      invalidTitle: '<invalid>',
      invalidMessage: '<invalid-message>',
    );
    expect(texts.receivedPage, contains('lang="en&quot; onload=&quot;bad"'));
    expect(texts.receivedPage, contains('&lt;script&gt;bad()&lt;/script&gt;'));
    expect(texts.receivedPage, contains('A &amp; B &lt;img src=x&gt;'));
    expect(texts.receivedPage, isNot(contains('<script>')));
    expect(texts.deniedPage, contains('&lt;denied-message&gt;'));
    expect(texts.invalidPage, contains('&lt;invalid-message&gt;'));
  });

  const counters = [
    (
      AppLanguage.french,
      'Serveurs : ',
      'Villes : ',
      'Délai avant réessai : ',
      ' s.',
    ),
    (
      AppLanguage.russian,
      'Серверы: ',
      'Города: ',
      'Задержка перед повторной попыткой: ',
      ' с.',
    ),
    (
      AppLanguage.czech,
      'Servery: ',
      'Města: ',
      'Čekání před dalším pokusem: ',
      ' s.',
    ),
    (
      AppLanguage.arabic,
      'الخوادم: ',
      'المدن: ',
      'مدة الانتظار قبل إعادة المحاولة: ',
      ' ث.',
    ),
  ];
  for (final scenario in counters) {
    test('neutral count labels and retry durations in ${scenario.$1.name}', () {
      final strings = AppStrings.forLanguage(scenario.$1);
      for (final n in [0, 1, 2, 3, 4, 5, 11, 21, 22, 101]) {
        expect(strings.serverCount(n), '${scenario.$2}$n');
        expect(strings.cityCount(n), '${scenario.$3}$n');
        expect(strings.retryAfter(n), '${scenario.$4}$n${scenario.$5}');
        expect(
          strings.text('Réessayez dans $n secondes.'),
          '${scenario.$4}$n${scenario.$5}',
        );
      }
    });
  }

  testWidgets(
    'location list uses neutral labels in French, Russian, Czech and Arabic',
    (tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1080, 680);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      for (final scenario in counters) {
        final controller = ConnectionUxController()
          ..language = scenario.$1
          ..section = AppSection.locations;
        await tester.pumpWidget(FuzeVpnApp(controller: controller));
        await tester.pumpAndSettle();
        expect(find.text('${scenario.$3}1 · ${scenario.$2}2'), findsOneWidget);
        expect(find.text('${scenario.$2}2'), findsWidgets);
        expect(tester.takeException(), isNull, reason: scenario.$1.name);
        await tester.pumpWidget(const SizedBox.shrink());
        controller.dispose();
      }
    },
  );
}
