// SPDX-License-Identifier: MPL-2.0
// One thing keeps one name inside a catalogue: a text that speaks of a setting
// or of a button uses the word written on it, and two different states or
// actions never share a word.
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/l10n/generated_catalogs.dart';

/// The name of the kill switch in the catalogues that translate it, in the
/// forms that the grammar of the language gives it.
const _killSwitchNames = {
  'ar': 'مفتاح الإيقاف',
  'bg': 'аварийно(то)?( му)? прекъсване',
  'de': 'Notausschalter',
  'es': 'bloqueo de red',
  'et': 'hädaseiskami',
  'fa': 'کلید قطع اضطراری',
  'he': 'מתג ה?ניתוק',
  'ja': 'キルスイッチ',
  'kn': 'ಕಿಲ್ ಸ್ವಿಚ್',
  'lo': 'ສະວິດຕັດການເຊື່ອມຕໍ່',
  'lt': 'apsaugos jungikl',
  'ml': 'കിൽ സ്വിച്ച',
  'pl': 'wyłącznik(a|iem)? awaryjn',
  'ru': 'аварийн(ый|ым|ого|ом) выключател',
  'sk': 'núdzov(é|ým|ého) odpojen',
  'uk': 'аварійн(ий|им|ого) вимикач',
  'zh_Hant': '終止開關',
};

/// The name of split tunneling where the grammar changes it; the other
/// catalogues keep the title of the setting as it is.
const _splitTunnelNames = {
  'am': 'የተከፈለ(ውን)? ዋሻ',
  'bg': 'разделно(то)? тунелиране',
  'cs': 'dělen(é|ého) tunelování',
  'da': 'opdelte? tunnel',
  'el': 'διαχωρισμ(ός|ό|ού) σήραγγας',
  'fi': 'jae(ttu|ttua|tun) tunneloin',
  'he': 'מנהור ה?מפוצל',
  'hr': 'podijeljen(o|og) tuneliranj',
  'hu': 'osztott alagút|osztott alagutat',
  'lt': 'padalyt(asis|ąjį|ojo) tunel',
  'lv': 'dalīt(ais|o|ā) tune[lļ]',
  'nb': 'delte? tunnel',
  'pl': 'tunelowani[ea] dzielon',
  'ps': 'وېشل شو[یي] تونل',
  'ro': 'tunel(ul|ului)? divizat',
  'ru': 'раздельно(е|го) туннелировани',
  'sk': 'delen(é|ého) tunelovani',
  'sl': 'razdeljen(i|ega) predor',
  'sq': 'tunel(i|in|it)? (i|e|të) ndarë',
  'sr': 'подељено(г)? тунелирањ',
  'sv': 'delade? tunnel',
  'ta': 'சுரங்கப் பிரிப்ப',
  'uk': 'роздільн(е|ого) тунелюванн',
};

/// The French texts about the session of the account, not about the VPN.
const _accountTexts = [
  'Compte non connecté',
  'Connectez-vous pour gérer vos appareils',
  'Diagnostic local uniquement. Connectez-vous à votre compte pour autoriser un envoi.',
  'Envoi suspendu : reconnectez-vous au même compte.',
  'Impossible de finaliser la connexion à ce compte. Réessayez.',
  'La connexion au compte a échoué. Vérifiez votre adresse e-mail et votre mot de passe.',
  'Le service de connexion est momentanément indisponible. Réessayez plus tard.',
  'Se connecter',
  'Trop de tentatives de connexion. Réessayez dans quelques instants.',
  'Votre connexion a été acceptée, mais les informations du compte ne peuvent pas être chargées pour le moment. Réessayez plus tard.',
  'Votre session a expiré. Connectez-vous de nouveau.',
  'Vous n’êtes pas connecté dans cette application.',
  'Connectez-vous avant de renouveler le profil OpenVPN.',
  'Connectez-vous à votre compte pour gérer vos appareils.',
];

/// The word of the VPN button, « Connecter », in catalogues where another word
/// opens the session.
const _connectWords = {
  'cs': 'připoj',
  'fil': 'onek',
  'hi': 'कनेक्ट',
  'id': 'hubung|koneksi',
  'ja': '接続',
  'ms': 'sambung',
  'nb': 'kobl',
  'ru': 'подключ',
  'th': 'เชื่อมต่อ',
  'tr': 'bağla',
  'uk': 'підключ',
  'vi': 'kết nối',
  'zh_Hans': '连接',
  'zh_Hant': '連線',
};

const _connectedTexts = [
  'Connecté, votre trafic reste toujours dans le tunnel. Le kill switch bloque aussi Internet pendant la connexion, la reconnexion, après une coupure, un plantage ou un redémarrage. Sans lui, rien n’est bloqué hors connexion.',
  'Connecté, le DNS hors du tunnel est toujours bloqué. Ce réglage demande aussi aux serveurs OpenVPN de bloquer le DNS hors du tunnel.',
  'Connecté, tout le trafic UDP et TCP hors du tunnel est bloqué, WebRTC compris, que ce réglage soit activé ou non.',
  'Connecté, le réseau local (imprimantes, NAS, machines virtuelles) est injoignable et les nouvelles machines virtuelles ou appareils partagés n’obtiennent pas d’adresse. Pour y accéder, utilisez le tunnel fractionné en mode exclusion avec « Accès au réseau local ».',
  'Connecté, le réseau local (imprimantes, NAS) est injoignable. Pour y accéder :',
];

RegExp _anyCase(String pattern) => RegExp(pattern, caseSensitive: false);

void main() {
  test('every text about the kill switch uses the name of its setting', () {
    final texts = sourceCatalog.keys.where(
      (key) => key.toLowerCase().contains('kill switch'),
    );
    expect(texts, hasLength(greaterThan(25)));
    for (final MapEntry(key: code, value: catalog)
        in translationCatalogs.entries) {
      final title = catalog['Kill switch']!;
      final untranslated = title.toLowerCase() == 'kill switch';
      expect(_killSwitchNames.containsKey(code), !untranslated, reason: code);
      final name = _anyCase(_killSwitchNames[code] ?? 'kill switch');
      for (final text in texts) {
        expect(catalog[text], matches(name), reason: code);
        if (untranslated) continue;
        expect(
          catalog[text],
          isNot(matches(_anyCase('kill.?switch'))),
          reason: code,
        );
      }
    }
  });

  test('every text about split tunneling uses the name of its setting', () {
    final texts = sourceCatalog.keys.where(
      (key) => key.toLowerCase().contains('tunnel fractionné'),
    );
    expect(texts, hasLength(greaterThan(8)));
    for (final MapEntry(key: code, value: catalog)
        in translationCatalogs.entries) {
      final name = _anyCase(
        _splitTunnelNames[code] ?? RegExp.escape(catalog['Tunnel fractionné']!),
      );
      for (final text in texts) {
        expect(catalog[text], matches(name), reason: code);
      }
    }
  });

  test('a text about the open tunnel never says that it is connecting', () {
    for (final MapEntry(key: code, value: catalog)
        in translationCatalogs.entries) {
      final connecting = catalog['Connexion en cours']!;
      expect(connecting, isNot(catalog['VPN connecté']), reason: code);
      for (final text in _connectedTexts) {
        expect(catalog[text]!.startsWith(connecting), isFalse, reason: code);
      }
    }
    // Languages whose noun or verb serves the connection and its start: the
    // state first, then the operation.
    const states = {
      'ar': 'عندما يكون VPN متصلًا',
      'ja': 'VPN に接続している間は',
      'km': 'នៅពេលបានភ្ជាប់',
      'ko': '연결된 상태에서는',
      'mg': 'Rehefa tafandray ianao',
      'ne': 'VPN जडान भएको बेला',
      'ps': 'کله چې VPN نښلول شوی وي',
      'ru': 'Когда VPN подключён',
      'uk': 'Коли VPN підключено',
      'vi': 'Khi đã kết nối',
    };
    for (final MapEntry(key: code, value: state) in states.entries) {
      for (final text in _connectedTexts) {
        expect(translationCatalogs[code]![text], startsWith(state));
      }
    }
    expect(
      translationCatalogs['id']!['Connexion en cours'],
      isNot(contains('terhubung')),
    );
    expect(
      translationCatalogs['id']!['VPN : connexion en cours'],
      isNot(contains('terhubung')),
    );
    expect(
      translationCatalogs['vi']![splitTunnelRangesUnroutedMessage],
      contains('VPN đã kết nối'),
    );
  });

  test('the IPv6 warning describes the effect for either cause', () {
    expect(
      translationCatalogs['en']![splitTunnelRangesUnroutedMessage],
      'The IPv6 ranges in the list stay blocked while the VPN is connected.',
    );
    for (final MapEntry(key: code, value: catalog)
        in translationCatalogs.entries) {
      final warning = catalog[splitTunnelRangesUnroutedMessage]!;
      expect('IPv6'.allMatches(warning), hasLength(1), reason: code);
      expect(warning, contains('VPN'), reason: code);
    }
  });

  test('the texts of the account never use the word of the VPN button', () {
    for (final MapEntry(key: code, value: word) in _connectWords.entries) {
      expect(translationCatalogs[code]!['Connecter'], matches(_anyCase(word)));
      for (final text in _accountTexts) {
        expect(sourceCatalog, contains(text));
        expect(
          translationCatalogs[code]![text],
          isNot(matches(_anyCase(word))),
          reason: '$code: $text',
        );
      }
    }
    for (final MapEntry(key: code, value: catalog)
        in translationCatalogs.entries) {
      expect(
        catalog['Se connecter'],
        isNot(catalog['Connecter']),
        reason: code,
      );
    }
    expect(
      translationCatalogs['zh_Hans']!['Déconnectez-vous avant de modifier le protocole VPN.'],
      contains('断开连接'),
    );
  });

  test('a window that erases something names its two buttons apart', () {
    for (final MapEntry(key: code, value: catalog)
        in translationCatalogs.entries) {
      expect(
        catalog['Supprimer']!.toLowerCase(),
        isNot(catalog['Annuler']!.toLowerCase()),
        reason: code,
      );
    }
  });

  test('the device page counts devices, not VPN locations', () {
    for (final code in ['hi', 'ja', 'zh_Hant']) {
      final catalog = translationCatalogs[code]!;
      expect(
        catalog['Places disponibles : {count}'],
        isNot(catalog['Emplacements disponibles : {count}']),
        reason: code,
      );
    }
    expect(
      translationCatalogs['ja']!['Places disponibles : {count}'],
      isNot(contains('ロケーション')),
    );
  });

  test('Brazilian Portuguese keeps no word of European Portuguese', () {
    final european = RegExp(
      r'(^|\P{L})(deslig\p{L}*|ligaç\p{L}*|definiç\p{L}*|predefini\p{L}*|guard(ar|ad\p{L}*)|utilizador\p{L}*|ficheiro\p{L}*|ecrã\p{L}*|já não)(?!\p{L})',
      caseSensitive: false,
      unicode: true,
    );
    for (final MapEntry(:key, :value)
        in translationCatalogs['pt_BR']!.entries) {
      expect(value, isNot(matches(european)), reason: key);
    }
  });

  test('at the device limit, the last step is the VPN and not the account', () {
    const text =
        'Retirez un appareil existant, puis réessayez la connexion VPN.';
    expect(sourceCatalog, contains(text));
    for (final MapEntry(key: code, value: catalog)
        in translationCatalogs.entries) {
      expect(catalog[text], contains('VPN'), reason: code);
    }
    expect(
      AppStrings.forLanguage(AppLanguage.english).text(text),
      'Remove an existing device, then retry the VPN connection.',
    );
  });
}
