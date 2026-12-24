// SPDX-License-Identifier: MPL-2.0
// The macOS wording (test plan N5): the macOS source keys exist in every
// catalogue with their protected terms, every text the macOS interface can
// show names macOS rather than Windows, and the Windows-only texts stay
// behind their platform gate.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_macos/core/native_tunnel_errors.dart';
import 'package:fuzevpn_macos/core/platform_features.dart';
import 'package:fuzevpn_macos/l10n/app_localizations.dart';
import 'package:fuzevpn_macos/l10n/generated_catalogs.dart';

import 'support/desktop_platforms.dart';

/// The French source keys that only macOS shows.
const macOSKeys = [
  'Choisissez comment FuzeVPN fonctionne avec macOS.',
  'Apparence, langue et intégration à macOS.',
  'Lancer FuzeVPN à l’ouverture de session',
  'FuzeVPN démarre dans la barre des menus lorsque vous ouvrez votre session.',
  'Afficher l’icône dans la barre des menus',
  'ce Mac',
  'Autorisez l’extension réseau FuzeVPN dans Réglages Système, puis réessayez. Depuis macOS 15 : Général > Ouverture et extensions. macOS 13 et 14 : Confidentialité et sécurité.',
  'La configuration de ce Mac interdit l’extension réseau FuzeVPN. Contactez l’administrateur du Mac.',
  'L’installation de l’extension réseau FuzeVPN a échoué. Réinstallez FuzeVPN puis réessayez.',
  'Redémarrez votre Mac pour terminer l’installation de l’extension réseau FuzeVPN, puis reconnectez-vous.',
  'Quittez FuzeVPN, copiez-le dans le dossier Applications, puis ouvrez cette copie.',
  'Autorisez FuzeVPN à ajouter une configuration VPN lorsque macOS le demande, puis réessayez.',
  'Désinstaller l’extension réseau',
  'Désinstaller l’extension réseau ?',
  'La configuration VPN et l’extension réseau de FuzeVPN seront retirées de ce Mac. FuzeVPN ne s’ouvrira plus à l’ouverture de session. Votre prochaine connexion les réinstallera et macOS vous demandera de nouveau votre accord.',
  'Désinstaller',
  'Autorisez FuzeVPN à s’ouvrir automatiquement dans Réglages Système > Général > Ouverture et extensions.',
  'Autorisez les notifications de FuzeVPN dans Réglages Système > Notifications.',
  'À propos de FuzeVPN',
  'Services',
  'Masquer FuzeVPN',
  'Masquer les autres',
  'Tout afficher',
  'Édition',
  'Annuler la saisie',
  'Rétablir la saisie',
  'Supprimer',
  'Présentation',
  'Fenêtre',
  'Placer dans le Dock',
  'Réduire/agrandir',
  'Tout ramener au premier plan',
  'Le lancement à l’ouverture de session n’a pas pu être modifié.',
  'FuzeVPN va se fermer. Le VPN peut rester actif grâce à l’extension réseau.',
  'Le VPN est géré par l’extension réseau de macOS. Utilisez Déconnecter pour l’arrêter.',
  'Les mises à jour de FuzeVPN pour macOS sont publiées sur la page des versions.',
  'Avant de remplacer FuzeVPN dans le dossier Applications, déconnectez le VPN et quittez l’application.',
  'Les rapports de diagnostic ne peuvent pas encore être envoyés depuis macOS. Copiez-les pour les joindre à votre demande.',
  'Protection garantie avec le kill switch sur macOS.',
  'L’extension réseau FuzeVPN a été désinstallée.',
  'L’extension réseau FuzeVPN sera entièrement retirée au prochain redémarrage de votre Mac.',
  'La configuration VPN de FuzeVPN a été retirée, mais macOS a gardé l’extension réseau. Réessayez pour la désinstaller.',
  'L’extension réseau FuzeVPN n’a pas pu être désinstallée. Réessayez.',
  'L’interface réseau du tunnel OpenVPN n’a pas pu être ouverte.',
  'Interface réseau du VPN',
  'FuzeVPN va réessayer de se connecter de lui-même. Pour rester sans VPN, déconnectez-le.',
  'Connecté, votre trafic reste toujours dans le tunnel. Le kill switch bloque aussi Internet pendant la connexion, la reconnexion et après une coupure ou un plantage de l’application. Sans lui, rien n’est bloqué hors connexion. Au redémarrage du Mac, du trafic peut passer avant que le blocage ne commence.',
  'Seules les adresses de la liste passent par le VPN. Le reste utilise votre connexion habituelle. Si l’emplacement ne transporte pas l’IPv6, les plages IPv6 de la liste restent bloquées.',
  'Le DNS passe toujours par le VPN. Avec le kill switch, si le VPN se coupe, les plages d’adresses de la liste et le réseau local autorisé restent joignables, mais les domaines de la liste sont bloqués.',
  'Les domaines de la liste sont demandés au DNS du VPN ; pour les autres, macOS peut utiliser le DNS de votre connexion habituelle. Avec le kill switch, tout Internet est bloqué au début de la connexion et après une coupure, pas seulement les adresses de la liste.',
  'Les sites hébergés sur les mêmes adresses IP qu’un domaine de la liste passent aussi par le VPN, sauf s’ils ne partagent que l’adresse d’un sous-domaine.',
  'Une application réglée sur son propre DNS chiffré, comme certains navigateurs, peut joindre ces domaines et leurs sous-domaines hors du VPN.',
  'Comme seules les adresses de votre liste passent par le VPN, certaines demandes DNS peuvent aussi passer en dehors.',
  'Quand macOS ajoute une adresse à ces exclusions, il peut couper des connexions en cours, même celles d’autres applications.',
];

/// Windows texts the macOS interface shows in another form: Windows key,
/// macOS key. Both are used in lib/, each behind the platform test.
const macOSReplacements = {
  'Lancer avec Windows': 'Lancer FuzeVPN à l’ouverture de session',
  'Démarre discrètement près de l’horloge, sans ouvrir la fenêtre.': 'FuzeVPN démarre dans la barre des menus lorsque vous ouvrez votre session.',
  'FuzeVPN va se fermer. Le VPN peut rester actif si le service Windows est installé.': 'FuzeVPN va se fermer. Le VPN peut rester actif grâce à l’extension réseau.',
  'Apparence, langue et intégration à Windows.':
      'Apparence, langue et intégration à macOS.',
  'Démarrage et notifications.':
      'Choisissez comment FuzeVPN fonctionne avec macOS.',
  'Cet appareil': 'ce Mac',
  'Le lancement avec Windows n’a pas pu être modifié.':
      'Le lancement à l’ouverture de session n’a pas pu être modifié.',
  'L’adaptateur OpenVPN DCO n’a pas pu être utilisé.':
      'L’interface réseau du tunnel OpenVPN n’a pas pu être ouverte.',
  'Pilote VPN': 'Interface réseau du VPN',
  'Connecté, votre trafic reste toujours dans le tunnel. Le kill switch bloque aussi Internet pendant la connexion, la reconnexion, après une coupure, un plantage ou un redémarrage. Sans lui, rien n’est bloqué hors connexion.':
      'Connecté, votre trafic reste toujours dans le tunnel. Le kill switch bloque aussi Internet pendant la connexion, la reconnexion et après une coupure ou un plantage de l’application. Sans lui, rien n’est bloqué hors connexion. Au redémarrage du Mac, du trafic peut passer avant que le blocage ne commence.',
  'Seules les adresses de la liste passent par le VPN, et jamais en dehors, même sans kill switch. Le reste utilise votre connexion habituelle. Si l’emplacement ne transporte pas l’IPv6, les plages IPv6 de la liste restent bloquées.':
      'Seules les adresses de la liste passent par le VPN. Le reste utilise votre connexion habituelle. Si l’emplacement ne transporte pas l’IPv6, les plages IPv6 de la liste restent bloquées.',
  'Le DNS passe toujours par le VPN. Avec le kill switch, ces exceptions restent actives si le VPN se coupe.':
      'Le DNS passe toujours par le VPN. Avec le kill switch, si le VPN se coupe, les plages d’adresses de la liste et le réseau local autorisé restent joignables, mais les domaines de la liste sont bloqués.',
  'Le DNS passe toujours par le VPN. Avec le kill switch, les adresses de la liste restent bloquées si le VPN se coupe.':
      'Les domaines de la liste sont demandés au DNS du VPN ; pour les autres, macOS peut utiliser le DNS de votre connexion habituelle. Avec le kill switch, tout Internet est bloqué au début de la connexion et après une coupure, pas seulement les adresses de la liste.',
};

/// Texts of Windows-only features (administrator release, portable exit,
/// Windows network drivers, in-app updater): macOS never shows them.
const windowsOnlyKeys = [
  // administrator release and portable exit
  'Ces identifiants ne sont pas ceux d’un administrateur de ce PC. Rien n’a été modifié.',
  'FuzeVPN va se fermer. En version portable, le VPN sera arrêté et ses protections seront retirées si le nettoyage réussit.',
  'La demande d’administrateur a été annulée. Rien n’a été modifié.',
  'La libération par un administrateur n’est pas disponible ici.',
  'Le VPN de l’autre compte Windows a été libéré.',
  'Le service VPN n’a pas pu libérer le VPN de l’autre compte. Réessayez.',
  'Libérer en tant qu’administrateur',
  'Un administrateur de ce PC peut libérer le VPN laissé actif par un autre compte Windows. Cela déconnecte le VPN de cet autre compte et retire son kill switch.',
  // Windows network drivers
  'La mise à niveau du pilote OpenVPN nécessite un redémarrage de Windows. Redémarrez lorsque vous serez prêt.',
  'Le profil reçu n’est pas compatible avec OpenVPN DCO.',
  'L’adaptateur DCO est ouvert, mais le serveur n’a pas pu être configuré dans le pilote.',
  'Le pilote VPN doit être vérifié. Contactez l’assistance avant de le modifier.',
  // in-app updater
  'Ce disque ne prend pas en charge la mise à jour automatique. Fermez FuzeVPN et extrayez la nouvelle archive portable dans un autre dossier.',
  'Cette mise à jour nécessite une installation manuelle depuis le site FuzeVPN.',
  'Cette mise à jour n’est pas compatible avec cet ordinateur.',
  'Cette version de FuzeVPN n’est pas signée. Installez manuellement la version officielle signée pour activer les mises à jour.',
  'Installation',
  'Installer la mise à jour ?',
  'Installer maintenant',
  'Installez FuzeVPN avec l’installateur officiel signé pour activer les mises à jour.',
  'La réponse du service de mises à jour est invalide.',
  'La signature de la version installée de FuzeVPN n’est pas valide. Installez manuellement la version officielle signée.',
  'La version installée de FuzeVPN n’est pas compatible avec l’architecture de cet ordinateur.',
  'Le VPN sera déconnecté et FuzeVPN se fermera pendant l’installation. Vos préférences seront conservées.',
  'Le dossier portable ne peut pas être mis à jour. Déplacez FuzeVPN dans un dossier accessible en écriture et réessayez.',
  'Le délai de réponse du service de mises à jour a été dépassé. Réessayez.',
  'Le fichier reçu n’est pas compatible avec l’architecture de cet ordinateur.',
  'Le kill switch sera aussi levé avant l’installation : jusqu’à votre prochaine connexion VPN, votre trafic passera sans protection VPN.',
  'Le service de mises à jour est inaccessible. Vérifiez votre connexion Internet.',
  'Le type d’installation ne peut pas être vérifié. Le téléchargement et l’installation des mises à jour sont désactivés.',
  'L’installateur est ouvert. Fermez FuzeVPN pour continuer.',
  'L’installation a été annulée.',
  'L’installation de la mise à jour a échoué.',
  'Préparation de l’installation…',
  'Service de mises à jour',
  'Téléchargez la mise à jour avant de l’installer.',
  'Une installation est déjà en cours. Réessayez une fois terminée.',
  'Version portable : pour mettre à jour, fermez FuzeVPN et remplacez son dossier par celui de la nouvelle archive portable.',
  'Windows n’a pas pu enregistrer la mise à jour. Vérifiez l’espace disque et les autorisations.',
  'Windows n’a pas pu ouvrir la version installée de FuzeVPN.',
  'Windows n’a pas pu préparer la mise à jour.',
];

/// Where each Windows-only text may appear, and why macOS never reaches it.
const _windowsOnlyGates = {
  'lib/windows_update_panel.dart':
      'only under the Updates category, hidden without in-app updates',
  'lib/connection_page.dart': 'PlatformFeatures.administratorRelease',
  'lib/app_exit.dart': 'PlatformFeatures.portableDistribution',
  'lib/core/native_tunnel_errors.dart':
      'codes absent from the macOS sources, checked below',
  'lib/app_controller.dart': 'PlatformFeatures.inAppUpdates',
  'lib/diagnostics_panel.dart':
      'an update installation, or the check named "Pilote VPN"',
};

final _protectedTerms = ['FuzeVPN', 'macOS', 'Mac', 'VPN'];

Iterable<AppLanguage> get _languages =>
    AppLanguage.values.where((language) => language != AppLanguage.system);

String _dartString(String text) =>
    "'${text.replaceAll(r'\', r'\\').replaceAll("'", r"\'").replaceAll(r'$', r'\$')}'";

/// The Dart sources of lib/ without the generated catalogues.
Map<String, String> _sources() => {
  for (final file in Directory(
    'lib',
  ).listSync(recursive: true).whereType<File>())
    if (file.path.endsWith('.dart') &&
        !file.path.replaceAll(r'\', '/').startsWith('lib/l10n/'))
      file.path.replaceAll(r'\', '/'): file.readAsStringSync(),
};

/// The quoted words of the native macOS sources: every code that the runner,
/// the network extension or the engine can return is one of them.
Set<String> _nativeWords() => {
  for (final file in Directory(
    'macos',
  ).listSync(recursive: true).whereType<File>())
    if (RegExp(r'\.(swift|mm?|h|hpp|cpp|go)$').hasMatch(file.path) &&
        RegExp(
          r'^macos/(PacketTunnel|Runner|Shared|engine)/',
        ).hasMatch(file.path.replaceAll(r'\', '/')))
      for (final match in RegExp(
        '"([a-z][a-z0-9_]+)"',
      ).allMatches(file.readAsStringSync()))
        match[1]!,
};

void main() {
  group('macOS source keys', () {
    for (final key in macOSKeys) {
      test(key, () {
        expect(sourceCatalog[key], key, reason: 'missing from source.json');
        for (final language in _languages) {
          final code = language.storageValue;
          final value = translationCatalogs[code]?[key];
          expect(value, isNotNull, reason: '$code: missing');
          for (final term in _protectedTerms) {
            if (!key.contains(term)) continue;
            expect(value, contains(term), reason: '$code keeps $term');
          }
          expect(value, isNot(contains('Windows')), reason: code);
        }
      });
    }

    test('each macOS key is used by lib/', () {
      final sources = _sources().values.join('\n');
      for (final key in macOSKeys) {
        expect(sources, contains(_dartString(key)), reason: key);
      }
    });

    test('each replaced Windows text keeps its Windows call site', () {
      final sources = _sources().values.join('\n');
      for (final entry in macOSReplacements.entries) {
        expect(sourceCatalog, contains(entry.key), reason: entry.key);
        expect(sources, contains(_dartString(entry.key)), reason: entry.key);
        expect(macOSKeys, contains(entry.value), reason: entry.value);
      }
    });
  });

  group('macOS rendering', () {
    setUp(() => withHostPlatform(HostPlatform.macos));

    test('no text the macOS interface shows names Windows', () {
      final skipped = {...windowsOnlyKeys, ...macOSReplacements.keys};
      final keys = sourceCatalog.keys.where((key) => !skipped.contains(key));
      // "PC" in the letters and the case of any catalogue.
      final personalComputer = RegExp(
        r'(?<!\p{L})(PC|ПК)(?!\p{L})|(?<!\p{L})PCs|พีซี',
        caseSensitive: false,
        unicode: true,
      );
      for (final language in _languages) {
        final strings = AppStrings.forLanguage(language);
        final code = language.storageValue;
        for (final key in keys) {
          final text = strings.text(key);
          expect(text, isNot(contains('Windows')), reason: '$code: $key');
          expect(
            text,
            isNot(matches(RegExp('macOS[a-z]'))),
            reason: '$code: $key',
          );
          expect(
            text,
            isNot(matches(personalComputer)),
            reason: '$code: $key',
          );
        }
      }
    });

    test('"this PC" becomes "this Mac" in the grammar of each language', () {
      const linked = 'L’identité VPN de ce PC est déjà liée à un autre compte.';
      const forgotten =
          'L’identité VPN locale est effacée et votre session est fermée. Si ce PC figure encore dans la liste de vos appareils, retirez-le depuis un autre appareil.';
      for (final (language, key, wording) in const [
        (AppLanguage.danish, linked, 'Denne Macs VPN-identitet'),
        (AppLanguage.danish, forgotten, 'Hvis denne Mac stadig'),
        (AppLanguage.dutch, linked, 'van deze Mac is'),
        (AppLanguage.german, linked, 'dieses Macs ist'),
        (AppLanguage.norwegian, linked, 'denne Mac-en er'),
        (AppLanguage.russian, forgotten, 'Если этот Mac всё'),
        (AppLanguage.ukrainian, linked, 'цього Mac уже'),
        (AppLanguage.thai, linked, 'ของ Mac เครื่องนี้'),
        (AppLanguage.thai, forgotten, 'หาก Mac นี้'),
      ]) {
        expect(AppStrings.forLanguage(language).text(key), contains(wording));
      }
    });

    test('a case ending stays readable after macOS', () {
      expect(
        AppStrings.forLanguage(AppLanguage.estonian)
            .text('Notifications Windows'),
        'macOS-i teavitused',
      );
      expect(
        PlatformFeatures.adaptWording('Windowsiga, Windows-ilmoitukset'),
        'macOS-iga, macOS-ilmoitukset',
      );
      expect(
        AppStrings.forLanguage(AppLanguage.finnish)
            .text('Choisissez comment FuzeVPN fonctionne avec Windows.'),
        contains('macOS:n kanssa'),
      );
    });

    test('no code of the native macOS sources gives a Windows-only text', () {
      final words = _nativeWords();
      expect(words, contains('openvpn_adapter_failed'));
      for (final code in words) {
        for (final text in [
          openVpnPlatformErrorMessage(code),
          wireGuardPlatformErrorMessage(code),
        ]) {
          expect(windowsOnlyKeys, isNot(contains(text)), reason: code);
          expect(macOSReplacements, isNot(contains(text)), reason: code);
          expect(
            text,
            isNot(matches(RegExp('DCO|pilote', caseSensitive: false))),
            reason: code,
          );
        }
      }
    });

    test('a device named after this Mac reads naturally', () {
      expect(
        AppStrings.forLanguage(AppLanguage.english).text('ce Mac'),
        'this Mac',
      );
      expect(
        AppStrings.forLanguage(AppLanguage.french).text('ce Mac'),
        'ce Mac',
      );
    });
  });

  group('Windows-only texts', () {
    test('exist in the source catalogue', () {
      for (final key in windowsOnlyKeys) {
        expect(sourceCatalog, contains(key), reason: key);
      }
    });

    test('appear in lib/ only where a platform gate keeps them', () {
      final sources = _sources();
      for (final key in windowsOnlyKeys) {
        final literal = _dartString(key);
        final files = [
          for (final entry in sources.entries)
            if (entry.value.contains(literal)) entry.key,
        ];
        expect(files, isNotEmpty, reason: 'unused: $key');
        for (final path in files) {
          expect(
            _windowsOnlyGates.keys,
            contains(path),
            reason: '$key is shown by $path, outside a Windows-only gate',
          );
          final gate = _windowsOnlyGates[path]!;
          if (gate.startsWith('PlatformFeatures.')) {
            expect(sources[path], contains(gate), reason: path);
          }
        }
      }
    });
  });
}
