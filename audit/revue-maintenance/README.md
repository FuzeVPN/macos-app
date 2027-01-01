# Revue de maintenance de FuzeVPN

Base de comparaison `e57bb7b1163fe340ad0f1eab4074ef72bdcb33ba`. La revue couvre le client Flutter partagé, le Runner, l’extension réseau macOS, les moteurs Go, leurs tests et la chaîne de construction. Les dépendances embarquées, les versions verrouillées et les anciens rapports restent intacts.

## Conclusion

Le défaut le plus coûteux à maintenir est la dispersion des décisions prises après une attente. Une requête peut encore être celle du bon compte et concerner un ancien appareil. Une commande peut encore viser le bon appareil et concerner un tunnel déjà remplacé. Une erreur de communication peut arriver après une modification réussie côté service. Les corrections portent sur ces distinctions, sur l’ordre de publication des résultats et sur le travail refait à chaque notification.

Le contrôleur principal garde environ 10 000 lignes. Les deux nouvelles parties Dart rendent le démarrage et les services du compte lisibles indépendamment, mais elles partagent toujours l’état privé du contrôleur. Ce découpage ne suffit donc pas à isoler les responsabilités. Les prochaines extractions devraient suivre des décisions pouvant être testées avec des entrées explicites, par exemple la sélection d’une cible d’arrêt ou le calcul d’un état de menu.

| Priorité | Situation observée | Modification et limite |
|---|---|---|
| Haute | Une authentification échoue alors que l’ancien compte reste ouvert. Ses anciennes requêtes ne sont plus habilitées à libérer leur état de chargement. | Les lectures de l’abonnement, du filtre DNS et des appareils sont libérées au changement de génération. Le suivi interrompu d’une migration reprend uniquement si la migration, le compte et l’appareil correspondent encore et qu’aucune reprise n’est déjà prévue. |
| Haute | Le propriétaire du VPN change pendant une lecture du trousseau ou avant la confirmation d’une écriture DNS. | Le contrôleur revérifie l’état natif avant l’envoi. Une écriture sans réponse reste incertaine jusqu’à une réponse faisant autorité. Une erreur affichée ne décide plus si le choix peut être renvoyé. |
| Haute | Une réponse tardive de démarrage peut réinstaller un observateur après fermeture ou relancer une ancienne migration. | Le démarrage distingue fermeture et changement de compte. Une inscription qui remplace une migration invalide aussi la lecture de son marqueur pendant l’attente du jeton. |
| Moyenne | Une notification de préférence peut lancer une deuxième sauvegarde synchrone avant la réservation de la première. | L’écriture prend sa place avant d’avertir l’interface. Les refus gardent leur traitement individuel et les écritures suivantes restent possibles. |
| Moyenne | L’interface reconstruisait les thèmes et préparait des panneaux invisibles. Le minuteur de connexion sollicitait aussi du contenu fixe. | Les reconstructions sont limitées à l’apparence, au panneau choisi et aux détails évolutifs. La page active reçoit encore toutes les notifications du contrôleur. |
| Moyenne | La normalisation des routes parcourait toutes les plages déjà acceptées. Sous verrou, le moteur Go concaténait de nouveau deux listes pour chaque réponse DNS en attente. | Comparaison au dernier préfixe retenu après tri canonique, parcours des deux listes sans copie et libération de la référence au paquet livré. La mise en service des routes dépend toujours de la confirmation native. |

## Démarrage, performances et mémoire

* Le chargement de la préférence de lancement utilise le canal de fenêtre pendant les lectures du trousseau. Sans marqueur de migration applicable, le démarrage évite une nouvelle demande de jeton. Le client HTTP dédié aux mises à jour Windows est créé à la première demande de manifeste.
* Le menu macOS tient compte de la génération de l’icône, de la langue, du texte **et de l’action** avant de réutiliser un menu. Le chemin de restauration d’Explorer reste distinct. La recherche d’un emplacement par identifiant s’arrête au premier résultat sans créer de nouvelle collection ni de cache à invalider.
* Les traductions actives et les alias de langue sont réutilisés. Les diagnostics locaux dédupliquent les événements à la lecture et réutilisent leur représentation pour départager les horodatages égaux. Le texte de prévisualisation est conservé avec le rapport figé, ce qui économise des encodages au prix d’une chaîne en mémoire tant que le rapport reste accessible.
* Pour 1 024 hôtes distincts, la passe de réduction des routes après tri passe de 523 776 à 1 023 comparaisons de couverture. Ce calcul exclut le tri, la traduction en réglages système et leur application par macOS. Il ne prédit pas un temps de connexion.

La première image attend encore le canal du menu natif. Le délai de lecture de préférence ne borne pas la suite des opérations du plugin. La fenêtre doit rester accessible si l’icône est absente, y compris au lancement masqué. Pour mesurer le démarrage, relever séparément l’ouverture du moteur Flutter, l’icône prête, la première image et le premier état de protection confirmé. Comparer les lancements à froid et à chaud, avec et sans session enregistrée. Aucun gain en millisecondes n’a été mesuré.

## Garanties à conserver

* Le refus explicite du service, l’expiration, le stockage inaccessible et un enregistrement corrompu gardent des conséquences distinctes. Les réglages de protection v1 à v3 vérifient toujours le nombre de champs et les anciens indicateurs. Les tentatives du trousseau conservent les codes, les délais et la suppression idempotente.
* Le changement de génération invalide une réponse, sans valoir autorisation de déconnecter un autre tunnel. L’arrêt demandé, l’expiration du compte, la fermeture de la fenêtre et la veille restent des opérations distinctes. Les temporisations de reprise, la supervision en arrière-plan et le maintien de 420 secondes après déconnexion sont conservés.
* Les deux moteurs utilisent la même attente bornée pour les réglages natifs. Le premier rappel gagne, une réussite sans erreur reste distincte d’une expiration. Les moteurs gardent leurs propres décisions de reprise. Le décodage UDP réutilise la validation IP, contrôle les longueurs et refuse les fragments.
* La lecture des scripts de construction et de la CI a porté sur les versions épinglées, les contrôles d’intégrité, le projet Xcode généré, l’isolation des tests et les étapes de signature. Les contrôles de publication restent inchangés. L’isolation Python des lectures de versions dans `fuze_pin` diffère de celle des autres scripts. Une modification de [common.sh](../../tools/lib/common.sh) changerait aussi les empreintes des compilations natives de Go et des dépendances OpenVPN. Cette piste relève d’une validation de la chaîne sur Mac.

## Vérifications

Les contrôles exécutables utilisent une copie Linux dans le cloud. Les lectures du dépôt, les modifications et la vérification des différences Git ont été faites dans le répertoire de travail. Aucun test ni build n’a été lancé sur le PC pendant cette reprise.

* Environnement de validation Debian x86_64, Flutter 3.47.9, Dart 3.13.7 et Go 1.27.5. La résolution avec `flutter pub get --enforce-lockfile` a conservé le verrouillage. Les données de test sont synthétiques.
* Les empreintes Git des **36 fichiers de code et de tests** modifiés dans la copie cloud correspondent aux fichiers locaux, y compris les deux nouvelles parties du contrôleur. `git diff --check` ne signale aucune erreur d’espacement.
* `flutter analyze --no-pub` ne signale aucun problème et `dart run tool/l10n/generate_catalogs.dart --check` réussit. Les premiers passages ont permis de corriger la capture du marqueur nullable dans `sameMarker`, puis l’ordre de deux affectations dans la simulation de migration.
* Les quatre premiers fichiers de tests Dart modifiés totalisent 232 réussites sur les passages ciblés. Ils couvrent le filtre DNS (17), l’abonnement (16), les collaborateurs du contrôleur (14) et les changements de serveur interrompus (185).
* La suite `flutter test --no-pub --concurrency=2` s’est terminée en 23 min 53 s avec **5 529 réussites, 58 tests ignorés et 7 échecs**. Les trois fichiers concernés ont été rejoués sur la base intacte avec les mêmes outils et un profil isolé. Six échecs y sont identiques.
* Les six cas reproduits concernent les domaines internationalisés dans [audit_split_test.dart](../../test/audit_split_test.dart) et [split_tunnel_test.dart](../../test/split_tunnel_test.dart). Hors Windows, [SystemIdna](../../lib/core/system_idna.dart) recherche la bibliothèque ICU de macOS, absente sous Linux. Ces tests restent actifs. Leur réussite sur macOS reste à vérifier.
* Le septième échec est propre à la refactorisation. Le [test du vocabulaire des diagnostics](../../test/diagnostic_trace_vocabulary_test.dart) recherchait le nom de l’étape dans le constructeur de l’erreur Swift. Le nom est désormais fourni au mécanisme de reprise commun. Le test reconnaît les deux formes et exige explicitement les deux étapes `secure_store_write` et `secure_store_delete`. Seul ce fichier de test a changé après la suite intégrale. **Ses 40 tests ont tous réussi à la relance**, y compris celui qui échouait. Le reste de la suite n’a pas été relancé après cette correction.
* Dans [macos/engine](../../macos/engine/), `go vet ./...` et les 27 tests ciblant UDP, DNS et la retenue des réponses ont réussi. La suite intégrale échoue sous Linux dans `TestStealthDialerPinnedSocket`, `TestStealthTargetRepathPinsRealSockets` et `TestStealthLoopbackTransport`. Les trois échecs ont aussi été reproduits sur le code d’origine. Sous Linux, [bindif_other.go](../../macos/engine/bindif_other.go) refuse la liaison d’une socket à une interface non prise en charge. La suite relancée en excluant uniquement ces trois cas a réussi. Le code de protection et les tests Stealth restent intacts.

Les tests Swift ajoutés dans [RoutePlannerTests.swift](../../macos/TunnelTests/RoutePlannerTests.swift) couvrent les doublons, les plages imbriquées et adjacentes IPv4 et IPv6, l’idempotence et l’ordre des doubles rappels. Leur exécution nécessite les frameworks Apple. L’environnement Linux disponible ne fournit ni Xcode ni NetworkExtension.

## Lectures détaillées

1. [Compte, appareil, trousseau et diagnostics](compte.md) précise les règles d’invalidation, le renouvellement et la fin de session.
2. [Interface Flutter et bureau](interface.md) suit le premier écran, les menus, les compteurs, les langues, la recherche et l’accessibilité.
3. [Cycle de vie du client macOS](plateforme-macos.md) rapproche l’arrêt, le changement de propriétaire, App Nap et le réveil.
4. [Moteurs VPN et routes](moteurs.md) décrit les commandes, les annulations et la publication de la protection pour WireGuard, AmneziaWG, OpenVPN et Stealth.

La validation finale sur Mac doit couvrir en priorité l’arrêt pendant une reprise, le changement de compte sous protection, la veille prolongée, le trousseau verrouillé et la récupération d’une fenêtre sans icône.
