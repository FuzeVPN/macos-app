# Moteurs VPN et session macOS

## Portée et décision

Relecture statique du trajet des commandes, de l’état publié et des reprises. Les chemins abrégés `Core/`, `WireGuard/` et `OpenVPN/` partent de `macos/PacketTunnel/`. Les contrats de référence sont [l’architecture](../../docs/architecture.md) et [la protection réseau](../../docs/network-protection.md). Les identifiants M, F, D et R renvoient à l’historique local des corrections, les identifiants E à l’audit du 29 décembre, conservé localement.

La mutualisation entre les contrôleurs OpenVPN et WireGuard se limite au mécanisme d’attente d’un rappel. Les deux implémentations de `fill` et `wait` étaient identiques. Les décisions qui suivent une expiration dépendent du moteur, de la phase et du budget restant. Elles restent chez les appelants. Les changements de traitement des préfixes et des réponses DNS sont détaillés plus bas.

### Attente commune

Dans `macos/PacketTunnel/Core/TunnelHost.swift`, `TunnelWaitSlot<Value>` conserve une instance par attente, son `NSLock`, le témoin `filled` et un sémaphore initialisé à zéro. Seul le premier rappel enregistre la valeur sous verrou, puis signale après déverrouillage. Le lecteur prend le même verrou après le signal. Une réponse arrivée après expiration reste attachée à l’ancienne instance.

| Entrée | Valeur de `wait(timeout:) -> Value??` | Décision |
| --- | --- | --- |
| Aucun signal à temps | `nil` externe | L’appelant produit son erreur d’expiration |
| Rappel sans erreur, pour `Value = Error?` | `.some(.some(nil))` | L’attente a abouti et l’application des réglages a réussi |
| Rappel avec erreur | Valeur présente contenant l’erreur | Conserver le motif remonté par le système |
| Deux rappels | Première valeur uniquement | Le second ne signale rien |

Le double optionnel de la signature s’ajoute à l’éventuel optionnel de `Value`. Substituer `value != nil` à `filled` ferait dépendre la synchronisation de la représentation du résultat. Conserver un témoin explicite et ne jamais réutiliser une instance entre deux plans.

- `WireGuard/WireGuardController.swift` garde l’alias interne `WireGuardWaitSlot`. `applySettingsAndWait` attend un code `Int?`, vérifie l’échéance et la validité du plan au moment de l’application. `enterStandbyAndWait` attend un `TunnelError?`. Tous deux bornent le temps restant avec `WireGuardDeadlines.settingsWait`.
- `OpenVPN/OpenVpnController.swift` garde l’alias privé `OpenVpnWaitSlot` et son délai propre. `enterStandbyAndWait` délègue au fournisseur concret quand il est présent. Seul le chemin de substitution instancie directement l’alias.
- `Core/RoutePlanner.swift` utilise toujours l’alias interne dans `PlanInForce.waitForSettings` pour un `Error?`. La file en attente reste seule habilitée à confirmer le plan. Le rappel ne peut pas valider une génération.
- Les phases Sources de `PacketTunnel` et `TunnelTests` dans `macos/Runner.xcodeproj/project.pbxproj` incluent les trois fichiers modifiés et `RoutePlanner.swift`. Le générateur `tools/xcode/generate_project.py` rassemble déjà ces sources. Aucun changement de cible.

## Du clic à la publication

1. **Intention.** Dans `lib/app_controller.dart`, `_runConnectionCommand` et `VpnConnectionStateMachine.begin` de `lib/core/connection_state_machine.dart` attribuent l’opération. Après une attente, une ancienne opération ne doit plus modifier la fenêtre. Les ponts `lib/core/wireguard_bridge.dart` et `openvpn_bridge.dart` transmettent `automaticResume` pour les reprises automatiques concernées. L’admission native tient compte d’un arrêt demandé hors de l’application.
2. **File du Runner.** Dans `macos/Runner/VPN/WireGuardChannel.swift` et `OpenVpnChannel.swift`, `attemptSerialized` appelle `TunnelController.beginAttempt` avant la mise en file. Une annulation peut donc répondre à Dart même pendant l’attente. `OnceResult` garantit une réponse unique. La fin du travail clôt la tentative, répond puis libère la file. Une file pleine clôt aussi la tentative et renvoie `broker_busy`.
3. **Session.** `TunnelController.swift` distingue `admitRequest`, `connectAdmitted` et `reconnect`. Le premier contrôle l’admission, le deuxième obtient la session et mémorise la cible du nettoyage. Une reconnexion exige une session existante. Dans `macos/Shared/TunnelIPC.swift`, l’UUID de commande, l’époque durable, la génération de mutation de session et celle du plan ont quatre durées de vie différentes.
4. **Extension.** `macos/PacketTunnel/Core/PacketTunnelProvider+Messages.swift` vérifie `SessionMutation.refusal` avant de perturber une reprise puis à l’exécution. Une requête valable à la réception peut être périmée à son tour. `processSerial` et `route` dirigent les modifications. État et annulation disposent d’un chemin concurrent. Les opérations de préparation peuvent armer la protection sans démarrer le moteur. `noteConnectionOwner` et `updateRestoreRecord` traitent le retour.
5. **Transfert.** `EngineHandoff.prepare` retire l’annonce de fonctionnement avant l’arrêt. Il configure le successeur seulement après arrêt confirmé, publie la veille avec le propriétaire approprié et applique ses réglages. Un arrêt incertain ou une veille refusée interdisent de lancer le successeur. Rendre la file dès l’expiration de la réponse IPC pourrait superposer deux transitions. Les délais internes bornent les étapes séparément (M01 et M02).
6. **Retour dans Dart.** `_acceptNativeTunnel` appelle `_confirmSharedConnection` sur macOS. Celle-ci relit santé, présence, phase et propriétaire, puis vérifie que l’opération reste courante. Une première lecture manquée peut entraîner une seconde lecture. Une connexion fraîche et saine sans instantané peut annoncer une couverture inconnue. Une reprise doit retrouver le propriétaire effectif avant d’afficher protocole et compteurs, notamment après un passage WireGuard–AmneziaWG (M09).

## Chemins propres à chaque moteur

### WireGuard direct et mode automatique

`lib/controller/automatic_flow.dart`, dans `_connectPrepared`, propose WireGuard, AmneziaWG puis Stealth selon leur disponibilité. `_networkMemory.firstStep` peut placer en tête le dernier choix efficace pour cette destination. OpenVPN reste hors de cette séquence. La préparation des profils alternatifs ne doit pas retarder le premier essai direct. Un changement de protocole réévalue la protection (F03).

Dans `macos/PacketTunnel/WireGuard/WireGuardConnect.swift`, `runTunnel` et `connectTunnel` coordonnent transfert, veille, adresses et réglages avant la lecture de l’interface par le moteur. `Core/EngineFFI.swift` relie `FuzeEngine` à `macos/engine/api_darwin.go` via `fuze_wg_start` et `fuze_tunnel_status_get`. Dans `engine.go`, `tunnelStart` réserve le démarrage, ouvre le tunnel hors verrou et ne l’enregistre que si son époque reste courante.

Le budget IPC de 115 s inclut 65 s pour les essais, deux enveloppes de 20 s pour les réglages et 10 s de marge. Ce sont des plafonds. Le temps en file de l’extension consomme déjà ce budget. `WireGuardDeadlines.candidate` répartit le reliquat entre les adresses. L’établissement et la preuve de trafic partagent la même échéance par adresse (M03 et M04).

`WireGuardInitialTraffic.hasResponse` exige une progression des paquets IP reçus pendant le même échange. Un nouvel échange réinitialise la référence (M06). Après résolution des domaines, `WireGuardConnectedCandidate.finalSample` exige encore une preuve valable. `WireGuardStartup.commit` vérifie moteur, génération, état et échéance avant l’arbitrage avec l’annulation. En cas de réponse IPC perdue, `WireGuardController.rememberConnection` permet de retrouver un succès pour la requête et le moteur encore courants. `runtimeTick` suit ensuite la santé de cette génération.

### AmneziaWG

Dans `lib/controller/amneziawg_flow.dart`, `_resumeAmneziaEnrollment`, `_recoverAmneziaWgDevice` et `_enrollAndConnectAmneziaWg` distinguent inscription inachevée, appareil déjà ajouté et profil utilisable. Garder la correspondance compte, appareil et destination pendant la récupération. Une réponse tardive d’inscription mérite une vérification distincte de l’état local (E004).

`connectAmneziaWg` passe par `runAmneziaWg` et `connectAmneziaWgEngine` puis `fuze_awg_start`. Ce trajet exclut le routage sélectif et la coexistence avec OpenVPN actif. En plus de l’établissement, `WireGuardStartup.amneziaProof` attend une sonde réussie et des octets dans les deux sens. La première lecture peut déjà contenir la réponse. `macos/engine/probe.go` échelonne les résolveurs et `tunnel.go` réarme la preuve expirée au réveil (M05 et M07). `WireGuardChannel` confirme la restauration après l’écriture locale requise. Une reconnexion peut retrouver le profil AmneziaWG de l’application, même si l’enregistrement de restauration désigne un autre moteur.

### Stealth

`lib/controller/stealth_flow.dart` partage une demande `_issueStealth` pour la même époque, la même association et le même droit d’accès. `_requestStealth` vérifie encore le contexte au retour. Cette séparation évite deux renouvellements simultanés et l’usage d’une réponse pour l’appareil suivant (F01).

`startStealthRelay` passe par `fuze_stealth_start`. Le port local n’est utilisable qu’avec le relais actif correspondant. Un démarrage tardif après annulation impose de fermer ce relais. WireGuard doit encore satisfaire ses propres contrôles de trafic. Dans l’extension, `renewStealth` ne remplace que l’entrée de restauration compatible. La connexion en cours conserve le transport qui l’a établie.

### OpenVPN

`_enrollAndConnectOpenVpn` et `_openVpnActivationForConnection` dans `lib/app_controller.dart` sélectionnent le profil et déclenchent notamment son renouvellement dans les quatorze derniers jours. `_requestOpenVpnRenewal` conserve la trace d’une demande en attente. `_openVpnProfileWithPendingRetries` borne les reprises et respecte le délai de réponse du service. Le recours à l’ancien profil dépend de sa validité, de la nature de l’erreur et de la progression durable du renouvellement.

`OpenVpnChannel.importAndConnect` appelle `OpenVpnController.runConnect`. Dans `macos/PacketTunnel/OpenVPN`, `FZOpenVPNClient.mm` relie Swift à `FZOpenVPNCore.cpp`. `Engine::Impl::Connect` valide les entrées avant `StopLocked` et appelle le transfert avant le lancement. Le délai de 25 s vise l’établissement initial. Les nouvelles tentatives de transport d’une session déjà acceptée ont leur propre cycle. Dart en tient compte via `_openVpnStillRetries` (M10).

Après l’attente des routes, `runConnect` relit `pendingEnd` et `committedGeneration` puis arbitre la réussite avec `finishSuccessfulConnect`. `ReconnectState.rejectionBeforeStart` réexamine le cache et le profil durable après la fin du travail précédent. Le rejet d’un profil ne doit pas condamner un autre profil encore valable (M11). Une écriture locale échouée après le succès moteur déclenche `endFailedLocalCommit` sur la génération concernée.

## Annulation, restauration et réveil

- **Annulation.** `_stopVpn` neutralise les reprises automatiques et invalide l’opération. La déconnexion explicite reste nécessaire si la validation a déjà gagné. `_disconnectActiveTunnel` tient compte de la session partagée. Dans `Core/ConnectCancellation.swift`, `request(family:requestID:)` mémorise la cible en attente, `begin` la consomme et `finishSuccessfulConnect` arbitre sous le même verrou. Le chemin de compatibilité sans identifiant vise uniquement la famille courante. Ne pas étendre une annulation de commande à toute la session (E001 à E003).
- **Persistance.** Avec le coupe-circuit, `RestoreRecord.stage` réserve une activation nécessitant une seconde écriture locale. `commit` vérifie jeton, époque, échéance, arrêt et éventuel refus. `save` retire les données transitoires de mutation et de délai. `current` revérifie les données réellement relues, l’époque et le propriétaire. Une lecture indisponible se distingue d’un profil absent ou invalide (R02 et R06). `RestorePolicy.clearsRecord` différencie déconnexion, suspension et retrait d’une identité.
- **Récupération.** Dans `Core/PacketTunnelProvider.swift`, `startOnDemand`, `recover` et `replayRestoreRecord` coordonnent l’application et le fournisseur. `RecoverySchedule` prévoit après échec 5, 15, 30, 60, 120 puis 300 s, et au moins 5 s entre démarrages après changement de réseau. Le seuil de silence de l’application vaut 180 s sur une horloge suspendue pendant la veille. `RestorePolicy.replay` réapplique les options actuelles en écartant le routage sélectif pour AmneziaWG. Une reprise déjà engagée doit céder à une commande admise. Une session inactive sans coupe-circuit peut se terminer. Distinguer une sonde expirée d’une perte confirmée après réveil (E007).

## Routes et coûts côté utilisateur

`Core/RoutePlanner.swift` construit la veille en fonction du coupe-circuit, du réseau local, des exclusions et du mode IPv4 seul. En inclusion par domaines avec coupe-circuit, la phase de résolution conserve une couverture large. `PlanInForce.begin` évite de réappliquer un plan déjà actif. `accepted` vérifie la génération et `confirmed` rapproche options, phase et moteur. Une demande de réglages et sa confirmation ont donc des instants distincts.

`Core/IpPrefix.swift` trie les préfixes avant de comparer au dernier préfixe retenu. La passe après tri est linéaire. Pour 1 024 hôtes distincts, cette passe demande 1 023 comparaisons de couverture, contre 523 776 pour une recherche exhaustive dans tous les précédents. Ce calcul théorique exclut le tri et les appels système.

`Core/SplitDomainRoutes.swift`, `follow`, coordonne l’évolution des routes avec le moteur. Dans `macos/engine`, `splitmap.go` traite les substitutions IPv4 et `splithold.go` diffère certaines réponses DNS en exclusion pour attendre les routes. `done` préserve l’ordre et livre hors du verrou. `take` libère la référence au paquet. Pour un lot mixte, seules les routes nécessaires doivent céder leur place (D11). Un changement du regroupement doit prendre en compte le délai DNS visible, le nombre d’applications de réglages et les réponses tardives.

## Scénarios de relecture

Les scénarios ci-dessous sont tirés des **sources** des tests. La colonne de droite donne le critère à préserver.

| Source | Situation et critère |
| --- | --- |
| `macos/TunnelTests/RoutePlannerTests.swift`, `testStandbyRequiresItsOwnTimelyAcknowledgement` | Expiration, ancien rappel sans erreur, refus puis succès. Seule la nouvelle réponse reçue à temps peut confirmer la veille. |
| `macos/TunnelTests/ConnectCancellationTests.swift`, `testCancellingAQueuedRequestNeverCancelsItsPredecessorOrSuccessor` et `testOpenVpnCancellationAndHandshakeCommitAreMutuallyExclusive` | Annuler la tentative intermédiaire épargne les voisines. Un succès accepté et une annulation acceptée ne peuvent concerner la même tentative. |
| Même fichier, `testWireGuardCannotTakeAnUnconfirmedOpenVpnSession` | Tant que l’arrêt OpenVPN reste incertain, aucun démarrage WireGuard. |
| `macos/TunnelTests/WireGuardPeerHealthTests.swift`, `testStoppedEngineOrChangedGenerationDuringDomainLookupCannotPublishSuccess` et `testSlowFinalRoutesAndFailureCleanupFitRunnerDeadline` | Une résolution tardive oblige à vérifier encore le moteur. Garder une réserve pour le retour en veille. |
| Même fichier, `testAmneziaProbeAlreadyAnsweredOnFirstRead`, et `macos/engine/tunnel_test.go`, `TestWakeRequiresANewAmneziaProbeAfterExpiry` | Accepter une réponse rapide sur le lien courant, renouveler la preuve expirée au réveil. |
| `macos/TunnelTests/RestoreRecordTests.swift`, `testOpenVpnRevalidatesBothReplaySourcesAfterJoiningTheWorker` | Un refus survenu pendant l’arrêt s’applique au profil correspondant dans les deux sources de reprise. |
| `macos/RunnerTests/RunnerTests.swift`, `testADisconnectEndsASessionThatStartsOrEnds` et `testDisconnectTurnsTheRuleOffOnceTheDisplayedSessionHasEnded` | Réexaminer la session si son état change pendant la déconnexion et traiter la règle à la demande. |
| `test/macos_wireguard_resume_test.dart` et `test/macos_openvpn_outage_test.dart` | Distinguer perte de lecture, reprise en cours et arrêt observé. Publier les compteurs du moteur effectivement actif. |
| `test/openvpn_certificate_renewal_test.dart`, `test/connection_cancel_test.dart` et `test/stealth_controller_test.dart` | Conserver les marqueurs nécessaires après interruption, partager le renouvellement Stealth et laisser partir l’essai direct. |
| `macos/engine/splithold_test.go`, `TestSplitHoldNeverLosesAnAnswer`, `TestSplitHoldRoutesNothingLate` et `TestSplitHoldReplacesOnlyRoutesNeededForAMixedBatch` | Préserver chaque réponse, exclure l’application tardive et limiter le remplacement aux routes nécessaires. |

## Décisions de maintenance et limites

1. **Conserver les contrôles de génération aux deux extrémités.** Le Runner connaît la commande et la session visée. L’extension connaît le moteur et le plan réellement en vigueur. Dart décide si le résultat correspond toujours à l’action affichée.
2. **Prochaine simplification possible.** Les deux `attemptSerialized` du Runner répètent la gestion de la file. N’extraire que cette partie après comparaison des branches de saturation, d’annulation avant départ et de réponse tardive. Vérifier que le Runner répond une seule fois à Dart, clôt chaque tentative et libère chaque place effectivement obtenue.
3. **Corriger à part le commentaire précédant `_acceptNativeTunnel` dans `_enrollAndConnectOpenVpn`.** Il décrit l’absence de seconde requête immédiate alors que macOS relit la session partagée. Préciser la plateforme visée préviendrait une suppression accidentelle de cette confirmation.
4. **Mesurer avant de modifier les délais.** Distinguer temps en file, premier essai direct, preuve de trafic, application des routes et publication dans Dart. La mutualisation du mécanisme d’attente réduit le code à maintenir. Aucun gain de latence mesuré.

La vérification Swift porte sur le diff, les appelants et les listes de sources. La [synthèse](README.md) récapitule les essais Go et Flutter et les scénarios matériels prioritaires. La compilation Swift, l’ordonnancement réel des rappels système, l’arrêt entre deux comptes, le réveil prolongé et les temps de connexion restent à confirmer sur macOS.
