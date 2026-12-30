# FuzeVPN pour macOS

[English](README.md) · [Versions](https://github.com/FuzeVPN/macos-app/releases) · [Site web](https://fuzevpn.com)

> **Pas encore publié.** Aucune version macOS n’a été publiée. Le portage
> compile et réussit ses vérifications sur la CI, mais l’application n’a pas
> encore été essayée sur un Mac : l’interface, l’extension réseau et les
> tunnels restent à tester ([état du portage](docs/porting-status.md), en
> anglais). Les étapes d’installation ci-dessous s’appliqueront dès la
> première version.

FuzeVPN est un client VPN pour macOS 13 Ventura et versions ultérieures,
distribué sous la forme d’une application universelle pour les Mac à puce
Apple et les Mac Intel. Il prend en charge WireGuard, AmneziaWG, OpenVPN et le
mode Furtif (Stealth), avec une interface en 70 langues. La connexion au
service FuzeVPN nécessite un compte FuzeVPN et un abonnement éligible. La
publication de ce client n’inclut pas le serveur du service.

L’application partage son interface Flutter avec
[FuzeVPN pour Windows](https://github.com/FuzeVPN/windows-app). L’interface
s’exécute comme une application ordinaire placée dans le bac à sable de macOS ;
chaque tunnel s’exécute dans une **extension réseau** de type tunnel de paquets
(une extension système macOS) intégrée à l’application. Les fonctions
comprennent la protection réseau (kill switch), le tunnel fractionné, la
reconnexion automatique, le choix du serveur, la gestion des appareils et les
diagnostics locaux.

## Choisir un protocole

**Réglages → Connexion → Protocole VPN** propose **Automatique** (par défaut),
**WireGuard**, **OpenVPN**, **AmneziaWG** lorsqu’un serveur le propose, et
**Furtif**. Automatique essaie WireGuard direct, puis AmneziaWG, puis
Furtif ; il s’arrête à la première connexion qui fonctionne et conserve le
serveur choisi. Sur le même réseau et le même serveur, il essaie d’abord,
pendant 24 heures au plus, le dernier protocole qui a fonctionné. OpenVPN se
choisit manuellement. Le comportement est celui de Windows ;
l’[architecture](docs/architecture.md) liste les quelques différences propres
à macOS.

## Installation

Téléchargez l’image disque (DMG) depuis la
[page des versions GitHub](https://github.com/FuzeVPN/macos-app/releases) et
vérifiez-la avec le fichier `SHA256SUMS` de la version :

```sh
shasum -a 256 -c SHA256SUMS
```

Ouvrez le DMG et faites glisser **FuzeVPN** dans **Applications**. L’extension
réseau ne peut être activée que depuis le dossier Applications. À la première
ouverture de FuzeVPN, macOS demande d’autoriser l’extension : ouvrez **Réglages
Système → Général → Ouverture et extensions → Extensions réseau** (sous
macOS 13 et 14 : **Réglages Système → Confidentialité et sécurité**) et
autorisez FuzeVPN. À la première connexion, acceptez l’ajout de la
configuration VPN. Les DMG publiés sont signés avec un certificat Developer ID,
notariés par Apple et agrafés (« stapled »).

Pour supprimer FuzeVPN, déconnectez-vous, choisissez **Désinstaller l’extension
réseau** dans la section **macOS** des réglages, quittez l’application puis
supprimez-la ; voir [supprimer FuzeVPN](docs/network-protection.md#removing-fuzevpn).

## Les sources 1.4.7

C’est la première série de versions pour macOS. Elle reprend les fonctions des
sources Windows 1.4.7, avec ces différences :

- pas encore de mise à jour intégrée : les nouvelles versions sont publiées
  sur la page des versions ;
- les rapports de diagnostic sont collectés et exportés localement, sans envoi
  depuis l’application ;
- le tunnel fractionné par domaine suit les réponses DNS comme sous Windows,
  mais atteint les domaines inclus par des adresses de substitution, en IPv4
  seulement ;
- pas de réglages séparés pour la protection DNS et la protection WebRTC :
  toutes deux suivent les routes du VPN ;
- le kill switch repose sur le framework VPN de macOS ; la page
  [protection réseau](docs/network-protection.md) précise ce qu’il couvre.

Voir les [versions prises en charge](SECURITY.md#supported-versions).

## Développement

Les chaînes d’outils épinglées sont Flutter 3.47.9, Dart 3.13.7, Go 1.27.5 et
Xcode 16.4 (16.0 ou ultérieur en local). Xcode 16.0 demande macOS 14.5 ou
ultérieur, et Xcode 16.4 macOS 15.3 ou ultérieur. Le bootstrap télécharge les
dépendances publiques épinglées dans `.toolchain/` et les vérifie :

```sh
tools/bootstrap-macos.sh
source .toolchain/env.sh
tools/build-macos.sh --unsigned
```

Une version non signée (signature ad hoc) se compile et démarre, mais elle ne
porte aucun des droits (« entitlements ») restreints : macOS refuse d’activer
son extension réseau, donc aucun tunnel ne peut démarrer, et ne lui donne pas
accès au trousseau, donc elle ne garde ni la session d’un compte, ni les
réglages, ni les clés VPN. La connexion à un compte et les tunnels exigent une
version signée avec un certificat de développement
(`FUZE_SIGNING = development`) ou Developer ID, dont les profils
d’approvisionnement portent les droits Network Extension et System Extension.
Voir le [développement](docs/development.md) et les
[versions signées](docs/releasing.md) (documentation en anglais).

## Documentation

| Guide | Contenu |
| --- | --- |
| [Architecture](docs/architecture.md) | Interface Flutter, extension réseau, moteurs, stockage et canaux |
| [Protection réseau](docs/network-protection.md) | Kill switch, tunnel fractionné, limites et récupération |
| [Développement](docs/development.md) | Prérequis, bootstrap, compilation, tests et CI |
| [Coûts de la CI](docs/ci-costs.md) | Déclenchement des jobs de la CI, limites applicables et coût d’un dépôt privé |
| [Distribution](docs/distribution.md) | Contenu du DMG, Gatekeeper, approbation de l’extension, mises à jour et suppression |
| [Versions signées](docs/releasing.md) | Signature Developer ID, notarisation, agrafage et publication |
| [Diagnostics](docs/diagnostics.md) | Traces locales, rapports exportés et journaux système |
| [Localisation](docs/localization.md) | Catalogues, génération et formulations propres à macOS |
| [État du portage](docs/porting-status.md) | Ce qui est vérifié, ce qu’il reste à valider sur un Mac, décisions ouvertes côté API |
| [Licences](LICENSING.md) | Portée de la MPL-2.0, licences tierces, étiquettes des sources et marques |

Les contributions sont les bienvenues ; lisez d’abord
[CONTRIBUTING.md](CONTRIBUTING.md). Signalez les vulnérabilités en privé comme
décrit dans [SECURITY.md](SECURITY.md).

## Licence

Le code source écrit pour FuzeVPN est disponible sous la
[Mozilla Public License 2.0](LICENSE). Les sources tierces, les modèles dérivés
de Flutter, les polices et les bibliothèques liées à l’extension réseau
conservent leurs licences respectives ; voir [LICENSING.md](LICENSING.md) et
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Le nom et les logos FuzeVPN sont des marques. La licence du code source
n’accorde aucun droit sur les marques et n’implique aucune approbation des
versions modifiées.
