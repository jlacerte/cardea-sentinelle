<!--
SPDX-FileCopyrightText: 2026 Justin Lacerte and Cardea contributors
SPDX-License-Identifier: GPL-2.0-or-later
-->

# Ce qui manque pour une version finale

État au 2026-12-29. « Version finale » veut dire : quelqu'un qui n'est pas
programmeur la télécharge, l'installe et l'utilise tous les jours avec ses vrais
fichiers. Les versions de test actuelles (`nextclouddev`) ne visent pas cet usage.

## Vue d'ensemble

| | Windows | Linux | macOS |
|---|---|---|---|
| Version de test | zip, séparée du client officiel | AppImage, séparée | `.dmg` Apple Silicon, séparée |
| Installateur | **manque** | l'AppImage suffit | l'image disque suffit |
| Signature | **manque**, recommandée | facultative | **manque**, presque indispensable |
| Coût de la signature | environ 10 $ US par mois | aucun | 99 $ US par an |
| Mises à jour | **manque** | **manque** | **manque** |
| Essai avec un vrai serveur | mode `header` essayé selon le guide, à refaire avec les nouvelles protections | **à faire** | **à faire** |

## 1. Commun aux trois systèmes

Dans cet ordre :

1. **Essayer les versions de test avec un vrai serveur**, un compte de test et le
   simulateur d'attaque.
2. **Fusionner les PR en attente**.
3. **Passer au nom Cardea** : phases 2 et 3 de [PLAN-RENOMMAGE.md](PLAN-RENOMMAGE.md),
   avec un nouveau logo. C'est obligatoire avant de donner l'application à quelqu'un.
4. **Séparer la version finale du client officiel** (section suivante).
5. **Décider des mises à jour** (section 6).

## 2. Ne pas toucher au client officiel par accident

Compiler sans `NEXTCLOUD_DEV` donne aujourd'hui un programme qui prend le nom, les
réglages et les comptes du client officiel. Changer le nom ne suffit pas :

| Élément | Où | Risque si on l'oublie |
|---|---|---|
| **Importation des comptes** | `DISABLE_ACCOUNT_MIGRATION`, à mettre à `ON` | Dès que le nom n'est plus « Nextcloud », le premier démarrage cherche `Nextcloud/nextcloud.cfg` et propose d'importer ses comptes **et ses dossiers**. Deux clients synchroniseraient alors le même dossier. |
| Nom, exécutable, dossier de réglages | `APPLICATION_NAME`, `APPLICATION_SHORTNAME`, `APPLICATION_EXECUTABLE` | Reprend les comptes, le verrou, le trousseau et le démarrage automatique officiels |
| Fabricant | `APPLICATION_VENDOR` | Partage les clés de registre Windows `Software\Nextcloud GmbH` |
| Identifiant macOS et Linux | `APPLICATION_REV_DOMAIN` | Sur macOS, écrase le démarrage automatique officiel et supprime son socket. Corrigé pour la version de test seulement |
| Équipe Apple | `DEVELOPMENT_TEAM` | C'est celle de Nextcloud GmbH |
| Extensions de l'Explorateur | `WIN_SHELLEXT_*_GUID` dans `NEXTCLOUD.cmake`, **et `CFAPI_SHELLEXT_*` dans `CMakeLists.txt`**, absents du plan de renommage | Détourne les icônes et les fichiers virtuels du client officiel |
| Installateur Windows | `WIN_MSI_UPGRADE_CODE` | Windows croirait mettre à jour le client officiel et le **désinstallerait** |
| Liens `nc://` | `APPLICATION_URI_HANDLER_SCHEME` dans `CMakeLists.txt` | Capte « Modifier localement ». Un autre préfixe ferait cesser cette fonction, car le serveur envoie `nc://` : à désactiver, ou à laisser au choix |
| Fichiers virtuels | `APPLICATION_VIRTUALFILE_SUFFIX` | Se déclare propriétaire des fichiers `.nextcloud` |
| Mises à jour | `APPLICATION_UPDATE_URL`, clé `SUPublicEDKey` de `MacOSXBundleInfo.plist.in` | Proposerait de se remplacer par le client officiel |

Les scripts `smoke-test-*` vérifient déjà que la version de test laisse intacts les
réglages officiels. La version finale doit passer la même vérification, **avec un
compte dans la configuration officielle factice**, ce que les scripts actuels ne
font pas : c'est ce qui ferait apparaître la question d'importation.

## 3. Windows

- [ ] **Installateur** (issue #18). Le dépôt contient la recette MSI de Nextcloud
      (`admin/win/msi`, option `BUILD_WIN_MSI`). La CI ne l'essaie pas encore.
- [ ] **Signature.** Sans elle, SmartScreen affiche un avertissement fort. Avec
      elle, l'avertissement disparaît seulement avec le temps, à mesure que
      l'application se fait connaître, même avec un certificat cher (EV).

| Option | Coût | Pour qui |
|---|---|---|
| **Azure Artifact Signing** (conseillée) | environ 9,99 $ US par mois | particuliers au Canada et aux États-Unis acceptés, identité à vérifier |
| Certum Open Source | 49 € affichés, durée de validité non vérifiée | développeurs de logiciels libres ; l'éditeur affiché est « Open Source Developer » suivi du nom |
| Certificat OV classique | 150 à 300 $ US par an | tous |
| SignPath Foundation | gratuit | projets libres déjà publiés et déjà connus. Exige que le dépôt soit visiblement un fork de l'original, ce qu'il n'est pas sur GitHub : **refus probable aujourd'hui** |

## 4. macOS

- [ ] **Compte Apple Developer** : 99 $ US par an, au nom légal de la personne, majeure,
      avec l'authentification à deux facteurs. Il donne le certificat
      « Developer ID » et la **notarisation** (Apple analyse l'application).
      Sans lui, chaque utilisateur doit passer par Réglages Système
      pour ouvrir l'application, à chaque version.
- [ ] Signer avec le « hardened runtime » et notariser dans la CI (scripts de départ :
      `admin/osx/sign_app.sh`, `sign_dmg.sh`, `mac-crafter`).
- [ ] Rétablir l'extension Finder, puis éventuellement les fichiers virtuels : ils
      demandent un groupe d'applications enregistré dans ce compte.
- [ ] Décider pour les Mac Intel : la CI ne compile que pour Apple Silicon.

## 5. Linux

- [ ] L'AppImage renommée suffit pour une première version. Aucun compte ni frais.
- [ ] Publier les sommes SHA-256 avec chaque version ; une signature GPG est facultative.
- [ ] Plus tard : Flatpak ou paquet `.deb`, pour les icônes dans le gestionnaire de
      fichiers et les mises à jour par le système.

## 6. Mises à jour

Le client sait demander à un serveur s'il existe une nouvelle version, mais celui
qui est configuré ne connaît que le client officiel. Pour commencer, sans rien
héberger : publier dans **GitHub Releases** et laisser `BUILD_UPDATER=OFF`. Les
utilisateurs téléchargent la nouvelle version eux-mêmes ; il faut l'annoncer.

Une mise à jour automatique demande un serveur de versions, la signature Windows et
une clé Sparkle propre au projet pour macOS. Comme il s'agit d'un outil de sécurité,
un canal de mise à jour est à prévoir avant une diffusion large.

## Ce que seul Loki peut faire

1. Essayer les versions de test avec un serveur.
2. Fusionner les PR.
3. Choisir le logo et le nom court de Cardea.
4. Ouvrir les comptes payants, **une fois tout le reste prêt** : ils ne servent à
   rien avant.

## Sources, consultées le 2026-12-29

- [Options de signature Windows, Microsoft](https://learn.microsoft.com/windows/apps/package-and-deploy/code-signing-options)
- [Certum Open Source Code Signing](https://shop.certum.eu/open-source-code-signing-on-simplysign.html)
- [Conditions de SignPath Foundation](https://signpath.org/terms)
- [Inscription au programme Apple Developer](https://developer.apple.com/support/enrollment/)
- [Ouvrir une application en toute sécurité, Apple](https://support.apple.com/en-au/102445)
