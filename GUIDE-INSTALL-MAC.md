<!--
  - SPDX-FileCopyrightText: 2026 Justin Lacerte and Cardea contributors
  - SPDX-License-Identifier: GPL-2.0-or-later
-->

# Installer le client de test sur un Mac

La CI produit une image disque (`.dmg`) prête à l'emploi. Il n'y a rien à compiler.
L'application s'appelle **NextcloudDev** et cohabite avec le client Nextcloud
officiel : elle a son propre dossier de réglages, son propre démarrage automatique
et n'ouvre pas les liens `nc://`.

**Il faut un Mac avec une puce Apple (M1 ou plus récente)** et macOS 12 ou plus
récent. Les Mac Intel ne sont pas pris en charge pour l'instant. La CI démarre
l'application sur macOS 15 ; les autres versions n'ont pas été essayées.

## 1. Télécharger

1. Connectez-vous à GitHub (obligatoire pour télécharger un artefact).
2. Ouvrez les
   [exécutions de « macOS CI »](https://github.com/jlacerte/cardea-sentinelle/actions/workflows/macos-craft-ci.yml)
   et choisissez la plus récente qui est verte.
3. En bas de la page, sous **Artifacts**, cliquez sur `nextclouddev-macos-arm64`.

GitHub garde l'artefact 90 jours.

## 2. Installer

1. Double-cliquez sur le `.zip`, puis sur le `.dmg`.
2. Glissez **NextcloudDev** dans **Applications**.

## 3. Ouvrir la première fois

L'application n'est pas signée avec un compte Apple. macOS la bloque donc au
premier lancement, en disant qu'il ne peut pas la vérifier. C'est attendu.

1. Double-cliquez sur NextcloudDev, puis fermez le message avec **Terminé**.
   Ne choisissez pas « Placer dans la corbeille ».
2. Ouvrez **Réglages Système > Confidentialité et sécurité** et descendez jusqu'à
   la section **Sécurité**.
3. Cliquez sur **Ouvrir quand même**, puis confirmez avec votre mot de passe ou
   Touch ID. Le bouton reste affiché environ une heure après l'essai bloqué.

C'est à refaire après chaque nouvelle version. Depuis macOS 15, le clic droit puis
« Ouvrir » ne suffit plus.

Si le bouton n'apparaît pas, cette commande dans le Terminal retire le blocage pour
cette seule application. Ne le faites que pour un fichier téléchargé depuis ce dépôt :

```bash
xattr -dr com.apple.quarantine /Applications/NextcloudDev.app
```

## 4. Connecter un compte de test

L'icône est dans la barre des menus, en haut à droite, et non dans le Dock.

1. Entrez l'adresse de votre serveur et **un compte de test**, jamais votre compte
   principal.
2. Choisissez **un dossier de test**, par exemple `~/TestNextcloud`, et surtout pas
   le dossier du client officiel.
3. Attendez l'icône verte, puis vérifiez **Paramètres > Kill Switch** : la
   protection doit être activée.

macOS peut demander l'accès au trousseau : c'est là que le mot de passe est gardé.
Comme l'application n'est pas signée, il peut le redemander après une mise à jour.

## 5. Simuler une attaque

Le simulateur est dans le `.dmg`. Il lui faut Python 3 (`xcode-select --install`
l'installe s'il manque) et il n'accepte qu'un dossier nommé `sentinel-sandbox`.

```bash
cp /Volumes/NextcloudDev/simulate-ransomware.py ~/
S=~/TestNextcloud/sentinel-sandbox
mkdir -p "$S"
python3 -I ~/simulate-ransomware.py seed "$S" --yes
# attendre l'icône verte, puis :
python3 -I ~/simulate-ransomware.py attack --mode header "$S" --yes
# le client doit se mettre en pause ; restaurer d'abord les fichiers,
# puis seulement cliquer sur Reset dans le client :
python3 -I ~/simulate-ransomware.py reset "$S" --yes
```

Les autres modes sont dans les sections 6 et 7 de `GUIDE-TEST-WINDOWS.md`.

## 6. Mettre à jour ou désinstaller

**Mettre à jour** : quittez le client et remplacez l'application par la nouvelle,
puis refaites l'étape 3. Le compte et les réglages sont conservés. Cette variante ne
vérifie pas les mises à jour elle-même.

**Désinstaller** : quittez le client, puis :

```bash
rm -r /Applications/NextcloudDev.app
rm -f ~/Library/LaunchAgents/io.github.jlacerte.cardea-sentinelle.dev.plist
rm -r ~/Library/Preferences/NextcloudDev                       # réglages et compte de test
rm -rf ~/Library/"Application Support"/NextcloudDev            # historique des menaces
```

Le dossier de test et le client officiel ne sont pas touchés.

## Ce qui manque par rapport au client officiel

- Les pastilles d'état et le menu dans le Finder, et les fichiers virtuels intégrés
  au Finder : ces extensions exigent un compte développeur Apple.
- Ne redistribuez pas ce fichier : le nom et le logo Nextcloud y figurent encore
  (voir `docs/PLAN-RENOMMAGE.md`).
