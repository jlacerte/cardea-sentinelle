<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud Sentinel Project
  - SPDX-License-Identifier: GPL-2.0-or-later
-->

# Installer le client de test sous Linux

Sous Linux, il n'y a rien à compiler : la CI produit une AppImage, un seul
fichier qui contient le client et ses bibliothèques. Rien n'est installé dans le
système, et il suffit de supprimer le fichier pour désinstaller.

## 1. Prendre la bonne AppImage

La CI en produit deux. **Utilisez celle de la variante Dev.**

| Artefact | Configuration | À utiliser ? |
|---|---|---|
| `nextclouddev-linux-x86_64` | `~/.config/NextcloudDev`, séparée | **Oui**, elle cohabite avec le client officiel |
| `nextcloud-appimage-pr-<n>` | `~/.config/Nextcloud`, **celle du client officiel** | Non : elle reprendrait vos vrais comptes |

L'option `--confdir` ne suffit pas à isoler la seconde : le client ouvre et
modifie la configuration habituelle avant de lire ses options, et il partage
aussi le verrou, le trousseau de mots de passe et le démarrage automatique du
client officiel.

Ce fichier est destiné à vos essais. Ne le redistribuez pas : le nom et le logo
Nextcloud y figurent encore (voir `docs/PLAN-RENOMMAGE.md`).

## 2. Télécharger

1. Connectez-vous à GitHub (obligatoire pour télécharger un artefact).
2. Ouvrez les
   [exécutions de « Linux Sentinel Dev AppImage »](https://github.com/jlacerte/cardea-sentinelle/actions/workflows/linux-appimage-dev.yml)
   et choisissez la plus récente qui est verte.
3. En bas de la page, sous **Artifacts**, cliquez sur `nextclouddev-linux-x86_64`.

GitHub garde l'artefact 90 jours. Ensuite, relancez le workflow ou prenez une
exécution plus récente.

## 3. Installer et démarrer

```bash
mkdir -p ~/Applications
unzip ~/Téléchargements/nextclouddev-linux-x86_64.zip -d ~/Applications   # ou ~/Downloads
mv ~/Applications/nextclouddev-*.AppImage ~/Applications/nextclouddev.AppImage
chmod +x ~/Applications/nextclouddev.AppImage
~/Applications/nextclouddev.AppImage
```

Il faut un PC 64 bits (x86_64) et une distribution avec glibc 2.28 ou plus
récente (par exemple Ubuntu 20.04, Debian 11 ou une Fedora récente). La CI
démarre l'AppImage sur Ubuntu 24.04 ; les autres distributions n'ont pas été
essayées.

Au premier démarrage, l'assistant de connexion s'ouvre :

1. entrez l'adresse de votre serveur et **un compte de test**, jamais votre
   compte principal ;
2. choisissez **un dossier de test**, par exemple `~/TestNextcloud`, et surtout
   pas le dossier du client officiel ;
3. attendez l'icône verte, puis vérifiez **Paramètres > Kill Switch** : la
   protection doit être activée.

Dès le premier lancement, le client s'inscrit au démarrage de la session
(`~/.config/autostart/NextcloudDev.desktop`). Vous pouvez le désactiver dans
**Paramètres > Général**.

### L'ajouter au menu des applications (facultatif)

```bash
mkdir -p ~/.local/share/applications
cat > ~/.local/share/applications/nextclouddev.desktop <<EOF
[Desktop Entry]
Type=Application
Name=Nextcloud Dev (Kill Switch)
Exec=$HOME/Applications/nextclouddev.AppImage
Icon=folder-sync
Categories=Network;
EOF
```

## 4. Simuler une attaque

Il faut Python 3 et le simulateur, un seul fichier. Il n'accepte qu'un dossier
nommé `sentinel-sandbox`.

```bash
cd ~/Applications
curl -fLO https://raw.githubusercontent.com/jlacerte/cardea-sentinelle/claude/project-thread-130j4z/test/scripts/simulate-ransomware.py
S=~/TestNextcloud/sentinel-sandbox
mkdir -p "$S"
python3 -I simulate-ransomware.py seed "$S" --yes
# attendre l'icône verte, puis :
python3 -I simulate-ransomware.py attack --mode header "$S" --yes
# le client doit se mettre en pause ; restaurer d'abord les fichiers,
# puis seulement cliquer sur Reset dans le client :
python3 -I simulate-ransomware.py reset "$S" --yes
```

Les autres modes et ce qu'il faut observer sont dans les sections 6 et 7 de
`GUIDE-TEST-WINDOWS.md` ; ils sont identiques sous Linux.

## 5. Mettre à jour ou désinstaller

**Mettre à jour** : quittez le client, téléchargez la nouvelle AppImage et
remplacez le fichier. Le compte et les réglages sont conservés. Cette variante ne
vérifie pas les mises à jour elle-même, car le serveur de mise à jour ne connaît
que le client officiel.

**Désinstaller** : quittez le client, puis :

```bash
rm ~/Applications/nextclouddev.AppImage
rm -f ~/.local/share/applications/nextclouddev.desktop ~/.config/autostart/NextcloudDev.desktop
rm -r ~/.config/NextcloudDev ~/.local/share/NextcloudDev   # réglages, compte de test, historique des menaces
```

Le dossier de test et le client officiel ne sont pas touchés.

## 6. Dépannage

| Symptôme | Solution |
|---|---|
| Message sur `fuse` ou `fusermount` | installer FUSE (`sudo apt install fuse3` ou l'équivalent), ou lancer avec `--appimage-extract-and-run` |
| `Could not find the Qt platform plugin` | l'AppImage ne contient que le module X11 : sous Wayland il faut XWayland (présent par défaut presque partout), et lancer avec `QT_QPA_PLATFORM=xcb` devant la commande |
| `Permission denied` | `chmod +x ~/Applications/nextclouddev.AppImage` |
| Rien ne s'affiche | l'icône est peut-être dans la zone de notification ; GNOME la cache sans l'extension AppIndicator. Relancer la commande ouvre la fenêtre |
| Le client se ferme aussitôt | lancer avec `--logfile ~/nextclouddev.log` et envoyer ce fichier |
| Le mot de passe est redemandé à chaque démarrage | aucun trousseau actif (GNOME Keyring ou KWallet) |
