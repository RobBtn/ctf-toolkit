# CyberChef (build local, non versionné)

L'onglet **CyberChef** de l'appli charge le build officiel de
[CyberChef](https://github.com/gchq/CyberChef) servi depuis ce dossier, en
local et hors-ligne. Le build fait ~49 Mo : il n'est **pas** dans le dépôt
git (voir `.gitignore`), seul ce README l'est. Chaque clone le récupère.

## Installer

```bash
scripts/fetch-cyberchef.sh
```

`scripts/setup.sh` l'appelle aussi automatiquement. Le script télécharge la
release épinglée (`v11.7.0`), la pose ici sous `index.html` + `assets/`, et
retire les copies pré-compressées `.gz`/`.br` inutiles.

## Intégration

- L'iframe charge `vendor/cyberchef/index.html#theme=dark` : le thème sombre
  vient du paramètre `theme` lu par CyberChef dans le hash d'URL.
- Pour pousser une donnée dedans, la barre d'outils recharge l'iframe avec
  `#input=<base64 utf-8>` (bouton **Charger** ou **Reprendre l'entrée Crypto**).

## Mettre à jour

Changer `CC_VERSION` et `CC_ASSET` dans `scripts/fetch-cyberchef.sh`, puis
relancer `scripts/fetch-cyberchef.sh --force`.

CyberChef est distribué sous licence Apache-2.0 (© Crown Copyright, GCHQ).
