# CTF Toolkit

Application web locale, tout-en-un, pour résoudre des challenges CTF :
**stéganographie, forensics, crypto, web, pwn/prog**, sans sortir du
navigateur pour la majorité des cas — et un clic pour continuer en terminal
ou dans un éditeur quand il faut passer la main.

Elle s'articule avec l'arborescence `~/ctf/<ctf>/<catégorie>/<challenge>/`
déjà en place sur cette machine (fonction shell `ctf`, voir [`shell/`](shell/)) :
un challenge créé depuis le terminal ou depuis l'appli a exactement la même
forme, les deux sont interchangeables.

## Pourquoi

Du style [aperisolve](https://github.com/Zeecka/AperiSolve) mais :
- pas que la stégano : forensics, crypto, web, pwn/prog aussi ;
- diagnostic automatique selon le type de média dès l'ouverture d'un fichier
  (en-têtes, métadonnées, fichiers imbriqués, QR, spectrogramme...) ;
- actions en un clic pour les techniques classiques (LSB par plan de bits,
  split de canaux couleur, split stéréo audio + inversion de voie, steghide/
  stegseek, binwalk, sqlmap, ffuf, fuzzing par dictionnaire, hydra...) ;
- connexion directe à un socket pwn/prog depuis le navigateur, avec bouton
  "ouvrir solve.py" dès que ça dépasse ce que l'outil automatise ;
- 100% local : aucune donnée de challenge n'est envoyée ailleurs que vers
  les outils installés sur la machine (et, en option, vers Caido en local).

## Architecture

```
backend/   FastAPI (Python) — pilote les outils CLI (binwalk, steghide,
           sqlmap, ffuf, ffmpeg...), expose une API REST + un WebSocket
           pour le pont pwn/prog.
frontend/  Page unique HTML/CSS/JS (vanilla, pas de build) servie par
           le backend.
shell/     Les fonctions fish existantes (ctf, view, serve, revshell, htb,
           scan, ctfweb, ctfw) — le compagnon terminal de l'appli.
scripts/   setup.sh (installe les outils système), start.sh/stop.sh (lance
           et arrête le serveur en arrière-plan) et run.sh (premier plan,
           pour le développement).
```

## Installation

```bash
git clone <ce repo> ~/ctf-toolkit   # ou utilise directement ce dossier
cd ~/ctf-toolkit
./scripts/setup.sh          # tout ce que le dashboard vérifie
./scripts/setup.sh --full   # + Ghidra et Caido (optionnels, gros)
```

`setup.sh` détecte la distribution : **Arch/CachyOS/Manjaro** (pacman +
AUR, yay est installé s'il n'y a aucun helper) ou **Debian/Ubuntu/Kali**,
y compris sous **WSL** (apt). La liste des outils est celle de
`backend/app/tool_catalog.py`, **la même que le dashboard** : ce que le
setup installe correspond exactement à ce qui est vérifié. Pour chaque
outil absent des dépôts de ta version, le catalogue prévoit une solution
de repli (pipx, gem, binaire officiel GitHub, .deb officiel). Un paquet
introuvable n'empêche pas l'installation des autres, et à la fin le script
liste ce que le dashboard affichera encore en gris, avec la commande pour
chacun.

**Sous Windows** : le toolkit tourne dans **WSL** (`wsl --install -d
Ubuntu` dans un PowerShell administrateur, puis clone + `setup.sh` dans
Ubuntu). L'appli s'ouvre dans le navigateur Windows sur
http://localhost:8000, et les boutons « Terminal » ouvrent Windows Terminal
sur la même distribution WSL.

Le dashboard (« Outils détectés ») regroupe les outils par usage, donne la
commande exacte pour chaque outil manquant, se revérifie tout seul toutes
les 10 s, et le bouton **Installer ce qui manque** ouvre un terminal qui
lance `setup.sh` (le mot de passe sudo se tape dans ce terminal, l'appli ne
le voit jamais).

### Lancer l'appli

```bash
./scripts/start.sh     # lance en arrière-plan, n'occupe pas le terminal
./scripts/stop.sh      # arrête
```

Ouvre ensuite http://127.0.0.1:8000 (ouvert automatiquement si `xdg-open`
est disponible). `start.sh` est idempotent : le relancer ne fait rien s'il
tourne déjà, juste réaffiche l'URL. `CTF_TOOLKIT_PORT` change le port.

En ajoutant, dans `~/.config/fish/config.fish` (dans le bloc
`if status is-interactive`) :
```fish
source ~/ctf-toolkit/shell/ctf.fish
```
deux commandes de plus sont disponibles dans le terminal :
- `ctfweb` — même chose que `./scripts/start.sh`, depuis n'importe où ;
- `ctfw` — se place dans le dossier du challenge actuellement ouvert dans
  l'appli web (le "challenge actif" se met à jour chaque fois que tu en
  sélectionnes ou crées un dans le Dashboard).

Pour du développement avec rechargement à chaud, `./scripts/run.sh` reste
disponible (lance au premier plan, bloque le terminal).

Variables d'environnement (optionnelles, mêmes noms que la fonction `ctf`) :
- `CTF_DIR` (par défaut `~/ctf`)
- `WORDLISTS` (par défaut `/usr/share/seclists`)
- `CTF_DOWNLOADS` (par défaut détecté via `xdg-user-dir DOWNLOAD`, sinon
  `~/Téléchargements` ou `~/Downloads`)

## Utilisation

1. **Dashboard** : l'assistant "Nouveau challenge" reprend le flux de la
   commande `ctf` dans le terminal -- choisis une catégorie (proposées par
   usage récent), coche un ou plusieurs fichiers directement dans tes
   téléchargements récents (ou dépose-en d'autres si besoin), donne un nom,
   et l'extraction + le recon de base tournent automatiquement : `file`,
   `exiftool`, `binwalk`, `strings`, QR, spectrogramme audio...
   **Dans le bandeau, à tout moment** : « Changer ▾ » (ou **Ctrl+K**) pour
   passer d'un challenge à l'autre en un clic (recherche, flèches,
   Entrée) ; « + Fichier » pour ajouter une image/un fichier au challenge
   actif (depuis l'ordinateur ou les Téléchargements, ou en le glissant
   n'importe où sur la page -- l'analyse de base tourne et le fichier est
   sélectionné dans l'onglet ouvert) ; « ↻ » pour relire le challenge sur
   le disque (fichiers ajoutés depuis le terminal).
2. **Stéganographie** (façon Aperisolve) : choisis un fichier, tout se lance
   seul.
   - **Vues de l'image** : original, inversé, égalisé, niveaux de gris,
     palettes aléatoires, LSB couleur, 2 bits faibles, XOR R⊕B, chaque canal
     seul/inversé/égalisé et les 32 plans de bits (R/G/B/A × 8). Visionneuse
     avec zoom 1×–8× sans flou, navigation ← →, valeurs du pixel survolé
     (RGBA, hex, bits), réglages en direct et sauvegarde dans `loot/`.
     Mis en cache dans `scans/analysis/` tant que le fichier ne change pas.
   - **Extraire des bits cachés** (comme le Data Extract de Stegsolve) :
     canaux et ordre (RGB, BGR, R…), bits lus, parcours ligne/colonne,
     MSB/LSB d'abord ; préréglages en un clic. Le résultat est décodé (flag,
     type de fichier reconnu, texte, hex) et enregistré dans `loot/`.
   - **Analyses automatiques** : identification (file, exiftool, binwalk,
     strings, QR), zsteg, steghide sans mot de passe, chunks PNG, JPEG SOF,
     LSB, spectrogramme et LSB audio, PDF, espaces/tabulations. Chaque carte
     montre son état : en cours, résultat, flag trouvé, rien, outil manquant
     (avec la commande d'installation), erreur.
   - **Atelier audio** : le résultat d'un filtre s'affiche juste sous la
     forme d'onde d'origine ; les filtres s'enchaînent.
   - Les autres actions (stegseek, binwalk -e, carving, diff…) affichent leur
     résultat juste sous les boutons.
3. **Forensics** : carving (foremost), stats pcap (tshark),
   extraction d'objets HTTP, volatility3.
4. **Crypto** : décodages multiples (base64/hex/base32/rot13/césar/binaire),
   XOR brute-force, analyse de fréquence, identification + cassage de hash
   (john/hashcat + rockyou), RsaCtfTool, CyberChef intégré (optionnel, voir
   `frontend/vendor/cyberchef/README.md` pour une version hors-ligne).
   - **Attaques RSA classiques, en Python pur** (aucune dépendance externe,
     testées contre de vraies clés générées) : **Wiener** (exposant privé `d`
     petit), **Fermat** (`p` et `q` proches), **module commun** (même `n`,
     deux `(e, c)` pour le même message), **batch GCD** (plusieurs `n`, un
     facteur premier partagé), **Håstad/broadcast** (même message, petit `e`,
     `n` différents via CRT + racine entière), **`e` petit sans padding**.
5. **Web** : une colonne d'outils à gauche (analyser la page, en-têtes/
   cookies/auth, injections, XSS stockée, JWT, bot-catcher, recon/fuzzing/
   sqlmap/hydra/nuclei avancés, attaque automatique) et, à droite, un
   sélecteur du point visé (URL / paramètre / cookie / en-tête) suivi d'un
   flux en direct de ce qui part vraiment sur le réseau — aucune étape
   n'est imposée, clique directement l'outil qu'il te faut. sqlmap/hydra/
   ffuf/gobuster/feroxbuster/nuclei acceptent en plus un champ d'arguments
   libres (comme en ligne de commande) pour tout paramètre non pré-rempli.
   - **🔗 Lier Caido** : un clic lance Caido s'il n'est pas ouvert (lit son
     adresse d'écoute directement dans sa base de config locale, donc
     toujours exacte). Caido a besoin qu'un projet soit ouvert dans sa
     fenêtre pour démarrer son proxy — étape manuelle unique, le bouton le
     signale si c'est encore à faire. Une fois lié, coche **« faire passer
     les requêtes par Caido »** : recon (curl), fuzzing (ffuf/gobuster/
     feroxbuster), sqlmap, nuclei, et tous les testeurs d'injection
     (SQLi aveugle, XSS, SSTI, LFI, CMDi) passent alors par son proxy et
     apparaissent dans son HTTP History, exactement comme avec Burp.
   - **Injection SQL aveugle** (boolean-based et time-based) avec extraction
     automatique par **recherche dichotomique** (longueur de réponse,
     marqueur texte, code HTTP ou délai comme oracle ; moteurs MySQL,
     PostgreSQL, MSSQL, SQLite) : calibre l'oracle sur un payload vrai/faux
     puis extrait n'importe quelle sous-requête (mot de passe, nom de table,
     `database()`...) caractère par caractère sans sqlmap, utile quand il
     échoue ou quand on veut comprendre précisément ce qui se passe.
   - Testeurs rapides **XSS** (réflexion), **SSTI** (polyglottes multi-
     moteurs), **LFI/traversée de chemin**, **injection de commande**
     (time-based), payloads **NoSQLi**.
   - **JWT** : décodage, forge `alg=none`, cassage de secret HS256 par
     dictionnaire (rockyou).
6. **Pwn / Prog** : indique l'host:port du challenge, connecte-toi depuis le
   navigateur (WebSocket ↔ socket TCP brut), renvoie des octets
   (texte/hex/base64).
   - **Règles de réponse** : une règle par type de question. Chacune a un
     **déclencheur** (regex qui reconnaît la question, vide = toujours), des
     **variables** et une **formule** ou un **script Python**. La première
     règle qui correspond répond : un même challenge peut mélanger calculs,
     mots à inverser, base64, menus…
   - **Sélectionne à la souris** un nombre, un mot ou un opérateur dans ce
     que le serveur envoie : il devient une variable (`a`, `b`…) avec sa
     regex générée (contexte gardé, autres nombres généralisés), ou le
     déclencheur de la règle. Case « toutes » = liste de toutes les
     correspondances.
   - **Formules** (calculées côté serveur en entiers Python exacts) :
     `a*b`, `op(a, o, b)` (opérateur lu dans la question : +, x, times,
     fois, mod…), `calc(e)` (expression écrite : « (3 + 4) × 12 − 7 »),
     `words2num`, `unroman`, `unmorse`, `caesar`, `vigenere`, `md5`,
     `factor`, `isprime`, `crt`, `fib`, `sorted(nums(q))`, `join`, `p64`…
     (liste complète dans l'onglet).
   - **Script Python** par règle : `def reponse(q, v):` reçoit le texte et
     les variables, renvoie la réponse (texte, nombre, liste ou octets) ou
     `None` pour attendre. Exécuté dans un process à part, coupé après 5 s.
   - **Répondre automatiquement** : envoi initial facultatif (menu), puis
     la bonne règle répond à chaque question, jusqu'au flag (regex d'arrêt),
     à la fermeture du socket ou au nombre maximal de tours ; si plus aucune
     règle ne correspond, l'arrêt affiche la dernière question reçue. La
     boucle tourne dans le backend : tient les challenges chronométrés.
   - **Exporter en solve_prog.py** : script pwntools autonome qui rejoue les
     règles (à modifier librement) ; **Sauver le transcript** dans `loot/`.
   - **Ouvrir solve.py** (Dashboard, Pwn, Reverse) : ouvre le *dossier* du
     challenge dans l'IDE (VS Code/VSCodium/Cursor, Zed, PyCharm, Sublime,
     Kate ; vim/nvim/nano dans un terminal), curseur sur solve.py. Le script
     est créé s'il manque, l'hôte/port de l'onglet Pwn est écrit dans ses
     marqueurs encore vierges, et `.vscode/` est préparé une seule fois :
     interpréteur = venv de l'appli (pwntools & co), F5 = local / REMOTE /
     DEBUG. `CTFTK_EDITOR=zed` (par ex.) force un éditeur.
   - Envoi manuel en texte, hex, base64 ou **expression**
     (`b"A"*72 + p64(0x401196)`, `cyclic(200)`).
   Dès que ça dépasse l'outil : **📝 solve.py** ouvre le script pwntools déjà
   pointé sur le binaire du challenge dans ton éditeur, **⌨ terminal** ouvre
   un terminal dans le dossier du challenge.
7. **Reverse** : checksec, strings, désassemblage (objdump), liste des
   fonctions, ROPgadget, one_gadget, motif cyclique (offset de débordement,
   en Python pur, pas besoin de pwntools côté serveur).
   - **Chaîne ret2win assistée** : trouve l'adresse d'un symbole cible (ex:
     `win`) via `nm` et génère un `solve.py` pwntools complet dans `loot/`.
   - **Chaîne ret2libc assistée** : repère `pop rdi ; ret` / `ret`
     (alignement pile) dans le binaire ou la libc, trouve `system()` et
     `"/bin/sh"` dans la libc du challenge (déposée dans `files/`), et
     génère la chaîne complète. La libc fournie en CTF est presque toujours
     compilée en PIE : utilise d'abord **📡 Calculer la base libc depuis la
     fuite** (ex: via `puts(puts@got)`) pour obtenir la vraie base avant de
     générer la chaîne — sinon elle pointera dans le vide.
8. **OSINT** : recherche de flag dans tous les fichiers du challenge,
   extraction GPS EXIF → lien carte, liens de recherche d'image inversée
   (Google Lens/Yandex/TinEye), hachages, résolution DNS complète d'un
   domaine (A/AAAA/MX/TXT/NS/CNAME/SOA).
9. Chaque action non triviale menée depuis l'outil sur un challenge (rev,
   stego, forensics, osint...) est journalisée automatiquement dans
   `journal.md`, affiché dans le Dashboard — utile en y revenant plus tard.

## Sécurité / portée

- Toutes les commandes externes sont lancées sans shell (liste d'arguments),
  avec timeout, jamais en exécutant un fichier du challenge comme
  interpréteur.
- Les attaques (sqlmap, ffuf, hydra, nuclei...) sont prévues pour cibler les
  services **fournis par le challenge** — host/port/URL de l'énoncé. Ne vise
  pas des systèmes tiers sans autorisation.
- L'intégration Caido est best-effort : si Caido n'est pas lancé, l'appli
  bascule sur une requête directe sans bloquer.

## Roadmap

- [x] pwn/rev : génération assistée de ROP chain (**ret2win** et **ret2libc**
      complets, testés contre de vrais binaires compilés avec ASLR et vraie
      libc système — voir ci-dessus) ;
- [x] historique des actions par challenge (**journal.md** rempli
      automatiquement par un middleware, affiché dans le Dashboard) ;
- [x] osint : recherche d'image inversée, extraction GPS EXIF → carte,
      résolution DNS complète d'un domaine ;
- [ ] rev : pont Ghidra/radare2 scripté (auto-décompilation + recherche de
      patterns connus) ;
- [ ] pwn : assistant format-string (offset %n$p, lecture/écriture arbitraire) ;
- [ ] mode "équipe" (plusieurs postes partageant un même CTF_DIR).

## Licence

MIT — voir [`LICENSE`](LICENSE).
