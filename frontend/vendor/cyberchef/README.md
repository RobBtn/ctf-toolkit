# CyberChef (optionnel, hors ligne)

L'onglet Crypto embarque un iframe pointant vers `vendor/cyberchef/index.html`.
Pour l'avoir en local (sans dépendre du CyberChef en ligne) :

```bash
cd frontend/vendor/cyberchef
curl -LO https://github.com/gchq/CyberChef/releases/latest/download/CyberChef_v*.zip
unzip CyberChef_v*.zip
mv CyberChef_v*/* .
```

Sans ce fichier, l'iframe reste vide — le reste de l'appli fonctionne normalement.
