# QG : mises à jour

Ce dépôt publie les mises à jour de QG sur <https://qg.app-etabli.fr>. Il ne contient pas le code de QG :

- **branche `version`** : le dernier `QG.exe` compilé, avec `version.txt` et `notes.txt` (les nouveautés) ;
- **`outil/`** : signature du manifeste `stable.json` (Ed25519) et vérifications ;
- **`.github/workflows/`** : la publication et l'affichage de la clé publique.

## Publication

Chaque envoi sur la branche `version` lance GitHub Actions :

1. tests de l'outil, puis auto-test de `QG.exe` sur un vrai Windows ;
2. contrôles : l'exe contient la clé publique de ce dépôt, et sa version est plus récente que celle en ligne ;
3. signature de `stable.json` avec le secret `QG_CLE_SIGNATURE` ;
4. relecture du manifeste par `QG.exe` lui-même (`-verifier-maj`) ;
5. mise en ligne par GitHub Pages : `stable.json`, `QG.exe`, `QG-x.y.z.exe` et la version précédente ;
6. relecture de la version en ligne, exe compris.

QG n'installe une mise à jour que si sa signature correspond à la clé publique qu'il contient.

## Clé de signature

- **Secret** : `QG_CLE_SIGNATURE`, une graine de 32 octets en base64. Elle n'est jamais affichée ni écrite sur le disque.
- **Clé publique** : affichée par le workflow « Clé publique » à chaque envoi sur `main`.
- **Copie de secours** : garde la graine dans un gestionnaire de mots de passe. Si elle est perdue, les QG déjà installés ne pourront plus se mettre à jour et il faudra les réinstaller à la main avec une nouvelle clé. Pour la première publication avec cette nouvelle clé, lance « Publier » à la main en cochant « Première publication ».
