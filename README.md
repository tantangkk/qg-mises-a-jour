# QG : mises à jour

Ce dépôt publie les mises à jour de QG sur <https://qg.app-etabli.fr>. Il ne contient pas le code de QG :

- **branche `version`** : le dernier `QG.exe` compilé, avec `version.txt`, `notes.txt` (les nouveautés) et `maj.go` (le format du manifeste côté QG) ;
- **`publication.txt`** : la version à publier et le commit de la branche `version` qui la contient ;
- **`outil/`** : signature du manifeste `stable.json` (Ed25519) et vérifications ;
- **`.github/workflows/`** : la publication et l'affichage de la clé publique.

## Publication

Le script `tools/publier.sh` du dépôt de QG envoie l'exe sur `version`, puis modifie `publication.txt`. Ce changement lance GitHub Actions :

1. **Auto-test** de `QG.exe` sur un vrai Windows, sans aucun secret. L'empreinte de l'exe est prise avant de l'exécuter.
2. **Signature** sur une autre machine, qui n'exécute jamais l'exe :
   - même empreinte que l'exe testé ;
   - clé publique de ce dépôt présente dans l'exe ;
   - version plus récente que celle en ligne ;
   - signature de `stable.json` avec le secret `QG_CLE_SIGNATURE`.
3. **Relecture** par `QG.exe` lui-même : il doit accepter le manifeste, avec la clé et l'adresse qu'il contient.
4. **Mise en ligne** par GitHub Pages : `stable.json`, `QG.exe`, `QG-x.y.z.exe` et la version précédente.
5. **Vérification en ligne** :
   - manifeste et exe publiés ;
   - la nouvelle version lit le site comme un QG installé ;
   - la version précédente télécharge bien la nouvelle.

QG n'installe une mise à jour que si sa signature correspond à la clé publique qu'il contient.

## Clé de signature

- **Secret** : `QG_CLE_SIGNATURE`, une graine de 32 octets en base64. Elle n'est jamais affichée ni écrite sur le disque.
- **Clé publique** : affichée par le workflow « Clé publique » à chaque envoi sur `main`.
- **Copie de secours** : garde la graine dans un gestionnaire de mots de passe. Si elle est perdue, les QG déjà installés ne pourront plus se mettre à jour et il faudra les réinstaller à la main avec une nouvelle clé. La première publication avec cette nouvelle clé se fait avec `premiere=1` dans `publication.txt`.
