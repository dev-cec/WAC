# Backlog de WAC

Le suivi du projet : ce qui est fait, ce qui est en cours, ce qui reste.
Remplace `TODO.txt`.

## Règles

- **Une fiche par élément** : `B-NNN-sujet.md`. Elle dit pourquoi, la source,
  la sortie attendue, la **référence indépendante** qui prouvera la justesse,
  les critères d'acceptation, les tâches et un journal daté des décisions.
- **Statuts** : `à faire` → `en cours` → `à valider` (écrit, compilé,
  tests unitaires verts, cycle VM à passer) → `à commiter` → `fait`
  (commit cité). `à décider` quand un choix de principe précède tout
  développement.
- **Priorités** : P1 attendu de toute collecte, P2 utile, P3 plus tard.
- Un élément fini quitte la table « Ouvert » : sa fiche est **déplacée dans
  `archives/`** avec le statut `fait (commit)` et son journal complété. Une
  fiche n'est jamais supprimée : `archives/` est l'historique du projet.
- On ne déclare pas fini ce qui n'a pas passé la définition ci-dessous.

## Définition de « fini » (tout élément)

1. Compilation MinGW sans avertissement (`./build-windows.sh --test`).
2. Tests unitaires existants verts sous Wine ; pour un décodeur nouveau, un
   test sur des entrées au résultat connu, **vu échouer** quand le défaut est
   réintroduit.
3. Cycle VM complet vert (`vmtest/run-wac-test.sh`), avec un **témoin** de
   valeur connue retrouvé par `check-json.py` pour tout nouvel artefact.
4. Contrôle d'innocuité vert : rien d'écrit sur la machine examinée.
5. Nouvel artefact : prélèvement brut **et** JSON dans `--convert`, même
   structure que les autres (struct + toJson, getData/clear), clé sous
   `artefacts:` de `wac.yml`, textes console FR et EN.
6. Règles communes respectées (`/var/www/html/.claude/CLAUDE.md`) : aucun
   champ vide émis, lectures bornées, pas de code mort ni de copier-coller.
7. Documentation FR **et** EN à jour : manuel, guide des tests, dossier de
   validation, dossier d'innocuité si une opération change, README ; PDF
   régénérés.
8. Commit sur master, un sujet par commit (`feat :`, `fix :`, `docs :`,
   `refactor :`), sans push sauf demande ; ce backlog mis à jour.

## Ouvert

### Version 3.0 — tous les clients, de XP à 11, et tous leurs artefacts

Décision utilisateur du 2026-10-17 : la 3.0.0 couvre les versions clientes de
Windows XP SP1 à Windows 11, avec tous les artefacts ; les serveurs passent en
4.0. Ordre : harnais sous Vista (fait), clichés instantanés (fait), fichiers
supprimés (B-036), la couverture MITRE ATT&CK (B-052), puis la revue (B-050), la publication, et l'article de la 3.0.0 (B-058).

| Fiche | Sujet | Statut | Priorité | Effort |
|---|---|---|---|---|

### Version 4.0 — serveurs

Collecte sur les versions serveur, de Server 2003 à 2025, et artefacts propres
aux serveurs (web, Active Directory).

| Fiche | Sujet | Statut | Priorité | Effort |
|---|---|---|---|---|

### Version 5.0 — traces d'applications, clients et serveurs

Décision utilisateur du 2026-11-05 : la 4.0.0 se clôt avec les serveurs ; ces
artefacts passent en 5.0.0, avec une option `wac.yml` par produit, regroupées
par type. Ils valent pour les clients comme pour les serveurs. Faite et
publiée le 2026-11-13 (tag 5.0.0) : toutes ses fiches, de B-062 à B-077, sont
archivées.

| Fiche | Sujet | Statut | Priorité | Effort |
|---|---|---|---|---|

### Version 5.1.0 — le contexte de liaison pour WAE

Décision utilisateur du 2026-11-14 : WAC écrit dans chaque enregistrement un
bloc `Context` (ce que l'enregistrement atteste, son sujet, son acteur, le
comment, son origine) pour que WAE ouvre le dossier de n'importe quel objet.
L'étude B-078 (faite, archivée) a arrêté le schéma, validé par l'utilisateur
le 2026-11-14 : le socle B-079, puis une fiche par famille d'artefacts
(B-085 à B-094), et la revue avec la publication en dernier (B-083).
Les fiches B-079 à B-082 et B-084 à B-094, validées par l'utilisateur le
2026-11-15, sont closes et archivées ; B-083 aussi, la 5.1.0 publiée le
2026-11-15 (tag sur `4d53b240`).

| Fiche | Sujet | Statut | Priorité | Effort |
|---|---|---|---|---|

### Prélèvements demandés par l'analyse de WAE

Décision utilisateur du 2026-11-23 : ce que les règles de WAE (E-015)
attendent et que WAC ne relève pas encore, technique ATT&CK par technique.

| Fiche | Sujet | Statut | Priorité | Effort |
|---|---|---|---|---|
| [B-095](B-095-prelevements-pour-wae.md) | Prélèvements demandés par l'analyse de WAE | en cours | P2 | gros |

## Réalisé

Dans [archives/](archives/) :
- [B-096 — stratégie d'audit décodée (PolAdtEv), journalisation PowerShell](archives/B-096-strategie-audit-decodee.md) : fait (3c408e6a)
- [B-000 — point de départ](archives/B-000-point-de-depart.md) : ce que WAC
  faisait au 29 septembre 2026, de la version d'origine de 2025 à la migration,
  avec les décisions, leurs raisons et les commits ;
- puis une fiche par élément fini depuis, statut `fait` et commit cités.
