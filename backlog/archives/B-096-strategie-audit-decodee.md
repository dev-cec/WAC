# B-096 — Stratégie d'audit décodée (PolAdtEv)

| Statut | Priorité | Effort |
|---|---|---|
| fait (3c408e6a) | P2 | moyen |

## Pourquoi
Demande de l'utilisateur (2026-11-28), pour WAE (fiche E-016) : « aucune
détection » ne dit rien si la machine n'enregistrait pas ce qu'il faudrait —
pas de 4688 sans l'audit de la création des processus. WAE doit dire ce que
la machine ne pouvait pas voir ; il lui faut la stratégie d'audit décodée,
sous-catégorie par sous-catégorie.

B-003 (2026-09-29) avait gardé `PolAdtEv` en octets bruts, faute de
spécification sûre. Décision de l'utilisateur du 2026-11-28 : le décoder dans
WAC, la correspondance établie **par mesure** et comparée à `auditpol`.

## Source
Ruche SECURITY, `Policy\PolAdtEv` (valeur par défaut), déjà prélevée
(`security.json`, `AuditPolicy.PolAdtEv`, octets en hexadécimal).

## Sortie attendue
`AuditPolicy.Subcategories` : pour chaque sous-catégorie, son GUID, son nom
anglais, sa catégorie et ce qui est audité (`Success`, `Failure`, les deux,
ou rien), tels qu'`auditpol` les dit. Les octets restent émis. Une valeur
d'une disposition non mesurée (autre révision, autre taille) n'est pas
décodée, et le dit : jamais une lecture devinée.

## Référence indépendante
- La correspondance octet → sous-catégorie, mesurée dans la VM : stratégie
  effacée (`auditpol /clear`), puis chaque sous-catégorie activée seule en
  succès, puis en échec, les octets qui changent relevés.
- Le décodage de WAC comparé, sous-catégorie par sous-catégorie, à
  `auditpol /get /category:* /r` lu en direct, sur la stratégie par défaut
  et sur une stratégie modifiée.

Aussi, la **stratégie de journalisation PowerShell** (même besoin : pas de
4104 sans `ScriptBlockLogging`) : SOFTWARE
`Policies\Microsoft\Windows\PowerShell` (`ScriptBlockLogging`,
`ModuleLogging`, `Transcription`), que WAC ne relève pas encore.

## Tâches
- [x] Mesure de la disposition dans la VM (`vmtest/guest/measure-audit-policy.ps1`)
- [x] Décodeur (`audit_policy.h`), test `audit_policy_test` sur les octets
      réels de deux machines face à `auditpol`, mutants
- [x] Comparaison à `auditpol` dans le cycle VM (`place-file-artefacts.ps1`,
      `check-json.py`)
- [x] Stratégie de journalisation PowerShell (`event_log_configuration.json`,
      sources `Policies\\PowerShell`, `Policies\\PowerShellCore`), témoin
      `Transcription` désactivé, catalogue et tables des artefacts
- [x] Cycle VM complet
- [x] Documentation FR et EN (manuel, dossier de validation)

## Journal
- 2026-11-28 : fiche créée, demande de l'utilisateur pour E-016 de WAE.
- 2026-11-28 : disposition **mesurée** (stratégie effacée par `auditpol
  /clear`, chaque sous-catégorie activée seule en succès puis en échec, les
  octets changés relevés ; stratégie d'origine restaurée et revérifiée octet
  pour octet) sur win11-test (Windows 11 build 26300) et srv2025-test
  (Server 2025 build 26100). En-tête `00 01 00 00`, nombre de catégories (9),
  position des nombres de sous-catégories ; une valeur de 16 bits par
  sous-catégorie (bit 0 succès, bit 1 échec), dans un ordre propre à chaque
  catégorie (pas celui des GUID : « Special Logon » avant « IPsec Quick
  Mode ») ; une case que `auditpol` ne règle pas ; les nombres. 152 octets et
  60 sous-catégories sur 26300, 150 et 59 sur 26100 : il n'y manque que
  `{0CCE924B}`, dernière d'Ouverture/Fermeture de session, l'ordre est le
  même. Seules ces deux dispositions sont décodées ; toute autre reste en
  octets, sa raison dite. `{0CCE924B}` n'est nommée par aucune documentation
  trouvée : donnée par son GUID seul.
- 2026-11-28 : piège de la mesure : `auditpol /restore` remet le sens, pas
  chaque octet — sur Server 2025, la case libre valait `9C 7E` et est revenue
  à zéro. Octets d'origine réécrits dans la VM et revérifiés ; le script de
  mesure le fait désormais lui-même.
- 2026-11-28 : `audit_policy_test` : les octets lus en direct sur les deux
  machines, décodés comme `auditpol /get /category:* /r` le disait au même
  moment (254 vérifications, 0 échec) ; valeurs forgées refusées. Premier
  passage : 8 écarts sur Windows 11, dus à mon extraction des attendus
  (`auditpol` français écrit « Réussite » pour le succès seul), pas au
  décodeur.
- 2026-11-29 : mutants du décodeur : 6, tous pris (le dernier — l'octet
  haut d'une valeur ignoré — après un cas ajouté : aucune valeur réelle n'en
  a ; le test en forge une). `bin/` recompilé propre et vérifié (`cmp`).
- 2026-11-29 : stratégie de journalisation PowerShell relevée par
  `EventLogConfiguration` (mêmes enregistrements que les canaux, sources
  `Policies\PowerShell`, `Policies\PowerShell\ModuleLogging` pour la liste
  des modules, `Policies\PowerShellCore`). Témoin du harnais : la clé
  `Transcription` avec `EnableTranscripting` 0 (rien n'est activé), laissée
  en place comme les témoins de persistance ; `check-json.py` compare toutes
  les valeurs des clés lues en direct. Catalogue (`artefact_catalogue.cpp`,
  partagé avec WAE) et tables des artefacts mis à jour.
- 2026-11-29 : cycle court (`security`, `event_log_configuration`) :
  deux défauts du harnais corrigés. La référence `auditpol /get /r` passait
  par la console, dans sa page de code (« Pas daudit », accents perdus) : elle
  vient maintenant d'`auditpol /backup`, CSV aux valeurs numériques (0 à 3),
  colonnes prises par position (l'en-tête est traduit aussi), le fichier du
  harnais supprimé aussitôt. Le témoin PowerShell n'était pas dans la ruche
  lue en brut : écriture paresseuse de Windows, forcée par `RegFlushKey`.
  Puis vert : 60 sous-catégories décodées comme `auditpol` (12 auditées),
  `PolAdtEv` identique octet pour octet, témoin PowerShell retrouvé.
- 2026-11-29 : cycle complet sur win11-test : 702 ✅, 0 ❌, innocuité verte.
  WAC recompilé après la mise à jour du catalogue, `bin/` vérifié (`cmp`),
  tests unitaires verts.
- 2026-11-29 : commité (3c408e6a), fiche archivée.
