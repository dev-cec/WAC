# B-095 — Prélèvements demandés par l'analyse de WAE (E-015)

| Statut | Priorité | Effort |
|---|---|---|
| en cours | P2 | gros |

## Pourquoi
Demande de l'utilisateur (2026-11-23) : « ouvre la fiche côté WAC et
continue avec ». WAE (fiche E-015) a tranché chacune des 479 techniques
Windows d'ATT&CK 20.0 : règle YARA, règle SQL, binaire, aucune trace,
contexte, ou **à prélever par WAC** — la trace existe sur le disque, mais
WAC ne la relève pas, et aucune règle ne peut l'attendre. Cette fiche
reprend ces dernières, une par une, revérifiées dans les sources de WAC et
dans trois collectes réelles (deux ont été retirées de la liste ainsi :
le `ServiceDll` d'un service est relevé, et les droits NTFS d'un fichier
le sont par le `SecurityId` du MFT et `$Secure`).

## Ce qui manque, par lot

### Lot 1 — valeurs de registre isolées (artefact `persistence`, et `mrus`)
| Technique | Clé | Valeur |
|---|---|---|
| T1553.003 SIP et fournisseurs de confiance | SOFTWARE `Microsoft\Cryptography\OID\EncodingType 0\CryptSIPDll*\{GUID}` (et `WOW6432Node`) ; `Microsoft\Cryptography\Providers\Trust\*\{GUID}` | `Dll`, `FuncName` ; `$DLL`, `$Function` |
| T1547.003 fournisseurs de temps | SYSTEM `Services\W32Time\TimeProviders\*` | `DllName` |
| T1547.012 processeurs d'impression | SYSTEM `Control\Print\Environments\Windows x64\Print Processors\*` (et `Windows NT x86`) | `Driver` |
| T1547.008 extensions de LSASS | SYSTEM `Services\NTDS` ; `Control\LsaExtensionConfig\LsaSrv` | `DirectoryServiceExtPt`, `LsaDbExtPt` ; `Extensions` |
| T1574.007 PATH | SYSTEM `Control\Session Manager\Environment` ; NTUSER `Environment` | `Path` |
| T1204.004 boîte « Exécuter » | NTUSER `Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` | chaque lettre, dans l'ordre de `MRUList` |

### Lot 2 — la signature refusée (T1036.001, T1553.002, T1014)
WAC n'écrit `Signature` que valide : un binaire dont la signature est
invalide, révoquée ou d'une chaîne non approuvée ne se distingue pas, dans
le JSON, d'un binaire non vérifié. Écrire le verdict refusé et sa raison
(`SignatureRefused` : la raison que `recordedVerdict` a déjà), partout où
`addFingerprints` écrit les empreintes.

### Lot 3 — droits des clés de registre des services (T1574.011)
La DACL de la clé `Services\<nom>` (`ORGetKeySecurity`), comme `$Secure`
pour les fichiers : un utilisateur qui peut changer `ImagePath` prend le
service.

### Lot 4 — extensions de navigateur et d'IDE (T1176.001, T1176.002)
Chromium (Chrome, Edge, Brave) : `Extensions\<id>\<version>\manifest.json`
et `Preferences` (installées, activées, forcées par stratégie) ; Firefox :
`extensions.json` ; VS Code : `.vscode\extensions\extensions.json`. Un
artefact nouveau, sa clé dans `wac.yml`.

### Lot 5 — cache DNS du client (T1071.004, T1568.002)
État vivant (`DnsGetCacheDataTable`), relevé avec l'état réseau : les noms
résolus récemment, qu'une règle juge par leur longueur et leur entropie.

### Lot 6 — règles et formulaires d'Outlook (T1137.005, T1137.003)
Dans la boîte (PST, OST) : les messages cachés `IPM.Rule.Version2.Message`
du dossier Boîte de réception, les formulaires `IPM.Microsoft.FolderDesign`
et le cache des formulaires d'Outlook (`%LOCALAPPDATA%\Microsoft\FORMS`).

### Hors du principe de WAC, à trancher avec l'utilisateur
- T1027.011 : le registre entier et les propriétés WMI à la recherche d'une
  charge encodée — contraire à l'empreinte minimale ;
- T1036.008 : le type réel de chaque fichier (son en-tête) — idem.

## Référence indépendante
Pour chaque lot, un témoin du harnais (`vmtest/guest/place-file-artefacts.ps1`)
posé avec une valeur connue — un fournisseur SIP, un processeur d'impression,
un PATH avec un dossier d'utilisateur, une commande dans la boîte
« Exécuter », un binaire à signature cassée, une clé de service ouverte aux
utilisateurs, une extension — et le contrôle de `check-json.py` qui la
retrouve ; puis la règle de WAE qui l'attend, écrite sur cette trace réelle.

## Critères d'acceptation
- Chaque valeur relevée dans son JSON, en lecture hors ligne de la ruche
  (lot 1, 3), sans champ vide émis.
- Cycle `win11-test` vert, un témoin de valeur connue par lot.
- Manuels FR et EN à jour ; la règle WAE de chaque technique écrite et
  sa ligne du tableau de couverture de WAE passée de `wac` à `query`.

## Tâches
- [x] Lot 1 : registre (persistance, RunMRU), témoins, contrôles (e11e0a70)
- [x] Lot 2 : signature refusée (7be0c700)
- [x] Lot 3 : droits des clés de service (07895808) ; `offline_registry_test` contre offreg.dll à passer sous Windows
- [ ] Lot 4 : extensions — étude faite (2026-11-24), code à écrire
- [ ] Lot 5 : cache DNS
- [ ] Lot 6 : Outlook
- [ ] Décision de l'utilisateur sur T1027.011 et T1036.008
- [ ] Cycle VM, manuels, règles WAE

## Journal
- 2026-11-23 : fiche créée à la demande de l'utilisateur, depuis le
  tableau de couverture de WAE (E-015). Deux besoins retirés après
  vérification dans les sources (`ServiceDll` relevé, droits NTFS par
  `$Secure`) : leurs règles WAE sont écrites.
- 2026-11-23 : **lot 1 écrit** (registre), à valider par un cycle :
  - `persistence.json` reçoit les fournisseurs SIP (`GetSignedDataMsg`,
    `VerifyIndirectData` : `Dll` et `FuncName`) et la politique finale des
    fournisseurs de confiance (`$DLL`, `$Function`), natifs et 32 bits ;
    les fournisseurs de temps (`DllName`) ; les processeurs d'impression
    (`Driver`, x64 et x86) ; les points d'extension de LSASS
    (`DirectoryServiceExtPt`, `LsaDbExtPt`, `LsaExtensionConfig`) ; le PATH
    de la machine et de chaque utilisateur, tel qu'écrit ;
  - artefact nouveau `run_mru` (`run_mru.json`, clé `wac.yml`, catalogue,
    clichés instantanés) : les commandes de la boîte Exécuter dans l'ordre
    de `MRUList`, sans le `\1` de l'Explorateur, chacune une exécution
    (`Context` `Execution`, `How.CommandLine`). `ExplorerInput` porte
    désormais une nature (recherche, chemin tapé, commande) au lieu d'un
    booléen. Test unitaire (`file_artefacts_test`, 404 vérifications) vu
    échouer par mutation (le `\1` non retiré).
  - Harnais : témoins posés (un dossier ajouté une seule fois au PATH de
    l'utilisateur, une commande en tête de RunMRU) ; les valeurs de Windows
    relues en direct pour comparaison (processeurs, fournisseurs de temps,
    SIP, politique finale, extensions NTDS, PATH brut de la machine) ;
    contrôles dans `check-json.py`.
  - Manuels FR et EN (persistance, `run_mru.json`, `wac.yml`), tableau des
    artefacts régénéré : 0 débordement. Catalogue : 1 084 vérifications.
- 2026-11-23 : **lot 2 écrit** (non compilé : le cycle du lot 1 tourne).
  `StoredExhibit` porte le verdict entier (`SignatureVerdict`), le manifeste
  relu donne aussi `EmbeddedSigner`, `EmbeddedSignatureIntact`,
  `EmbeddedChainTrusted`, `EmbeddedChainReason` ; une seule décision,
  `refusedSignatureState` : `Unsigned` (aucun signataire), `Altered` (non
  intacte), `Untrusted` (chaîne vérifiée et refusée), `Unverified`
  (intacte, chaîne non jugée) ; rien pour valide ou non vérifié. Même
  fonction à la collecte et à la conversion ; `addFingerprints` écrit
  `SignatureState`, `SignatureSigner`, `SignatureReason` sous le préfixe des
  empreintes. Test ajouté à `consigne_test` (décision et écriture). Manuels
  FR et EN. Règles WAE écrites (T1036.001, T1553.002, T1014, et T1204.004
  pour RunMRU).
- 2026-11-23 : **lot 3 écrit** (non compilé). Le lecteur de ruches gagne
  `ORGetKeySecurity` (cellule `sk`, taille annoncée bornée par la cellule),
  comparé octet par octet à offreg.dll dans `offline_registry_test` ;
  `services.json` reçoit `KeySecurity` (propriétaire, groupe, DACL, décodés
  comme `$Secure`). Manuels FR et EN. Règle WAE T1574.011 écrite. Reste :
  témoin (une clé de service ouverte aux Utilisateurs) et son contrôle,
  après le cycle.
- 2026-11-23 : le cycle du lot 1 n'avait pas commencé (encore dans son
  attente de 20 minutes) : arrêté, pour qu'un seul cycle valide les lots 1
  à 3. Lots 2 et 3 compilés sans avertissement (`refusedSignatureState`
  sorti de l'espace de noms anonyme où il était tombé). `consigne_test` :
  les deux vérifications B-095 passent ; mutation (une chaîne refusée dite
  `Unverified`) vue échouer, source restaurée, recompilée, `bin/WAC.exe`
  identique à `build-windows/WAC.exe`. Le seul échec de `consigne_test` sur
  une ruche de `working/` (rien à rejouer, copie inchangée) tient à
  l'entrée, pas à ce changement. `offline_registry_test` compare désormais
  aussi `ORGetKeySecurity` à offreg.dll : il demande la DLL de Microsoft,
  à passer sous Windows.
  - Témoins (`place-file-artefacts.ps1`, section 8b) : deux clés de service
    écrites dans le registre, jamais démarrées, chacune nommant une copie
    d'un exécutable de System32 à signature intégrée, un octet changé
    (`Altered`), puis aussi ses certificats retirés (`Unsigned`) ; la
    seconde clé ouverte en `SetValue` aux Utilisateurs ; le propriétaire de
    la clé de Spooler relu par Get-Acl. Contrôle `check_service_witnesses`.
  - Cycle complet `win11-test` lancé.
- 2026-11-23 : **cycle complet `win11-test` des lots 1 à 3** : 671 ✅,
  4 ❌, tous deux contrôles comptés deux fois (collecte et conversion),
  défaut du contrôle et non de WAC : WAC écrit la DLL ET la fonction des
  fournisseurs SIP et de confiance, le contrôle ne comparait qu'à la DLL
  lue en direct. Contrôle restreint à la valeur `Dll` / `$DLL`, rejoué sur
  la même collecte : 334 ✅ 0 ❌, sortie convertie 335 ✅ 0 ❌. Tous les
  témoins B-095 retrouvés : processeurs d'impression (1), fournisseurs de
  temps (3), SIP (19), politiques finales (14), PATH machine et
  utilisateur, RunMRU en tête sans `\1` ; `WacSignatureAltered` dit
  `Altered` (« file modified since it was signed », signataire Microsoft),
  `WacSignatureUnsigned` dit `Unsigned`, sa clé ouverte aux Utilisateurs
  (masque 0x2), le propriétaire de la clé de Spooler égal à Get-Acl
  (S-1-5-18). Innocuité verte. Témoins non posés attendus (IIS,
  MountPoints2, installations web). Manuels : 0 débordement. Sur la
  collecte : 86 Prefetch, 7 Amcache, 2 services (QEMU-GA, témoin), 2
  processus, 1 ShimCache disent `Unsigned` ; un `Untrusted` réel
  (`netkvmco.exe`, Red Hat, racine hors du jeu de confiance) — ce qui a
  fait corriger la règle WAE T1553.002 (seuls les refus qui disent un
  abus). Commits 7be0c700 (lot 2) et 07895808 (lot 3, témoins, bin).
- 2026-11-24 : **lot 4, étude** (lecture seule, sans test ni cycle à la
  demande de l'utilisateur). WAC prélève déjà brut, sans le convertir :
  `Preferences` et `Secure Preferences` de chaque profil Chromium,
  `extensions.json` de Firefox (`web_client.cpp`, `CHROMIUM_PROFILE_FILES`,
  `FIREFOX_PROFILE_FILES`). Mesuré sur la collecte Windows 11 du cycle des
  lots 1 à 3 (Edge 157) : `extensions.settings` est dans **Secure
  Preferences** (10 extensions), vide dans `Preferences` ; chaque entrée
  porte `location` (5 = composant), `path`, `creation_flags`,
  `from_webstore`, `first_install_time`, `last_update_time`,
  `disable_reasons`, `active_permissions`, `was_installed_by_default`,
  `was_installed_by_oem` et, ici, `manifest` (nom). Une extension du
  magasin peut ne pas y recopier son manifeste : le nom et les permissions
  déclarées viennent alors de `Extensions\<id>\<version>\manifest.json`,
  **non prélevé**. Plan : (1) prélever `Extensions\*\*\manifest.json` de
  chaque profil Chromium (borné en taille) ; (2) convertir dans un artefact
  `browser_extensions.json` (clé `wac.yml`) : navigateur, profil, SID, id,
  nom, version, emplacement (`location` traduit : énumération
  `ManifestLocation` de Chromium, à vérifier dans ses sources, nombre gardé
  sinon), activée ou non (`disable_reasons`), installée par stratégie
  (`location` 5/10 externe ou `ExtensionInstallForcelist`), permissions
  actives, dates (`first_install_time` : microsecondes depuis 1601) ; Firefox
  depuis `extensions.json` (`addons[]` : id, type, version, active,
  installDate, sourceURI, `userPermissions`) ; VS Code depuis
  `.vscode\extensions\extensions.json` (non prélevé aujourd'hui).
  Témoin : une extension décompressée chargée dans Edge par stratégie
  (`ExtensionInstallForcelist` ou dossier local), contrôle par
  `check-json.py`. Prochaine étape : le code, puis compilation et tests
  quand l'utilisateur le permet.
