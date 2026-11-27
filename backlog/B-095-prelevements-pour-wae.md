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
- [x] Lot 4 : extensions — cycle `win11-test` vert (2026-11-25)
- [x] Lot 5 : cache DNS — dnsapi, secours WMI sous Windows 11 26300 ; cycle `win11-test` vert (2026-11-26)
- [ ] Lot 6 : Outlook — messages associés commités (7968c147), `pst_test` 1808/0 contre pypff ; aucun témoin de règle réelle ; cache des formulaires (`%LOCALAPPDATA%\Microsoft\FORMS`) pris (`outlook_forms`), témoin vert en VM (2026-11-26)
- [x] Décision de l'utilisateur sur T1027.011 et T1036.008 : relevés bornés (2026-11-26)
- [x] Lot 7 : valeurs de registre longues (T1027.011) — cycle `--only` vert au seuil de 1 Kio (2026-11-26)
- [x] Lot 8 : en-tête des fichiers des dossiers inscriptibles (T1036.008) — cycle `--only` vert (2026-11-26)
- [x] Cycle VM, manuels, règles WAE — cycle complet vert après correctif (e44be0bc) ; 13 règles SQL de WAE (E-015, df11c95)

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
- 2026-11-25 : **lot 4 écrit** (extensions). Valeurs de Chromium vérifiées
  dans ses sources (dépôt `chromium/chromium`, branche main) :
  `ManifestLocation` de 0 (`Invalid`) à 10 (`ExternalComponent`), valeurs
  « stored as integers in the preferences » ; `disable_reasons` est
  aujourd'hui une liste d'entiers (`kPrefDisableReasons`, « a list of all
  the reasons ») et un champ de bits avant : les deux sont lus, chaque
  raison nommée comme `DisableReason` (`disable_reason.h`), les dépréciées
  gardées. Artefact nouveau `browser_extensions` (`browser_extensions.h`,
  clé `wac.yml`, catalogue, libellés) : Chromium (`Secure Preferences`
  d'abord, membre absent pris de `Preferences`, nom, version et
  `update_url` complétés par le `manifest.json` du dossier, dossier
  orphelin donné en `UnregisteredFolder`, chemin relatif qui sort
  d'`Extensions` non donné) ; Firefox (`extensions.json`) ; VS Code,
  Insiders, VSCodium, Cursor (`.<éditeur>\extensions\extensions.json`).
  `Context` `Installation`, sujet l'id de l'extension. Prélèvement :
  `extractBrowserFiles` sert désormais les deux artefacts, chacun demandable
  seul (un fichier commun pris une fois) ; manifestes bornés à 1 Mio par la
  taille du répertoire brut. Compilé sans avertissement ;
  `file_artefacts_test` : 421 vérifications (17 nouvelles), vertes ;
  mutation (`staysInside` qui accepte tout) vue échouer (2 vérifications),
  source restaurée, recompilée. Catalogue : 1 093 vérifications. Tableau
  des artefacts régénéré FR et EN. Manuels FR et EN (élément
  `browser_extensions.json`, clé `wac.yml`). Témoin (section 8c) : les
  extensions d'Edge lues en direct dans `Secure Preferences`
  (JavaScriptSerializer, sensible à la casse des clés) et une liste VS Code
  de valeur connue (installée d'un `vsix`), contrôle
  `check_browser_extensions`. Pas de dossier orphelin posé dans Edge :
  Chromium efface au démarrage les dossiers qu'aucune entrée ne nomme.
  Reste : cycle VM.
- 2026-11-25 : cycle complet `win11-test` du lot 4 lancé.
- 2026-11-25 : **lot 5 écrit** (non compilé : le cycle du lot 4 tourne).
  `DnsGetCacheDataTable` n'est pas documentée : System Informer ne
  l'emploie pas ; ReactOS (`windns_undoc.h`, `ipconfig.c`) la déclare
  `BOOL WINAPI (PDNS_CACHE_ENTRY*)`, une liste `pNext`, `pszName`, puis
  trois champs de 16 bits (`wType1`, `wType2`, `wFlags`) là où d'autres
  descriptions donnent un type et une longueur de données. Seuls les trois
  premiers membres, sur lesquels elles s'accordent, sont lus ; chaque
  élément et son nom libérés par `DnsFree` (`DnsFreeFlat`), la libération
  que `dnsapi` documente pour ce qu'elle alloue (ReactOS emploie
  `LocalFree`). Les adresses ne sont pas demandées : `DnsQuery` en cache
  seul serait une résolution de noms. Table `DnsCache` de `network.json`
  (nom, type nommé comme `windns.h`, `Context` `Network` de l'hôte), lue
  avant `iphlpapi`, nommée dans `TablesNotRead` si le client DNS refuse ;
  `dnsapi.dll` chargée de System32 et rendue. Nom borné à 1 024 caractères,
  liste à un million d'éléments. Test des types ajouté à
  `file_artefacts_test`. Manuels FR et EN, catalogue, tableau des
  artefacts : 0 débordement. À faire après le cycle : compiler ; mesurer
  la disposition et la libération sous Windows (aucune fuite, aucun
  plantage) ; témoin : l'entrée `wac-test.invalid` du fichier hosts, que
  Windows recopie dans son cache, et `Get-DnsClientCache` (WMI) relu en
  direct pour comparaison ; contrôle dans `check-json.py`.
- 2026-11-25 : le cycle du lot 4 a été arrêté sur l'hôte à l'étape 6
  (validation des JSON), faute de mémoire : deux VM allumées sur 30 Go.
  `srv2025-test` éteinte ; un seul cycle validera les lots 4 et 5.
- 2026-11-25 : **lot 5 compilé** sans avertissement ; `file_artefacts_test`
  422/0, mutation (AAAA nommé A) vue échouer, recompilé, `bin/WAC.exe`
  identique. Témoin : le fichier hosts de la VM porte déjà
  `10.11.12.13 wac-test.invalid` (témoin de `hosts`), que Windows garde en
  cache (types 1 et 28, TTL de plusieurs jours). Référence :
  `Get-DnsClientCache` relu juste après la collecte
  (`reference/dns-cache.txt`) ; `check_dns_cache` exige le témoin dans les
  deux avec A et AAAA, et au moins la moitié des entrées de la référence
  dans `DnsCache` (le cache bouge entre les deux lectures).
- 2026-11-25 : **lot 6 écrit** (non compilé : le cycle tourne). Le lecteur
  PST prend aussi les nœuds de type 8 (messages associés, FAI) dont le
  parent est un dossier ; `emails.json` en fait des fiches
  `AssociatedMessage` (mêmes champs qu'un message : classe, objet, dates,
  corps, pièces jointes — où est le script d'un formulaire), comptées dans
  `AssociatedMessageCount`, `Context` `Configuration`. Une règle ajoute
  `RuleName` (0x65EC), `RuleProvider` (0x65EB), `RuleSequence` (0x65F3),
  `RuleState` (0x65E9, bits nommés, [MS-OXORULE]) et ses binaires
  `RuleCondition` (0x0E9A), `RuleActions` (0x0E99), `RulesStream` (0x6802),
  exportés à côté du JSON. Référence : pypff ne donne les messages
  associés que dans son arbre d'éléments ; `pst_fixtures.sh` écrit
  `pst-associated.txt` (identifiant, classe, objet) : 30 dans le corpus
  (liens WunderBar, `IPM.Configuration.*`, `RssRule`, `IPM.MessageManager`),
  confrontés par `pst_test`. **Aucune règle `IPM.Rule.Version2.Message` ni
  formulaire dans le corpus** : les champs de règle ne sont vérifiés par
  aucune référence indépendante — il faut un PST d'Outlook portant une
  règle (Outlook absent des VM). Cache des formulaires
  (`%LOCALAPPDATA%\Microsoft\FORMS`) non traité.
- 2026-11-25 : **cycle `win11-test` des lots 4 et 5** : 677 ✅, 10 ❌.
  Lot 4 vert : les 10 extensions d'Edge de `Secure Preferences` avec leur
  location, le témoin VS Code (`wac.witness-extension` 1.2.3, vsix,
  installé 2023-11-14T22:13:20Z, son dossier). Lot 5 rouge : `DnsCache`
  dans `TablesNotRead`. Mesuré dans la VM (build 26300) : la `dnsapi` de ce
  Windows renvoie FALSE à `DnsGetCacheDataTable` (indicateur global), et
  `DnsGetCacheRecords` — ce qu'emploie son `ipconfig` — compare le module
  appelant (adresse de retour) à `ipconfig.exe` et `dnsclientcim.dll`
  (`_wcsicmp`) : tout autre appelant reçoit une liste vide et un succès.
  Contrôle non contourné. Décision de l'utilisateur : WMI sur Windows 11,
  l'API ailleurs. `MSFT_DNSClientCache` (root/StandardCimv2) n'est
  interrogée que si `DnsGetCacheDataTable` échoue ; ole32 et oleaut32
  chargées de System32 à ce moment (imports de `WAC.exe` inchangés), COM
  initialisé et rendu dans le thread du relevé ; une ligne attendue au
  plus 30 s. WMI donne en plus `Data`, `Section`, `Status`, `TimeToLive`,
  `RecordName` ; `DnsCacheReadBy` dit la source. Manuels et document
  d'innocuité corrigés (« n'appelle jamais COM ni WMI » : exception
  écrite) ; 0 débordement. Les autres ❌ : le dossier `working` rapatrié
  incomplet (312 fichiers au lieu de 12 901) — `/tmp`, en mémoire, plein
  (11 Go laissés par une autre session, supprimés avec l'accord de
  l'utilisateur) —, d'où les contrôles de fichiers du `Context` et de
  sessions faux ; à revoir au prochain cycle.
- 2026-11-26 : cycle `win11-test` complet des lots 4 à 6 : 685 ✅, 2 ❌ (le
  même contrôle, affiché deux fois). Cache DNS lu par WMI
  (`DnsCacheReadBy` = `MSFT_DNSClientCache`), témoin A 10.11.12.13 et AAAA
  trouvés, 10/10 entrées de `Get-DnsClientCache` ; extensions (Edge 10,
  VS Code témoin) et e-mails (246 messages identiques à pypff) verts ;
  fichiers du `Context` verts une fois `/tmp` libéré. Le ❌ restant ne venait
  pas de WAC : les sessions interactives de `wac` datent du 23/11, le journal
  Security de la VM commence le 25/11 (il a tourné), leurs 4624 n'existent
  plus. `check-json.py` saute désormais la confrontation d'une session plus
  ancienne que le premier événement Security ; rejoué sur le cycle : 0 ❌.
- 2026-11-26 : traces documentées à la demande de l'utilisateur. Dans
  `wac.yml`, une ligne `TRACE if on:` au-dessus de chaque artefact qui
  laisse plus que la lecture brute (`boot_records`, `network`, `processes`,
  `services`, `sessions`). `Footprint` de l'état réseau corrigé (dnsapi), et
  une opération « DNS CACHE collection through WMI » consignée à part dans
  `investigation.json` dès que WMI est tenté. Manuels (chapitre des traces,
  section `wac.yml`) et document d'innocuité FR/EN à jour ; 0 débordement.
  Recompilé sans avertissement ; 424/0, 109/0, catalogue 1453/0 ; `bin/`
  identique à la compilation. Ce changement de consignation n'a pas été
  repassé en VM.
- 2026-11-26 : cache des formulaires d'Outlook. Microsoft (« Understanding
  the Forms Cache ») : une copie de chaque formulaire personnalisé ouvert,
  un sous-dossier par formulaire, et `FRMCACHE.DAT`, la table qui les
  retrouve, au format non documenté ; Splunk relève une DLL écrite là par
  `outlook.exe` (CVE-2024-21378). Pris comme un produit de `system_traces`
  (`outlook_forms`, activé par défaut) : le dossier entier, copié brut,
  converti génériquement (`FRMCACHE.DAT` listé binaire). Lecture brute
  seulement : aucune trace nouvelle, pas de ligne `TRACE`. Test
  `application_traces_test` (le chemin, quelle que soit sa casse) vu
  échouer par mutation du chemin, 1470/0 ; `config_test` compte 98
  produits, 109/0. Témoin VM : `FRMCACHE.DAT` binaire et un fichier texte
  dans le sous-dossier d'un formulaire (Outlook n'est pas installé).
  Manuels FR/EN et table des artefacts à jour ; 0 débordement.
- 2026-11-26 : cycle `win11-test --only=system_traces` : témoin du cache
  des formulaires vert (`FRMCACHE.DAT` listé binaire, le fichier du
  sous-dossier lu). 51 ✅, 3 ❌ (chacun affiché deux fois), tous du
  harnais : trois contrôles du `Context` (exécution de WAC, persistance,
  Prefetch) ne regardaient pas si leur artefact avait été coupé par
  `--only`. Ils se sautent désormais (`switched_off`) ; rejoués : 0 ❌ sur ce
  cycle, et 0 ❌ sur le cycle complet du 2026-11-25, sans aucun saut.
- 2026-11-26 : **décision de l'utilisateur** sur T1027.011 et T1036.008 :
  les deux relevés bornés que je proposais. La fiche disait « contraire à
  l'empreinte minimale » : faux, les deux lectures sont brutes et ne
  laissent aucune trace ; leur coût est la durée et le volume. Lot 7 : les
  valeurs de registre au-delà d'une taille réglable dans `wac.yml`, avec
  leur taille et leurs premiers octets (WAE juge l'entropie et l'encodage).
  Lot 8 : les premiers octets de chaque fichier des dossiers où un
  utilisateur écrit (`Users`, `ProgramData`, `Temp`), plafonnés dans
  `wac.yml`.
- 2026-11-26 : **lot 7 écrit**. `registry_large_values.json` : toute valeur
  de `min_bytes` ou plus (4096 d'abord, 1024 après mesure, réglable avec `max_values`,
  20000) de SYSTEM, SOFTWARE, DEFAULT, NTUSER.DAT et UsrClass.dat ; SAM et
  SECURITY jamais parcourues (condensats, secrets LSA). Pour chaque valeur :
  ruche, SID, clé, nom, type, taille, dernière écriture de la clé, SHA-256
  et entropie de Shannon de la donnée entière, 64 premiers octets en
  hexadécimal, 128 premiers caractères d'une chaîne. Une valeur nommée
  comme un mot de passe : taille et empreinte, jamais ses octets. Le
  nombre laissé au-delà de `max_values` est consigné dans
  `conversion.json`. Profondeur bornée à 512 niveaux (ruche forgée). Le
  comptage préalable par regipy sur les ruches de la VM a dépassé 15 min :
  abandonné, le volume sera mesuré par WAC en VM. Tests : 430/0,
  `config_test` 109/0 ; mutation (valeur secrète écrite) vue échouer.
  Témoins VM : un binaire PE de 8 Kio et une chaîne Base64 dans la ruche de
  `wac`, une valeur nommée `WitnessPassword`, et dans SOFTWARE une valeur
  de 4096 octets (prise) et une de 4095 (laissée), tailles et SHA-256
  calculés dans la VM. Aucune trace nouvelle : lecture des copies des
  ruches, pas de ligne `TRACE`.
- 2026-11-26 : cycle `--only=registry_large_values` : premier passage, ❌ à
  l'étape 4 seulement — les témoins écrits dans le registre vivant
  n'étaient pas encore sur le disque (Windows les garde en mémoire une à
  deux minutes) ; l'artefact ajouté à `REGISTRY_WITNESSES`, l'attente de
  90 s du harnais s'applique. Les `TextHead` de valeurs JSON de Windows
  (chemins échappés dans la donnée) exemptés du contrôle des doubles
  barres, comme le texte des journaux d'applications. Second passage :
  45 ✅, 0 ❌, les 4 témoins avec taille et SHA-256, la valeur secrète sans
  ses octets, celle sous la borne écartée ; 125 valeurs au seuil de 4 Kio.
  Mesure par le code de WAC (outil jetable, sous Wine, sur les ruches
  rapatriées) : 1 315 valeurs à 1 Kio (SOFTWARE 689, SYSTEM 540, NTUSER 63,
  DEFAULT 12, UsrClass 11), ~0,9 Mo de JSON. Seuil par défaut ramené à
  1024 : un petit chargeur encodé passe sous 4 Kio. Témoins de la borne à
  1024 et 1023 octets.
- 2026-11-26 : cycle `--only=registry_large_values` au seuil de 1024 :
  45 ✅, 0 ❌ ; 1 329 valeurs (SYSTEM 539, SOFTWARE 690, DEFAULT 12,
  NTUSER.DAT 77, UsrClass.dat 11), 1,1 Mo ; témoins de la borne (1024
  pris, 1023 écarté) verts. Table des artefacts régénérée (oubliée au
  commit du cache des formulaires, rattrapée ici) ; manuels 0 débordement.
- 2026-11-26 : **partie WMI de T1027.011** (proposée avec le lot 7) :
  `wmi_large_values.json`, sa clé `wac.yml` aux mêmes réglages
  (`min_bytes` 1024, `max_values` 20000). Toute chaîne, tableau de chaînes
  ou d'octets du dépôt WMI copié, lu hors ligne : des instances ET des
  valeurs par défaut propres de chaque classe (une charge rangée dans une
  classe définie par l'intrus, sans instance). `CimRepository` gagne
  `classHashes` (toutes les définitions) et `parseCimClassDefaults` ; la
  description commune (taille, SHA-256, entropie, premiers octets, secret)
  sortie dans `large_values.h`, partagée avec le registre ; l'ouverture du
  dépôt copié sortie de `WmiPersistence` (`openCollectedWmiRepository`).
  Une valeur d'instance égale à la valeur par défaut de sa classe n'est
  pas répétée. Tests 433/0 ; mutation (valeur héritée répétée) vue échouer.
  Témoin VM : classe statique `WacLargeValueWitness` de root\cimv2, une
  valeur par défaut Base64, une instance avec une chaîne et un tableau
  d'octets, une chaîne de 511 caractères sous la borne. Cycle
  `--only=wmi_large_values` : 45 ✅, 0 ❌ ; 4 propriétés en tout sur la VM.
- 2026-11-26 : **lot 8 écrit**. `file_headers.json` : les 64 premiers
  octets de chaque fichier en usage de `\Users`, `\ProgramData`,
  `\Windows\Temp`, `\$Recycle.Bin`, et avant Vista `\Documents and
  Settings` et `\RECYCLER` (réglables, `folders`), sur chaque volume NTFS
  fixe ; au plus `max_files` (200 000), les plus récents d'abord. Lus à la
  collecte depuis la copie de la `$MFT` : l'enregistrement relu en brut,
  puis le résident ou le premier cluster ; un instantané scellé que la
  conversion écrit. États : Read, RecordChanged, Compressed,
  WofCompressed, Encrypted, Sparse, NotWritten, NoData, Unreadable.
  `pathInFolder` et `latestRecordDate` sortis de `deleted_files.cpp`,
  partagés. Tests 439/0 ; mutations (longueur de données valide ignorée ;
  WOF non reconnu) vues échouer. Témoins VM : un `.pdf` qui commence par
  MZ (non résident), un petit `.jpg` qui commence par PK (résident), un
  fichier hors des dossiers. Premier cycle : vert, mais 1 788 fichiers
  « Sparse » — des DLL de Defender, OneDrive.exe : compressés par WOF
  (CompactOS), leur `$DATA` creux de bout en bout et leur contenu dans le
  flux `WofCompressedData` (vu dans `mft.json`). Du JSON valide et faux :
  état `WofCompressed` ajouté, reconnu au flux. Second cycle : 45 ✅, 0 ❌ ;
  6 392 fichiers (Read 4 088, WofCompressed 1 789, Compressed 504 — le
  dossier AppRepository et OneDrive, compressés en LZNT1 —, NotWritten 8,
  NoData 3), 3,6 Mo, 46 s. Aucune trace nouvelle : lecture brute du volume.
- 2026-11-26 : le commit du lot 8 (6498e1f5) a été fait sur des PDF dont
  le manuel français avait 2 lignes en débordement : la table des
  matières, le manuel passé à 100 pages (numéro de page à trois chiffres
  plus large que `\@pnumwidth`). Ma vérification comptait « Overfull »
  dans la sortie de `build-docs.sh`, qui écrit « overfull » ; son code de
  retour (1) le disait. Corrigé dans `wac-style.tex` (2em), commun aux
  documents ; tableau de couverture ATT&CK régénéré avec les quatre
  nouveaux artefacts (`registry_large_values`, `wmi_large_values`,
  `file_headers`) ; 10 documents, 0 débordement.
- 2026-11-26 : cycle VM complet (`win11-test`) : 695 ✅, 2 ❌. Les deux ❌
  (collecte puis conversion séparée) sont un même défaut réel : le
  contrôle « SID names » trouve le SID de `wac` sans nom dans
  `registry_large_values.json`, qui écrivait `SID` seul là où chaque
  artefact propre à un utilisateur passe par `addUser` (SID et `SIDName`
  de la table commune). Corrigé, test ajouté et vu échouer sur le mutant
  (`file_artefacts_test` 440/0). Le reste vert dans le contexte complet :
  témoins `registry_large_values` (1 330 valeurs), `wmi_large_values`
  (4 propriétés), `file_headers` (6 429 fichiers, dont 7 `RecordChanged`
  — fichiers réécrits entre la copie du `$MFT` et leur relecture),
  `outlook_forms`, et les sessions plus anciennes que le journal
  Security sautées et dites.
- 2026-11-27 : WAE E-015 a écrit les règles des 13 techniques que ces
  prélèvements rendent détectables (df11c95), chacune mesurée sur la
  collecte complète du 2026-11-26 : seuls les témoins du harnais sortent.
  Une mesure à retenir pour WAC : Windows 11 range lui-même un programme
  en Base64 sous `Services\UCPD\DR` (protection du choix des
  applications par défaut) — une valeur longue que `registry_large_values`
  relève à raison, et que la règle de WAE écarte nommément. Restent : un
  témoin de vraie règle Outlook, `offline_registry_test` sous Windows.
