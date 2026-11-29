#!/usr/bin/env python3
"""artefact-table.py — writes the table of the artefacts by version of Windows
for the manuals, from the table of the code (backlog B-039).

ONE SOURCE: sources/artefact_catalogue.cpp. Its test dumps it
(artefact_catalogue_test <wac.yml> --dump, tab-separated) and this script
turns the dump into doc/artefact-table_EN.tex and doc/artefact-table_FR.tex,
which the manuals \\input. The French edition translates the texts of the
table with the dictionary below; a text left in English stops the script —
a line added to the table must be translated here, or the French manual
would silently mix both languages.

Usage: doc/artefact-table.py <dump.tsv>
  sources$ g++ -std=c++17 -I. artefact_catalogue.cpp artefact_catalogue_test.cpp -o /tmp/act
  sources$ /tmp/act wac.yml --dump > /tmp/artefacts.tsv && ../doc/artefact-table.py /tmp/artefacts.tsv
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Phrases of the locations and formats, longest first: replaced where found.
PHRASES = [
    ("device properties with dates", "propriétés des périphériques avec leurs dates"),
    ("…with the device properties' dates (first install, last connection, last removal)",
     "…avec les dates des propriétés du périphérique (première installation, dernière connexion, dernier retrait)"),
    ("live: logon sessions of the running system", "en direct : sessions ouvertes sur le système en marche"),
    ("live: processes of the running system", "en direct : processus du système en marche"),
    ("live: TCP/IP tables and DNS client cache of the running system", "en direct : tables TCP/IP et cache du client DNS du système en marche"),
    ("Start menu, desktops, Quick Launch of each profile and of All Users",
     "menu Démarrer, bureaux, Lancement rapide de chaque profil et de All Users"),
    ("of each profile and of All Users", "de chaque profil et de All Users"),
    ("Kernel: hardware addresses", "Kernel : adresses matérielles"),
    ("Internet Explorer 5 to 9: index.dat of History, cache, cookies, downloads",
     "Internet Explorer 5 à 9 : index.dat de l'historique, du cache, des cookies, des téléchargements"),
    ("Internet Explorer 10 and 11, Edge Legacy:", "Internet Explorer 10 et 11, Edge Legacy :"),
    ("…and Chromium browsers, Firefox: History, places.sqlite, session files",
     "…et navigateurs Chromium, Firefox : History, places.sqlite, fichiers de session"),
    ("SYSTEM\\CurrentControlSet\\Services\\<Sysmon driver>\\Parameters, its ArchiveDirectory",
     "SYSTEM\\CurrentControlSet\\Services\\<pilote de Sysmon>\\Parameters, son ArchiveDirectory"),
    ("registry keys; Rules as stored", "clés du registre ; Rules telles que stockées"),
    ("each physical disk: its first mebibyte, each partition's first 16 sectors; the EFI system partition's files",
     "chaque disque physique : son premier mébioctet, les 16 premiers secteurs de chaque partition ; les fichiers de la partition système EFI"),
    ("MBR, GPT, boot sectors; FAT", "MBR, GPT, secteurs de démarrage ; FAT"),
    ("Windows\\pfirewall.log (XP SP2), or the profile's LogFilePath", "Windows\\pfirewall.log (XP SP2), ou le LogFilePath du profil"),
    ("Windows\\System32\\LogFiles\\Firewall\\pfirewall.log, or the profile's LogFilePath",
     "Windows\\System32\\LogFiles\\Firewall\\pfirewall.log, ou le LogFilePath du profil"),
    ("W3C text, local time; process since Windows 10", "texte W3C, heure locale ; processus depuis Windows 10"),
    ("W3C text, local time", "texte W3C, heure locale"),
    ("CMTrace text, local time", "texte CMTrace, heure locale"),
    ("SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin, NTUSER.DAT\\…\\WorkplaceJoin; TokenBroker, AAD.BrokerPlugin of each profile",
     "SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin, NTUSER.DAT\\…\\WorkplaceJoin ; TokenBroker, AAD.BrokerPlugin de chaque profil"),
    ("registry keys; token caches copied encrypted", "clés du registre ; caches de jetons copiés chiffrés"),
    ("Users\\<user>\\AppData\\Local\\Microsoft\\OneDrive\\logs and settings",
     "Users\\<user>\\AppData\\Local\\Microsoft\\OneDrive\\logs et settings"),
    ("ODL logs, sync database, raw copy", "journaux ODL, base de synchronisation, copie brute"),
    ("ETL trace files, raw copy", "fichiers de trace ETL, copie brute"),
    ("files, raw copy", "fichiers, copie brute"),
    ("Outlook PST and OST, Thunderbird mbox, in each profile", "PST et OST d'Outlook, mbox de Thunderbird, dans chaque profil"),
    ("TerminalServices-LocalSessionManager and RemoteConnectionManager logs",
     "journaux TerminalServices-LocalSessionManager et RemoteConnectionManager"),
    ("…and exFAT volumes (Vista SP1; XP with KB955704)", "…et volumes exFAT (Vista SP1 ; XP avec KB955704)"),
    ("; the PowerShell logging policy: ", " ; la stratégie de journalisation PowerShell : "),
    ("FAT12, FAT16, FAT32 volumes", "volumes FAT12, FAT16, FAT32"),
    ("the same folder, with", "le même dossier, avec"),
    ("the same folders", "les mêmes dossiers"), ("the same folder", "le même dossier"), ("the same keys", "les mêmes clés"),
    ("the same stream", "le même flux"), ("the same value", "la même valeur"),
    ("Thumbs.db in each folder", "Thumbs.db dans chaque dossier"),
    ("SOFTWARE, SYSTEM and NTUSER.DAT:", "SOFTWARE, SYSTEM et NTUSER.DAT :"),
    ("SOFTWARE and NTUSER.DAT", "SOFTWARE et NTUSER.DAT"),
    (", and NTUSER.DAT", ", et NTUSER.DAT"), ("Shell and ShellNoRoam", "Shell et ShellNoRoam"),
    ("SECURITY hive:", "ruche SECURITY :"),
    ("Start Menu\\Programs\\Startup de chaque profil", "Start Menu\\Programs\\Startup de chaque profil"),
    ("<file>:Zone.Identifier", "<fichier>:Zone.Identifier"),
    ("…and ", "…et "),
    # formats
    ("alternate data stream, INI text", "flux de données alterné, texte INI"),
    ("BagMRU shell items", "éléments de shell de BagMRU"),
    ("BIN bitmap cache", "cache d'images BIN"), ("BMC bitmap cache", "cache d'images BMC"),
    ("BITS state file", "fichier d'état de BITS"), ("certificate blobs", "certificats (blobs)"),
    ("CIM repository of Windows XP (INDEX.BTR, OBJECTS.DATA, MAPPING, in FS)", "dépôt CIM de Windows XP (INDEX.BTR, OBJECTS.DATA, MAPPING, dans FS)"),
    ("CIM repository", "dépôt CIM"),
    ("CMMM, Vista layout", "CMMM, disposition de Vista"),
    ("CMMM, Windows 7 layout", "CMMM, disposition de Windows 7"),
    ("CMMM, Windows 8 and later layout", "CMMM, disposition de Windows 8 et suivants"),
    ("DetectionHistory records", "enregistrements DetectionHistory"),
    ("header 0x30 or 0x34, entries", "en-tête 0x30 ou 0x34, entrées"),
    ("header of 0x80 bytes starting with 0, entries", "en-tête de 0x80 octets commençant par 0, entrées"),
    ("header 0xDEADBEEF, 96 entries", "en-tête 0xDEADBEEF, 96 entrées"),
    ("header 0xBADC0FFE, the file's size", "en-tête 0xBADC0FFE, taille du fichier"),
    ("header 0xBADC0FFE, entries of 24 or 32 bytes", "en-tête 0xBADC0FFE, entrées de 24 ou 32 octets"),
    ("header ", "en-tête "), ("entries \"", "entrées \""),
    ("EVT (LfLe records)", "EVT (enregistrements LfLe)"), ("EVTX, binary XML", "EVTX, XML binaire"),
    ("EVTX events", "événements EVTX"),
    ("exFAT directory entries", "entrées de répertoire exFAT"), ("FAT directory entries", "entrées de répertoire FAT"),
    ("F and V records, hashes under AES", "enregistrements F et V, condensats sous AES"),
    ("F and V records, hashes under RC4 (boot key)", "enregistrements F et V, condensats sous RC4 (clé de démarrage)"),
    ("INFO2 records", "enregistrements INFO2"), ("JOB binary", "binaire JOB"),
    ("master key file, version 2", "fichier de clé maîtresse, version 2"),
    ("MRUList and strings", "MRUList et chaînes"), ("MRUListEx and shell items", "MRUListEx et éléments de shell"),
    ("MRUListEx and UTF-16 strings", "MRUListEx et chaînes UTF-16"),
    ("each file of \\Users, \\ProgramData, \\Windows\\Temp, \\$Recycle.Bin, \\Documents and Settings, \\RECYCLER of every fixed NTFS volume",
     "chaque fichier de \\Users, \\ProgramData, \\Windows\\Temp, \\$Recycle.Bin, \\Documents and Settings, \\RECYCLER de chaque volume NTFS fixe"),
    ("first 64 bytes, read raw", "64 premiers octets, lus en brut"),
    ("SYSTEM, SOFTWARE, DEFAULT, each profile's NTUSER.DAT and UsrClass.dat: every value of min_bytes or more",
     "SYSTEM, SOFTWARE, DEFAULT, NTUSER.DAT et UsrClass.dat de chaque profil : toute valeur de min_bytes ou plus"),
    ("Chromium browsers: Secure Preferences, Preferences, Extensions\\<id>\\<version>\\manifest.json; Firefox: extensions.json; "
     "VS Code, VSCodium, Cursor: .<editor>\\extensions\\extensions.json",
     "navigateurs Chromium : Secure Preferences, Preferences, Extensions\\<id>\\<version>\\manifest.json ; Firefox : extensions.json ; "
     "VS Code, VSCodium, Cursor : .<éditeur>\\extensions\\extensions.json"),
    ("REG_SZ values a, b… in the order of MRUList, each ending with \\1",
     "valeurs REG_SZ a, b… dans l'ordre de MRUList, chacune terminée par \\1"),
    ("NTFS 3.1 file records, data runs, index blocks; FAT directory entries; PE, ZIP, PDF carved", "enregistrements de fichier NTFS 3.1, plages de clusters, blocs d'index ; entrées de répertoire FAT ; PE, ZIP, PDF taillés"),
    ("$MFT, $Bitmap, $I30, free clusters; FAT and exFAT volumes", "$MFT, $Bitmap, $I30, clusters libres ; volumes FAT et exFAT"),
    ("NTFS 3.1 file records", "enregistrements de fichier NTFS 3.1"),
    ("NTFS boot sector, journal header", "secteur de démarrage NTFS, en-tête du journal"),
    ("transactional NTFS log, raw copy", "journal NTFS transactionnel, copie brute"),
    ("NTFS log, raw copy", "journal NTFS, copie brute"),
    ("NTFS security descriptor stream", "flux des descripteurs de sécurité NTFS"),
    ("OLE compound file, DestList version 3 and 4", "fichier composé OLE, DestList version 3 et 4"),
    ("OLE compound file", "fichier composé OLE"),
    ("PST/OST (ANSI and Unicode), mbox", "PST/OST (ANSI et Unicode), mbox"),
    ("registry hive, File and Programs keys", "ruche, clés File et Programs"),
    ("registry hive, Inventory* keys", "ruche, clés Inventory*"),
    ("registry hives, raw copy", "ruches, copie brute"), ("registry hives", "ruches"),
    ("registry keys, SYSTEMTIME dates", "clés de registre, dates SYSTEMTIME"),
    ("registry keys", "clés de registre"),
    ("registry values, profiles and port lists", "valeurs de registre, profils et listes de ports"),
    ("registry values, rule strings v2.x", "valeurs de registre, règles en chaînes v2.x"),
    ("registry values, security descriptors", "valeurs de registre, descripteurs de sécurité"),
    ("registry values", "valeurs de registre"),
    ("Report.wer, UTF-16 text", "Report.wer, texte UTF-16"),
    ("ROT13 names, 16-byte values", "noms en ROT13, valeurs de 16 octets"),
    ("ROT13 names, 72-byte values", "noms en ROT13, valeurs de 72 octets"),
    ("SAM alias records", "enregistrements d'alias de la SAM"),
    ("SCCA version 30 and 31, compressed (MAM)", "SCCA version 30 et 31, compressé (MAM)"),
    ("shell link", "raccourci"),
    ("text, sections", "texte, sections"), ("text, XP layout", "texte, disposition de XP"),
    ("UTF-16 text", "texte UTF-16"), ("UTF-8 text", "texte UTF-8"),
    ("V3 (128-bit references)", "V3 (références de 128 bits)"), ("V4 (range tracking)", "V4 (suivi des plages)"),
    ("XML, registry values", "XML, valeurs de registre"),
    ("VSS catalog and stores, 16 KiB blocks", "catalogue et magasins VSS, blocs de 16 Kio"),
    ("PowerShell script", "script PowerShell"),
    ("RFC 1035 master files, debug log text", "fichiers de zone RFC 1035, texte du journal de débogage"),
    ("ESE, comma-separated text", "ESE, texte séparé par des virgules"),
    ("XML, collected raw", "XML, prélevé brut"),
    ("undocumented binary: key and text value pairs", "binaire non documenté : paires de clé et de valeur texte"),
    ("or where Services\\DHCPServer\\Parameters says: dhcp.mdb and its logs", "ou là où le dit Services\\DHCPServer\\Parameters : dhcp.mdb et ses journaux"),
    ("data.vmcx, Virtual Machines, Virtual Machines Cache and Snapshots", "data.vmcx, Virtual Machines, Virtual Machines Cache et Snapshots"),
    (", each site's web.config and SQLite databases", ", web.config et bases SQLite de chaque site"),
    ("IIS 7 and later:", "IIS 7 et suivants :"),
    ("SYSVOL\\domain, where Services\\Netlogon\\Parameters says", "SYSVOL\\domain, où le dit Services\\Netlogon\\Parameters"),
    ("GPT.INI, Registry.pol, scripts.ini, XML of the preferences, GptTmpl.inf", "GPT.INI, Registry.pol, scripts.ini, XML des préférences, GptTmpl.inf"),
    ("Windows\\System32\\LogFiles\\Sum, every file: SystemIdentity.mdb, Current.mdb, a past period's database and their logs", "Windows\\System32\\LogFiles\\Sum, tous les fichiers : SystemIdentity.mdb, Current.mdb, la base d'une période passée et leurs journaux"),
    ("ESE; dates as FILETIME in columns declared DateTime", "ESE ; dates en FILETIME dans des colonnes déclarées DateTime"),
    ("Windows\\NTDS\\ntds.dit and its logs", "Windows\\NTDS\\ntds.dit et ses journaux"),
    ("ntds.dit and its logs, where Services\\NTDS\\Parameters says", "ntds.dit et ses journaux, où le dit Services\\NTDS\\Parameters"),
    ("ESE, records of the pre-Vista format", "ESE, enregistrements au format d'avant Vista"),
    ("ESE; columns named by the schema it holds", "ESE ; colonnes nommées par le schéma qu'il contient"),
    ("IIS 5.1 and 6:", "IIS 5.1 et 6 :"),
    ("W3SVC<n> logs", "journaux W3SVC<n>"),
    ("IIS metabase XML", "métabase d'IIS en XML"),
    ("XML; W3C text, UTC; SQLite", "XML ; texte W3C, UTC ; SQLite"),
]
# Whole cells that are one word.
WHOLE = {"files": "fichiers", "text": "texte", "observation": "observation",
         'Logs, reports and quarantine indexes of 21 antivirus products, under ProgramData and each profile': 'Journaux, rapports et index de quarantaine de 21 antivirus, sous ProgramData et dans chaque profil',
         'text logs, XML, JSON, INI; databases and binaries': 'journaux texte, XML, JSON, INI ; bases et binaires',
         'Metadata of Box, Dropbox, Google Drive, pCloud and SugarSync in each profile': 'Métadonnées de Box, Dropbox, Google Drive, pCloud et SugarSync dans chaque profil',
         'FileZilla, FreeFileSync, TeraCopy and WinSCP settings and logs in each profile': 'Réglages et journaux de FileZilla, FreeFileSync, TeraCopy et WinSCP dans chaque profil',
         'Discord, Cisco Jabber, Mattermost, Signal, Skype, Slack, Teams, Telegram, Viber, WhatsApp and Zoom in each profile': 'Discord, Cisco Jabber, Mattermost, Signal, Skype, Slack, Teams, Telegram, Viber, WhatsApp et Zoom dans chaque profil',
         'Logs and settings of 15 remote administration tools, under ProgramData, Program Files and each profile': "Journaux et réglages de 15 outils d'administration à distance, sous ProgramData, Program Files et dans chaque profil",
         "SQL Server's ERRORLOG, Exchange Server's logs, FileZilla Server, Confluence, ManageEngine": "ERRORLOG de SQL Server, journaux d'Exchange Server, FileZilla Server, Confluence, ManageEngine",
         'Windows\\System32\\CertLog, Windows\\debug (netlogon, NetSetup, dcpromo), LogFiles\\IN*.log, Windows\\Tracing': 'Windows\\System32\\CertLog, Windows\\debug (netlogon, NetSetup, dcpromo), LogFiles\\IN*.log, Windows\\Tracing',
         'ProgramData\\ssh, .ssh of each profile: configuration, logs, authorized and known hosts, public keys': 'ProgramData\\ssh, .ssh de chaque profil : configuration, journaux, clés autorisées et hôtes connus, clés publiques',
         "Windows's own: pca, SchedLgU.txt, notifications, EventTranscript.db, Panther, Minidump, CrashDumps, custom shims, Syscache, Windows.old, Outlook's forms cache…": 'Ceux de Windows : pca, SchedLgU.txt, notifications, EventTranscript.db, Panther, Minidump, CrashDumps, shims personnalisés, Syscache, Windows.old, cache des formulaires d\'Outlook…',
         'VirtualBox and VMware Workstation configuration and logs, WSL 1 home folders': 'Configuration et journaux de VirtualBox et de VMware Workstation, dossiers personnels de WSL 1',
         'OpenVPN, Proton VPN, Tailscale and WireGuard configuration and logs': "Configuration et journaux d'OpenVPN, Proton VPN, Tailscale et WireGuard",
         'NTUSER.DAT\\Software: SimonTatham\\PuTTY, Martin Prikryl\\WinSCP 2, WinRAR, 7-Zip': 'NTUSER.DAT\\Software : SimonTatham\\PuTTY, Martin Prikryl\\WinSCP 2, WinRAR, 7-Zip',
}
NOTES = {
    "The folders are set in wac.yml; those of the profiles before Vista are among the defaults.":
        "Les dossiers se règlent dans wac.yml ; ceux des profils d'avant Vista sont parmi les valeurs par défaut.",
    "Every string and byte array of min_bytes or more, of an instance or of a class's own defaults.":
        "Toute chaîne et tout tableau d'octets de min_bytes ou plus, d'une instance ou des valeurs par défaut propres d'une classe.",
    "SAM and SECURITY are not walked: their large values are hashes and secrets.":
        "SAM et SECURITY ne sont pas parcourues : leurs valeurs longues sont des condensats et des secrets.",
    "Each product has its own switch. Databases and logs only, not the user's files. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw.":
        "Chaque produit a son interrupteur. Bases et journaux seulement, pas les fichiers de l'utilisateur. Conversion générique : un journal texte, un élément par ligne avec la date qui l'ouvre ; XML, JSON et INI en structure, secrets écartés ; une base ou un binaire listés, gardés bruts.",
    'Each product has its own switch. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw.':
        "Chaque produit a son interrupteur. Conversion générique : un journal texte, un élément par ligne avec la date qui l'ouvre ; XML, JSON et INI en structure, secrets écartés ; une base ou un binaire listés, gardés bruts.",
    'Each product has its own switch. Local stores as the applications keep them, often encrypted; caches included, large. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw.':
        "Chaque produit a son interrupteur. Magasins locaux tels que les applications les gardent, souvent chiffrés ; caches compris, volumineux. Conversion générique : un journal texte, un élément par ligne avec la date qui l'ouvre ; XML, JSON et INI en structure, secrets écartés ; une base ou un binaire listés, gardés bruts.",
    "Each product has its own switch. Paths from KAPE's targets, RustDesk's from its documentation; a witness proves the path is taken, not that every version writes there. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw.":
        "Chaque produit a son interrupteur. Chemins tirés des cibles de KAPE, ceux de RustDesk de sa documentation ; un témoin prouve que le chemin est pris, pas que chaque version y écrit. Conversion générique : un journal texte, un élément par ligne avec la date qui l'ouvre ; XML, JSON et INI en structure, secrets écartés ; une base ou un binaire listés, gardés bruts.",
    'Each source has its own switch. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw.':
        "Chaque source a son interrupteur. Conversion générique : un journal texte, un élément par ligne avec la date qui l'ouvre ; XML, JSON et INI en structure, secrets écartés ; une base ou un binaire listés, gardés bruts.",
    'No private key is taken. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw.':
        "Aucune clé privée n'est prise. Conversion générique : un journal texte, un élément par ligne avec la date qui l'ouvre ; XML, JSON et INI en structure, secrets écartés ; une base ou un binaire listés, gardés bruts.",
    'Each source has its own switch and exists on the versions that write it. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw.':
        "Chaque source a son interrupteur et existe sur les versions qui l'écrivent. Conversion générique : un journal texte, un élément par ligne avec la date qui l'ouvre ; XML, JSON et INI en structure, secrets écartés ; une base ou un binaire listés, gardés bruts.",
    'Each product has its own switch. No virtual disk, no memory. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw.':
        "Chaque produit a son interrupteur. Ni disque virtuel, ni mémoire. Conversion générique : un journal texte, un élément par ligne avec la date qui l'ouvre ; XML, JSON et INI en structure, secrets écartés ; une base ou un binaire listés, gardés bruts.",
    "Each product has its own switch. Tailscale's and WireGuard's paths from their documentation. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw.":
        "Chaque produit a son interrupteur. Chemins de Tailscale et de WireGuard tirés de leur documentation. Conversion générique : un journal texte, un élément par ligne avec la date qui l'ouvre ; XML, JSON et INI en structure, secrets écartés ; une base ou un binaire listés, gardés bruts.",
    'Each product has its own switch. A value named as a password is not emitted, its presence said.':
        "Chaque produit a son interrupteur. Une valeur nommée comme un mot de passe n'est pas émise, sa présence est dite.",
    "Present only on a domain controller. A password stored in a preference is reported, its value not written.": "Présent seulement sur un contrôleur de domaine. Un mot de passe enregistré dans une préférence est signalé, sa valeur n'est pas écrite.",
    "Present only on a domain controller. Its secrets are not read.": "Présent seulement sur un contrôleur de domaine. Ses secrets ne sont pas lus.",
    "Present only where a web server is installed. Also Apache and nginx, found by their service or folder, and the data folders of MySQL, MariaDB and PostgreSQL, taken raw.":
        "Présent seulement là où un serveur web est installé. Aussi Apache et nginx, trouvés par leur service ou leur dossier, et les dossiers de données de MySQL, MariaDB et PostgreSQL, pris bruts.",
    "What a deleted file still holds depends on the disk: a solid-state drive that received TRIM returns zeros for the freed clusters, declared as such, never as the content.":
        "Ce qu'un fichier supprimé garde dépend du disque : un SSD qui a reçu TRIM rend des zéros pour les clusters libérés, déclarés comme tels, jamais comme le contenu.",
    "Still written by Windows 11 (measured, build 26200), though the Timeline is no longer shown. Server editions to be measured.":
        "Toujours écrit par Windows 11 (mesuré, build 26200), bien que la Chronologie n'y soit plus affichée. Éditions serveur à mesurer.",
    "Amcache.hve also on Windows 7 with update KB2952664.": "Amcache.hve aussi sous Windows 7 avec la mise à jour KB2952664.",
    "Server editions to be measured.": "Éditions serveur à mesurer.",
    "Windows XP and Vista: only once PowerShell is installed, absent by default. A user's documents also where User Shell Folders moves them.":
        "Windows XP et Vista : seulement une fois PowerShell installé, absent par défaut. Les documents d'un utilisateur aussi là où User Shell Folders les déplace.",
    "Windows XP keeps no persistent copy: its restore points are folders of their own. Server 2003 catalogs no store (no entry of type 3): its copies are listed, not read.":
        "Windows XP ne garde aucun cliché persistant : ses points de restauration sont des dossiers à part. Server 2003 ne catalogue aucun magasin (pas d'entrée de type 3) : ses clichés sont listés, pas lus.",
    "Before Windows 10, the adapters' hardware addresses are in no documented key of the hives: not given.":
        "Avant Windows 10, les adresses matérielles des cartes ne sont dans aucune clé documentée des ruches : non données.",
    "Before Vista: Documents and Settings\\All Users\\Application Data\\Microsoft\\Network\\Downloader. The queue files measured on Windows 8.1; the earlier versions read as bits_parser (ANSSI) describes them, not measured.":
        "Avant Vista : Documents and Settings\\All Users\\Application Data\\Microsoft\\Network\\Downloader. Les fichiers de file d'attente mesurés sous Windows 8.1 ; les versions antérieures lues comme bits_parser (ANSSI) les décrit, sans mesure.",
    "Server 2012 and 2012 R2 have no built-in Defender; quarantine copied encrypted on every version.":
        "Server 2012 et 2012 R2 n'ont pas de Defender intégré ; la quarantaine est copiée chiffrée sur toutes les versions.",
    "Not part of Windows: present only where Sysmon was installed. Its rules' binary format is not documented: given as stored, with its fingerprint.":
        "Absent de Windows : présent seulement là où Sysmon a été installé. Le format binaire de ses règles n'est pas documenté : donné tel que stocké, avec son empreinte.",
    "The EFI system partition exists only on a machine started by UEFI (Windows 8 and later, some 7 and Vista).":
        "La partition système EFI n'existe que sur une machine démarrée en UEFI (Windows 8 et suivants, certains 7 et Vista).",
    "Present only on a machine joined to Entra ID or with a work account added.":
        "Présent seulement sur une machine inscrite à Entra ID ou portant un compte professionnel.",
    "Each product has its own switch. Paths from KAPE's targets; a witness proves the path is taken, not that every version writes there. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw.":
        "Chaque produit a son interrupteur. Chemins tirés des cibles de KAPE ; un témoin prouve que le chemin est pris, pas que chaque version y écrit. Conversion générique : un journal texte, un élément par ligne avec la date qui l'ouvre ; XML, JSON et INI en structure, secrets écartés ; une base ou un binaire listés, gardés bruts.",
    "Present only where Defender for Endpoint is onboarded; its formats are not documented: copied raw, not converted.":
        "Présent seulement là où Defender for Endpoint est inscrit ; ses formats ne sont pas documentés : copié brut, non converti.",
    "Copied raw: not converted (kernel events in MOF form, providers' manifests).":
        "Copié brut : non converti (événements du noyau au format MOF, manifestes des fournisseurs).",
    "Present only where OneDrive ran; SharePoint list sync's logs (ListSync) left out. Copied raw: not converted.":
        "Présent seulement là où OneDrive a tourné ; journaux de la synchronisation des listes SharePoint (ListSync) écartés. Copié brut : non converti.",
    "Present only on a machine managed by Microsoft Intune, once the management extension was installed.":
        "Présent seulement sur une machine gérée par Microsoft Intune, une fois l'extension de gestion installée.",
    "Off by default: present only where the firewall's logging was switched on.":
        "Désactivé par défaut : présent seulement là où la journalisation du pare-feu a été activée.",
    "Depends on the mail program installed, not on Windows.": "Dépend du logiciel de messagerie installé, non de Windows.",
    "Windows XP: Dr Watson (drwtsn32.log, user.dmp), not collected.": "Windows XP : Dr Watson (drwtsn32.log, user.dmp), non collecté.",
    "Copied raw on every version: not converted.": "Copié brut sur toutes les versions : non converti.",
    "Depends on Office (2010 and later), not on Windows.": "Dépend d'Office (2010 et suivants), non de Windows.",
    "Written by PSReadLine: by default from Windows 10; on Windows 7, 8 and 8.1 once PowerShell 3 or later and PSReadLine are installed. Vista and XP stop at PowerShell 2, which PSReadLine does not run on.":
        "Écrit par PSReadLine : par défaut depuis Windows 10 ; sous Windows 7, 8 et 8.1 une fois PowerShell 3 ou plus et PSReadLine installés. Vista et XP s'arrêtent à PowerShell 2, sur lequel PSReadLine ne fonctionne pas.",
    "Switched off by default on the server editions.": "Désactivé par défaut sur les éditions serveur.",
    "Windows XP keeps the repository in a FS subfolder, MD5 hashes and 4-byte page entries (measured, SP1 and SP3).":
        "Windows XP range le dépôt dans un sous-dossier FS, avec des condensats MD5 et des entrées de page de 4 octets (mesuré, SP1 et SP3).",
    "DestList version 6 measured on build 26200; the custom lists (CustomDestinations) carry no version.":
        "DestList version 6 mesurée sur le build 26200 ; les listes personnalisées (CustomDestinations) ne portent pas de version.",
    "Windows 8 and 8.1 have a header of 0x80 bytes: they are told apart by the tag of their first entry, which is their signature here. Windows 8.1 measured on build 9600. Server 2003 and Vista share their magic: the version picks the form; Vista measured on SP2 x86, Server 2003 on build 3790 x86.":
        "Windows 8 et 8.1 ont un en-tête de 0x80 octets : ils se distinguent par la marque de leur première entrée, qui tient ici lieu de signature. Windows 8.1 mesuré sur le build 9600. Server 2003 et Vista partagent leur signature : la version choisit la forme ; Vista mesuré sur SP2 x86, Server 2003 sur le build 3790 x86.",
    "bcache22.bmc decoded (16 bits per pixel, measured on XP SP1); another .bmc is counted, its tiles not exported.":
        "bcache22.bmc décodé (16 bits par pixel, mesuré sous XP SP1) ; un autre .bmc est compté, ses tuiles non exportées.",
    "Windows XP and Server 2003: events 528 and 682 of Security.evt, not converted. A licensing server's TLSLic.edb is taken raw, not converted.":
        "Windows XP et Server 2003 : événements 528 et 682 de Security.evt, non convertis. Le TLSLic.edb d'un serveur de licences est pris brut, non converti.",
    "Present only where the role is installed; its debug log is off by default. A zone integrated with Active Directory is in the directory: its records are not decoded. Measured on Server 2022.":
        "Présent seulement là où le rôle est installé ; son journal de débogage est éteint par défaut. Une zone intégrée à Active Directory est dans l'annuaire : ses enregistrements ne sont pas décodés. Mesuré sous Server 2022.",
    "Present only where the role is installed. Measured on Server 2022; older versions' dhcp.mdb is read if its tables have the same names.":
        "Présent seulement là où le rôle est installé. Mesuré sous Server 2022 ; le dhcp.mdb des versions antérieures est lu si ses tables portent les mêmes noms.",
    "Present only on a server. Measured on Server 2022 and 2016; on 2016 a past period's database is named with three random characters, without extension.":
        "Présent seulement sur un serveur. Mesuré sous Server 2022 et 2016 ; sous 2016, la base d'une période passée porte un nom de trois caractères aléatoires, sans extension.",
    "Present only where the role is installed. Disks, memory and state are not taken: the disks' paths lead to them. Measured on Server 2022.":
        "Présent seulement là où le rôle est installé. Disques, mémoire et état ne sont pas pris : les chemins des disques y mènent. Mesuré sous Server 2022.",
    "Empty since Windows 10 1803 unless the backup task was switched back on. Copied raw: not converted.":
        "Vide depuis Windows 10 1803, sauf si la tâche de sauvegarde a été réactivée. Copié brut : non converti.",
    "Windows.edb converted with its 7-bit text (Windows 8.1 measured), and Windows 7's layout: its own table and column names, big-endian numbers, obfuscated text (measured); a value compressed otherwise (XPRESS) is said, not decoded. Windows XP: Windows Desktop Search, an optional install.":
        "Windows.edb converti, avec son texte compressé sur 7 bits (mesuré sous Windows 8.1), et la disposition de Windows 7 : ses propres noms de table et de colonnes, ses nombres gros-boutistes, son texte brouillé (mesurés) ; une valeur compressée autrement (XPRESS) est signalée, non décodée. Windows XP : Windows Desktop Search, une installation facultative.",
    "The journal exists only where it was created: always on the system volume from Vista on.":
        "Le journal n'existe que là où il a été créé : toujours sur le volume système à partir de Vista.",
    "They depend on the browsers and editors installed, not on Windows.":
        "Elles dépendent des navigateurs et des éditeurs installés, non de Windows.",
    "Chromium and Firefox depend on the browser installed, not on Windows.":
        "Chromium et Firefox dépendent du navigateur installé, non de Windows.",
    "Windows XP: Search Assistant\\ACMru, not collected.": "Windows XP : Search Assistant\\ACMru, non collecté.",
}
# Words that betray a text left in English.
ENGLISH = re.compile(r"\b(and|the|of|with|raw|values|keys|records|entries|header|layout|files|live|each|"
                     r"browsers|logs|names|strings|copy|file|stream|hive|hives)\b")
LABELS = {
    "EN": {"artefact": "Artefact", "since": "From", "where": "Where", "format": "Format", "decoded": r"Con\-verted",
           "yes": "yes", "no": "no", "expected": "always there from", "caption":
           "One line per form of each artefact: the first Windows that has it, where it lies, its format, and "
           "whether WAC converts that form (a form not converted is collected raw at most)."},
    "FR": {"artefact": "Artefact", "since": "Depuis", "where": "Emplacement", "format": "Format", "decoded": "Converti",
           "yes": "oui", "no": "non", "expected": "toujours présent depuis", "caption":
           "Une ligne par forme de chaque artefact : le premier Windows qui la porte, son emplacement, son format, "
           "et si WAC convertit cette forme (une forme non convertie est au plus collectée brute)."},
}


def french(text):
    """A location or a format, in French."""
    if text in WHOLE:
        return WHOLE[text]
    for english, translated in PHRASES:
        text = text.replace(english, translated)
    return text


def latex(text):
    """A text of the table, safe in LaTeX."""
    out = []
    for c in text:
        out.append({"\\": r"\textbackslash{}", "$": r"\$", "_": r"\_", "&": r"\&", "%": r"\%", "#": r"\#",
                    "{": r"\{", "}": r"\}", "~": r"\textasciitilde{}", "^": r"\textasciicircum{}",
                    "<": r"\textless{}", ">": r"\textgreater{}", "\"": "''"}.get(c, c))
    return "".join(out)


def release(build, releases):
    """The client release a build belongs to, from the dump's own (build, name) pairs."""
    name = None
    for first, label in sorted(releases):
        if build >= first:
            name = label
    return name


def translated(where, form, note):
    """A form's texts in French; stops on a text the dictionary leaves in English."""
    where, form = french(where), french(form)
    if note:
        if note not in NOTES:
            sys.exit(f"note without a French translation: {note}")
        note = NOTES[note]
    for text in (where, form):
        left = ENGLISH.search(re.sub(r"\\[A-Za-z0-9_ .*?<>-]+", " ", text))   # paths and key names are not prose
        if left:
            sys.exit(f"left in English ({left.group(0)}): {text}")
    return where, form, note


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    by_key = {}
    with open(sys.argv[1], encoding="utf-8") as f:
        for line in f:
            cells = line.rstrip("\n").split("\t")
            if len(cells) == 10:
                by_key.setdefault(cells[0], []).append(cells)
    if not by_key:
        sys.exit("no row in the dump")
    releases = {(int(r[4]), r[5]) for forms in by_key.values() for r in forms}
    for language in ("EN", "FR"):
        t = LABELS[language]
        out = ["% Generated by doc/artefact-table.py from sources/artefact_catalogue.cpp — do not edit.",
               r"{\small", r"\begin{longtable}{@{}L{2.8cm}L{2.0cm}L{5.0cm}L{3.3cm}L{1.5cm}@{}}", r"\toprule",
               rf"\textbf{{{t['artefact']}}} & \textbf{{{t['since']}}} & \textbf{{{t['where']}}} & "
               rf"\textbf{{{t['format']}}} & \textbf{{{t['decoded']}}} \\", r"\midrule\endhead"]
        for number, (key, forms) in enumerate(by_key.items()):
            if number:
                out.append(r"\addlinespace")
            note = forms[0][9]
            for i, (_key, _since, _until, _expected, _form_since, form_release, where, form, decoded, _note) in enumerate(forms):
                if language == "FR":
                    where, form, note = translated(where, form, forms[0][9])
                label = rf"\texttt{{{latex(key)}}}" if i == 0 else ""
                out.append(rf"{label} & {latex(form_release)} & \texttt{{{latex(where)}}} & {latex(form)} & "
                           rf"{t['yes'] if decoded == 'yes' else t['no']} \\")
            # Its remark, after its last form: since when its source is always there, and its note.
            remark = []
            expected = int(forms[0][3])
            if expected:
                remark.append(f"{t['expected']} {release(expected, releases) or expected}")
            if note:
                remark.append(note)
            if remark:
                out.append(rf" & \multicolumn{{4}}{{@{{}}L{{12.8cm}}@{{}}}}{{\itshape {latex((' ; ' if language == 'FR' else '; ').join(remark))}}} \\")
        out += [r"\bottomrule", r"\end{longtable}", "}", "", rf"\noindent{{\small {t['caption']}}}", ""]
        path = os.path.join(HERE, f"artefact-table_{language}.tex")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(out))
        print(path, len(by_key), "artefacts,", sum(len(v) for v in by_key.values()), "forms")


if __name__ == "__main__":
    main()
