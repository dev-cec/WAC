/*! \file
 *  \brief The table of the artefacts by version of Windows (see
 *         artefact_catalogue.h).
 */
#include "artefact_catalogue.h"
#include <algorithm>
#include <cwchar>
#include <cwctype>
#include <iterator>
#include <utility>

namespace {

// First build of each release that changed an artefact.
const unsigned XP = 2600, SERVER_2003 = 3790, VISTA = 6000, SEVEN = 7600, EIGHT = 9200, EIGHT_1 = 9600,
               TEN = 10240, TEN_1607 = 14393, TEN_1709 = 16299, TEN_1803 = 17134, TEN_1903 = 18362,
               ELEVEN = 22000,
               SERVER_2008_R2 = 7601, SERVER_2019 = 17763, SERVER_2022 = 20348, SERVER_2025 = 26100;

/* ShimCache of Windows 8 and 8.1: both headers are 0x80 bytes long and
   their first DWORD is no magic number, so the piece is told by the tag of
   its first entry, read as a little-endian number. */
const unsigned SHIMCACHE_00TS = 0x73743030, SHIMCACHE_10TS = 0x73743031;

} // namespace

const std::vector<WindowsRelease>& windowsReleases() {
	static const std::vector<WindowsRelease> releases = {
		{ XP, 2600, false, L"Windows XP" },
		{ VISTA, 6003, false, L"Windows Vista" },
		{ SEVEN, 7601, false, L"Windows 7" },
		{ EIGHT, 9200, false, L"Windows 8" },
		{ EIGHT_1, 9600, false, L"Windows 8.1" },
		{ TEN, 19045, false, L"Windows 10" },
		{ ELEVEN, 26200, false, L"Windows 11" },
		{ SERVER_2003, 3790, true, L"Windows Server 2003" },
		{ 6001, 6003, true, L"Windows Server 2008" },
		{ SEVEN, 7601, true, L"Windows Server 2008 R2" },
		{ EIGHT, 9200, true, L"Windows Server 2012" },
		{ EIGHT_1, 9600, true, L"Windows Server 2012 R2" },
		{ TEN_1607, 14393, true, L"Windows Server 2016" },
		{ 17763, 17763, true, L"Windows Server 2019" },
		{ 20348, 20348, true, L"Windows Server 2022" },
		{ 26100, 26100, true, L"Windows Server 2025" },
	};
	return releases;
}

const std::vector<ArtefactEntry>& artefactCatalogue() {
	static const std::vector<ArtefactEntry> catalogue = {
		{ "activities_cache", TEN_1803, 0, 0,
		  { { TEN_1803, L"Users\\<user>\\AppData\\Local\\ConnectedDevicesPlatform\\<account>\\ActivitiesCache.db", L"SQLite", true } },
		  L"Still written by Windows 11 (measured, build 26200), though the Timeline is no longer shown. Server editions to be measured." },
		{ "amcache", SEVEN, 0, TEN,
		  { { SEVEN, L"Windows\\AppCompat\\Programs\\RecentFileCache.bcf", L"BCF", true },
		    { EIGHT, L"Windows\\AppCompat\\Programs\\Amcache.hve", L"registry hive, File and Programs keys", true },
		    { TEN_1607, L"Windows\\AppCompat\\Programs\\Amcache.hve", L"registry hive, Inventory* keys", true } },
		  L"Amcache.hve also on Windows 7 with update KB2952664." },
		{ "bam", TEN_1709, 0, 0,
		  { { TEN_1709, L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings", L"registry values, FILETIME", true },
		    { TEN_1803, L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings", L"registry values, FILETIME", true } },
		  L"Server editions to be measured." },
		{ "bits", XP, 0, 0,
		  { { XP, L"ProgramData\\Microsoft\\Network\\Downloader\\qmgr0.dat, qmgr1.dat", L"BITS state file", true },
		    { TEN_1709, L"ProgramData\\Microsoft\\Network\\Downloader\\qmgr.db", L"ESE", true } },
		  L"Before Vista: Documents and Settings\\All Users\\Application Data\\Microsoft\\Network\\Downloader. The queue files measured on Windows 8.1; the earlier versions read as bits_parser (ANSSI) describes them, not measured." },
		{ "boot_records", XP, 0, 0,
		  { { XP, L"each physical disk: its first mebibyte, each partition's first 16 sectors; the EFI system partition's files", L"MBR, GPT, boot sectors; FAT", true } },
		  L"The EFI system partition exists only on a machine started by UEFI (Windows 8 and later, some 7 and Vista)." },
		{ "browser_extensions", XP, 0, 0,
		  { { XP, L"Chromium browsers: Secure Preferences, Preferences, Extensions\\<id>\\<version>\\manifest.json; Firefox: extensions.json; "
		          L"VS Code, VSCodium, Cursor: .<editor>\\extensions\\extensions.json", L"JSON", true } },
		  L"They depend on the browsers and editors installed, not on Windows." },
		{ "cloud_identity", TEN, 0, 0,
		  { { TEN, L"SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin, NTUSER.DAT\\…\\WorkplaceJoin; TokenBroker, AAD.BrokerPlugin of each profile", L"registry keys; token caches copied encrypted", true } },
		  L"Present only on a machine joined to Entra ID or with a work account added." },
		{ "defender", EIGHT, 0, 0,
		  { { EIGHT, L"ProgramData\\Microsoft\\Windows Defender\\Support\\MPLog-*.log", L"UTF-16 text", true },
		    { TEN_1903, L"ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\Service\\DetectionHistory", L"DetectionHistory records", true } },
		  L"Server 2012 and 2012 R2 have no built-in Defender; quarantine copied encrypted on every version." },
		{ "defender_configuration", VISTA, 0, 0,
		  { { VISTA, L"SOFTWARE\\Microsoft\\Windows Defender, SOFTWARE\\Policies\\Microsoft\\Windows Defender", L"registry values", true } }, L"" },
		{ "defender_endpoint", TEN, 0, 0,
		  { { TEN, L"ProgramData\\Microsoft\\Windows Defender Advanced Threat Protection", L"files, raw copy", false } },
		  L"Present only where Defender for Endpoint is onboarded; its formats are not documented: copied raw, not converted." },
		{ "deleted_files", XP, 0, 0,
		  { { XP, L"$MFT, $Bitmap, $I30, free clusters; FAT and exFAT volumes", L"NTFS 3.1 file records, data runs, index blocks; FAT directory entries; PE, ZIP, PDF carved", true } },
		  L"What a deleted file still holds depends on the disk: a solid-state drive that received TRIM returns zeros for the freed clusters, declared as such, never as the content." },
		{ "devices", XP, 0, 0,
		  { { XP, L"SYSTEM\\CurrentControlSet\\Enum\\USB, SCSI", L"registry keys", true },
		    { VISTA, L"…and SOFTWARE\\Microsoft\\Windows Portable Devices, device properties with dates (Windows 8)", L"registry keys", true } }, L"" },
		{ "dpapi_master_keys", XP, 0, 0,
		  { { XP, L"<profile>\\Application Data\\Microsoft\\Protect\\<SID>", L"master key file, version 2", true },
		    { VISTA, L"Users\\<user>\\AppData\\Roaming\\Microsoft\\Protect\\<SID>", L"master key file, version 2", true } }, L"" },
		{ "emails", XP, 0, 0,
		  { { XP, L"Outlook PST and OST, Thunderbird mbox, in each profile", L"PST/OST (ANSI and Unicode), mbox", true } },
		  L"Depends on the mail program installed, not on Windows." },
		{ "error_reports", VISTA, 0, 0,
		  { { VISTA, L"ProgramData\\Microsoft\\Windows\\WER, Users\\<user>\\AppData\\Local\\Microsoft\\Windows\\WER", L"Report.wer, UTF-16 text", true } },
		  L"Windows XP: Dr Watson (drwtsn32.log, user.dmp), not collected." },
		{ "etw_logs", VISTA, 0, 0,
		  { { VISTA, L"Windows\\System32\\LogFiles\\WMI, Windows\\System32\\WDI, Windows\\Logs, ProgramData\\Microsoft\\Diagnosis\\ETLLogs", L"ETL trace files, raw copy", false } },
		  L"Copied raw: not converted (kernel events in MOF form, providers' manifests)." },
		{ "event_log_configuration", XP, 0, XP,
		  { { XP, L"SYSTEM\\CurrentControlSet\\Services\\EventLog; the PowerShell logging policy: SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell, Policies\\Microsoft\\PowerShellCore", L"registry keys", true },
		    { VISTA, L"…and SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels, Control\\WMI\\Autologger", L"registry keys", true } }, L"" },
		{ "events", XP, 0, XP,
		  { { XP, L"Windows\\System32\\config\\*.evt", L"EVT (LfLe records)", true },
		    { VISTA, L"Windows\\System32\\winevt\\Logs\\*.evtx", L"EVTX, binary XML", true } }, L"" },
		{ "explorer_recent_docs", XP, 0, 0,
		  { { XP, L"NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs", L"MRUListEx and shell items", true } }, L"" },
		{ "fat_volumes", XP, 0, 0,
		  { { XP, L"FAT12, FAT16, FAT32 volumes", L"FAT directory entries", true },
		    { VISTA, L"…and exFAT volumes (Vista SP1; XP with KB955704)", L"exFAT directory entries", true } }, L"" },
		{ "file_headers", XP, 0, 0,
		  { { XP, L"each file of \\Users, \\ProgramData, \\Windows\\Temp, \\$Recycle.Bin, \\Documents and Settings, \\RECYCLER of every fixed NTFS volume", L"first 64 bytes, read raw", true } },
		  L"The folders are set in wac.yml; those of the profiles before Vista are among the defaults." },
		{ "firewall", XP, 0, 0,
		  { { XP, L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy (XP SP2)", L"registry values, profiles and port lists", true },
		    { VISTA, L"…\\FirewallPolicy\\FirewallRules", L"registry values, rule strings v2.x", true } }, L"" },
		{ "firewall_log", XP, 0, 0,
		  { { XP, L"Windows\\pfirewall.log (XP SP2), or the profile's LogFilePath", L"W3C text, local time", true },
		    { VISTA, L"Windows\\System32\\LogFiles\\Firewall\\pfirewall.log, or the profile's LogFilePath", L"W3C text, local time; process since Windows 10", true } },
		  L"Off by default: present only where the firewall's logging was switched on." },
		{ "hosts", XP, 0, XP,
		  { { XP, L"Windows\\System32\\drivers\\etc\\hosts", L"text", true } }, L"" },
		{ "installed_programs", XP, 0, XP,
		  { { XP, L"SOFTWARE and NTUSER.DAT …\\CurrentVersion\\Uninstall, Installer\\UserData", L"registry keys", true } }, L"" },
		{ "internet_settings", XP, 0, 0,
		  { { XP, L"NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", L"registry values", true } }, L"" },
		{ "intune_logs", TEN, 0, 0,
		  { { TEN, L"ProgramData\\Microsoft\\IntuneManagementExtension\\Logs\\*.log", L"CMTrace text, local time", true } },
		  L"Present only on a machine managed by Microsoft Intune, once the management extension was installed." },
		{ "jump_lists", SEVEN, 0, 0,
		  { { SEVEN, L"Users\\<user>\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations, CustomDestinations", L"OLE compound file, DestList version 1", true, { 1 } },
		    { TEN, L"the same folders", L"OLE compound file, DestList version 3 and 4", true, { 3, 4 } },
		    { ELEVEN, L"the same folders", L"OLE compound file, DestList version 6", true, { 6 } } },
		  L"DestList version 6 measured on build 26200; the custom lists (CustomDestinations) carry no version." },
		{ "known_networks", VISTA, 0, 0,
		  { { VISTA, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList", L"registry keys, SYSTEMTIME dates", true } }, L"" },
		{ "local_groups", XP, 0, XP,
		  { { XP, L"SAM\\SAM\\Domains\\Builtin\\Aliases", L"SAM alias records", true } }, L"" },
		{ "log_file", XP, 0, 0,
		  { { XP, L"$LogFile", L"NTFS log, raw copy", false },
		    { VISTA, L"…and $Extend\\$RmMetadata\\$TxfLog", L"transactional NTFS log, raw copy", false } }, L"Copied raw on every version: not converted." },
		{ "mft", XP, 0, 0,
		  { { XP, L"$MFT", L"NTFS 3.1 file records", true } }, L"" },
		{ "mounted_devices", XP, 0, XP,
		  { { XP, L"SYSTEM\\MountedDevices", L"registry values", true } }, L"" },
		{ "mount_points", XP, 0, 0,
		  { { XP, L"NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2", L"registry keys", true } }, L"" },
		{ "mru", XP, 0, 0,
		  { { XP, L"NTUSER.DAT …\\Explorer\\ComDlg32\\OpenSaveMRU, LastVisitedMRU", L"MRUList and strings", true },
		    { VISTA, L"NTUSER.DAT …\\Explorer\\ComDlg32\\OpenSavePidlMRU, LastVisitedPidlMRU", L"MRUListEx and shell items", true } }, L"" },
		{ "mru_apps", XP, 0, 0,
		  { { XP, L"NTUSER.DAT …\\Explorer\\ComDlg32\\LastVisitedMRU", L"MRUList and strings", true },
		    { VISTA, L"NTUSER.DAT …\\Explorer\\ComDlg32\\LastVisitedPidlMRU", L"MRUListEx and shell items", true } }, L"" },
		{ "muicache", XP, 0, 0,
		  { { XP, L"NTUSER.DAT\\Software\\Microsoft\\Windows\\ShellNoRoam\\MUICache", L"registry values", true },
		    { VISTA, L"UsrClass.dat\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", L"registry values", true } }, L"" },
		{ "network", XP, 0, 0,
		  { { XP, L"live: TCP/IP tables and DNS client cache of the running system", L"observation", true } }, L"" },
		{ "network_configuration", XP, 0, XP,
		  { { XP, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces, Control\\Network", L"registry values", true },
		    { TEN, L"…and Control\\NetworkSetup2\\Interfaces\\<guid>\\Kernel: hardware addresses", L"registry values", true } },
		  L"Before Windows 10, the adapters' hardware addresses are in no documented key of the hives: not given." },
		{ "network_shares", XP, 0, 0,
		  { { XP, L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Shares", L"registry values, security descriptors", true } }, L"" },
		{ "ntfs_volumes", XP, 0, 0,
		  { { XP, L"$Boot, $Extend\\$UsnJrnl:$Max", L"NTFS boot sector, journal header", true } }, L"" },
		{ "office_trust_records", XP, 0, 0,
		  { { XP, L"NTUSER.DAT\\Software\\Microsoft\\Office\\<version>\\<program>\\Security\\Trusted Documents\\TrustRecords", L"registry values", true } },
		  L"Depends on Office (2010 and later), not on Windows." },
		{ "onedrive", SEVEN, 0, 0,
		  { { SEVEN, L"Users\\<user>\\AppData\\Local\\Microsoft\\OneDrive\\logs and settings", L"ODL logs, sync database, raw copy", false } },
		  L"Present only where OneDrive ran; SharePoint list sync's logs (ListSync) left out. Copied raw: not converted." },
		{ "operating_system", XP, 0, XP,
		  { { XP, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion, SYSTEM\\…\\Control", L"registry values", true } }, L"" },
		{ "persistence", XP, 0, XP,
		  { { XP, L"SOFTWARE, SYSTEM and NTUSER.DAT: IFEO, AppInit_DLLs, Winlogon, LSA, Active Setup…", L"registry values", true } }, L"" },
		{ "powershell_history", SEVEN, 0, 0,
		  { { SEVEN, L"Users\\<user>\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt", L"UTF-8 text", true } },
		  L"Written by PSReadLine: by default from Windows 10; on Windows 7, 8 and 8.1 once PowerShell 3 or later and PSReadLine are installed. Vista and XP stop at PowerShell 2, which PSReadLine does not run on." },
		{ "powershell_profiles", XP, 0, 0,
		  { { XP, L"Windows\\System32\\WindowsPowerShell\\v1.0\\*profile.ps1, Windows\\SysWOW64\\WindowsPowerShell\\v1.0, Users\\<user>\\Documents\\WindowsPowerShell", L"PowerShell script", true },
		    { SEVEN, L"…and Program Files\\PowerShell\\<version>, Users\\<user>\\Documents\\PowerShell", L"PowerShell script", true } },
		  L"Windows XP and Vista: only once PowerShell is installed, absent by default. A user's documents also where User Shell Folders moves them." },
		{ "prefetch", XP, 0, 0,
		  { { XP, L"Windows\\Prefetch\\*.pf", L"SCCA version 17", true, { 17 } },
		    { VISTA, L"Windows\\Prefetch\\*.pf", L"SCCA version 23", true, { 23 } },
		    { EIGHT, L"Windows\\Prefetch\\*.pf", L"SCCA version 26", true, { 26 } },
		    { TEN, L"Windows\\Prefetch\\*.pf", L"SCCA version 30 and 31, compressed (MAM)", true, { 30, 31 } } },
		  L"Switched off by default on the server editions." },
		{ "processes", XP, 0, 0,
		  { { XP, L"live: processes of the running system", L"observation", true } }, L"" },
		{ "program_usage", XP, 0, 0,
		  { { XP, L"NTUSER.DAT …\\AppCompatFlags\\Layers", L"registry values", true },
		    { VISTA, L"…and AppCompatFlags\\Compatibility Assistant\\Store, Explorer\\Taskband", L"registry values", true },
		    { TEN_1903, L"…and Explorer\\FeatureUsage, Search\\JumplistData", L"registry values", true } }, L"" },
		{ "rdp_client", XP, 0, 0,
		  { { XP, L"NTUSER.DAT\\Software\\Microsoft\\Terminal Server Client; …\\Terminal Server Client\\Cache\\bcache*.bmc", L"registry values; BMC bitmap cache", true },
		    { SEVEN, L"…and Cache\\Cache????.bin", L"BIN bitmap cache", true } },
		  L"bcache22.bmc decoded (16 bits per pixel, measured on XP SP1); another .bmc is counted, its tiles not exported." },
		{ "rdp_server", VISTA, 0, 0,
		  { { VISTA, L"Security.evtx, TerminalServices-LocalSessionManager and RemoteConnectionManager logs", L"EVTX events", true } },
		  L"Windows XP and Server 2003: events 528 and 682 of Security.evt, not converted. A licensing server's TLSLic.edb is taken raw, not converted." },
		{ "recent_documents", XP, 0, 0,
		  { { XP, L"<profile>\\Recent\\*.lnk", L"shell link", true },
		    { VISTA, L"Users\\<user>\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\*.lnk", L"shell link", true } }, L"" },
		{ "recycle_bin", XP, 0, 0,
		  { { XP, L"RECYCLER\\<SID>\\INFO2", L"INFO2 records, version 5", true, { 5 } },
		    { VISTA, L"$Recycle.Bin\\<SID>\\$I*", L"$I version 1", true, { 1 } },
		    { TEN, L"$Recycle.Bin\\<SID>\\$I*", L"$I version 2", true, { 2 } } }, L"" },
		{ "registry_backups", XP, 0, 0,
		  { { XP, L"Windows\\repair", L"registry hives", false },
		    { VISTA, L"Windows\\System32\\config\\RegBack", L"registry hives, raw copy", false } },
		  L"Empty since Windows 10 1803 unless the backup task was switched back on. Copied raw: not converted." },
		{ "registry_large_values", XP, 0, 0,
		  { { XP, L"SYSTEM, SOFTWARE, DEFAULT, each profile's NTUSER.DAT and UsrClass.dat: every value of min_bytes or more", L"registry values", true } },
		  L"SAM and SECURITY are not walked: their large values are hashes and secrets." },
		{ "root_certificates", XP, 0, XP,
		  { { XP, L"SOFTWARE and NTUSER.DAT …\\SystemCertificates\\Root, AuthRoot", L"certificate blobs", true } }, L"" },
		{ "run_keys", XP, 0, XP,
		  { { XP, L"SOFTWARE and NTUSER.DAT …\\CurrentVersion\\Run, RunOnce", L"registry values", true } }, L"" },
		{ "run_mru", XP, 0, 0,
		  { { XP, L"NTUSER.DAT …\\Explorer\\RunMRU", L"REG_SZ values a, b… in the order of MRUList, each ending with \\1", true } },
		  L"" },
		{ "scheduled_tasks", XP, 0, VISTA,
		  { { XP, L"Windows\\Tasks\\*.job", L"JOB binary", true },
		    { VISTA, L"Windows\\System32\\Tasks, SOFTWARE …\\Schedule\\TaskCache", L"XML, registry values", true } }, L"" },
		{ "search_index", VISTA, 0, 0,
		  { { VISTA, L"ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb", L"ESE", true },
		    { ELEVEN, L"…\\Windows\\Windows.db, Windows-gather.db", L"SQLite", true } },
		  L"Windows.edb converted with its 7-bit text (Windows 8.1 measured), and Windows 7's layout: its own table and column names, big-endian numbers, obfuscated text (measured); a value compressed otherwise (XPRESS) is said, not decoded. Windows XP: Windows Desktop Search, an optional install." },
		{ "security", XP, 0, XP,
		  { { XP, L"SECURITY hive: Policy\\Secrets, Cache, PolAdtEv", L"registry values", true } }, L"" },
		{ "security_descriptors", XP, 0, 0,
		  { { XP, L"$Secure:$SDS", L"NTFS security descriptor stream", true } }, L"" },
		{ "services", XP, 0, XP,
		  { { XP, L"SYSTEM\\CurrentControlSet\\Services", L"registry keys", true } }, L"" },
		{ "sessions", XP, 0, 0,
		  { { XP, L"live: logon sessions of the running system", L"observation", true } }, L"" },
		{ "setupapi", XP, 0, XP,
		  { { XP, L"Windows\\setupapi.log", L"text, XP layout", true },
		    { VISTA, L"Windows\\INF\\setupapi.dev.log", L"text, sections", true } }, L"" },
		{ "shadow_copies", VISTA, 0, 0,
		  { { VISTA, L"System Volume Information\\{3808876b-c176-4e48-b7ae-04046e6cc752}, {GUID}{3808876b-…}", L"VSS catalog and stores, 16 KiB blocks", true } },
		  L"Windows XP keeps no persistent copy: its restore points are folders of their own. Server 2003 catalogs no store (no entry of type 3): its copies are listed, not read." },
		{ "shellbags", XP, 0, 0,
		  { { XP, L"NTUSER.DAT\\Software\\Microsoft\\Windows\\Shell and ShellNoRoam", L"BagMRU shell items", true },
		    { VISTA, L"UsrClass.dat\\Local Settings\\Software\\Microsoft\\Windows\\Shell, and NTUSER.DAT", L"BagMRU shell items", true } }, L"" },
		{ "shimcache", XP, 0, XP,
		  { { XP, L"SYSTEM\\…\\Control\\Session Manager\\AppCompatibility\\AppCompatCache", L"header 0xDEADBEEF, 96 entries", true, { 0xDEADBEEF } },
		    { SERVER_2003, L"SYSTEM\\…\\Control\\Session Manager\\AppCompatCache\\AppCompatCache", L"header 0xBADC0FFE, the file's size", true, { 0xBADC0FFE } },
		    { VISTA, L"the same value", L"header 0xBADC0FFE, entries of 24 or 32 bytes", true, { 0xBADC0FFE } },
		    { SEVEN, L"the same value", L"header 0xBADC0FEE", true, { 0xBADC0FEE } },
		    { EIGHT, L"the same value", L"header 0x80, entries \"00ts\"", true, { SHIMCACHE_00TS } },
		    { EIGHT_1, L"the same value", L"header of 0x80 bytes starting with 0, entries \"10ts\"", true, { SHIMCACHE_10TS } },
		    { TEN, L"the same value", L"header 0x30 or 0x34, entries \"10ts\"", true, { 0x30, 0x34 } } },
		  L"Windows 8 and 8.1 have a header of 0x80 bytes: they are told apart by the tag of their first entry, which is their signature here. Windows 8.1 measured on build 9600. Server 2003 and Vista share their magic: the version picks the form; Vista measured on SP2 x86, Server 2003 on build 3790 x86." },
		{ "shortcuts", XP, 0, 0,
		  { { XP, L"Start menu, desktops, Quick Launch of each profile and of All Users", L"shell link", true } }, L"" },
		{ "srum", EIGHT, 0, EIGHT,
		  { { EIGHT, L"Windows\\System32\\sru\\SRUDB.dat", L"ESE", true } }, L"" },
		{ "startup_folders", XP, 0, 0,
		  { { XP, L"Start Menu\\Programs\\Startup of each profile and of All Users", L"files", true } }, L"" },
		{ "sysmon", SEVEN, 0, 0,
		  { { SEVEN, L"SYSTEM\\CurrentControlSet\\Services\\<Sysmon driver>\\Parameters, its ArchiveDirectory", L"registry keys; Rules as stored", true } },
		  L"Not part of Windows: present only where Sysmon was installed. Its rules' binary format is not documented: given as stored, with its fingerprint." },
		{ "thumbcache", XP, 0, 0,
		  { { XP, L"Thumbs.db in each folder", L"OLE compound file", true },
		    { VISTA, L"Users\\<user>\\AppData\\Local\\Microsoft\\Windows\\Explorer\\thumbcache_*.db", L"CMMM, Vista layout", true, { 0x14 } },
		    { SEVEN, L"the same folder", L"CMMM, Windows 7 layout", true, { 0x15 } },
		    { EIGHT, L"the same folder, with iconcache_*.db", L"CMMM, Windows 8 and later layout", true, { 0x1E, 0x1F, 0x20 } } }, L"" },
		{ "typed_paths", VISTA, 0, 0,
		  { { VISTA, L"NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", L"registry values", true } }, L"" },
		{ "usbstor", XP, 0, 0,
		  { { XP, L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR", L"registry keys", true },
		    { EIGHT, L"…with the device properties' dates (first install, last connection, last removal)", L"registry keys, FILETIME", true } }, L"" },
		{ "userassist", XP, 0, 0,
		  { { XP, L"NTUSER.DAT …\\Explorer\\UserAssist\\{5E6AB780-…}, {75048700-…}", L"ROT13 names, 16-byte values", true },
		    { SEVEN, L"NTUSER.DAT …\\Explorer\\UserAssist\\{CEBFF5CD-…}, {F4E57C4B-…}", L"ROT13 names, 72-byte values", true } }, L"" },
		{ "users", XP, 0, XP,
		  { { XP, L"SAM\\SAM\\Domains\\Account\\Users", L"F and V records, hashes under RC4 (boot key)", true },
		    { TEN_1607, L"the same keys", L"F and V records, hashes under AES", true } }, L"" },
		{ "user_shell_folders", XP, 0, 0,
		  { { XP, L"NTUSER.DAT …\\Explorer\\User Shell Folders", L"registry values", true } }, L"" },
		{ "usn_journal", XP, 0, 0,
		  { { XP, L"$Extend\\$UsnJrnl:$J", L"USN_RECORD_V2", true },
		    { EIGHT, L"the same stream", L"USN_RECORD_V2, V3 (128-bit references)", true },
		    { EIGHT_1, L"the same stream", L"USN_RECORD_V2, V3, V4 (range tracking)", true } },
		  L"The journal exists only where it was created: always on the system volume from Vista on." },
		{ "web_client", XP, 0, 0,
		  { { XP, L"Internet Explorer 5 to 9: index.dat of History, cache, cookies, downloads", L"MSIE Cache File 5.2", true },
		    { EIGHT, L"Internet Explorer 10 and 11, Edge Legacy: …\\WebCache\\WebCacheV01.dat", L"ESE", true },
		    { TEN, L"…and Chromium browsers, Firefox: History, places.sqlite, session files", L"SQLite, SNSS, mozLz4", true } },
		  L"Chromium and Firefox depend on the browser installed, not on Windows." },
		{ "active_directory", SERVER_2003, 0, 0,
		  { { SERVER_2003, L"Windows\\NTDS\\ntds.dit and its logs", L"ESE, records of the pre-Vista format", false, {}, L"Windows\\NTDS\\ntds.dit" },
		    { VISTA, L"ntds.dit and its logs, where Services\\NTDS\\Parameters says", L"ESE; columns named by the schema it holds", true } },
		  L"Present only on a domain controller. Its secrets are not read." },
		{ "group_policies", SERVER_2003, 0, 0,
		  { { SERVER_2003, L"SYSVOL\\domain, where Services\\Netlogon\\Parameters says", L"GPT.INI, Registry.pol, scripts.ini, XML of the preferences, GptTmpl.inf", true, {}, L"Windows\\SYSVOL\\domain" } },
		  L"Present only on a domain controller. A password stored in a preference is reported, its value not written." },
		{ "dns_server", SERVER_2003, 0, 0,
		  { { SERVER_2003, L"SYSTEM\\CurrentControlSet\\Services\\DNS\\Parameters, SOFTWARE\\...\\DNS Server\\Zones, Windows\\System32\\dns", L"registry values, RFC 1035 master files, debug log text", true, {}, L"Windows\\System32\\dns\\cache.dns" } },
		  L"Present only where the role is installed; its debug log is off by default. A zone integrated with Active Directory is in the directory: its records are not decoded. Measured on Server 2022." },
		{ "dhcp_server", SERVER_2003, 0, 0,
		  { { SERVER_2003, L"Windows\\System32\\dhcp, or where Services\\DHCPServer\\Parameters says: dhcp.mdb and its logs, DhcpSrvLog-*.log", L"ESE, comma-separated text", true, {}, L"Windows\\System32\\dhcp\\dhcp.mdb" } },
		  L"Present only where the role is installed. Measured on Server 2022; older versions' dhcp.mdb is read if its tables have the same names." },
		{ "antivirus", XP, 0, 0,
		  { { XP, L"Logs, reports and quarantine indexes of 21 antivirus products, under ProgramData and each profile", L"text logs, XML, JSON, INI; databases and binaries", true } },
		  L"Each product has its own switch. Paths from KAPE's targets; a witness proves the path is taken, not that every version writes there. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw." },
		{ "cloud_storage", XP, 0, 0,
		  { { XP, L"Metadata of Box, Dropbox, Google Drive, pCloud and SugarSync in each profile", L"text logs, XML, JSON, INI; databases and binaries", true } },
		  L"Each product has its own switch. Databases and logs only, not the user's files. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw." },
		{ "file_transfer", XP, 0, 0,
		  { { XP, L"FileZilla, FreeFileSync, TeraCopy and WinSCP settings and logs in each profile", L"text logs, XML, JSON, INI; databases and binaries", true } },
		  L"Each product has its own switch. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw." },
		{ "messaging", XP, 0, 0,
		  { { XP, L"Discord, Cisco Jabber, Mattermost, Signal, Skype, Slack, Teams, Telegram, Viber, WhatsApp and Zoom in each profile", L"text logs, XML, JSON, INI; databases and binaries", true } },
		  L"Each product has its own switch. Local stores as the applications keep them, often encrypted; caches included, large. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw." },
		{ "remote_administration", XP, 0, 0,
		  { { XP, L"Logs and settings of 15 remote administration tools, under ProgramData, Program Files and each profile", L"text logs, XML, JSON, INI; databases and binaries", true } },
		  L"Each product has its own switch. Paths from KAPE's targets, RustDesk's from its documentation; a witness proves the path is taken, not that every version writes there. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw." },
		{ "server_applications", XP, 0, 0,
		  { { XP, L"SQL Server's ERRORLOG, Exchange Server's logs, FileZilla Server, Confluence, ManageEngine", L"text logs, XML, JSON, INI; databases and binaries", true } },
		  L"Each product has its own switch. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw." },
		{ "server_logs", XP, 0, 0,
		  { { XP, L"Windows\\System32\\CertLog, Windows\\debug (netlogon, NetSetup, dcpromo), LogFiles\\IN*.log, Windows\\Tracing", L"text logs, XML, JSON, INI; databases and binaries", true } },
		  L"Each source has its own switch. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw." },
		{ "ssh", XP, 0, 0,
		  { { XP, L"ProgramData\\ssh, .ssh of each profile: configuration, logs, authorized and known hosts, public keys", L"text logs, XML, JSON, INI; databases and binaries", true } },
		  L"No private key is taken. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw." },
		{ "system_traces", XP, 0, 0,
		  { { XP, L"Windows's own: pca, SchedLgU.txt, notifications, EventTranscript.db, Panther, Minidump, CrashDumps, custom shims, Syscache, Windows.old, Outlook's forms cache…", L"text logs, XML, JSON, INI; databases and binaries", true } },
		  L"Each source has its own switch and exists on the versions that write it. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw." },
		{ "virtualisation", XP, 0, 0,
		  { { XP, L"VirtualBox and VMware Workstation configuration and logs, WSL 1 home folders", L"text logs, XML, JSON, INI; databases and binaries", true } },
		  L"Each product has its own switch. No virtual disk, no memory. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw." },
		{ "vpn", XP, 0, 0,
		  { { XP, L"OpenVPN, Proton VPN, Tailscale and WireGuard configuration and logs", L"text logs, XML, JSON, INI; databases and binaries", true } },
		  L"Each product has its own switch. Tailscale's and WireGuard's paths from their documentation. Converted generically: a text log one element per line with the time it starts with, XML, JSON and INI as their structure, secrets left out; a database or binary listed, kept raw." },
		{ "application_registry", XP, 0, 0,
		  { { XP, L"NTUSER.DAT\\Software: SimonTatham\\PuTTY, Martin Prikryl\\WinSCP 2, WinRAR, 7-Zip", L"registry values", true } },
		  L"Each product has its own switch. A value named as a password is not emitted, its presence said." },
		{ "user_access_log", EIGHT, 0, 0,
		  { { EIGHT, L"Windows\\System32\\LogFiles\\Sum, every file: SystemIdentity.mdb, Current.mdb, a past period's database and their logs", L"ESE; dates as FILETIME in columns declared DateTime", true } },
		  L"Present only on a server. Measured on Server 2022 and 2016; on 2016 a past period's database is named with three random characters, without extension." },
		{ "hyperv", VISTA, 0, 0,
		  { { VISTA, L"ProgramData\\Microsoft\\Windows\\Hyper-V\\Virtual Machines\\*.xml", L"XML, collected raw", false, {}, L"ProgramData\\Microsoft\\Windows\\Hyper-V\\Virtual Machines" },
		    { TEN_1607, L"ProgramData\\Microsoft\\Windows\\Hyper-V: data.vmcx, Virtual Machines, Virtual Machines Cache and Snapshots\\*.vmcx", L"undocumented binary: key and text value pairs", true, {}, L"ProgramData\\Microsoft\\Windows\\Hyper-V\\data.vmcx" } },
		  L"Present only where the role is installed. Disks, memory and state are not taken: the disks' paths lead to them. Measured on Server 2022." },
		{ "web_server", XP, 0, 0,
		  { { XP, L"IIS 5.1 and 6: Windows\\System32\\inetsrv\\MetaBase.xml, W3SVC<n> logs", L"IIS metabase XML", false, {},
		      L"Windows\\System32\\inetsrv\\MetaBase.xml" },
		    { VISTA, L"IIS 7 and later: Windows\\System32\\inetsrv\\config\\applicationHost.config, inetpub\\logs\\LogFiles, each site's web.config and SQLite databases", L"XML; W3C text, UTC; SQLite", true } },
		  L"Present only where a web server is installed. Also Apache and nginx, found by their service or folder, and the data folders of MySQL, MariaDB and PostgreSQL, taken raw." },
		{ "wmi", XP, 0, XP,
		  { { XP, L"Windows\\System32\\wbem\\Repository\\FS", L"CIM repository of Windows XP (INDEX.BTR, OBJECTS.DATA, MAPPING, in FS)", true },
		    { VISTA, L"Windows\\System32\\wbem\\Repository", L"CIM repository (INDEX.BTR, OBJECTS.DATA, MAPPING)", true } },
		  L"Windows XP keeps the repository in a FS subfolder, MD5 hashes and 4-byte page entries (measured, SP1 and SP3)." },
		{ "wmi_large_values", XP, 0, XP,
		  { { XP, L"Windows\\System32\\wbem\\Repository\\FS", L"CIM repository of Windows XP (INDEX.BTR, OBJECTS.DATA, MAPPING, in FS)", true },
		    { VISTA, L"Windows\\System32\\wbem\\Repository", L"CIM repository (INDEX.BTR, OBJECTS.DATA, MAPPING)", true } },
		  L"Every string and byte array of min_bytes or more, of an instance or of a class's own defaults." },
		{ "word_wheel_query", SEVEN, 0, 0,
		  { { SEVEN, L"NTUSER.DAT …\\Explorer\\WordWheelQuery", L"MRUListEx and UTF-16 strings", true } },
		  L"Windows XP: Search Assistant\\ACMru, not collected." },
		{ "zone_identifiers", XP, 0, 0,
		  { { XP, L"<file>:Zone.Identifier (XP SP2)", L"alternate data stream, INI text", true } }, L"" },
	};
	return catalogue;
}

bool classicEventLogs(const WindowsVersion& version) {
	return version.build != 0 && version.build < VISTA;
}

bool validatedByTestCycle(const WindowsVersion& version) {
	if (!version.server) return true;
	/* The server builds the full cycle passed on, 2026-10-30 and 31: 2003
	   (Enterprise x86, the cycle of XP), 2008 R2, 2012, 2012 R2, 2016, 2019,
	   2022 and 2025 with their interface; Server Core on 2022 only. Server
	   2008 and a later server are not. */
	static const unsigned MEASURED[] = { SERVER_2003, SERVER_2008_R2, EIGHT, EIGHT_1, TEN_1607, SERVER_2019, SERVER_2022,
	                                     SERVER_2025 };
	if (version.serverCore) return version.build == SERVER_2022;
	return std::find(std::begin(MEASURED), std::end(MEASURED), version.build) != std::end(MEASURED);
}

const WindowsRelease& releaseOf(const WindowsVersion& version, bool& known) {
	const std::vector<WindowsRelease>& releases = windowsReleases();
	const WindowsRelease* found = nullptr;
	const WindowsRelease* last = nullptr;
	const WindowsRelease* first = nullptr;
	for (const WindowsRelease& r : releases) {
		if (r.server != version.server) continue;
		if (!first) first = &r;
		last = &r;
		if (version.build >= r.firstBuild) found = &r;
	}
	// The families are never empty: RELEASES holds clients and servers.
	if (!found) found = first;
	known = version.build >= first->firstBuild && version.build <= last->lastBuild;
	return *found;
}

const ArtefactEntry* artefactEntry(const std::string& key) {
	for (const ArtefactEntry& e : artefactCatalogue())
		if (key == e.key) return &e;
	return nullptr;
}

Availability availabilityOf(const std::string& key, const WindowsVersion& version) {
	const ArtefactEntry* entry = artefactEntry(key);
	if (!entry || version.build == 0) return Availability::Present;
	if (version.build < entry->sinceBuild) return Availability::AbsentFromThisVersion;
	if (entry->untilBuild != 0 && version.build >= entry->untilBuild) return Availability::AbsentFromThisVersion;
	return Availability::Present;
}

std::vector<std::string> absentAmong(const std::vector<std::string>& asked, const WindowsVersion& version) {
	std::vector<std::string> absent;
	for (const std::string& key : asked)
		if (availabilityOf(key, version) == Availability::AbsentFromThisVersion) absent.push_back(key);
	return absent;
}

namespace {
/*! The first server build on which every source a client always has was
 *  measured present: Windows Server 2022 (build 20348; the 20 "expected"
 *  artefacts all collected, with its graphical interface on 2026-10-30, as
 *  a Server Core installation on 2026-10-31 — none of them is Explorer's).
 *  An older server is not measured yet: there, a source not found stays a
 *  plain absence, never a trace. */
const unsigned SERVER_EXPECTED_SINCE_BUILD = SERVER_2022;
}

bool expectedOn(const std::string& key, const WindowsVersion& version) {
	const ArtefactEntry* entry = artefactEntry(key);
	const bool measuredEdition = !version.server || version.build >= SERVER_EXPECTED_SINCE_BUILD;
	return entry && entry->expectedSinceBuild != 0 && measuredEdition && version.build >= entry->expectedSinceBuild
	    && availabilityOf(key, version) == Availability::Present;
}

PieceFormat pieceFormat(const std::string& key, unsigned signature, const WindowsVersion& version) {
	const ArtefactEntry* entry = artefactEntry(key);
	if (!entry) return PieceFormat{ false, nullptr };
	const auto carries = [signature](const ArtefactForm& form) {
		for (unsigned known : form.signatures)
			if (known == signature) return true;
		return false;
	};
	if (version.build != 0 && carries(formOf(*entry, version))) {
		const ArtefactForm& own = formOf(*entry, version);
		return PieceFormat{ own.decoded, &own };
	}
	for (const ArtefactForm& form : entry->forms)
		if (carries(form)) return PieceFormat{ form.decoded, &form };
	return PieceFormat{ false, nullptr };
}

bool undecodedOn(const std::string& key, const WindowsVersion& version) {
	const ArtefactEntry* entry = artefactEntry(key);
	if (!entry || version.build == 0 || availabilityOf(key, version) != Availability::Present) return false;
	bool converted = false, signedForms = false;
	for (const ArtefactForm& form : entry->forms) {
		converted = converted || form.decoded;
		signedForms = signedForms || !form.signatures.empty();
	}
	return converted && !signedForms && !formOf(*entry, version).decoded;
}

const ArtefactForm& formOf(const ArtefactEntry& entry, const WindowsVersion& version) {
	const ArtefactForm* form = &entry.forms.front();
	for (const ArtefactForm& f : entry.forms)
		if (version.build >= f.sinceBuild) form = &f;
	return *form;
}

namespace {

/*! Vista's folders of a profile, and where Windows XP keeps them: the most
 *  specific first, each matched up to a separator. */
const std::pair<const wchar_t*, const wchar_t*> XP_PROFILE_FOLDERS[] = {
	{ L"\\AppData\\Roaming\\Microsoft\\Windows\\Recent", L"\\Recent" },
	{ L"\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu", L"\\Start Menu" },
	{ L"\\AppData\\Roaming\\Microsoft\\Windows\\Cookies", L"\\Cookies" },
	{ L"\\AppData\\Local\\Microsoft\\Windows\\Temporary Internet Files", L"\\Local Settings\\Temporary Internet Files" },
	{ L"\\AppData\\Local\\Microsoft\\Windows\\History", L"\\Local Settings\\History" },
	{ L"\\AppData\\Local\\Temp", L"\\Local Settings\\Temp" },
	{ L"\\AppData\\Local", L"\\Local Settings\\Application Data" },
	{ L"\\AppData\\Roaming", L"\\Application Data" },
	{ L"\\Documents", L"\\My Documents" } };

/*! Vista's shared folders, and where Windows XP keeps them, under All Users. */
const std::pair<const wchar_t*, const wchar_t*> XP_COMMON_FOLDERS[] = {
	{ L"\\ProgramData\\Microsoft\\Windows\\Start Menu", L"\\Start Menu" },
	{ L"\\ProgramData", L"\\Application Data" } };

/*! Whether `path` starts with `prefix`, case-insensitively, the prefix
 *  ending at a separator or at the end of the path. */
bool startsWithFolder(const std::wstring& path, const std::wstring& prefix) {
	if (path.size() < prefix.size() || (path.size() > prefix.size() && path[prefix.size()] != L'\\')) return false;
	for (size_t i = 0; i < prefix.size(); ++i)
		if (std::towlower(path[i]) != std::towlower(prefix[i])) return false;
	return true;
}

/*! Replaces the first folder of `table` that `rest` starts with.
 *  @return true if a folder was replaced, `rest` left as is otherwise */
template <size_t N>
bool replaceFolder(std::wstring& rest, const std::pair<const wchar_t*, const wchar_t*> (&table)[N]) {
	for (const auto& folder : table)
		if (startsWithFolder(rest, folder.first)) {
			rest = folder.second + rest.substr(std::wcslen(folder.first));
			return true;
		}
	return false;
}

} // namespace

std::wstring examinedFolderLayout(const std::wstring& path, const WindowsVersion& version,
                                  const std::vector<std::wstring>& profileRoots, const std::wstring& allUsers) {
	if (version.build == 0 || version.build >= VISTA) return path;
	return xpFolderLayout(path, profileRoots, allUsers);
}

std::wstring xpFolderLayout(const std::wstring& path, const std::vector<std::wstring>& profileRoots,
                            const std::wstring& allUsers) {
	for (std::wstring root : profileRoots) {
		while (!root.empty() && root.back() == L'\\') root.pop_back();
		if (root.empty() || !startsWithFolder(path, root)) continue;
		std::wstring rest = path.substr(root.size());
		return replaceFolder(rest, XP_PROFILE_FOLDERS) ? root + rest : path;
	}
	// A shared folder: in All Users, from the volume's root, the letter kept if the path has one.
	const size_t letter = path.size() >= 2 && path[1] == L':' ? 2 : 0;
	std::wstring rest = path.substr(letter);
	if (!replaceFolder(rest, XP_COMMON_FOLDERS)) return path;
	const size_t allUsersLetter = allUsers.size() >= 2 && allUsers[1] == L':' ? 2 : 0;
	std::wstring folder = allUsers.substr(allUsersLetter);
	while (!folder.empty() && folder.back() == L'\\') folder.pop_back();
	return path.substr(0, letter) + folder + rest;
}
