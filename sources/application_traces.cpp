/*! \file
 *  \brief The table of the applications' traces (see application_traces.h).
 */
#include "application_traces.h"
#include "artefact_catalogue.h"

const wchar_t* const PROFILE_MARK = L"%profile%";

namespace {

const unsigned WHOLE = 8;    //!< a product's folder taken with its subfolders, guard against an abnormal tree
const std::vector<std::wstring> ALL = {};
const std::vector<std::wstring> METADATA = { L".db", L".db-wal", L".db-shm", L".sqlite", L".sqlite3", L".sqlite-wal", L".sqlite-shm", L".log", L".txt" };

//! Remote administration tools, a usual way in and the usual way to stay.
std::vector<TraceProduct> remoteAdministration() {
	return {
		{ "ammyy", L"Ammyy Admin", { { L"\\ProgramData\\Ammyy", ALL, WHOLE } } },
		{ "anydesk", L"AnyDesk", {
			{ L"%profile%\\AppData\\Roaming\\AnyDesk", { L".trace", L".conf", L"connection_trace.txt" }, 0 },
			{ L"\\ProgramData\\AnyDesk", { L".trace", L".conf", L"connection_trace.txt" }, 0 },
			{ L"%profile%\\Videos\\AnyDesk", { L".anydesk" }, 0 },
			{ L"\\Windows\\System32\\config\\systemprofile\\AppData\\Roaming\\AnyDesk", ALL, 0 },
			{ L"\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\Roaming\\AnyDesk", ALL, 0 } },
		  /* ad.trace: "   info 2026-11-11 19:23:27.390   hub …", the level first, the time
		     in UTC to the millisecond (measured on Windows 11, AnyDesk 9.8.3, 2026-11-11:
		     19:23:27.390 written within 19:23:25.039Z-19:23:46.613Z, at UTC+1). */
		  true, { false, false, true }, true },
		{ "atera", L"Atera Agent", { { L"\\Program Files\\ATERA Networks\\AteraAgent", { L".ini", L".txt", L".db", L".config", L".cfg" }, WHOLE } } },
		{ "kaseya", L"Kaseya", {
			{ L"\\ProgramData\\Kaseya\\Log", ALL, WHOLE },
			{ L"%profile%\\AppData\\Local\\Kaseya\\Log", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Kaseya\\Log", ALL, WHOLE },
			{ L"\\Program Files*\\Kaseya\\*", { L"agentmon.log*" }, 0 },
			{ L"\\Windows\\Temp", { L"KASetup.log" }, 0 } } },
		{ "logmein", L"LogMeIn", {
			{ L"\\ProgramData\\LogMeIn\\Logs", ALL, WHOLE },
			{ L"%profile%\\AppData\\Local\\Temp\\LogMeInLogs", ALL, WHOLE } } },
		{ "radmin", L"Radmin", {
			{ L"\\Windows\\System32\\rserver30", { L"Radm_log.htm" }, 0 },
			{ L"\\Windows\\SysWOW64\\rserver30", { L"Radm_log.htm" }, 0 },
			{ L"\\Windows\\System32\\rserver30\\CHATLOGS", { L".htm" }, 2 },
			{ L"\\Windows\\SysWOW64\\rserver30\\CHATLOGS", { L".htm" }, 2 },
			{ L"%profile%\\Documents\\ChatLogs", { L".htm" }, 2 } } },
		{ "remote_utilities", L"Remote Utilities", {
			{ L"\\Program Files*\\Remote Utilities - Host\\Logs", { L"rut_log_*.html" }, 0 },
			{ L"\\ProgramData\\Remote Utilities", { L"install.log" }, 0 } } },
		// Not a KAPE target: the folders the project's own documentation gives.
		{ "rustdesk", L"RustDesk", {
			{ L"%profile%\\AppData\\Roaming\\RustDesk", { L".log", L".toml" }, WHOLE },
			{ L"\\ProgramData\\RustDesk", { L".log", L".toml" }, WHOLE } } },
		{ "screenconnect", L"ScreenConnect", {
			{ L"\\Program Files*\\ScreenConnect\\App_Data", { L"Session.db", L"User.xml" }, 0 },
			{ L"\\ProgramData\\ScreenConnect Client*", { L"user.config" }, 0 } } },
		{ "splashtop", L"Splashtop", {
			{ L"\\Program Files*\\Splashtop\\Splashtop Remote\\Server\\log", ALL, WHOLE },
			{ L"\\ProgramData\\Splashtop\\Temp\\log", ALL, WHOLE } } },
		{ "supremo", L"Supremo", {
			{ L"\\ProgramData\\SupremoRemoteDesktop\\Log", { L".log" }, 0 },
			{ L"\\ProgramData\\SupremoRemoteDesktop\\Inbox", ALL, 0 } } },
		{ "teamviewer", L"TeamViewer", {
			{ L"\\Program Files*\\TeamViewer", { L"connections*.txt", L"TeamViewer*_Logfile*" }, 0 },
			{ L"%profile%\\AppData\\Roaming\\TeamViewer", { L"connections*.txt", L"TeamViewer*_Logfile*" }, 0 },
			{ L"%profile%\\AppData\\Roaming\\TeamViewer\\MRU\\RemoteSupport", ALL, WHOLE } } },
		{ "ultraviewer", L"UltraViewer", {
			{ L"%profile%\\AppData\\Roaming\\UltraViewer", ALL, WHOLE },
			{ L"\\Program Files*\\UltraViewer", { L"UltraViewerService_log.txt", L"ConnectionLog.Log" }, 0 } } },
		{ "vnc", L"VNC", {
			{ L"%profile%\\AppData\\Local\\RealVNC", { L"vncserver.log" }, 0 },
			{ L"\\ProgramData\\RealVNC-Service", { L"vncserver.log" }, 0 } } },
		{ "mremoteng", L"mRemoteNG", {
			{ L"%profile%\\AppData\\Roaming\\mRemoteNG", { L"mRemoteNG.log", L"confCons.xml*" }, 0 },
			{ L"%profile%\\AppData\\Local\\mRemoteNG", { L"user.config" }, 3 },
			{ L"%profile%\\AppData\\Roaming\\mRemoteNG", { L"user.config" }, 3 } } },
	};
}

//! OpenSSH: who may come in, where the machine went. No private key (application_traces.h).
std::vector<TraceProduct> ssh() {
	return {
		{ "openssh_server", L"OpenSSH server", {
			{ L"\\ProgramData\\ssh", { L"sshd_config", L"administrators_authorized_keys", L".pub" }, 0 },
			{ L"\\ProgramData\\ssh\\logs", ALL, 0 },
			{ L"%profile%\\.ssh", { L"authorized_keys", L"authorized_keys2" }, 0 } },
		  // sshd.log: "<pid> yyyy-MM-dd HH:mm:ss.fff", local time (measured on Server 2025, 2026-11-10).
		  true, { false, true } },
		{ "openssh_client", L"OpenSSH client", { { L"%profile%\\.ssh", { L"config", L"known_hosts", L"known_hosts.old", L".pub" }, 0 } } },
	};
}

//! Antivirus other than Defender, which has its own artefacts: what each one saw and removed.
std::vector<TraceProduct> antivirus() {
	return {
		{ "avast", L"Avast", {
			{ L"\\ProgramData\\Avast Software\\Avast\\Log", ALL, WHOLE },
			{ L"\\ProgramData\\Avast Software\\Avast\\Chest", { L"index.xml" }, 0 },
			{ L"\\ProgramData\\Avast Software\\Persistent Data\\Avast\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\Avast Software\\Icarus\\Logs", ALL, WHOLE },
			{ L"%profile%\\Avast Software\\Avast\\Log", ALL, WHOLE } } },
		{ "avg", L"AVG", {
			{ L"\\ProgramData\\AVG\\Antivirus\\log", ALL, WHOLE },
			{ L"\\ProgramData\\AVG\\Antivirus\\report", ALL, WHOLE },
			{ L"\\ProgramData\\AVG\\Persistent Data\\Antivirus\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\AVG\\Antivirus", { L"FileInfo2.db", L"lsdb2.json" }, 0 } } },
		{ "avira", L"Avira", {
			{ L"\\ProgramData\\Avira\\Antivirus\\LOGFILES", ALL, WHOLE },
			{ L"\\ProgramData\\Avira\\Security\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\Avira\\VPN", ALL, WHOLE } } },
		{ "bitdefender", L"Bitdefender", {
			{ L"\\ProgramData\\Bitdefender\\Endpoint Security\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\Bitdefender\\Desktop\\Profiles\\Logs", ALL, WHOLE },
			{ L"\\Program Files*\\Bitdefender*", { L".db", L".db-wal", L".db-shm" }, WHOLE } } },
		{ "cybereason", L"Cybereason", {
			{ L"\\ProgramData\\crs1\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\apv2\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\crb1\\Logs", ALL, WHOLE } } },
		{ "emsisoft", L"Emsisoft", { { L"\\ProgramData\\Emsisoft\\Reports", { L"scan*.txt" }, 0 } } },
		{ "eset", L"ESET", {
			{ L"\\ProgramData\\ESET\\ESET NOD32 Antivirus\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\ESET\\ESET Security\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\ESET\\RemoteAdministrator\\Agent\\EraAgentApplicationData\\Logs", ALL, 0 } } },
		{ "fsecure", L"F-Secure", {
			{ L"\\ProgramData\\F-Secure\\Log", ALL, WHOLE },
			{ L"%profile%\\AppData\\Local\\F-Secure\\Log", ALL, WHOLE },
			{ L"\\ProgramData\\F-Secure\\Antivirus\\ScheduledScanReports", ALL, WHOLE } } },
		{ "hitmanpro", L"HitmanPro", {
			{ L"\\ProgramData\\HitmanPro\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\HitmanPro.Alert\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\HitmanPro.Alert", { L"excalibur.db" }, 0 } } },
		{ "malwarebytes", L"Malwarebytes", {
			{ L"\\ProgramData\\Malwarebytes\\Malwarebytes Anti-Malware\\Logs", { L"mbam-log-*.xml" }, 0 },
			{ L"\\ProgramData\\Malwarebytes\\MBAMService\\logs", { L"mbamservice.log*" }, 0 },
			{ L"%profile%\\AppData\\Roaming\\Malwarebytes\\Malwarebytes Anti-Malware\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\Malwarebytes\\MBAMService\\ScanResults", ALL, WHOLE } } },
		{ "mcafee", L"McAfee", {
			{ L"\\ProgramData\\McAfee\\DesktopProtection", ALL, WHOLE },
			{ L"\\ProgramData\\McAfee\\Endpoint Security\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\McAfee\\Endpoint Security\\Logs_Old", ALL, WHOLE },
			{ L"\\ProgramData\\McAfee\\VirusScan", ALL, WHOLE } } },
		{ "roguekiller", L"RogueKiller", { { L"\\ProgramData\\RogueKiller\\logs", { L"AdliceReport_*.json" }, 0 } } },
		{ "secureage", L"SecureAge", { { L"\\ProgramData\\SecureAge Technology\\SecureAge\\log", ALL, WHOLE } } },
		{ "sentinelone", L"SentinelOne", { { L"\\ProgramData\\Sentinel\\Logs", ALL, WHOLE } } },
		{ "sophos", L"Sophos", { { L"\\ProgramData\\Sophos\\Sophos *\\Logs", ALL, WHOLE } } },
		{ "superantispyware", L"SUPERAntiSpyware", { { L"%profile%\\AppData\\Roaming\\SUPERAntiSpyware\\Logs", ALL, WHOLE } } },
		{ "symantec", L"Symantec Endpoint Protection", {
			{ L"\\ProgramData\\Symantec\\Symantec Endpoint Protection\\*\\Data\\Logs", ALL, WHOLE },
			{ L"%profile%\\AppData\\Local\\Symantec\\Symantec Endpoint Protection\\Logs", ALL, WHOLE },
			{ L"\\ProgramData\\Symantec\\Symantec Endpoint Protection\\*\\Data\\Quarantine", ALL, WHOLE },
			{ L"\\ProgramData\\Symantec\\Symantec Endpoint Protection\\*\\Data\\CmnClnt\\ccSubSDK", ALL, WHOLE },
			{ L"\\ProgramData\\Symantec\\Symantec Endpoint Protection\\*\\Data", { L"registrationInfo.xml" }, 0 } } },
		{ "totalav", L"TotalAV", {
			{ L"\\Program Files*\\TotalAV\\logs", ALL, WHOLE },
			{ L"\\ProgramData\\TotalAV\\logs", ALL, WHOLE } } },
		{ "trend_micro", L"Trend Micro", {
			{ L"\\ProgramData\\Trend Micro", ALL, WHOLE },
			{ L"\\Program Files*\\Trend Micro\\Security Agent\\Report", { L".log" }, 0 },
			{ L"\\Program Files*\\Trend Micro\\Security Agent\\ConnLog", { L".log" }, 0 } } },
		{ "vipre", L"VIPRE", {
			{ L"\\ProgramData\\VIPRE Business Agent\\Logs", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\VIPRE Business", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\GFI Software\\AntiMalware\\Logs", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Sunbelt Software\\AntiMalware\\Logs", ALL, WHOLE } } },
		{ "webroot", L"Webroot", { { L"\\ProgramData\\WRData", { L"WRLog.log" }, 0 } } },
	};
}

//! Messaging: what was said, to whom, what was received. As KAPE takes them, caches included.
std::vector<TraceProduct> messaging() {
	return {
		{ "discord", L"Discord", {
			{ L"%profile%\\AppData\\Roaming\\discord\\Cache", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\discord\\Local Storage\\leveldb", ALL, WHOLE } } },
		{ "jabber", L"Cisco Jabber", { { L"%profile%\\AppData\\Local\\Cisco\\Unified Communications\\Jabber\\CSF\\History", { L".db" }, 0 } } },
		{ "mattermost", L"Mattermost", { { L"%profile%\\AppData\\Roaming\\Mattermost\\IndexedDB", ALL, WHOLE } } },
		{ "signal", L"Signal", {
			{ L"%profile%\\AppData\\Roaming\\Signal\\attachments.noindex", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Signal\\logs", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Signal", { L"config.json" }, 0 },
			{ L"%profile%\\AppData\\Roaming\\Signal\\sql", { L"db.sqlite" }, 0 } } },
		{ "skype", L"Skype", {
			{ L"%profile%\\AppData\\Local\\Packages\\Microsoft.SkypeApp_*\\LocalState", { L"main.db", L"skype.db", L"s4l-*.db" }, 2 },
			{ L"%profile%\\AppData\\Roaming\\Skype", { L"main.db" }, 2 },
			{ L"%profile%\\AppData\\Roaming\\Microsoft\\Skype for Desktop\\IndexedDB", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Microsoft\\Skype for Desktop\\Cache", ALL, WHOLE } } },
		{ "slack", L"Slack", {
			{ L"%profile%\\AppData\\Roaming\\Slack\\IndexedDB", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Slack\\Local Storage\\leveldb", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Slack\\logs", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Slack\\Cache", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Slack\\storage", ALL, WHOLE } } },
		{ "teams", L"Microsoft Teams", {
			{ L"%profile%\\AppData\\Roaming\\Microsoft\\Teams\\IndexedDB", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Microsoft\\Teams\\Local Storage\\leveldb", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Microsoft\\Teams\\Cache", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Microsoft\\Teams", { L"desktop-config.json" }, 0 },
			{ L"%profile%\\AppData\\Local\\Packages\\MicrosoftTeams_8wekyb3d8bbwe\\LocalCache\\Microsoft\\MSTeams\\Logs", ALL, 0 } } },
		{ "telegram", L"Telegram", {
			{ L"%profile%\\AppData\\Roaming\\Telegram Desktop", ALL, WHOLE },
			{ L"%profile%\\Downloads\\Telegram Desktop", ALL, WHOLE } } },
		{ "viber", L"Viber", {
			{ L"%profile%\\AppData\\Roaming\\ViberPC", { L"config.db", L"viber.db" }, 1 },
			{ L"%profile%\\AppData\\Roaming\\ViberPC\\*\\Avatars", ALL, 0 },
			{ L"%profile%\\AppData\\Roaming\\ViberPC\\*\\Backgrounds", ALL, 0 },
			{ L"%profile%\\AppData\\Roaming\\ViberPC\\*\\Thumbnails", ALL, 0 } } },
		{ "whatsapp", L"WhatsApp", {
			{ L"%profile%\\AppData\\Roaming\\WhatsApp\\Cache", ALL, 0 },
			{ L"%profile%\\AppData\\Roaming\\WhatsApp\\Local Storage\\leveldb", ALL, 0 } } },
		{ "zoom", L"Zoom", {
			{ L"%profile%\\AppData\\Roaming\\Zoom\\logs", ALL, WHOLE },
			{ L"%profile%\\Documents\\Zoom", ALL, WHOLE },
			{ L"%profile%\\AppData\\Roaming\\Zoom Plugin", { L".json" }, 0 } } },
	};
}

//! Cloud storage: what was synchronised, where to. Its metadata, not the user's files.
std::vector<TraceProduct> cloudStorage() {
	return {
		{ "box", L"Box", {
			{ L"%profile%\\AppData\\Local\\Box\\Box", METADATA, WHOLE },
			{ L"%profile%\\AppData\\Local\\Box Sync", METADATA, WHOLE } } },
		{ "dropbox", L"Dropbox", {
			{ L"%profile%\\AppData\\Local\\Dropbox", { L"info.json", L"host.db", L"host.dbx" }, 0 },
			{ L"%profile%\\AppData\\Local\\Dropbox\\machine_storage", { L"tray-thumbnails.db" }, 0 },
			{ L"%profile%\\AppData\\Local\\Dropbox\\instance*", ALL, WHOLE } } },
		/* Its databases and logs, not `content_cache`: the user's files, under names
		   without extension. */
		{ "google_drive", L"Google Drive", {
			{ L"%profile%\\AppData\\Local\\Google\\Drive", { L".db", L".db-wal", L".db-shm", L".log", L".txt", L".json" }, WHOLE },
			{ L"%profile%\\AppData\\Local\\Google\\DriveFS", { L".db", L".db-wal", L".db-shm", L".log", L".txt", L".json" }, WHOLE } } },
		{ "pcloud", L"pCloud", { { L"%profile%\\AppData\\Local\\pCloud", { L".db", L".db-wal", L".db-shm" }, 0 } } },
		{ "sugarsync", L"SugarSync", { { L"%profile%\\AppData\\Local\\SugarSync", { L"sc1.log" }, 0 } } },
	};
}

//! File transfer: what left, what came, to which server.
std::vector<TraceProduct> fileTransfer() {
	return {
		{ "filezilla_client", L"FileZilla", { { L"%profile%\\AppData\\Roaming\\FileZilla", { L".xml", L".xml~", L".sqlite3", L".sqlite3-wal", L".sqlite3-shm" }, 0 } } },
		{ "freefilesync", L"FreeFileSync", { { L"%profile%\\AppData\\Roaming\\FreeFileSync\\Logs", ALL, 0 } } },
		{ "teracopy", L"TeraCopy", { { L"%profile%\\AppData\\Roaming\\TeraCopy", ALL, WHOLE } } },
		// KAPE looks for WinSCP.ini over the whole volume: here where the program keeps it.
		{ "winscp", L"WinSCP", {
			{ L"%profile%\\AppData\\Roaming", { L"WinSCP.ini" }, 0 },
			{ L"\\Program Files*\\WinSCP", { L"WinSCP.ini" }, 0 } } },
	};
}

//! VPN clients: the tunnels the machine can open or opened.
std::vector<TraceProduct> vpn() {
	return {
		{ "openvpn", L"OpenVPN", {
			{ L"%profile%\\OpenVPN\\config", ALL, WHOLE },
			{ L"\\Program Files*\\OpenVPN\\config", ALL, WHOLE },
			{ L"%profile%\\OpenVPN\\log", { L".log" }, 0 } } },
		{ "protonvpn", L"Proton VPN", { { L"%profile%\\AppData\\Local\\ProtonVPN\\Logs", ALL, 0 } } },
		// Not KAPE targets: the folders the projects' documentation gives. Tunnels an intruder installs.
		{ "tailscale", L"Tailscale", {
			{ L"\\ProgramData\\Tailscale", { L".log", L".txt", L".conf" }, 1 },
			{ L"%profile%\\AppData\\Local\\Tailscale", { L".log", L".txt", L".conf" }, 1 } } },
		{ "wireguard", L"WireGuard", { { L"\\Program Files\\WireGuard\\Data", { L"log.bin", L".dpapi" }, 1 } } },
	};
}

//! Virtualisation: a machine inside the machine. Configuration and logs, no disk, no memory.
std::vector<TraceProduct> virtualisation() {
	return {
		{ "virtualbox", L"VirtualBox", {
			{ L"%profile%\\.VirtualBox", { L".xml", L".xml-prev", L"VBoxSVC.log*" }, 0 },
			{ L"%profile%\\VirtualBox VMs", { L".vbox", L".vbox-prev", L"VBox.log*", L"VBoxHardening.log" }, 2 } } },
		{ "vmware", L"VMware Workstation", { { L"%profile%\\AppData\\Roaming\\VMware", ALL, 0 } } },
		// The home folders of a WSL 1 distribution; WSL 2's lie inside a virtual disk, not taken.
		{ "wsl", L"Windows Subsystem for Linux", {
			{ L"%profile%\\AppData\\Local\\Packages\\*\\LocalState\\rootfs\\home\\*", { L".bash_history", L".bash_logout", L".bashrc", L".profile" }, 0 },
			{ L"%profile%\\AppData\\Local\\Packages\\*\\LocalState\\rootfs\\root", { L".bash_history", L".bash_logout", L".bashrc", L".profile" }, 0 },
			{ L"%profile%", { L".wslconfig" }, 0 } } },
	};
}

//! Applications of a server, whose logs say who came and what they did.
std::vector<TraceProduct> serverApplications() {
	return {
		{ "confluence", L"Confluence", {
			{ L"\\Atlassian\\Application Data\\Confluence\\logs", { L".log", L"*.log.*" }, 0 },
			{ L"\\Program Files\\Atlassian\\Confluence\\logs", { L".log" }, 0 } } },
		{ "exchange", L"Exchange Server", {
			{ L"\\Program Files\\Microsoft\\Exchange Server\\*\\TransportRoles\\Logs", { L".log" }, WHOLE },
			{ L"\\Program Files\\Microsoft\\Exchange Server\\*\\Logging", { L".log" }, WHOLE } } },
		{ "filezilla_server", L"FileZilla Server", {
			{ L"%profile%\\AppData\\Roaming\\FileZilla Server", { L".xml", L".xml~" }, 0 },
			{ L"\\Program Files*\\FileZilla Server\\Logs", { L"*.log*" }, 0 } } },
		{ "manageengine", L"ManageEngine", { { L"\\ManageEngine\\DesktopCentral_Server\\logs", ALL, WHOLE } } },
		{ "sql_server", L"SQL Server", { { L"\\Program Files*\\Microsoft SQL Server\\*\\MSSQL\\Log", { L"ERRORLOG", L"ERRORLOG.*", L"SQLAGENT.*", L".xel", L".trc" }, 0 } } },
	};
}

//! The logs of a domain's servers, that no event log repeats.
std::vector<TraceProduct> serverLogs() {
	return {
		// A certification authority's database: who asked for which certificate. Open by its service: its logs with it.
		{ "certificate_authority", L"Certification authority", { { L"\\Windows\\System32\\CertLog", { L".edb", L".log", L".chk", L".jfm", L".dat" }, 0 } } },
		{ "dcpromo", L"Domain controller promotion", { { L"\\Windows\\debug", { L"dcpromo.log", L"dcpromoui*.log", L"dcpromo.bak", L"dcpromoui*.bak" }, 0 } }, true, { true } },
		{ "netlogon", L"Netlogon", { { L"\\Windows\\debug", { L"netlogon.log", L"netlogon.bak" }, 0 } } },
		{ "netsetup", L"Domain join", { { L"\\Windows\\debug", { L"NetSetup.log", L"NetSetup.LOG.*" }, 0 } }, true, { true } },
		// RADIUS: who connected through the VPN or the Wi-Fi.
		{ "nps", L"Network Policy Server", { { L"\\Windows\\System32\\LogFiles", { L"IN*.log", L"IAS*.log" }, 0 } } },
		{ "remote_access", L"Routing and Remote Access", { { L"\\Windows\\Tracing", { L".log" }, 0 } } },
	};
}

//! What Windows itself keeps, beyond the other artefacts.
std::vector<TraceProduct> systemTraces() {
	return {
		{ "crash_dumps", L"Crash dumps of the programs", { { L"%profile%\\AppData\\Local\\CrashDumps", { L".dmp" }, 0 } }, false },
		{ "custom_shims", L"Custom application shims", {
			{ L"\\Windows\\apppatch\\Custom", { L".sdb" }, 0 },
			{ L"\\Windows\\apppatch\\Custom\\Custom64", { L".sdb" }, 0 } } },
		{ "encapsulation_logging", L"Encapsulation logging", { { L"\\Windows\\appcompat\\Programs", { L"EncapsulationLogging.hve*" }, 0 } } },
		{ "event_transcript", L"Diagnostic data store", { { L"\\ProgramData\\Microsoft\\Diagnosis\\EventTranscript", { L"EventTranscript.db*" }, 0 } } },
		{ "microsoft_sccm", L"Configuration Manager client", { { L"\\Windows\\CCM\\Logs", { L".log", L".lo_" }, 0 } } },
		{ "minidumps", L"Kernel crash dumps", { { L"\\Windows\\Minidump", { L".dmp" }, 0 } }, false },
		{ "notifications", L"Windows notifications", { { L"%profile%\\AppData\\Local\\Microsoft\\Windows\\Notifications", { L"wpndatabase.db*", L"appdb.dat" }, 0 } } },
		{ "office_cache", L"Office document cache", { { L"%profile%\\AppData\\Local\\Microsoft\\Office\\*\\OfficeFileCache", ALL, WHOLE } }, false },
		/* Outlook's forms cache: a copy of each custom form a user opened, one
		   subfolder per form, and FRMCACHE.DAT, the table Outlook finds them by
		   (undocumented: listed raw). A form planted in the mailbox (ATT&CK
		   T1137.003) leaves its copy here once run, and a DLL Outlook wrote here
		   is CVE-2024-21378's mark: the whole folder is taken. */
		{ "outlook_forms", L"Outlook's forms cache", { { L"%profile%\\AppData\\Local\\Microsoft\\FORMS", ALL, WHOLE } } },
		// Windows 11 22H2 and later: what the Program Compatibility Assistant saw run.
		{ "pca", L"Program Compatibility Assistant", { { L"\\Windows\\appcompat\\pca", ALL, 0 } } },
		{ "pcw_diagnostics", L"Program compatibility diagnostics", {
			{ L"%profile%\\AppData\\Local\\Diagnostics", { L"PCW.debugreport.xml" }, 2 },
			{ L"%profile%\\AppData\\Local\\ElevatedDiagnostics", { L"PCW.debugreport.xml" }, 2 } } },
		{ "power_diagnostics", L"Power efficiency diagnostics", { { L"\\ProgramData\\Microsoft\\Windows\\Power Efficiency Diagnostics", ALL, 0 } } },
		{ "powershell_transcripts", L"PowerShell transcripts", {
			{ L"%profile%\\Documents", { L"PowerShell_transcript.*.txt" }, 1 } } },
		{ "scheduled_task_log", L"Task Scheduler's log", {
			{ L"\\Windows", { L"SchedLgU.txt" }, 0 },
			{ L"\\Windows\\Tasks", { L"SchedLgU.txt" }, 0 } } },
		{ "search_gather_logs", L"Windows Search's gathering logs", { { L"\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\GatherLogs", ALL, WHOLE } } },
		{ "sleep_study", L"Sleep study", { { L"\\Windows\\System32\\SleepStudy", ALL, WHOLE } } },
		{ "snip_sketch", L"Snipping tool's screenshots", { { L"%profile%\\AppData\\Local\\Packages\\Microsoft.ScreenSketch_8wekyb3d8bbwe\\TempState", { L".png" }, 0 } } },
		{ "startup_info", L"Startup information", { { L"\\Windows\\System32\\WDI\\LogFiles\\StartupInfo", { L".xml" }, 0 } } },
		{ "sticky_notes", L"Sticky Notes", {
			{ L"%profile%\\AppData\\Local\\Packages\\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\\LocalState", { L"plum.sqlite*" }, 0 },
			{ L"%profile%\\AppData\\Roaming\\Microsoft\\Sticky Notes", { L"StickyNotes.snt" }, 0 } } },
		{ "syscache", L"Syscache", { { L"\\System Volume Information", { L"Syscache.hve*" }, 0 } } },
		{ "windows_old", L"The previous Windows", {
			{ L"\\Windows.old\\Windows\\System32\\config", { L"SAM", L"SECURITY", L"SOFTWARE", L"SYSTEM" }, 0 },
			{ L"\\Windows.old\\Windows\\System32\\winevt\\Logs", { L".evtx" }, 0 },
			{ L"\\Windows.old\\Windows\\Prefetch", { L".pf" }, 0 },
			{ L"\\Windows.old\\Windows\\System32\\Tasks", ALL, WHOLE },
			{ L"\\Windows.old\\Windows\\appcompat\\Programs", { L"Amcache.hve*" }, 0 },
			{ L"\\Windows.old\\Windows\\System32\\sru", ALL, 0 } } },
		{ "windows_upgrade", L"Windows setup and upgrade logs", {
			{ L"\\Windows\\Panther", { L"MigLog.xml", L"setupact.log", L"*HumanReadable.xml" }, 1 },
			{ L"\\Windows\\Panther\\Rollback", { L"FolderMoveLog.txt" }, 0 },
			{ L"\\ProgramData\\USOPrivate\\UpdateStore", { L"store.db" }, 0 } } },
	};
}

} // namespace

const std::vector<TraceGroup>& applicationTraces() {
	static const std::vector<TraceGroup> groups = {
		{ "antivirus", antivirus() },
		{ "cloud_storage", cloudStorage() },
		{ "file_transfer", fileTransfer() },
		{ "messaging", messaging() },
		{ "remote_administration", remoteAdministration() },
		{ "server_applications", serverApplications() },
		{ "server_logs", serverLogs() },
		{ "ssh", ssh() },
		{ "system_traces", systemTraces() },
		{ "virtualisation", virtualisation() },
		{ "vpn", vpn() },
	};
	return groups;
}

const TraceGroup* traceGroup(const std::string& key) {
	for (const TraceGroup& group : applicationTraces()) if (group.key == key) return &group;
	return nullptr;
}

bool isPasswordValue(const std::wstring& name) {
	for (const wchar_t* pattern : { L"*password*", L"*passwd*", L"*pwd*", L"*secret*", L"pass" })
		if (wildcardMatch(pattern, name)) return true;
	return false;
}

namespace {

//! The components of a path, separators left out ("\\a\\b" gives a, b).
std::vector<std::wstring> pathComponents(const std::wstring& path) {
	std::vector<std::wstring> parts;
	size_t start = 0;
	while (start <= path.size()) {
		const size_t end = path.find(L'\\', start);
		const std::wstring part = path.substr(start, end == std::wstring::npos ? std::wstring::npos : end - start);
		if (!part.empty()) parts.push_back(part);
		if (end == std::wstring::npos) break;
		start = end + 1;
	}
	return parts;
}

//! Whether a file (its components, its name last) lies in a folder pattern, at most `depth` levels below.
bool fileUnder(const std::vector<std::wstring>& file, const std::vector<std::wstring>& folder, unsigned depth) {
	if (file.size() < folder.size() + 1 || file.size() - 1 - folder.size() > depth) return false;
	for (size_t i = 0; i < folder.size(); ++i)
		if (!wildcardMatch(folder[i], file[i])) return false;
	return true;
}

/*! All Users of XP and Server 2003, wherever their profiles folder lies
 *  (ProfilesDirectory): the conversion matches a path, it does not read the
 *  machine's ProfileList. */
const wchar_t* const XP_ALL_USERS = L"\\*\\All Users";

//! The profiles a PROFILE_MARK folder may stand for, as the collection finds them (ProfileList).
const wchar_t* const PROFILE_ROOTS[] = { L"\\Users\\*", L"\\Documents and Settings\\*",
	L"\\Windows\\System32\\config\\systemprofile", L"\\Windows\\ServiceProfiles\\*" };

} // namespace

TraceOwner traceOwnerOf(const std::wstring& sourcePath) {
	const std::wstring path = sourcePath.size() >= 2 && sourcePath[1] == L':' ? sourcePath.substr(2) : sourcePath;
	const std::vector<std::wstring> file = pathComponents(path);
	if (file.empty()) return {};
	const std::wstring mark = PROFILE_MARK;
	for (const TraceGroup& group : applicationTraces())
		for (const TraceProduct& product : group.products)
			for (const TracePiece& piece : product.pieces) {
				if (!nameMatchesFilter(file.back(), piece.filter)) continue;
				/* Each folder as the table writes it (Vista's layout), and as XP and
				   Server 2003 keep it (xpFolderLayout): "Application Data" for
				   AppData\Roaming, All Users for ProgramData. Without it, a piece
				   collected there belonged to no product and left the JSON. */
				auto holds = [&](const std::wstring& folder, const std::vector<std::wstring>& roots) {
					return fileUnder(file, pathComponents(folder), piece.depth)
					    || fileUnder(file, pathComponents(xpFolderLayout(folder, roots, XP_ALL_USERS)), piece.depth);
				};
				if (piece.folder.compare(0, mark.size(), mark) != 0) {
					if (holds(piece.folder, {})) return { &group, &product };
					continue;
				}
				for (const wchar_t* root : PROFILE_ROOTS)
					if (holds(root + piece.folder.substr(mark.size()), { root })) return { &group, &product };
			}
	return {};
}

namespace {

//! expandFolderPattern, its patterns looked for from `from` on: what comes before is already expanded.
std::vector<std::wstring> expandFrom(const std::wstring& written, size_t from,
                                     const std::function<std::vector<std::wstring>(const std::wstring&)>& subfolders) {
	const size_t wild = written.find_first_of(L"*?", from);
	if (wild == std::wstring::npos) return { written };
	const size_t slash = written.rfind(L'\\', wild);
	if (slash == std::wstring::npos) return {};
	const size_t next = written.find(L'\\', wild);
	const std::wstring parent = written.substr(0, slash);
	const std::wstring pattern = written.substr(slash + 1, next == std::wstring::npos ? std::wstring::npos : next - slash - 1);
	const std::wstring rest = next == std::wstring::npos ? L"" : written.substr(next);
	std::vector<std::wstring> folders;
	for (const std::wstring& name : subfolders(parent.empty() ? L"\\" : parent)) {
		if (name.empty() || name == L"." || name == L".." || name.find(L'\\') != std::wstring::npos || !wildcardMatch(pattern, name)) continue;
		const std::wstring expanded = parent + L"\\" + name;
		for (std::wstring& folder : expandFrom(expanded + rest, expanded.size(), subfolders)) folders.push_back(std::move(folder));
	}
	return folders;
}

} // namespace

std::vector<std::wstring> expandFolderPattern(const std::wstring& written,
                                              const std::function<std::vector<std::wstring>(const std::wstring&)>& subfolders) {
	return expandFrom(written, 0, subfolders);
}

bool traceProductWanted(const ProductSwitches& switches, const std::string& group, const std::string& product, bool onByDefault) {
	const std::string key = group + "." + product;
	if (switches.off.count(group) || switches.off.count(key)) return false;
	return onByDefault || switches.on.count(key) != 0;
}
