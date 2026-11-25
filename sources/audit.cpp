/*! \file
 *  \brief Implementation of the investigation log (see audit.h).
 */
#include "audit.h"
#include "conversions.h"
#include "running_machine.h"
#include <vector>
#include "tools.h"

namespace Footprint {
const wchar_t* VOLUME_BRUT  = L"Raw reading of the volume (\\\\.\\C:): no file access, "
                              L"hence no timestamp of the target changed. An object-access audit, "
                              L"if it is enabled, may log the opening of the volume.";
const wchar_t* HIVE_COPY  = L"Opening of a hive COPIED onto the collection medium: "
                              L"the original hive is left untouched.";
const wchar_t* FILE_COPY = L"Reading of an extracted artefact file (a copy on the collection "
                              L"medium): no access to the original, no timestamp changed, "
                              L"no service of the examined system solicited.";
const wchar_t* HIVE_PATCH  = L"Change of 8 bytes in the base block of a COPIED hive "
                              L"(alignment of the sequence numbers). The original is not "
                              L"modified; the fingerprint before the patch is recorded.";
const wchar_t* HIVE_REPLAY  = L"Application of the transaction logs to the COPIED hive, "
                              L"never to the original one. The original content of every replaced page "
                              L"is kept in an undo journal: the raw copy stays "
                              L"reconstructible byte for byte.";
const wchar_t* ESE_REPLAY   = L"Application of the transaction logs to the COPIED ESE database by "
                              L"Windows' own engine (esent.dll, loaded from System32 for this purpose), "
                              L"in the working copy's folder: the logs' database is mapped to the copy, "
                              L"any other is treated as missing; the original database and the exhibit "
                              L"store are not opened, the engine's events and counters are off.";
const wchar_t* SCM          = L"A single read-only enumeration of the service manager "
                              L"(EnumServicesStatusExW), to read the current state. No "
                              L"handle opened service by service: the configuration comes "
                              L"from the copied SYSTEM hive.";
const wchar_t* PROCESSES    = L"Enumeration of the processes (Toolhelp, Terminal Services), then one "
                              L"handle per process with query and memory-read rights only, for its module "
                              L"list: no write, thread or injection right (auditable if the policy "
                              L"provides for it).";
const wchar_t* SESSIONS     = L"Query of the open sessions (LSA / Terminal Services): "
                              L"solicits LSASS, without modifying any artefact.";
const wchar_t* NETWORK      = L"Reading of the TCP/IP stack's tables (connections, ARP/NDP "
                              L"neighbours, interfaces, routes) through iphlpapi, and of the DNS "
                              L"client's cache through dnsapi (a local call to the DNS client "
                              L"service), both loaded from System32 for this purpose: in-memory "
                              L"queries, no packet sent, no name resolved.";
const wchar_t* DNS_CACHE_WMI = L"One WMI query (ROOT\\StandardCimv2, MSFT_DNSClientCache), made "
                              L"only because this Windows refuses the DNS cache enumeration to WAC: "
                              L"the WMI provider host answers it, and the "
                              L"Microsoft-Windows-WMI-Activity/Operational log records the query.";
const wchar_t* USB_WRITE = L"Write to the collection medium only. No write "
                              L"to the examined system.";
const wchar_t* CLOCK        = L"Reading of the system clock, of the uptime and of the kernel's "
                              L"time-of-day information: in-memory queries, no artefact touched.";
const wchar_t* SETTINGS     = L"Queries of the running system's settings (system drive, code page, "
                              L"time zone, volumes): in-memory, no artefact touched.";
const wchar_t* EXHIBIT_READ = L"Reading of the sealed exhibit store on the analysis workstation: "
                              L"the examined system is not involved.";
const wchar_t* TRUST_SET    = L"Reading of the trust set on the collection medium: "
                              L"the examined system is not involved.";
const wchar_t* NONE         = L"None: WAC's own bookkeeping, nothing read or written on the examined system.";
} // namespace Footprint

namespace {

//! One recorded operation.
struct Operation {
	unsigned     sequence = 0;
	FILETIME     instant  = { 0, 0 };   //!< formatted when the log is written (see now)
	std::wstring operation;
	std::wstring target;
	std::wstring result;      //!< "OK", or the code and its message
	std::wstring footprint;
};

std::vector<Operation> g_operations;
unsigned     g_sequence      = 0;
FILETIME     g_start         = { 0, 0 };
std::wstring g_commandLine;
std::wstring g_machine, g_user, g_sid, g_timeZone;
long         g_biasMinutes  = 0;
bool         g_elevated         = false;

/*! Current instant, kept as a FILETIME and formatted only when it is written.
 *  LOCAL TIME FORMATTED LATE. The first operations are recorded before the
 *  running machine's settings or the suspect's SYSTEM hive are read: formatted
 *  then, their local time had no rule and read as UTC labelled +00:00. Written
 *  at the end, every local time of the log carries the suspect's time zone,
 *  as every other local date of the collection.
 *  PRECISE CLOCK. The timestamps are written to the 100 ns, and Windows'
 *  object-access audit, which the test VM sets against them, is that
 *  precise. GetSystemTimeAsFileTime moves only at each clock tick, up to
 *  15.6 ms: reads of the exhibit store made during its copy showed 0.4 ms
 *  after the copy's own record, as if made after it. */
FILETIME now() {
	/* RESOLVED AT RUN TIME. GetSystemTimePreciseAsFileTime exists from
	   Windows 8 on: imported, it kept WAC.exe from loading at all under
	   Windows 7 ("entry point not found") — the only one of its 285 imports
	   Windows 7 lacks. There, the ordinary clock is read: a tick of
	   precision lost, the collection made. */
	using SystemTimeReader = void (WINAPI*)(LPFILETIME);
	static const SystemTimeReader precise = reinterpret_cast<SystemTimeReader>(
		GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetSystemTimePreciseAsFileTime"));
	FILETIME ft = { 0, 0 };
	if (precise) precise(&ft);
	else GetSystemTimeAsFileTime(&ft);
	return ft;
}

//! Context of the machine and of the operator at collection time.
void readContext() {
	wchar_t buffer[512] = L"";
	DWORD size = 512;
	if (GetComputerNameW(buffer, &size)) g_machine = buffer;

	size = 512;
	if (GetUserNameW(buffer, &size)) g_user = buffer;

	// SID of the account WAC runs as: identifies the operator without ambiguity,
	// even if the account name has changed since.
	HANDLE token = NULL;
	if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
		DWORD required = 0;
		GetTokenInformation(token, TokenUser, NULL, 0, &required);
		if (required) {
			std::vector<BYTE> sidBuffer(required);
			if (GetTokenInformation(token, TokenUser, sidBuffer.data(), required, &required)) {
				PTOKEN_USER tu = reinterpret_cast<PTOKEN_USER>(sidBuffer.data());
				// The SID lies inside the buffer: it bounds the read.
				const BYTE* sid = static_cast<const BYTE*>(tu->User.Sid);
				if (sid >= sidBuffer.data() && sid < sidBuffer.data() + sidBuffer.size())
					g_sid = sidToText(sid, (size_t)(sidBuffer.data() + sidBuffer.size() - sid));
			}
		}
		CloseHandle(token);
	}
	// Left false when the token could not be read: the log then says "not elevated", never more than is known.
	bool elevated = false;
	if (processElevated(elevated) == ERROR_SUCCESS) g_elevated = elevated;

	// Time zone of the EXAMINED MACHINE: indispensable to reinterpret the local
	// dates of the artefacts (the suspect's time zone, not the analyst's).
	TIME_ZONE_INFORMATION tz = { 0 };
	const DWORD type = GetTimeZoneInformation(&tz);
	if (type != TIME_ZONE_ID_INVALID) {
		g_timeZone = (type == TIME_ZONE_ID_DAYLIGHT) ? tz.DaylightName : tz.StandardName;
		// Bias is in minutes to ADD to the local time to obtain UTC.
		g_biasMinutes = tz.Bias + ((type == TIME_ZONE_ID_DAYLIGHT) ? tz.DaylightBias : tz.StandardBias);
	}
}

} // namespace

void auditInit(const std::vector<std::wstring>& args) {
	g_operations.clear();
	g_sequence = 0;
	g_start = now();

	g_commandLine.clear();
	for (size_t i = 0; i < args.size(); ++i) {
		if (i) g_commandLine += L" ";
		g_commandLine += args[i];
	}

	readContext();
}

bool runPhase(const std::wstring& phase, const std::function<void()>& work) {
	std::string reason;
	try {
		work();
		return true;
	}
	catch (const std::exception& e) { reason = e.what(); }
	catch (...) { reason = "unknown exception"; }
	log(1, L"🔥Phase stopped by an exception: " + phase);
	auditRecord(L"Phase stopped by an exception, the rest of the phase is missing: " + phase
	            + L" (" + std::wstring(reason.begin(), reason.end()) + L")",
	            L"", ERROR_UNHANDLED_EXCEPTION, Footprint::NONE);
	return false;
}

void auditRecord(const std::wstring& operation, const std::wstring& target,
                 HRESULT result, const wchar_t* footprint) {
	Operation o;
	o.sequence = ++g_sequence;
	o.instant = now();
	o.operation = operation;
	o.target     = target;
	/* S_FALSE (1) means "succeeded, but only partly" — typically hives that are
	   absent and tolerated by the extraction. `getErrorMessage()` translates it
	   as the Win32 code 1, "Incorrect function", which had a partial success
	   read as a breakdown in the audit log. In a piece of evidence, a badly
	   qualified result is worth less than no result. */
	if (result == ERROR_SUCCESS)
		o.result = L"OK";
	else if (result == S_FALSE)
		o.result = L"PARTIAL (see the collection log for the detail)";
	else
		o.result = L"0x" + to_hex(result) + L" " + getErrorMessage(result);
	o.footprint = footprint ? footprint : L"";
	g_operations.push_back(std::move(o));
}

namespace {
//! The configuration file applied (auditConfiguration).
std::wstring g_configurationPath, g_configurationSha256, g_configurationText;
bool g_configurationPresent = false;
}

void auditConfiguration(const std::wstring& searched, bool present, const std::wstring& sha256, const std::string& text) {
	g_configurationPath = searched;
	g_configurationPresent = present;
	g_configurationSha256 = sha256;
	g_configurationText = decodeText(text, CP_UTF8);
}

Json auditContext() {
	Json root = Json::obj();

	Json tool = Json::obj();
	tool.add(L"Name",        Json::str(L"WAC"));
	tool.add(L"CommandLine", Json::str(g_commandLine));
	tool.add(L"Version",     Json::str(WacVersion()));   // from the executable's version resource (WAC.rc)
	// The procedure applied: the configuration file, whole, or its absence — defaults and command line then.
	if (!g_configurationPath.empty()) {
		Json configuration = Json::obj();
		configuration.add(L"Path", Json::str(g_configurationPath));
		configuration.add(L"Applied", Json::boolean(g_configurationPresent));
		configuration.add(L"SHA256", Json::str(g_configurationSha256));
		configuration.add(L"Content", Json::str(g_configurationText));
		tool.add(L"Configuration", std::move(configuration));
	}
	root.add(L"Tool", std::move(tool));

	Json host = Json::obj();
	host.add(L"ComputerName", Json::str(g_machine));
	host.add(L"SystemDrive",  Json::str(conf.systemDrive));
	/* The volumes and the profiles as the collection observed them (B-079):
	   the names under which artefacts cite the same volume or the same
	   account, so that an analysis can relate them — and check WAC's own
	   resolutions (onDriveLetter, Context). */
	Json volumes = Json::arr();
	for (const RunningMachine::Volume& v : runningMachine().volumes) {
		Json o = Json::obj();
		o.add(L"MountPoint", Json::str(v.mountPoint));
		o.add(L"DeviceName", Json::str(v.deviceName));
		o.add(L"Guid", Json::str(v.guid));
		o.add(L"Serial", Json::str(v.serial));
		o.add(L"FileSystem", Json::str(v.fileSystem));
		volumes.push(std::move(o));
	}
	host.add(L"Volumes", std::move(volumes));
	Json profiles = Json::arr();
	for (const auto& [sid, folder] : conf.profiles) {
		Json o = Json::obj();
		o.add(L"Sid", Json::str(sid));
		o.add(L"Folder", Json::str(folder));
		profiles.push(std::move(o));
	}
	host.add(L"Profiles", std::move(profiles));

	/* TWO time zones, and that is deliberate.
	   - SuspectTimeZone: read in the examined SYSTEM hive. It is THE one used to
	   format the artefacts' local times, and therefore the only valid
	   reference to interpret a local date.
	   - CollectionHostTimeZone: that of the machine that ran WAC.
	   In a live collection the two coincide. A DIVERGENCE is a signal: an image
	   analysed on another machine, or a time zone changed since the collection —
	   in both cases the analyst must know. */
	Json suspect = Json::obj();
	if (conf.timeZone.valid) {
		suspect.add(L"KeyName",      Json::str(conf.timeZone.keyName));
		// Before Vista, SYSTEM has no TimeZoneKeyName: the key is the zone of that standard name.
		if (conf.timeZone.keyNameFromStandardName)
			suspect.add(L"KeyNameSource", Json::str(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones, the zone whose Std is StandardName"));
		suspect.add(L"StandardName", Json::str(conf.timeZone.standardName));
		suspect.add(L"DaylightName", Json::str(conf.timeZone.daylightName));
		// Minutes to ADD to UTC to obtain the local time: +120 = UTC+02:00.
		// The sign is verifiable in this very file (StartLocal = StartUtc + offset).
		suspect.add(L"UtcOffsetMinutes", Json::num((long long)-conf.timeZone.activeBiasMinutes));
		suspect.add(L"Source", Json::str(L"SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation"));
		/* The offsets in force over the period the System log covers, which every
		   local time of the conversion took (time_zone_history.h): a change of
		   zone in the machine's history shows here, with its instant. Same sign
		   as Windows' bias: UTC = local + bias. Here, in the record of what the
		   conversion applied, whatever artefacts were asked for. */
		if (!conf.timeZone.history.changes.empty()) {
			Json history = Json::arr();
			for (const LoggedBias& change : conf.timeZone.history.changes) {
				Json entry = Json::obj();
				addUtcDate(entry, L"FromUtc", filetimeFromTicks((uint64_t)change.utc100ns));
				entry.add(L"Bias", Json::num((long long)change.biasMinutes));
				// Logged as such (Windows 10 and later), or given by the rules of the zone observed.
				if (change.recordId != 0) entry.add(L"RecordId", Json::num((long long)change.recordId));
				if (!change.zone.empty()) entry.add(L"Zone", Json::str(change.zone));
				history.push(std::move(entry));
			}
			suspect.add(L"History", std::move(history));
			addUtcDate(suspect, L"HistoryEndUtc", filetimeFromTicks((uint64_t)conf.timeZone.history.endUtc100ns));
			const bool logged = conf.timeZone.history.changes.front().recordId != 0;
			suspect.add(L"HistorySource", Json::str(logged
				? L"System log (working copy), Kernel-General events 1, 22 and 24"
				: L"System log (working copy), EventLog 6013, 6005, 6006 and Kernel-General 1; TZUtil's log, 20001; the zones' rules, SOFTWARE hive"));
			/* Where the zone changed at an unknown instant: the current zone's
			   rules applied there, and each time read there says so. */
			Json uncertain = Json::arr();
			for (const UncertainZone& u : conf.timeZone.history.uncertain) {
				Json entry = Json::obj();
				addUtcDate(entry, L"FromUtc", filetimeFromTicks((uint64_t)u.fromUtc100ns));
				addUtcDate(entry, L"ToUtc", filetimeFromTicks((uint64_t)u.toUtc100ns));
				entry.add(L"BiasBefore", Json::num((long long)u.biasBefore));
				entry.add(L"BiasAfter", Json::num((long long)u.biasAfter));
				uncertain.push(std::move(entry));
			}
			if (!conf.timeZone.history.uncertain.empty()) suspect.add(L"ChangesAtUnknownInstant", std::move(uncertain));
			/* Where local times were lived twice (the zone or daylight saving
			   set back): every date converted from one is ambiguous, its other
			   instants said with it (<key>AlsoPossibleUtc). As written, no zone. */
			Json twice = Json::arr();
			for (const LivedTwice& t : localTimesLivedTwice(conf.timeZone.history)) {
				Json entry = Json::obj();
				auto asWritten = [](long long local) {
					std::wstring text = timeToIso8601Utc(filetimeFromTicks((uint64_t)local));
					if (!text.empty()) text.pop_back();   // the "Z": a local time
					return text;
				};
				entry.add(L"LocalFrom", Json::str(asWritten(t.localFrom100ns)));
				entry.add(L"LocalTo", Json::str(asWritten(t.localTo100ns)));
				entry.add(L"FirstBias", Json::num((long long)t.firstBiasMinutes));
				entry.add(L"AgainBias", Json::num((long long)t.againBiasMinutes));
				twice.push(std::move(entry));
			}
			if (!twice.empty()) suspect.add(L"LocalTimesLivedTwice", std::move(twice));
		}
	}
	else {
		suspect.add(L"Source", Json::str(L"not read: fallback on the collecting machine's time zone"));
	}
	host.add(L"SuspectTimeZone", std::move(suspect));

	Json collector = Json::obj();
	collector.add(L"TimeZone",         Json::str(g_timeZone));
	collector.add(L"UtcOffsetMinutes", Json::num((long long)-g_biasMinutes));
	host.add(L"CollectionHostTimeZone", std::move(collector));

	if (conf.timeZone.valid && conf.timeZone.activeBiasMinutes != g_biasMinutes)
		host.add(L"TimeZoneMismatch", Json::boolean(true));

	root.add(L"Host", std::move(host));

	Json operator_ = Json::obj();
	operator_.add(L"User",     Json::str(g_user));
	operator_.add(L"Sid",      Json::str(g_sid));
	operator_.add(L"Elevated", Json::boolean(g_elevated));
	root.add(L"Operator", std::move(operator_));

	return root;
}

std::wstring auditStartUtc()   { return timeToIso8601Utc(g_start); }
std::wstring auditStartLocal() { return utcTimeToIso8601Local(g_start); }

HRESULT auditWrite() {
	const FILETIME end = now();

	const ULONGLONG d = ticksFromFiletime(g_start);
	const ULONGLONG f = ticksFromFiletime(end);
	const ULONGLONG duration = (f > d) ? (f - d) / 10000000ULL : 0ULL;   // 100 ns -> s

	// The SAME context as the exhibit manifest: one single construction, so that
	// two documents of the same collection cannot contradict each other.
	Json root = auditContext();

	Json collection = Json::obj();
	collection.add(L"StartUtc",        Json::str(auditStartUtc()));
	collection.add(L"StartLocal",      Json::str(auditStartLocal()));
	collection.add(L"EndUtc",          Json::str(timeToIso8601Utc(end)));
	collection.add(L"EndLocal",        Json::str(utcTimeToIso8601Local(end)));
	collection.add(L"DurationSeconds", Json::num((unsigned long long)duration));
	collection.add(L"OperationCount",  Json::num((unsigned long long)g_operations.size()));
	root.add(L"Collection", std::move(collection));

	Json operations = Json::arr();
	for (const Operation& o : g_operations) {
		Json j = Json::obj();
		j.add(L"Seq",            Json::num((unsigned long long)o.sequence));
		j.add(L"TimestampUtc",   Json::str(timeToIso8601Utc(o.instant)));
		j.add(L"TimestampLocal", Json::str(utcTimeToIso8601Local(o.instant)));
		j.add(L"Operation",      Json::str(o.operation));
		j.add(L"Target",         Json::str(o.target));
		j.add(L"Result",         Json::str(o.result));
		j.add(L"Footprint",      Json::str(o.footprint));
		operations.push(std::move(j));
	}
	root.add(L"Operations", std::move(operations));

	/* A conversion has its own log: the collection's investigation.json, made
	   on the examined machine, is part of the collection and is never
	   overwritten by an analysis made later. */
	return writeJsonFile(conf.mode == RunMode::Convert ? "conversion.json" : "investigation.json", root);
}
