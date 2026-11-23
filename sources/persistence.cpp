/*! \file
 *  \brief Registry persistence beyond the Run keys (see persistence.h).
 */
#include "persistence.h"
#include "context.h"
#include "registry_common.h"

namespace {

//! Which hive a rule reads.
enum class Hive { Software, System, NtUser, UsrClass };

/*! One place to read. `key` may hold ONE `*` segment: every subkey there
 *  (the executables of IFEO, the monitors, the CLSIDs). An empty `value` reads
 *  every value of the key; "(default)" the unnamed one. */
struct Rule {
	const wchar_t* mechanism;
	Hive hive;
	const wchar_t* key;      //!< from the hive's root; SYSTEM's from CurrentControlSet
	const wchar_t* value;
	bool binary;             //!< the value names a file to fingerprint (--binary)
};

const Rule RULES[] = {
	{ L"IFEO Debugger", Hive::Software, L"Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\*", L"Debugger", true },
	{ L"IFEO GlobalFlag", Hive::Software, L"Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\*", L"GlobalFlag", false },
	{ L"SilentProcessExit MonitorProcess", Hive::Software, L"Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit\\*", L"MonitorProcess", true },
	{ L"AppInit_DLLs", Hive::Software, L"Microsoft\\Windows NT\\CurrentVersion\\Windows", L"AppInit_DLLs", false },
	{ L"AppInit_DLLs", Hive::Software, L"Microsoft\\Windows NT\\CurrentVersion\\Windows", L"LoadAppInit_DLLs", false },
	{ L"AppInit_DLLs (32-bit)", Hive::Software, L"WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows", L"AppInit_DLLs", false },
	{ L"AppInit_DLLs (32-bit)", Hive::Software, L"WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows", L"LoadAppInit_DLLs", false },
	{ L"AppCertDlls", Hive::System, L"Control\\Session Manager\\AppCertDlls", L"", true },
	{ L"Winlogon Shell", Hive::Software, L"Microsoft\\Windows NT\\CurrentVersion\\Winlogon", L"Shell", false },
	{ L"Winlogon Userinit", Hive::Software, L"Microsoft\\Windows NT\\CurrentVersion\\Winlogon", L"Userinit", false },
	{ L"Winlogon Taskman", Hive::Software, L"Microsoft\\Windows NT\\CurrentVersion\\Winlogon", L"Taskman", true },
	{ L"Winlogon AppSetup", Hive::Software, L"Microsoft\\Windows NT\\CurrentVersion\\Winlogon", L"AppSetup", false },
	{ L"Winlogon Notify", Hive::Software, L"Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify\\*", L"DLLName", true },
	{ L"Winlogon Shell (user)", Hive::NtUser, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", L"Shell", false },
	{ L"LSA Authentication Packages", Hive::System, L"Control\\Lsa", L"Authentication Packages", false },
	{ L"LSA Security Packages", Hive::System, L"Control\\Lsa", L"Security Packages", false },
	{ L"LSA Notification Packages", Hive::System, L"Control\\Lsa", L"Notification Packages", false },
	{ L"LSA Security Packages (OSConfig)", Hive::System, L"Control\\Lsa\\OSConfig", L"Security Packages", false },
	{ L"Print monitor", Hive::System, L"Control\\Print\\Monitors\\*", L"Driver", true },
	/* B-095, what WAE's rules attend (E-015). SIP and trust providers
	   (T1553.003): the DLL Windows calls to check a signature, replaced to
	   make any file pass; the two SIP functions hijacked, and the trust
	   provider's final policy, natively and for 32-bit programs. */
	{ L"SIP provider (GetSignedDataMsg)", Hive::Software, L"Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllGetSignedDataMsg\\*", L"Dll", true },
	{ L"SIP provider (GetSignedDataMsg)", Hive::Software, L"Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllGetSignedDataMsg\\*", L"FuncName", false },
	{ L"SIP provider (VerifyIndirectData)", Hive::Software, L"Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllVerifyIndirectData\\*", L"Dll", true },
	{ L"SIP provider (VerifyIndirectData)", Hive::Software, L"Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllVerifyIndirectData\\*", L"FuncName", false },
	{ L"SIP provider (GetSignedDataMsg, 32-bit)", Hive::Software, L"WOW6432Node\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllGetSignedDataMsg\\*", L"Dll", true },
	{ L"SIP provider (GetSignedDataMsg, 32-bit)", Hive::Software, L"WOW6432Node\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllGetSignedDataMsg\\*", L"FuncName", false },
	{ L"SIP provider (VerifyIndirectData, 32-bit)", Hive::Software, L"WOW6432Node\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllVerifyIndirectData\\*", L"Dll", true },
	{ L"SIP provider (VerifyIndirectData, 32-bit)", Hive::Software, L"WOW6432Node\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllVerifyIndirectData\\*", L"FuncName", false },
	{ L"Trust provider final policy", Hive::Software, L"Microsoft\\Cryptography\\Providers\\Trust\\FinalPolicy\\*", L"$DLL", true },
	{ L"Trust provider final policy", Hive::Software, L"Microsoft\\Cryptography\\Providers\\Trust\\FinalPolicy\\*", L"$Function", false },
	{ L"Trust provider final policy (32-bit)", Hive::Software, L"WOW6432Node\\Microsoft\\Cryptography\\Providers\\Trust\\FinalPolicy\\*", L"$DLL", true },
	{ L"Trust provider final policy (32-bit)", Hive::Software, L"WOW6432Node\\Microsoft\\Cryptography\\Providers\\Trust\\FinalPolicy\\*", L"$Function", false },
	// Time providers (T1547.003): DLLs the time service loads at start, as LocalService.
	{ L"Time provider", Hive::System, L"Services\\W32Time\\TimeProviders\\*", L"DllName", true },
	// Print processors (T1547.012): DLLs the spooler loads at start, as SYSTEM.
	{ L"Print processor", Hive::System, L"Control\\Print\\Environments\\Windows x64\\Print Processors\\*", L"Driver", true },
	{ L"Print processor (32-bit)", Hive::System, L"Control\\Print\\Environments\\Windows NT x86\\Print Processors\\*", L"Driver", true },
	/* LSASS's extensions (T1547.008): the directory service's and the LSA
	   database's extension points, and the extensions LSASS loads. */
	{ L"LSA extension (directory service)", Hive::System, L"Services\\NTDS", L"DirectoryServiceExtPt", true },
	{ L"LSA extension (LSA database)", Hive::System, L"Services\\NTDS", L"LsaDbExtPt", true },
	{ L"LSA extension", Hive::System, L"Control\\LsaExtensionConfig\\LsaSrv", L"Extensions", false },
	/* The PATH (T1574.007): a user-writable folder before System32 makes a
	   program found there first. The machine's and each user's. */
	{ L"PATH", Hive::System, L"Control\\Session Manager\\Environment", L"Path", false },
	{ L"PATH (user)", Hive::NtUser, L"Environment", L"Path", false },
	{ L"BootExecute", Hive::System, L"Control\\Session Manager", L"BootExecute", false },
	{ L"Active Setup StubPath", Hive::Software, L"Microsoft\\Active Setup\\Installed Components\\*", L"StubPath", true },
	{ L"NetSh helper", Hive::Software, L"Microsoft\\NetSh", L"", true },
	{ L"COM InprocServer32 (user)", Hive::UsrClass, L"CLSID\\*\\InprocServer32", L"(default)", true },
	{ L"COM LocalServer32 (user)", Hive::UsrClass, L"CLSID\\*\\LocalServer32", L"(default)", true },
	/* The open command of the executable file types: changed, every launch of
	   such a file goes through the intruder's program first (B-031, against
	   RECmd's Kroll batch, "Exefile Shell Open Command"). Machine-wide and per
	   user, whose UsrClass.dat overrides it. */
	{ L"File type open command", Hive::Software, L"Classes\\exefile\\shell\\open\\command", L"(default)", false },
	{ L"File type open command", Hive::Software, L"Classes\\comfile\\shell\\open\\command", L"(default)", false },
	{ L"File type open command", Hive::Software, L"Classes\\batfile\\shell\\open\\command", L"(default)", false },
	{ L"File type open command", Hive::Software, L"Classes\\cmdfile\\shell\\open\\command", L"(default)", false },
	{ L"File type open command", Hive::Software, L"Classes\\htafile\\shell\\open\\command", L"(default)", false },
	{ L"File type open command", Hive::Software, L"Classes\\scrfile\\shell\\open\\command", L"(default)", false },
	{ L"File type open command (user)", Hive::UsrClass, L"exefile\\shell\\open\\command", L"(default)", false },
	{ L"File type open command (user)", Hive::UsrClass, L"comfile\\shell\\open\\command", L"(default)", false },
	{ L"File type open command (user)", Hive::UsrClass, L"batfile\\shell\\open\\command", L"(default)", false },
	{ L"File type open command (user)", Hive::UsrClass, L"cmdfile\\shell\\open\\command", L"(default)", false },
	{ L"File type open command (user)", Hive::UsrClass, L"htafile\\shell\\open\\command", L"(default)", false },
	{ L"File type open command (user)", Hive::UsrClass, L"scrfile\\shell\\open\\command", L"(default)", false },
};

/*! The strings of a value, read within its bytes: one for a string or a
 *  DWORD (in hexadecimal), each string of a REG_MULTI_SZ; none otherwise. */
std::vector<std::wstring> valueStrings(DWORD type, const std::vector<BYTE>& data) {
	std::vector<std::wstring> out;
	if (type == REG_SZ || type == REG_EXPAND_SZ) out.push_back(readWideZ(data.data(), data.size(), 0));
	else if (type == REG_MULTI_SZ) out = multiWstring_to_vector(const_cast<LPBYTE>(data.data()), (int)data.size());
	else if (type == REG_DWORD && data.size() >= sizeof(DWORD)) {
		DWORD v = 0;
		memcpy(&v, data.data(), sizeof(DWORD));
		// Eight digits, as the registry editor shows a DWORD: 0x00000200.
		out.push_back(to_hex((unsigned)v, 8, HexLetters::Upper, true));
	}
	return out;
}

/*! Reads one key for a rule: the named value, or every value.
 *  @param root the hive, or the CurrentControlSet key for SYSTEM
 *  @param path the key, `*` already replaced */
void readKey(ORHKEY root, const std::wstring& path, const Rule& rule, const std::wstring& hive,
             const std::wstring& sid, std::vector<PersistenceEntry>& out) {
	ORHKEY key = NULL;
	if (OROpenKey(root, path.c_str(), &key) != ERROR_SUCCESS) return;
	FILETIME lastWriteUtc = { 0 };
	ORQueryInfoKey(key, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &lastWriteUtc);
	const std::wstring wanted = rule.value;
	for (DWORD i = 0;; ++i) {
		std::wstring name;
		DWORD type = 0;
		std::vector<BYTE> data;
		if (enumRegistryValue(key, i, name, type, data) != ERROR_SUCCESS) break;
		const std::wstring shown = name.empty() ? L"(default)" : name;
		if (!wanted.empty() && _wcsicmp(shown.c_str(), wanted.c_str()) != 0) continue;
		PersistenceEntry e;
		e.mechanism = rule.mechanism;
		e.hive = hive;
		e.sid = sid;
		e.key = path;
		e.name = shown;
		e.type = registryTypeName(type);
		e.values = valueStrings(type, data);
		e.keyLastWriteUtc = lastWriteUtc;
		if (rule.binary && conf.binary && e.values.size() == 1 && !e.values[0].empty())
			e.fingerprint = FingerprintFile(binaryPath(e.values[0]));
		out.push_back(std::move(e));
	}
	ORCloseKey(key);
}

/*! Applies a rule to one hive: its key, or each subkey at its `*`. */
void apply(ORHKEY root, const Rule& rule, const std::wstring& hive, const std::wstring& sid,
           std::vector<PersistenceEntry>& out) {
	const std::wstring key = rule.key;
	const size_t star = key.find(L'*');
	if (star == std::wstring::npos) { readKey(root, key, rule, hive, sid, out); return; }
	const std::wstring parent = key.substr(0, star - 1), rest = key.substr(star + 1);   // "…\\" "*" "\\…"
	ORHKEY parentKey = NULL;
	if (OROpenKey(root, parent.c_str(), &parentKey) != ERROR_SUCCESS) return;
	const std::vector<Subkey> children = subkeysOf(parentKey);
	ORCloseKey(parentKey);
	for (const Subkey& sub : children) readKey(root, parent + L"\\" + sub.name + rest, rule, hive, sid, out);
}

//! Applies the rules of one kind of user hive to every profile's.
void readUserHives(const std::wstring& relativeHive, Hive kind, const std::wstring& hiveName,
                   std::vector<PersistenceEntry>& out) {
	forEachProfileHive(relativeHive, [&](ORHKEY root, const std::wstring& sid) {
		for (const Rule& rule : RULES) if (rule.hive == kind) apply(root, rule, hiveName, sid, out);
	});
}

} // namespace

Json PersistenceEntry::toJson() const {
	Json o = Json::obj();
	o.add(L"Mechanism", Json::str(mechanism));
	o.add(L"Hive", Json::str(hive));
	addUser(o, sid);
	o.add(L"Key", Json::str(key));
	o.add(L"Name", Json::str(name));
	o.add(L"Type", Json::str(type));
	if (values.size() == 1) o.add(L"Value", Json::str(values[0]));
	else {
		Json list = Json::arr();
		for (const std::wstring& v : values) list.push(Json::str(v));
		o.add(L"Values", std::move(list));
	}
	addDate(o, L"KeyLastWrite", keyLastWriteUtc);
	addFingerprints(o, fingerprint, L"", L"");
	/* Context (B-088): the program the mechanism starts (IFEO's debugger,
	   Winlogon's shell, AppInit's DLL…); a list's other values beside it. */
	RecordContext context;
	context.kind = ContextKind::Persistence;
	for (size_t i = 0; i < values.size(); ++i) {
		ContextObject& object = i == 0 ? context.subject : context.related.emplace_back();
		if (i != 0) object.role = L"Value";
		object.path = userCommandProgram(values[i], sid);
	}
	context.subject.sha1 = fingerprint.sha1;
	context.subject.sha256 = fingerprint.sha256;
	context.subject.md5 = fingerprint.md5;
	context.subject.name = mechanism;
	if (!values.empty()) context.how.commandLine = values[0];
	context.actor.sid = sid;
	context.evidence = hiveEvidence(hive, sid);
	addContext(o, context);
	return o;
}

HRESULT Persistence::getData() {
	log(0, L"ℹ️Persistence :");
	for (const Rule& rule : RULES) {
		if (rule.hive == Hive::Software && conf.Software) apply(conf.Software, rule, L"SOFTWARE", L"", entries_);
		else if (rule.hive == Hive::System && conf.CurrentControlSet) apply(conf.CurrentControlSet, rule, L"SYSTEM", L"", entries_);
	}
	readUserHives(L"\\ntuser.dat", Hive::NtUser, L"NTUSER.DAT", entries_);
	readUserHives(L"\\AppData\\Local\\Microsoft\\Windows\\usrClass.dat", Hive::UsrClass, L"UsrClass.dat", entries_);
	return ERROR_SUCCESS;
}

HRESULT Persistence::toJson() {
	Json list = Json::arr();
	for (const PersistenceEntry& e : entries_) list.push(e.toJson());
	return writeJsonFile("persistence.json", list);
}

void Persistence::clear() {
	entries_.clear();
}
