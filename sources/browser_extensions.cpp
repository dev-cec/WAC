/*! \file
 *  \brief The extensions of the browsers and of the code editors
 *         (browser_extensions.json): see browser_extensions.h.
 */
#include "browser_extensions.h"
#include "web_client.h"
#include "whole_file.h"
#include <cerrno>
#include <cwchar>
#include <map>
#include <set>

const std::vector<IdeExtensionRoot> IDE_EXTENSION_ROOTS = {
	{ L"\\.vscode\\extensions",          L"VS Code" },
	{ L"\\.vscode-insiders\\extensions", L"VS Code Insiders" },
	{ L"\\.vscode-oss\\extensions",      L"VSCodium" },
	{ L"\\.cursor\\extensions",          L"Cursor" } };
const wchar_t IDE_EXTENSION_LIST[] = L"extensions.json";
const std::vector<std::wstring> CHROMIUM_EXTENSION_FILES = { L"Secure Preferences", L"Preferences" };
const wchar_t CHROMIUM_EXTENSIONS_FOLDER[] = L"Extensions";
const wchar_t FIREFOX_EXTENSION_FILE[] = L"extensions.json";

namespace {

//! Preferences grow with the sites' settings: a few MiB, 64 at most.
const uintmax_t PREFERENCES_MAX = 64ull * 1024 * 1024;
//! An editor's or Firefox's list of extensions: a few KiB per extension.
const uintmax_t EXTENSION_LIST_MAX = 64ull * 1024 * 1024;

//! ManifestLocation, in the order of its values from 0 (manifest.mojom).
const wchar_t* const CHROMIUM_LOCATIONS[] = {
	L"Invalid", L"Internal", L"ExternalPref", L"ExternalRegistry", L"Unpacked", L"Component",
	L"ExternalPrefDownload", L"ExternalPolicyDownload", L"CommandLine", L"ExternalPolicy", L"ExternalComponent" };

/*! DisableReason, by its value (disable_reason.h): one bit each, those
 *  marked deprecated there kept, since an older profile may still hold them. */
const struct { int64_t value; const wchar_t* name; } CHROMIUM_DISABLE_REASONS[] = {
	{ 1LL << 0, L"UserAction" }, { 1LL << 1, L"PermissionsIncrease" }, { 1LL << 2, L"Reload" },
	{ 1LL << 3, L"UnsupportedRequirement" }, { 1LL << 4, L"SideloadWipeout" }, { 1LL << 5, L"UnknownFromSync" },
	{ 1LL << 6, L"PermissionsConsent" }, { 1LL << 7, L"KnownDisabled" }, { 1LL << 8, L"NotVerified" },
	{ 1LL << 9, L"Greylist" }, { 1LL << 10, L"Corrupted" }, { 1LL << 11, L"RemoteInstall" },
	{ 1LL << 12, L"InactiveEphemeralApp" }, { 1LL << 13, L"ExternalExtension" }, { 1LL << 14, L"UpdateRequiredByPolicy" },
	{ 1LL << 15, L"CustodianApprovalRequired" }, { 1LL << 16, L"BlockedByPolicy" }, { 1LL << 17, L"BlockedMature" },
	{ 1LL << 18, L"RemotelyForMalware" }, { 1LL << 19, L"Reinstall" }, { 1LL << 20, L"NotAllowlisted" },
	{ 1LL << 21, L"NotAshKeeplisted" }, { 1LL << 22, L"PublishedInStoreRequiredByPolicy" },
	{ 1LL << 23, L"UnsupportedManifestVersion" }, { 1LL << 24, L"UnsupportedDeveloperExtension" },
	{ 1LL << 25, L"Unknown" }, { 1LL << 26, L"BlockedByCloudPolicyCheck" }, { 1LL << 27, L"ByAnotherExtension" } };

//! @return the member's text when it is a string, "" otherwise
std::wstring textOf(const Json& o, const wchar_t* key) {
	const Json* v = o.kind() == Json::Kind::Obj ? o.find(key) : nullptr;
	return v && v->kind() == Json::Kind::Str ? v->text() : std::wstring();
}

/*! A member that is a number, or a number written as a string (Chromium's
 *  times).
 *  @return true with its value; false if absent or not a whole number */
bool integerOf(const Json& o, const wchar_t* key, int64_t& value) {
	const Json* v = o.kind() == Json::Kind::Obj ? o.find(key) : nullptr;
	if (!v || (v->kind() != Json::Kind::Num && v->kind() != Json::Kind::Str) || v->text().empty()) return false;
	wchar_t* end = nullptr;
	errno = 0;
	const long long parsed = std::wcstoll(v->text().c_str(), &end, 10);
	if (errno != 0 || *end != L'\0') return false;   // a fraction, an exponent, a text: not guessed
	value = parsed;
	return true;
}

//! Adds a member that is a boolean, as it is; nothing for another type.
void addBoolean(Json& fields, const wchar_t* name, const Json& o, const wchar_t* key) {
	const Json* v = o.kind() == Json::Kind::Obj ? o.find(key) : nullptr;
	if (v && v->kind() == Json::Kind::Bool) fields.add(name, Json::boolean(v->text() == L"true"));
}

/*! The strings of an array, an object element given by its first key —
 *  Chromium's permission with arguments, {"socket": [...]}.
 *  @return a JSON array, empty (then not emitted) for none */
Json stringsOf(const Json* array) {
	Json out = Json::arr();
	if (!array || array->kind() != Json::Kind::Arr) return out;
	for (const auto& item : array->members()) {
		if (item.second.kind() == Json::Kind::Str) out.push(Json::str(item.second.text()));
		else if (item.second.kind() == Json::Kind::Obj && !item.second.members().empty())
			out.push(Json::str(item.second.members().front().first));
	}
	return out;
}

//! Appends the strings of `more` to `list`.
void appendStrings(Json& list, const Json& more) {
	for (const auto& item : more.members()) list.push(Json::str(item.second.text()));
}

//! A file read whole, UTF-8, as JSON. @return false if unreadable, too large or not JSON
bool readJsonFile(const std::filesystem::path& file, uintmax_t maximum, Json& root) {
	std::string bytes;
	std::wstring error;
	return readWholeFile(file, maximum, bytes) && Json::parse(decodeText(bytes, CP_UTF8), root, error);
}

//! A record started from the base: application, profile, SID, source.
BrowserExtension startRecord(const BrowserExtension& base) {
	BrowserExtension r;
	r.application = base.application;
	r.browserProfile = base.browserProfile;
	r.sid = base.sid;
	r.source = base.source;
	return r;
}

/*! A relative path of a preferences entry, used under the Extensions folder
 *  only if it cannot leave it: no drive, no root, no "..".
 *  @return true if it stays inside */
bool staysInside(const std::wstring& relative) {
	if (relative.empty() || relative.find(L':') != std::wstring::npos || relative[0] == L'\\' || relative[0] == L'/') return false;
	return relative != L".." && relative.compare(0, 3, L"..\\") != 0 && relative.compare(0, 3, L"../") != 0
	       && relative.find(L"\\..") == std::wstring::npos && relative.find(L"/..") == std::wstring::npos;
}

//! Whether a path is absolute: a drive ("C:\…") or a UNC path.
bool isAbsolute(const std::wstring& path) {
	return (path.size() >= 3 && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) || path.compare(0, 2, L"\\\\") == 0;
}

//! Name, version and update URL of a manifest, each only when the record has none yet.
void addManifest(Json& fields, const Json& manifest) {
	if (!fields.find(L"Name")) fields.add(L"Name", Json::str(textOf(manifest, L"name")));
	if (!fields.find(L"Version")) fields.add(L"Version", Json::str(textOf(manifest, L"version")));
	if (!fields.find(L"UpdateUrl")) fields.add(L"UpdateUrl", Json::str(textOf(manifest, L"update_url")));
}

//! An entry of `extensions.settings`, and the file that first gave it.
struct ChromiumSetting {
	Json entry = Json::obj();
	std::wstring source;   //!< on the examined machine
};

/*! The entries of `extensions.settings`, by id: Secure Preferences first,
 *  each member absent from its entry taken from Preferences.
 *  @return false if neither file could be read */
bool chromiumSettings(const std::filesystem::path& profile, std::map<std::wstring, ChromiumSetting>& settings) {
	bool read = false;
	for (const std::wstring& name : CHROMIUM_EXTENSION_FILES) {
		const std::filesystem::path file = profile / name;
		std::error_code ec;
		if (!std::filesystem::is_regular_file(file, ec)) continue;
		Json root = Json::obj();
		if (!readJsonFile(file, PREFERENCES_MAX, root)) {
			log(2, L"🔥" + name + L" unreadable, larger than 64 MiB or not JSON: " + originalPath(file.wstring()));
			continue;
		}
		read = true;
		const Json* extensions = root.kind() == Json::Kind::Obj ? root.find(L"extensions") : nullptr;
		const Json* list = extensions && extensions->kind() == Json::Kind::Obj ? extensions->find(L"settings") : nullptr;
		if (!list || list->kind() != Json::Kind::Obj) continue;
		for (const auto& entry : list->members()) {
			if (entry.second.kind() != Json::Kind::Obj) continue;
			auto found = settings.find(entry.first);
			if (found == settings.end()) {
				settings.emplace(entry.first, ChromiumSetting{ entry.second, originalPath(file.wstring()) });
				continue;
			}
			for (const auto& member : entry.second.members())
				if (!found->second.entry.find(member.first)) found->second.entry.add(member.first, member.second);
		}
	}
	return read;
}

//! One entry of `extensions.settings` as a record.
BrowserExtension chromiumEntry(const std::wstring& id, const Json& entry, const std::filesystem::path& profile,
                               const BrowserExtension& base) {
	BrowserExtension r = startRecord(base);
	r.fields.add(L"Id", Json::str(id));
	if (const Json* manifest = entry.find(L"manifest"); manifest && manifest->kind() == Json::Kind::Obj) addManifest(r.fields, *manifest);
	int64_t location = 0;
	if (integerOf(entry, L"location", location)) r.fields.add(L"Location", Json::str(chromiumExtensionLocation(location)));
	// The path: absolute for a component or an unpacked folder, under Extensions otherwise.
	const std::wstring path = textOf(entry, L"path");
	std::filesystem::path folder;
	if (isAbsolute(path)) r.fields.add(L"Path", Json::str(path));
	else if (staysInside(path)) {
		folder = profile / CHROMIUM_EXTENSIONS_FOLDER / path;
		r.fields.add(L"Path", Json::str(originalPath(folder.wstring())));
	}
	// The manifest unpacked beside it gives what the entry did not copy.
	if (!folder.empty()) {
		Json manifest = Json::obj();
		std::error_code ec;
		if (std::filesystem::is_regular_file(folder / L"manifest.json", ec) && readJsonFile(folder / L"manifest.json", EXTENSION_MANIFEST_MAX, manifest))
			addManifest(r.fields, manifest);
	}
	/* Enabled: `state` where an older version writes it (1 enabled),
	   otherwise no reason to disable it. */
	int64_t state = 0;
	const Json* reasons = entry.find(L"disable_reasons");
	const Json names = [&] { Json a = Json::arr(); if (reasons) for (const std::wstring& n : chromiumDisableReasons(*reasons)) a.push(Json::str(n)); return a; }();
	if (integerOf(entry, L"state", state)) r.fields.add(L"Enabled", Json::boolean(state == 1));
	else r.fields.add(L"Enabled", Json::boolean(names.empty()));
	r.fields.add(L"DisableReasons", names);
	addBoolean(r.fields, L"FromWebStore", entry, L"from_webstore");
	addBoolean(r.fields, L"InstalledByDefault", entry, L"was_installed_by_default");
	addBoolean(r.fields, L"InstalledByOem", entry, L"was_installed_by_oem");
	int64_t microseconds = 0;
	if (integerOf(entry, L"first_install_time", microseconds) || integerOf(entry, L"install_time", microseconds))
		addDate(r.fields, L"Installed", chromiumTime(microseconds));
	if (integerOf(entry, L"last_update_time", microseconds)) addDate(r.fields, L"Updated", chromiumTime(microseconds));
	// What it may do: its active permissions, the APIs then the hosts.
	if (const Json* active = entry.find(L"active_permissions"); active && active->kind() == Json::Kind::Obj) {
		Json api = stringsOf(active->find(L"api"));
		appendStrings(api, stringsOf(active->find(L"manifest_permissions")));
		Json hosts = stringsOf(active->find(L"explicit_host"));
		appendStrings(hosts, stringsOf(active->find(L"scriptable_host")));
		r.fields.add(L"Permissions", api);
		r.fields.add(L"HostPermissions", hosts);
	}
	return r;
}

} // namespace

std::wstring chromiumExtensionLocation(int64_t location) {
	const int64_t count = (int64_t)(sizeof(CHROMIUM_LOCATIONS) / sizeof(CHROMIUM_LOCATIONS[0]));
	return location >= 0 && location < count ? CHROMIUM_LOCATIONS[location] : std::to_wstring(location);
}

std::vector<std::wstring> chromiumDisableReasons(const Json& value) {
	std::vector<std::wstring> names;
	auto name = [](int64_t reason) {
		for (const auto& r : CHROMIUM_DISABLE_REASONS) if (r.value == reason) return std::wstring(r.name);
		return std::to_wstring(reason);
	};
	auto integer = [](const Json& v, int64_t& out) {
		if (v.kind() != Json::Kind::Num) return false;
		wchar_t* end = nullptr;
		errno = 0;
		out = std::wcstoll(v.text().c_str(), &end, 10);
		return errno == 0 && *end == L'\0';
	};
	int64_t mask = 0;
	if (value.kind() == Json::Kind::Arr) {   // today: one value per reason
		for (const auto& item : value.members()) {
			int64_t reason = 0;
			if (integer(item.second, reason) && reason != 0) names.push_back(name(reason));
		}
	}
	else if (integer(value, mask) && mask > 0)   // before: their bitmask
		for (int bit = 0; bit < 63; ++bit)
			if (mask & (1LL << bit)) names.push_back(name(1LL << bit));
	return names;
}

RecordContext BrowserExtension::context() const {
	RecordContext c;
	c.kind = ContextKind::Installation;
	const Json* id = fields.find(L"Id");
	if (id) c.subject.software = id->text();
	const Json* path = fields.find(L"Path");
	if (path) c.subject.path = contextPath(path->text());
	c.actor.sid = sid;
	c.evidence = contextPath(source);
	return c;
}

Json BrowserExtension::toJson() const {
	Json o = Json::obj();
	o.add(L"Application", Json::str(application));
	o.add(L"BrowserProfile", Json::str(browserProfile));
	addUser(o, sid);
	o.add(L"Source", Json::str(source));
	o.merge(fields);
	addContext(o, context());   // B-087
	return o;
}

HRESULT readChromiumExtensions(const std::filesystem::path& profile, const BrowserExtension& base,
                               std::vector<BrowserExtension>& records) {
	std::map<std::wstring, ChromiumSetting> settings;
	if (!chromiumSettings(profile, settings)) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
	std::set<std::wstring> registered;
	for (const auto& entry : settings) {
		BrowserExtension located = base;
		located.source = entry.second.source;
		records.push_back(chromiumEntry(entry.first, entry.second.entry, profile, located));
		registered.insert(toLower(entry.first));
	}
	/* The folders of Extensions no entry names: each version's manifest, the
	   trace of an extension removed, or placed there behind the browser. */
	std::error_code ec;
	for (const std::filesystem::directory_entry& id : std::filesystem::directory_iterator(profile / CHROMIUM_EXTENSIONS_FOLDER, ec)) {
		if (!id.is_directory(ec) || registered.count(toLower(id.path().filename().wstring()))) continue;
		std::error_code inner;
		for (const std::filesystem::directory_entry& version : std::filesystem::directory_iterator(id.path(), inner)) {
			const std::filesystem::path manifestFile = version.path() / L"manifest.json";
			Json manifest = Json::obj();
			if (!version.is_directory(inner) || !std::filesystem::is_regular_file(manifestFile, inner)
			    || !readJsonFile(manifestFile, EXTENSION_MANIFEST_MAX, manifest)) continue;
			BrowserExtension r = startRecord(base);
			r.source = originalPath(manifestFile.wstring());
			r.fields.add(L"Id", Json::str(id.path().filename().wstring()));
			addManifest(r.fields, manifest);
			r.fields.add(L"Path", Json::str(originalPath(version.path().wstring())));
			r.fields.add(L"UnregisteredFolder", Json::boolean(true));
			records.push_back(std::move(r));
		}
	}
	return ERROR_SUCCESS;
}

HRESULT readFirefoxExtensions(const std::wstring& text, const BrowserExtension& base, std::vector<BrowserExtension>& records) {
	Json root = Json::obj();
	std::wstring error;
	const Json* addons = nullptr;
	if (!Json::parse(text, root, error) || root.kind() != Json::Kind::Obj || !(addons = root.find(L"addons"))
	    || addons->kind() != Json::Kind::Arr) {
		log(2, L"🔥Firefox extensions.json not read: " + error);
		return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
	}
	for (const auto& member : addons->members()) {
		const Json& addon = member.second;
		if (addon.kind() != Json::Kind::Obj) continue;
		BrowserExtension r = startRecord(base);
		r.fields.add(L"Id", Json::str(textOf(addon, L"id")));
		r.fields.add(L"Type", Json::str(textOf(addon, L"type")));
		if (const Json* locale = addon.find(L"defaultLocale")) r.fields.add(L"Name", Json::str(textOf(*locale, L"name")));
		r.fields.add(L"Version", Json::str(textOf(addon, L"version")));
		r.fields.add(L"Location", Json::str(textOf(addon, L"location")));
		r.fields.add(L"Path", Json::str(textOf(addon, L"path")));
		addBoolean(r.fields, L"Enabled", addon, L"active");
		addBoolean(r.fields, L"UserDisabled", addon, L"userDisabled");
		addBoolean(r.fields, L"AppDisabled", addon, L"appDisabled");
		addBoolean(r.fields, L"ForeignInstall", addon, L"foreignInstall");
		r.fields.add(L"SourceUri", Json::str(textOf(addon, L"sourceURI")));
		int64_t value = 0;
		if (integerOf(addon, L"signedState", value)) r.fields.add(L"SignedState", Json::num((long long)value));
		if (integerOf(addon, L"installDate", value)) addDate(r.fields, L"Installed", firefoxTime(value, FIREFOX_MILLISECONDS));
		if (integerOf(addon, L"updateDate", value)) addDate(r.fields, L"Updated", firefoxTime(value, FIREFOX_MILLISECONDS));
		if (const Json* granted = addon.find(L"userPermissions"); granted && granted->kind() == Json::Kind::Obj) {
			r.fields.add(L"Permissions", stringsOf(granted->find(L"permissions")));
			r.fields.add(L"HostPermissions", stringsOf(granted->find(L"origins")));
		}
		records.push_back(std::move(r));
	}
	return ERROR_SUCCESS;
}

HRESULT readIdeExtensions(const std::wstring& text, const BrowserExtension& base, std::vector<BrowserExtension>& records) {
	Json root = Json::arr();
	std::wstring error;
	if (!Json::parse(text, root, error) || root.kind() != Json::Kind::Arr) {
		log(2, L"🔥" + base.application + L" extensions.json not read: " + error);
		return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
	}
	const size_t slash = base.source.find_last_of(L'\\');
	const std::wstring folder = slash == std::wstring::npos ? std::wstring() : base.source.substr(0, slash);
	for (const auto& member : root.members()) {
		const Json& extension = member.second;
		if (extension.kind() != Json::Kind::Obj) continue;
		BrowserExtension r = startRecord(base);
		if (const Json* identifier = extension.find(L"identifier")) r.fields.add(L"Id", Json::str(textOf(*identifier, L"id")));
		r.fields.add(L"Version", Json::str(textOf(extension, L"version")));
		/* The folder: the location's fsPath ("c:\\Users\\…"), or its URI path
		   ("/c:/Users/…"), or the folder relative to the list. */
		std::wstring path;
		if (const Json* location = extension.find(L"location"); location && location->kind() == Json::Kind::Obj) {
			path = textOf(*location, L"fsPath");
			if (path.empty()) {
				path = textOf(*location, L"path");
				if (path.size() >= 3 && path[0] == L'/' && path[2] == L':') path.erase(0, 1);
				for (wchar_t& ch : path) if (ch == L'/') ch = L'\\';
			}
		}
		const std::wstring relative = textOf(extension, L"relativeLocation");
		if (!isAbsolute(path)) path = !folder.empty() && staysInside(relative) ? folder + L"\\" + relative : std::wstring();
		r.fields.add(L"Path", Json::str(path));
		if (const Json* metadata = extension.find(L"metadata"); metadata && metadata->kind() == Json::Kind::Obj) {
			r.fields.add(L"Publisher", Json::str(textOf(*metadata, L"publisherDisplayName")));
			r.fields.add(L"InstallSource", Json::str(textOf(*metadata, L"source")));   // gallery, vsix, resource
			addBoolean(r.fields, L"PreRelease", *metadata, L"isPreReleaseVersion");
			int64_t milliseconds = 0;
			if (integerOf(*metadata, L"installedTimestamp", milliseconds))
				addDate(r.fields, L"Installed", firefoxTime(milliseconds, FIREFOX_MILLISECONDS));
		}
		records.push_back(std::move(r));
	}
	return ERROR_SUCCESS;
}

HRESULT BrowserExtensions::getData() {
	log(0, L"ℹ️Browser and code editor extensions :");
	for (const std::tuple<std::wstring, std::wstring>& profileEntry : conf.profiles) {
		// Chromium: every folder of each user data that is a profile, Opera's root included.
		for (size_t i = 0; i < CHROMIUM_ROOT_COUNT; ++i) {
			const std::filesystem::path root = extractedPath(std::get<1>(profileEntry) + CHROMIUM_ROOTS[i].relative);
			std::error_code ec;
			if (!std::filesystem::is_directory(root, ec)) continue;
			std::vector<std::filesystem::path> folders = { root };
			for (const std::filesystem::directory_entry& e : std::filesystem::directory_iterator(root, ec))
				if (e.is_directory(ec)) folders.push_back(e.path());
			for (const std::filesystem::path& folder : folders) {
				std::vector<std::wstring> names;
				for (const std::filesystem::directory_entry& e : std::filesystem::directory_iterator(folder, ec))
					names.push_back(e.path().filename().wstring());
				if (!isChromiumProfile(names)) continue;
				BrowserExtension base;
				base.application = CHROMIUM_ROOTS[i].browser;
				base.browserProfile = folder == root ? L"" : folder.filename().wstring();
				base.sid = std::get<0>(profileEntry);
				if (readChromiumExtensions(folder, base, records_) != ERROR_SUCCESS)
					log(2, L"🔥Extensions not read: " + originalPath(folder.wstring()));
			}
		}
		// Firefox: every subfolder of Profiles.
		const std::filesystem::path firefox = extractedPath(std::get<1>(profileEntry) + FIREFOX_PROFILES);
		std::error_code ec;
		for (const std::filesystem::directory_entry& e : std::filesystem::directory_iterator(firefox, ec)) {
			const std::filesystem::path list = e.path() / FIREFOX_EXTENSION_FILE;
			if (!e.is_directory(ec) || !std::filesystem::is_regular_file(list, ec)) continue;
			BrowserExtension base;
			base.application = L"Firefox";
			base.browserProfile = e.path().filename().wstring();
			base.sid = std::get<0>(profileEntry);
			base.source = originalPath(list.wstring());
			std::string bytes;
			if (readWholeFile(list, EXTENSION_LIST_MAX, bytes)) readFirefoxExtensions(decodeText(bytes, CP_UTF8), base, records_);
			else log(2, L"🔥extensions.json unreadable or larger than 64 MiB: " + base.source);
		}
		// The code editors.
		for (const IdeExtensionRoot& ide : IDE_EXTENSION_ROOTS) {
			const std::filesystem::path list = extractedPath(std::get<1>(profileEntry) + ide.relative + L"\\" + IDE_EXTENSION_LIST);
			if (!std::filesystem::is_regular_file(list, ec)) continue;
			BrowserExtension base;
			base.application = ide.application;
			base.sid = std::get<0>(profileEntry);
			base.source = originalPath(list.wstring());
			std::string bytes;
			if (readWholeFile(list, EXTENSION_LIST_MAX, bytes)) readIdeExtensions(decodeText(bytes, CP_UTF8), base, records_);
			else log(2, L"🔥extensions.json unreadable or larger than 64 MiB: " + base.source);
		}
	}
	return ERROR_SUCCESS;
}

HRESULT BrowserExtensions::toJson() {
	Json list = Json::arr();
	for (const BrowserExtension& r : records_) list.push(r.toJson());
	return writeJsonFile("browser_extensions.json", list);
}

void BrowserExtensions::clear() {
	records_.clear();
}
