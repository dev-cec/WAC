/*! \file
 *  \brief The extensions of the browsers (Chromium, Firefox) and of the code
 *         editors (VS Code and its derivatives), each user's (browser_extensions.json).
 *
 *  WHAT THEY PROVE. An extension runs inside the browser with the rights its
 *  permissions grant: it reads every page of the hosts it names, the
 *  cookies, the history, what is typed in a form (ATT&CK T1176.001). An
 *  editor's extension runs as the user with no permission at all
 *  (T1176.002). Installed by policy, loaded from a local folder, or from a
 *  file instead of the store: that is how an attacker puts one there.
 *
 *  CHROMIUM (Edge, Chrome, Brave, Vivaldi, Chromium, Opera). Each profile
 *  keeps its extensions under `extensions.settings` of `Secure Preferences`
 *  — measured on Edge 157 (Windows 11): there, and empty in `Preferences`;
 *  older versions keep them in `Preferences`: both are read, the entry of
 *  Secure Preferences first, each member absent from it taken from
 *  Preferences. An entry gives `location` (the enumeration ManifestLocation
 *  of Chromium, extensions/common/mojom/manifest.mojom: its values are kept
 *  in the preferences, "don't remove or reorder"), `path` (absolute for a
 *  component or an unpacked folder, relative to the profile's `Extensions`
 *  folder otherwise), `disable_reasons` (a list of the reasons today, a
 *  bitmask in older versions: both read; extensions/browser/disable_reason.h),
 *  `state` (older versions: 1 enabled), the install and update instants
 *  (microseconds since 1601, written as a string), `from_webstore`,
 *  `active_permissions` and, often, a copy of the manifest. An extension of
 *  the store does not always copy its manifest there: its name, version and
 *  update URL then come from `Extensions\<id>\<version>\manifest.json`,
 *  collected beside it. A folder of `Extensions` that no entry names is
 *  given too (UnregisteredFolder): a trace left, or an extension placed
 *  there without the browser knowing it.
 *
 *  FIREFOX. `extensions.json` of each profile: `addons[]`, each with its id,
 *  type, version, `active`, its install location, its path, where it was
 *  installed from (`sourceURI`), its signature state, `foreignInstall` (put
 *  there by another program), its install and update instants (milliseconds
 *  since 1970) and the permissions the user granted.
 *
 *  CODE EDITORS. VS Code, VS Code Insiders, VSCodium and Cursor keep in
 *  `%USERPROFILE%\.<editor>\extensions\extensions.json` one entry per
 *  extension: its identifier, version, folder, and in `metadata` when and
 *  from where it was installed (`source`: the gallery, or a `vsix` file).
 *
 *  A NAME AS WRITTEN. A manifest's name may be a placeholder
 *  ("__MSG_appName__") resolved by the extension's `_locales`, which are
 *  not collected: it is given as written. The extension's id is what
 *  identifies it.
 *
 *  Every file comes from the examined machine: each read is bounded in size,
 *  and a member of an unexpected type is left out, never guessed.
 */
#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>
#include "tools.h"
#include "context.h"

/*! A code editor whose extensions are read: its folder in the Windows
 *  profile, and its name in the JSON. */
struct IdeExtensionRoot {
	const wchar_t* relative;      //!< e.g. \\.vscode\\extensions, relative to the Windows profile
	const wchar_t* application;   //!< its name in the JSON
};
//! The code editors looked for in every profile.
extern const std::vector<IdeExtensionRoot> IDE_EXTENSION_ROOTS;
//! The list of an editor's extensions, in its extensions folder.
extern const wchar_t IDE_EXTENSION_LIST[];
//! The files of a Chromium profile this artefact reads: its two preferences files.
extern const std::vector<std::wstring> CHROMIUM_EXTENSION_FILES;
//! The folder of a Chromium profile where the store's extensions are unpacked.
extern const wchar_t CHROMIUM_EXTENSIONS_FOLDER[];
//! The file of a Firefox profile this artefact reads.
extern const wchar_t FIREFOX_EXTENSION_FILE[];
//! The largest manifest.json collected and read: a manifest is a few KiB.
const uintmax_t EXTENSION_MANIFEST_MAX = 1024ull * 1024;

/*! The name of a Chromium extension's location (ManifestLocation).
 *  @param location the entry's `location`
 *  @return Internal, ExternalPref, ExternalRegistry, Unpacked, Component,
 *          ExternalPrefDownload, ExternalPolicyDownload, CommandLine,
 *          ExternalPolicy, ExternalComponent; the number for another value */
std::wstring chromiumExtensionLocation(int64_t location);

/*! The reasons a Chromium extension is disabled (DisableReason).
 *  @param value the entry's `disable_reasons`: a list of the reasons, or
 *         (older versions) their bitmask
 *  @return their names (UserAction, PermissionsIncrease…), an unknown one as
 *          its number; empty for none */
std::vector<std::wstring> chromiumDisableReasons(const Json& value);

/*! One extension: of a browser profile, or of a code editor. */
struct BrowserExtension {
	std::wstring application;      //!< Edge, Chrome, Firefox, VS Code…
	std::wstring browserProfile;   //!< the browser's profile folder: Default, Profile 1…; empty for an editor
	std::wstring sid;              //!< the Windows profile it belongs to
	std::wstring source;           //!< the file it was read in, on the examined machine
	Json fields = Json::obj();     //!< Id, Name, Version, Location, Path, Enabled… (see the manuals)
	/*! The record's linking context (B-087): an installation, of the
	 *  extension's identifier, in its folder, by the profile's user. */
	RecordContext context() const;
	//! @return the record as a JSON object
	Json toJson() const;
};

/*! Reads the extensions of a Chromium profile: `extensions.settings` of its
 *  Secure Preferences and Preferences, completed by the manifests of its
 *  Extensions folder.
 *  @param profile the profile folder, in the working copy
 *  @param base application, profile and SID copied into each record
 *  @param records receives one record per extension, and per folder no entry names
 *  @return ERROR_SUCCESS, or ERROR_INVALID_DATA if no preferences file could be read */
HRESULT readChromiumExtensions(const std::filesystem::path& profile, const BrowserExtension& base,
                               std::vector<BrowserExtension>& records);

/*! Reads Firefox's `extensions.json`.
 *  @param text the file's content
 *  @param base application, profile, SID and source copied into each record
 *  @param records receives one record per add-on
 *  @return ERROR_SUCCESS, or ERROR_INVALID_DATA if the file is not that JSON */
HRESULT readFirefoxExtensions(const std::wstring& text, const BrowserExtension& base, std::vector<BrowserExtension>& records);

/*! Reads a code editor's `extensions.json` (VS Code and its derivatives).
 *  @param text the file's content
 *  @param base application, SID and source copied into each record
 *  @param records receives one record per extension
 *  @return ERROR_SUCCESS, or ERROR_INVALID_DATA if the file is not that JSON */
HRESULT readIdeExtensions(const std::wstring& text, const BrowserExtension& base, std::vector<BrowserExtension>& records);

/*! The extensions of every browser profile and code editor of every user
 *  (browser_extensions.json). */
class BrowserExtensions {
public:
	/*! Reads the extensions from the working copy.
	 *  @return ERROR_SUCCESS, even without any browser or editor */
	HRESULT getData();
	/*! Writes browser_extensions.json.
	 *  @return the result of the write */
	HRESULT toJson();
	//! Releases what was read.
	void clear();
private:
	std::vector<BrowserExtension> records_;   //!< in the order of the profiles
};
