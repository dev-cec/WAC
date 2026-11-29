/*! \file
 *  \brief Checks decodeAuditPolicy (backlog B-096): the PolAdtEv values of
 *         two real machines decoded as auditpol showed them, and every
 *         layout not measured left undecoded.
 *
 *  WHY THIS TEST. The layout of PolAdtEv is not published; WAC's reading of
 *  it was measured (audit_policy.h). The reference is independent: the bytes
 *  of each machine were read live with reg query, and at the same moment
 *  auditpol /get /category:* /r said what each subcategory audits — the
 *  Windows 11 build 26300 of the harness (60 subcategories) and a Windows
 *  Server 2025 build 26100 (59). A value forged by an intruder, or of a
 *  Windows not measured, must be refused, never read at a guessed place.
 *
 *  Usage: audit_policy_test
 *  Built by `build-windows.sh --test`; runs under Wine or on Windows.
 */
#include <windows.h>
#include <cstdio>
#include <string>
#include <vector>
#include "audit_policy.h"
#include "tools.h"

AppliConf conf; //!< WAC's global configuration, which tools.cpp references (empty here)

namespace {

unsigned long long g_checks = 0, g_failures = 0;

/*! Records one check, printing the first failures. */
void check(bool ok, const std::string& what) {
	++g_checks;
	if (!ok && ++g_failures <= 20) std::printf("  FAILED  %s\n", what.c_str());
}

/*! A subcategory as auditpol showed it. */
struct Expected {
	const wchar_t* guid;
	bool success;
	bool failure;
};

//! WINDOWS_11_26300: the value read live, and what auditpol /get /category:* /r said at the same time.
const char WINDOWS_11_26300_HEX[] = "000100000900000086000000010000000300000003000300010001000000010000000000000003000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000100000000000000000001000000010000000000000000000000000000000000000000000000000005000C000E00030006000600060004000400";
const std::vector<Expected> WINDOWS_11_26300_AUDITPOL = {
    {L"{0CCE9211-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9212-69AE-11D9-BED3-505054503030}", true, true},
    {L"{0CCE9213-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9214-69AE-11D9-BED3-505054503030}", true, true},
    {L"{0CCE9210-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9215-69AE-11D9-BED3-505054503030}", true, true},
    {L"{0CCE9216-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9217-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9218-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9219-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE921A-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE921B-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE921C-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9243-69AE-11D9-BED3-505054503030}", true, true},
    {L"{0CCE9247-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9249-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE924B-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE921D-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE921E-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE921F-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9220-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9221-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9222-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9223-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9224-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9225-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9226-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9227-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9244-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9245-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9246-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9229-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922A-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9228-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922B-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922C-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922D-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922E-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9248-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE924A-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922F-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9230-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9231-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9232-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9233-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9234-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9236-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9237-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9238-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9239-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE923A-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9235-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE923B-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE923C-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE923D-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE923E-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9240-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9241-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9242-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE923F-69AE-11D9-BED3-505054503030}", false, false},
};

//! SERVER_2025_26100: the value read live, and what auditpol /get /category:* /r said at the same time.
const char SERVER_2025_26100_HEX[] = "000100000900000084000000010000000300000003000300010001000000010000000000000003000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010001000000000000000000010001000100000000000000010000000000000001000100000001009C7E05000B000E00030006000600060004000400";
const std::vector<Expected> SERVER_2025_26100_AUDITPOL = {
    {L"{0CCE9211-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9212-69AE-11D9-BED3-505054503030}", true, true},
    {L"{0CCE9213-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9214-69AE-11D9-BED3-505054503030}", true, true},
    {L"{0CCE9210-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9215-69AE-11D9-BED3-505054503030}", true, true},
    {L"{0CCE9216-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9217-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9218-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9219-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE921A-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE921B-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE921C-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9243-69AE-11D9-BED3-505054503030}", true, true},
    {L"{0CCE9247-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9249-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE921D-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE921E-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE921F-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9220-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9221-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9222-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9223-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9224-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9225-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9226-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9227-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9244-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9245-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9246-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9229-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922A-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9228-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922B-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922C-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922D-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922E-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9248-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE924A-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE922F-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9230-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9231-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9232-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9233-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9234-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9236-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9237-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9238-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9239-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE923A-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9235-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE923B-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE923C-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE923D-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE923E-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9240-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE9241-69AE-11D9-BED3-505054503030}", false, false},
    {L"{0CCE9242-69AE-11D9-BED3-505054503030}", true, false},
    {L"{0CCE923F-69AE-11D9-BED3-505054503030}", true, false},
};

/*! The bytes of a hexadecimal text. */
std::vector<BYTE> bytesOf(const char* hex) {
	std::vector<BYTE> out;
	for (size_t i = 0; hex[i] != 0 && hex[i + 1] != 0; i += 2) out.push_back((BYTE)std::stoi(std::string(hex + i, 2), nullptr, 16));
	return out;
}

std::string narrow(const wchar_t* text) {
	std::string out;
	for (; text != nullptr && *text != 0; ++text) out += (char)*text;
	return out;
}

/*! The value of \a hex decoded exactly as auditpol showed it: each
 *  subcategory once, with its success and failure. */
void decodedAsAuditpolSaid(const char* machine, const char* hex, const std::vector<Expected>& auditpol) {
	const std::vector<BYTE> value = bytesOf(hex);
	const DecodedAuditPolicy decoded = decodeAuditPolicy(value.data(), value.size());
	check(decoded.decoded, std::string(machine) + ": decoded");
	check(decoded.settings.size() == auditpol.size(), std::string(machine) + ": as many subcategories as auditpol lists");
	for (const Expected& expected : auditpol) {
		int found = 0;
		for (const AuditSetting& setting : decoded.settings)
			if (std::wstring(setting.guid) == expected.guid) {
				++found;
				check(((setting.value & 1) != 0) == expected.success && ((setting.value & 2) != 0) == expected.failure,
				      std::string(machine) + ": " + narrow(expected.guid) + " audits what auditpol said");
			}
		check(found == 1, std::string(machine) + ": " + narrow(expected.guid) + " decoded once");
	}
}

/*! Layouts not measured, or forged: never decoded, a reason given. */
void unmeasuredLayoutsRefused() {
	const std::vector<BYTE> good = bytesOf(WINDOWS_11_26300_HEX);
	auto refused = [](std::vector<BYTE> value, const char* what) {
		const DecodedAuditPolicy decoded = decodeAuditPolicy(value.data(), value.size());
		check(!decoded.decoded && decoded.settings.empty() && !decoded.reason.empty(), what);
	};
	refused({}, "an empty value is refused");
	check(!decodeAuditPolicy(nullptr, 0).decoded, "no value is refused");
	refused(std::vector<BYTE>(good.begin(), good.begin() + 11), "a value shorter than its header is refused");
	std::vector<BYTE> v = good;
	v[1] = 0x02;
	refused(v, "another revision is refused");
	v = good;
	v[4] = 10;
	refused(v, "ten categories are refused");
	v = good;
	v[8] = 0xF0;
	refused(v, "counts said beyond the value are refused");
	v = good;
	v[8] = 0x84;
	refused(v, "counts said two bytes early are refused");
	v = good;
	v[good.size() - 2] = 5;   // Account Logon: 5 subcategories, a layout never measured
	refused(v, "a count of a layout not measured is refused");
	v = good;
	v.push_back(0);
	refused(v, "a byte after the counts is refused");
	// Bits auditpol never sets are kept in the value, not dropped.
	v = good;
	v[12] = 0x07;
	v[13] = 0x01;   // the high byte too: a value is 16 bits, read whole
	const DecodedAuditPolicy odd = decodeAuditPolicy(v.data(), v.size());
	check(odd.decoded && odd.settings[0].value == 0x0107, "bits beyond success and failure are kept, high byte included");
	// The subcategory no documentation names has no name, never a made-up one.
	const DecodedAuditPolicy full = decodeAuditPolicy(good.data(), good.size());
	bool unnamed = false;
	for (const AuditSetting& setting : full.settings)
		if (std::wstring(setting.guid) == L"{0CCE924B-69AE-11D9-BED3-505054503030}") unnamed = setting.name == nullptr;
	check(unnamed, "{0CCE924B} has no name");
	check(full.settings[4].guid == std::wstring(L"{0CCE9214-69AE-11D9-BED3-505054503030}") &&
	      full.settings[9].guid == std::wstring(L"{0CCE921B-69AE-11D9-BED3-505054503030}"),
	      "the order is the value's, not the GUIDs': Special Logon before IPsec Quick Mode");
}

}  // namespace

int wmain() {
	decodedAsAuditpolSaid("Windows 11 26300", WINDOWS_11_26300_HEX, WINDOWS_11_26300_AUDITPOL);
	decodedAsAuditpolSaid("Server 2025 26100", SERVER_2025_26100_HEX, SERVER_2025_26100_AUDITPOL);
	unmeasuredLayoutsRefused();
	std::printf("%s: %llu check(s), %llu failure(s)\n", g_failures ? "FAILED" : "all passed", g_checks, g_failures);
	return g_failures ? 1 : 0;
}
