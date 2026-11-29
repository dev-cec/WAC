/*! \file
 *  \brief The audit policy of PolAdtEv, decoded (audit_policy.h).
 */
#include "audit_policy.h"

namespace {

/*! A subcategory: its GUID and English name (nullptr: not documented). */
struct Subcategory {
	const wchar_t* guid;
	const wchar_t* name;
};

/*! A category, its subcategories in the order the value holds them (measured). */
struct Category {
	const wchar_t* guid;
	const wchar_t* name;
	std::vector<Subcategory> subcategories;
};

#define AUDIT_GUID(prefix) L"{" prefix L"-69AE-11D9-BED3-505054503030}"
#define CATEGORY_GUID(prefix) L"{" prefix L"-797A-11D9-BED3-505054503030}"

/*! The nine categories, in the value's order, with the subcategories of the
 *  longest layout measured (Windows 11 build 26300). Names: auditpol's, in
 *  English; {0CCE924B} is in no documentation found (2026-11-28), and is
 *  given by its GUID alone. */
const std::vector<Category>& categories() {
	static const std::vector<Category> all = {
	    {CATEGORY_GUID(L"69979848"), L"System",
	     {{AUDIT_GUID(L"0CCE9210"), L"Security State Change"}, {AUDIT_GUID(L"0CCE9211"), L"Security System Extension"},
	      {AUDIT_GUID(L"0CCE9212"), L"System Integrity"}, {AUDIT_GUID(L"0CCE9213"), L"IPsec Driver"},
	      {AUDIT_GUID(L"0CCE9214"), L"Other System Events"}}},
	    {CATEGORY_GUID(L"69979849"), L"Logon/Logoff",
	     {{AUDIT_GUID(L"0CCE9215"), L"Logon"}, {AUDIT_GUID(L"0CCE9216"), L"Logoff"},
	      {AUDIT_GUID(L"0CCE9217"), L"Account Lockout"}, {AUDIT_GUID(L"0CCE9218"), L"IPsec Main Mode"},
	      {AUDIT_GUID(L"0CCE921B"), L"Special Logon"}, {AUDIT_GUID(L"0CCE9219"), L"IPsec Quick Mode"},
	      {AUDIT_GUID(L"0CCE921A"), L"IPsec Extended Mode"}, {AUDIT_GUID(L"0CCE921C"), L"Other Logon/Logoff Events"},
	      {AUDIT_GUID(L"0CCE9243"), L"Network Policy Server"}, {AUDIT_GUID(L"0CCE9247"), L"User / Device Claims"},
	      {AUDIT_GUID(L"0CCE9249"), L"Group Membership"}, {AUDIT_GUID(L"0CCE924B"), nullptr}}},
	    {CATEGORY_GUID(L"6997984A"), L"Object Access",
	     {{AUDIT_GUID(L"0CCE921D"), L"File System"}, {AUDIT_GUID(L"0CCE921E"), L"Registry"},
	      {AUDIT_GUID(L"0CCE921F"), L"Kernel Object"}, {AUDIT_GUID(L"0CCE9220"), L"SAM"},
	      {AUDIT_GUID(L"0CCE9227"), L"Other Object Access Events"}, {AUDIT_GUID(L"0CCE9221"), L"Certification Services"},
	      {AUDIT_GUID(L"0CCE9222"), L"Application Generated"}, {AUDIT_GUID(L"0CCE9223"), L"Handle Manipulation"},
	      {AUDIT_GUID(L"0CCE9224"), L"File Share"}, {AUDIT_GUID(L"0CCE9225"), L"Filtering Platform Packet Drop"},
	      {AUDIT_GUID(L"0CCE9226"), L"Filtering Platform Connection"}, {AUDIT_GUID(L"0CCE9244"), L"Detailed File Share"},
	      {AUDIT_GUID(L"0CCE9245"), L"Removable Storage"}, {AUDIT_GUID(L"0CCE9246"), L"Central Policy Staging"}}},
	    {CATEGORY_GUID(L"6997984B"), L"Privilege Use",
	     {{AUDIT_GUID(L"0CCE9228"), L"Sensitive Privilege Use"}, {AUDIT_GUID(L"0CCE9229"), L"Non Sensitive Privilege Use"},
	      {AUDIT_GUID(L"0CCE922A"), L"Other Privilege Use Events"}}},
	    {CATEGORY_GUID(L"6997984C"), L"Detailed Tracking",
	     {{AUDIT_GUID(L"0CCE922B"), L"Process Creation"}, {AUDIT_GUID(L"0CCE922C"), L"Process Termination"},
	      {AUDIT_GUID(L"0CCE922D"), L"DPAPI Activity"}, {AUDIT_GUID(L"0CCE922E"), L"RPC Events"},
	      {AUDIT_GUID(L"0CCE9248"), L"Plug and Play Events"}, {AUDIT_GUID(L"0CCE924A"), L"Token Right Adjusted Events"}}},
	    {CATEGORY_GUID(L"6997984D"), L"Policy Change",
	     {{AUDIT_GUID(L"0CCE922F"), L"Audit Policy Change"}, {AUDIT_GUID(L"0CCE9230"), L"Authentication Policy Change"},
	      {AUDIT_GUID(L"0CCE9231"), L"Authorization Policy Change"}, {AUDIT_GUID(L"0CCE9232"), L"MPSSVC Rule-Level Policy Change"},
	      {AUDIT_GUID(L"0CCE9233"), L"Filtering Platform Policy Change"}, {AUDIT_GUID(L"0CCE9234"), L"Other Policy Change Events"}}},
	    {CATEGORY_GUID(L"6997984E"), L"Account Management",
	     {{AUDIT_GUID(L"0CCE9235"), L"User Account Management"}, {AUDIT_GUID(L"0CCE9236"), L"Computer Account Management"},
	      {AUDIT_GUID(L"0CCE9237"), L"Security Group Management"}, {AUDIT_GUID(L"0CCE9238"), L"Distribution Group Management"},
	      {AUDIT_GUID(L"0CCE9239"), L"Application Group Management"}, {AUDIT_GUID(L"0CCE923A"), L"Other Account Management Events"}}},
	    {CATEGORY_GUID(L"6997984F"), L"DS Access",
	     {{AUDIT_GUID(L"0CCE923B"), L"Directory Service Access"}, {AUDIT_GUID(L"0CCE923C"), L"Directory Service Changes"},
	      {AUDIT_GUID(L"0CCE923D"), L"Directory Service Replication"},
	      {AUDIT_GUID(L"0CCE923E"), L"Detailed Directory Service Replication"}}},
	    {CATEGORY_GUID(L"69979850"), L"Account Logon",
	     {{AUDIT_GUID(L"0CCE923F"), L"Credential Validation"}, {AUDIT_GUID(L"0CCE9240"), L"Kerberos Service Ticket Operations"},
	      {AUDIT_GUID(L"0CCE9241"), L"Other Account Logon Events"}, {AUDIT_GUID(L"0CCE9242"), L"Kerberos Authentication Service"}}},
	};
	return all;
}

#undef AUDIT_GUID
#undef CATEGORY_GUID

//! The layouts measured: the subcategories of each category (B-096).
const std::vector<std::vector<unsigned>> MEASURED_COUNTS = {
    {5, 12, 14, 3, 6, 6, 6, 4, 4},   // Windows 11 build 26300, 152 bytes
    {5, 11, 14, 3, 6, 6, 6, 4, 4},   // Windows Server 2025 build 26100, 150 bytes
};
//! Bytes before the first subcategory's value.
constexpr size_t HEADER_BYTES = 12;
//! The slot auditpol does not set, between the values and the counts.
constexpr size_t SPARE_BYTES = 2;

unsigned readU16(const BYTE* p) { return p[0] | (p[1] << 8); }
unsigned long readU32(const BYTE* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((unsigned long)p[3] << 24); }

}  // namespace

DecodedAuditPolicy decodeAuditPolicy(const BYTE* data, size_t size) {
	DecodedAuditPolicy out;
	const std::vector<Category>& known = categories();
	if (data == nullptr || size < HEADER_BYTES) {
		out.reason = L"shorter than its header";
		return out;
	}
	if (data[0] != 0x00 || data[1] != 0x01 || data[2] != 0x00 || data[3] != 0x00) {
		out.reason = L"header not of a measured layout";
		return out;
	}
	const unsigned long categoryCount = readU32(data + 4), countsOffset = readU32(data + 8);
	if (categoryCount != known.size()) {
		out.reason = L"category count not of a measured layout";
		return out;
	}
	// The counts, whole inside the value and ending it.
	if (countsOffset < HEADER_BYTES || countsOffset > size || size - countsOffset != 2 * categoryCount) {
		out.reason = L"counts not where a measured layout has them";
		return out;
	}
	std::vector<unsigned> counts;
	size_t values = 0;
	for (unsigned long i = 0; i < categoryCount; ++i) {
		counts.push_back(readU16(data + countsOffset + 2 * i));
		values += counts.back();
	}
	bool measured = false;
	for (const std::vector<unsigned>& layout : MEASURED_COUNTS) measured = measured || layout == counts;
	if (!measured || countsOffset != HEADER_BYTES + 2 * values + SPARE_BYTES) {
		out.reason = L"subcategory counts not of a measured layout";
		return out;
	}
	// Each category takes the first of its subcategories: a shorter layout
	// lacks the last one (measured: {0CCE924B} of Logon/Logoff).
	const BYTE* value = data + HEADER_BYTES;
	for (size_t c = 0; c < known.size(); ++c)
		for (unsigned s = 0; s < counts[c]; ++s, value += 2)
			out.settings.push_back({known[c].guid, known[c].name, known[c].subcategories[s].guid,
			                        known[c].subcategories[s].name, readU16(value)});
	out.decoded = true;
	return out;
}
