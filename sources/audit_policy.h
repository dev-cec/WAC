/*! \file
 *  \brief The audit policy of `Policy\\PolAdtEv` (SECURITY hive), decoded
 *         subcategory by subcategory (backlog B-096).
 *
 *  WHY. What a machine audits says what its Security log can hold: no 4688
 *  without "Process Creation" audited in success. An analysis that finds no
 *  trace must know whether the machine could have kept one (WAE, E-016).
 *
 *  THE LAYOUT IS NOT PUBLISHED: it was MEASURED (vmtest/guest/
 *  measure-audit-policy.ps1). The policy cleared with auditpol, each
 *  subcategory set alone to success then to failure, the bytes that change
 *  noted, on Windows 11 build 26300 and Windows Server 2025 build 26100:
 *    - 0..3: 00 01 00 00;
 *    - 4..7: the number of categories, 9;
 *    - 8..11: the offset of the categories' counts;
 *    - from 12: one 16-bit value per subcategory, bit 0 success, bit 1
 *      failure, category after category, each in an order of its own (not
 *      its GUIDs': Special Logon comes before IPsec Quick Mode);
 *    - one 16-bit slot that auditpol does not set (Server 2025 held 9C 7E
 *      there, which auditpol /restore zeroed);
 *    - at the offset said: the number of subcategories of each category.
 *  The two machines differ by one subcategory, {0CCE924B-…}, the last of
 *  Logon/Logoff on build 26300 only (counts 5 12 14 3 6 6 6 4 4, 152 bytes;
 *  5 11 14 3 6 6 6 4 4, 150 bytes, on 26100): every later value moves by two
 *  bytes, the order otherwise the same.
 *
 *  ONLY A MEASURED LAYOUT IS DECODED. Another one — an older Windows, a
 *  future subcategory — is not guessed: the value stays as its bytes, and the
 *  reason is said.
 */
#pragma once

#include <string>
#include <vector>
#include <windows.h>

/*! One subcategory's setting, as auditpol would show it. */
struct AuditSetting {
	const wchar_t* categoryGuid;   //!< "{69979849-797A-11D9-BED3-505054503030}"
	const wchar_t* category;       //!< its English name, as auditpol writes it
	const wchar_t* guid;           //!< the subcategory's GUID
	const wchar_t* name;           //!< its English name; nullptr when no documentation names it
	unsigned value = 0;            //!< the 16-bit value: bit 0 success, bit 1 failure
};

/*! What a PolAdtEv value says. */
struct DecodedAuditPolicy {
	bool decoded = false;                 //!< its layout is a measured one
	std::wstring reason;                  //!< why not, when not decoded
	std::vector<AuditSetting> settings;   //!< every subcategory, in the value's order, when decoded
};

/*! Decodes \a size bytes of a PolAdtEv value. Reads nothing beyond \a size;
 *  any layout not measured is left undecoded, its reason said.
 *  @param data the value's bytes (may be null when size is 0)
 *  @param size their number
 *  @return the settings, or why there are none */
DecodedAuditPolicy decodeAuditPolicy(const BYTE* data, size_t size);
