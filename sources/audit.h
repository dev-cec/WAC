/*! \file
 *  \brief Investigation log: what WAC did, when, and what it left behind.
 *
 *  WHY. Any collection on a live system leaves traces. Good forensic practice
 *  is not to erase them — that would be anti-forensics, and it would compromise
 *  admissibility — but to DOCUMENT them, so that an analyst can tell apart, in
 *  the artefacts, what comes from the suspect and what comes from the tool.
 *
 *  Without this log, a 7036 event or a file access timestamped during the
 *  collection is indistinguishable from an action of the suspect. That is a
 *  source of misinterpretation, and a handle for contesting an expert report.
 *
 *  The log covers three things:
 *    1. the CONTEXT of the collection (tool, version, command line, machine,
 *       operator, time area, start/end) — the chain of custody;
 *    2. every OPERATION carried out, timestamped in UTC and in local time, with
 *       its result;
 *    3. the expected FOOTPRINT of each operation: which trace it leaves and
 *       where to find it. That is what makes the log usable in analysis.
 *
 *  Output: `investigation.json`, in the output directory, in the same format as
 *  the other artefacts (see json.h).
 *
 *  References: RFC 3227 (evidence collecting and archiving), ISO/IEC 27037
 *  (identification, collection and preservation of digital evidence).
 */
#pragma once
#include "json.h"
#include <windows.h>
#include <functional>
#include <string>
#include <vector>

/*! Expected footprint of an operation: the trace it leaves on the examined
 *  system. Used to fill the log's `Footprint` field.
 *
 *  The values are descriptive rather than coded on purpose: they are meant to
 *  be read by a human analyst in the report.
 */
namespace Footprint {
	//! Raw read of the volume: no file access, hence no timestamp changed;
	//! an object-access audit (if enabled) may log it.
	extern const wchar_t* VOLUME_BRUT;
	//! Opening an extracted hive (the copy on the USB medium): leaves the
	//! original untouched.
	extern const wchar_t* HIVE_COPY;
	//! Reading an extracted artefact file (the copy on the USB medium): event
	//! logs, Prefetch, jump lists. No access to the original.
	extern const wchar_t* FILE_COPY;
	//! Documented change to the base block of a COPIED hive (see hive_recover.h).
	extern const wchar_t* HIVE_PATCH;
	//! Replay of the transaction logs into a COPIED hive, with an undo log
	//! (see hive_recover.h).
	extern const wchar_t* HIVE_REPLAY;
	//! Replay of the transaction logs into a COPIED ESE database by esent.dll
	//! (see ese_recovery.h).
	extern const wchar_t* ESE_REPLAY;
	//! A single read-only enumeration of the service manager: reads the current
	//! state without opening a handle per service.
	extern const wchar_t* SCM;
	//! Process enumeration: opens process handles (which can be audited).
	extern const wchar_t* PROCESSES;
	//! Query of the open sessions through LSA / Terminal Services.
	extern const wchar_t* SESSIONS;
	//! Reading of the TCP/IP stack's tables (connections, neighbours,
	//! interfaces, routes) and of the DNS client's cache: in-memory, no packet sent.
	extern const wchar_t* NETWORK;
	//! The DNS cache read through WMI where dnsapi refuses it (network.cpp):
	//! a query the WMI-Activity log records.
	extern const wchar_t* DNS_CACHE_WMI;
	//! Write to the collection medium (the USB key), never to the target.
	extern const wchar_t* USB_WRITE;
	//! reading of the clock and of the boot time: in-memory queries, no artefact touched
	extern const wchar_t* CLOCK;
	//! Queries of the running system's settings (system drive, code page, time
	//! zone, volumes): in-memory, no artefact touched.
	extern const wchar_t* SETTINGS;
	//! --convert: reading of the sealed exhibit store, on the analysis
	//! workstation; the examined system is not involved.
	extern const wchar_t* EXHIBIT_READ;
	//! Reading of the trust set (--update-trust) on the collection medium.
	extern const wchar_t* TRUST_SET;
	//! WAC's own bookkeeping (its time per step): nothing read or written.
	extern const wchar_t* NONE;
}

/*! Opens the log: reads the context of the collection (machine, operator, time
 *  area, command line) and the start timestamp.
 *  To be called once, as early as possible in `main`.
 *  @param args the command-line arguments, program name first, in UTF-16
 */
void auditInit(const std::vector<std::wstring>& args);

/*! Records an operation.
 *  @param operation what was done, e.g. L"EnumServicesStatusExW"
 *  @param target on what, e.g. L"\\Windows\\System32\\config\\SYSTEM" (may be empty)
 *  @param result HRESULT of the operation
 *  @param footprint expected trace (one of the `Footprint` constants)
 */
void auditRecord(const std::wstring& operation,
                 const std::wstring& target,
                 HRESULT result,
                 const wchar_t* footprint);

/*! Runs one phase of the run so that an exception ends that phase and not the
 *  run: without this, a std::bad_alloc on a giant forged file ended the process
 *  and left the collection without seal or investigation log. The stack is
 *  unwound by then, so the memory it held is back for what follows.
 *  @param phase what the phase does, for the log
 *  @param work the phase
 *  @return false if it stopped on an exception, which is recorded */
bool runPhase(const std::wstring& phase, const std::function<void()>& work);

/*! Records the configuration file the run applied (see config.h): the
 *  procedure is part of the evidence.
 *  @param searched where it was looked for
 *  @param present whether one was found and applied
 *  @param sha256 its fingerprint
 *  @param text its content, UTF-8 */
void auditConfiguration(const std::wstring& searched, bool present, const std::wstring& sha256, const std::string& text);

/*! Closes the log (end timestamp, duration) and writes `investigation.json`
 *  — or `conversion.json` for a --convert run, which never overwrites the
 *  collection's log.
 *  To be called at the very end of the collection, after the last collector.
 *  @return ERROR_SUCCESS, or a write error code
 */
HRESULT auditWrite();

/*! Context of the collection: tool, examined machine, time zones, operator.
*
*  Exposed because the exhibit manifest must carry EXACTLY the same context as
*  the investigation log. Building it twice would open the possibility of two
*  documents of the same collection contradicting each other — which would be
*  enough to discredit both.
*
*  @return a JSON object { Tool, Host, Operator }
*/
Json auditContext();

/*! Start of the collection, in UTC (ISO 8601).
*  The exhibit manifest must date the extraction.
*  @return the timestamp, as text. */
std::wstring auditStartUtc();
/*! Start of the collection, in the suspect's local time (ISO 8601).
*  @return the timestamp, as text.
*  @see auditStartUtc */
std::wstring auditStartLocal();
