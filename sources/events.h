#pragma once

/*! \file
 *  \brief Windows event logs.
 *
 *  Read OFFLINE from the `.evtx` files extracted by raw reading, and no longer
 *  through the `wevtapi` API. That was the last collector to solicit a service
 *  of the examined machine (`EventLog`): that service can write its own entries
 *  while it is being queried, the call took about twenty minutes under Windows
 *  11, and the collection grew to more than a gigabyte of working set — hence
 *  paging, hence writes to the very disk one strives not to modify.
 *
 *  PROCESSING CHAIN
 *    raw_collect  extracts `\Windows\System32\winevt\Logs\*.evtx` onto the
 *                 collection medium (raw NTFS reading, no file opened)
 *    evtx.h       decodes each record into XML text
 *    xml_light    parses that XML — the same reader as the scheduled tasks,
 *                 rather than a second decoder specific to the events
 *    events.cpp   fills the structure below and writes it AS IT GOES
 *
 *  WHAT THE OFFLINE READING DOES NOT GIVE. `EvtFormatMessage` returned, for
 *  about one event in seven, the plain-text message. That text is not in the
 *  log: it comes from the provider's resource file, which would have to be
 *  parsed in its own right (the `WEVT_TEMPLATE` resource and the message table
 *  of a PE binary). The field is therefore omitted rather than written empty.
 *  All the data of the event itself — identifier, timestamp, provider, channel,
 *  SID, process, and the whole of `EventData` — are present.
 */

#include <windows.h>
#include <string>
#include <vector>
#include <set>
#include <unordered_set>
#include <utility>
#include "tools.h"
#include "json.h"
#include "xml_light.h"
#include "evtx.h"
#include <filesystem>
#include <functional>

/*! One event, as it appears in a log.
 *
 *  The fields keep the names of the old collection through the API: the output
 *  schema does not change, only the source does. A value absent from the log
 *  stays `null` — it is not replaced by a zero, which would read as a value
 *  that had been read.
 */
struct Event {
	Json evtSystemProviderName = Json::null();      //!< name of the provider
	Json evtSystemProviderGuid = Json::null();      //!< GUID of the provider
	Json evtSystemEventID = Json::null();           //!< identifier of the event
	Json evtSystemQualifiers = Json::null();        //!< qualifiers (classic events)
	Json evtSystemLevel = Json::null();             //!< level
	Json evtSystemTask = Json::null();              //!< task
	Json evtSystemOpcode = Json::null();            //!< opcode
	Json evtSystemKeywords = Json::null();          //!< keywords
	Json evtSystemTimeCreated = Json::null();       //!< creation date (UTC)
	Json evtSystemEventRecordId = Json::null();     //!< identifier of the record
	Json evtSystemActivityID = Json::null();        //!< activity identifier
	Json evtSystemRelatedActivityID = Json::null(); //!< related activity identifier
	Json evtSystemProcessID = Json::null();         //!< process that emitted the event
	Json evtSystemThreadID = Json::null();          //!< thread that emitted the event
	Json evtSystemChannel = Json::null();           //!< channel
	Json evtSystemComputer = Json::null();          //!< name of the computer
	Json evtSystemUserID = Json::null();            //!< SID of the user
	Json evtSystemVersion = Json::null();           //!< version of the event's schema
	/*! Data specific to the event: an array of `{ Name, Value }` objects.
	*
	*  The name comes from the `Name` attribute of the `<Data>` — `TargetUserName`,
	*  `NewProcessId`, `CommandLine` — and it is OMITTED for classic events,
	*  whose data are purely positional. Without it, one would have to know by
	*  heart the order of the fields of every event identifier to know what one is
	*  reading.
	*/
	Json evtEventData = Json::null();
	/*! Name of the log file the event comes from.
	*
	*  PROVENANCE. One channel can be carried by several files: the current log
	*  and its archives, which a machine keeps side by side with record numbers
	*  that overlap. Without this field, two events of the same channel and the
	*  same number are indistinguishable, and nothing says which comes from
	*  where — which makes it impossible to decide between a legitimate duplicate
	*  and a reading defect.
	*/
	Json evtSourceLog = Json::null();
	/*! `true` for a record read past the live area of its chunk (see
	*  EvtxRecord::recovered): residue of a cleared log, which Windows' own
	*  viewer no longer shows. Omitted for a live event. */
	Json evtRecovered = Json::null();
	/*! `true` when the record's chunk fails its CRC-32 (EvtxRecord::
	*  chunkChecksumMismatch): bytes changed since Windows wrote them, the
	*  content may be another's. Omitted when the checksums match. */
	Json evtChunkChecksumMismatch = Json::null();
	/*! Plain-text message, rebuilt from the provider's resources.
	*
	*  Omitted when it could not be: provider not declared, resource binary
	*  absent, or an event the provider does not describe. An empty field would
	*  read as an event without a message, whereas the message exists and was not
	*  reached.
	*/
	Json evtEventMessage = Json::null();

	/*! Builds the event from the decoded XML of a record.
	*  @param root the `<Event>` element parsed by xml_light
	*  @param channel channel deduced from the file name, used if the XML does not
	*         carry it (archived logs sometimes omit `<Channel>`)
	*  @param id record number read in the binary header, used if the XML does not
	*         carry `<EventRecordID>`
	*  @param fileName name of the log file, recorded as the provenance
	*/
	Event(const XmlNode& root, const std::wstring& channel,
	      unsigned long long id, const std::wstring& fileName);

	/*! Values of `EventData`, in order, as they fill the %1 %2 … marks of a
	*  message template.
	*
	*  Kept apart from `evtEventData`, which has already laid them out with their
	*  names: getting them back out of the JSON would need accessors nobody else
	*  needs, to recover information one already had at hand. */
	std::vector<std::wstring> rawValues;
	//! The name of each of rawValues (Data's Name, a UserData leaf's element); "" for a classic event's data
	std::vector<std::wstring> rawNames;
	//! The log file on the examined machine: the Evidence of the event's Context (B-086); set by the reader
	std::wstring evidencePath;
	//! The event's values in its template's order (EvtxRecord::values), for a message whose names do not line up
	std::vector<std::wstring> templateValues;

	/*  Fields kept in their native form for the resolution of the message.
	    The JSON versions are already formatted; decoding them back would be both
	    useless and fragile. */
	std::wstring messageProviderGuid;     //!< GUID of the provider
	bool processingError = false;         //!< ProcessingErrorData: its values are the error's, the message gets none
	uint16_t     messageEventId = 0;   //!< identifier of the event
	uint8_t      messageVersion = 0; //!< version of the schema
	std::wstring messageSource;      //!< provider name: a classic source's key under `Services\EventLog\<log>`
	uint16_t     messageQualifiers = 0;  //!< a classic event's qualifiers: high word of its message identifier

	/*! Converts the event to JSON.
*  @return its JSON object. */
	Json toJson() const;

	//! Releases the memory held by the event.
	void clear() {}
};

/*! Collection of every extracted log.
 *
 *  No array of events is kept: each one is written then forgotten (see
 *  JsonArrayWriter). That is what brings the collection of the logs down to a
 *  constant memory footprint, whatever the size of the logs.
 */
/*! The providers the collected event logs cite, for --collect: their GUIDs,
 *  and the (log, source) pair of every event, read in the logs extracted to
 *  the exhibit store — only the System section of each record, no message.
 *  @param guids receives the providers' GUIDs
 *  @param sources receives the (log, source) pairs
 *  @return ERROR_SUCCESS, or ERROR_FILE_NOT_FOUND if no log was extracted */
HRESULT EventProvidersCited(std::set<std::wstring>& guids, std::set<std::pair<std::wstring, std::wstring>>& sources);

/*! One event log of the working copy: its file, its channel, its format. */
struct EventLogFile {
	std::filesystem::path path;   //!< the working copy
	std::wstring channel;         //!< its channel, or its classic log's name
	bool classic = false;         //!< an .evt of Windows XP or Server 2003
};

/*! The logs of the working copy: the .evtx of winevt\\Logs, the .evt of
 *  System32\\config before Vista — both read into the same XML —, and those
 *  the examined registry keeps elsewhere, as the collection took them
 *  (event_log_files.h; one not taken, an unreadable volume, is not there).
 *  The one list every reader of the logs walks: one of its own missed the
 *  moved logs.
 *  @return the logs found */
std::vector<EventLogFile> workingEventLogs();

/*! Reads one log, whatever its format.
 *  @param log the log
 *  @param onRecord called for each record; false stops the reading
 *  @param summary receives the count and the diagnosis (optional)
 *  @return as EvtxReadFile / EvtReadFile */
HRESULT readEventLog(const EventLogFile& log, const std::function<bool(const EvtxRecord&)>& onRecord, EvtxSummary* summary = nullptr);

struct Events {
	unsigned long long read = 0;          //!< records written
	unsigned long long unreadable = 0;   //!< records discarded
	unsigned long long files = 0;     //!< logs walked
	std::wstring timePerStep;         //!< where the reading's time went, step by step (backlog B-033)

	/*! The events met, by the 64-bit FNV-1a digest of their key (channel,
	 *  record number, creation time), when set: the volume's conversion fills
	 *  it, a shadow copy's reads it. A digest rather than the key: a machine
	 *  holds up to a million events; on 64 bits two of them collide with a
	 *  probability below one in ten million. */
	std::unordered_set<uint64_t>* seen = nullptr;
	/*! A shadow copy's logs (main.cpp, convertShadowCopies): only the events
	 *  `seen` does not hold yet are written, into this writer instead of
	 *  `events.json`, with `tags` added to each — the events the volume no
	 *  longer holds, each once. */
	JsonArrayWriter* sink = nullptr;
	std::vector<std::pair<std::wstring, std::wstring>> tags;   //!< fields added to each event written to `sink`

	/*! Reads the extracted logs and writes `events.json` as it goes.
	*  @return ERROR_SUCCESS, S_FALSE if some records were discarded, or an error
	*          code if no log could be read
	*/
	HRESULT getData();

	/*! Nothing to serialise: `getData()` has already written the file.
	*  Kept so that the sequence in main.cpp stays the same for every collector.
	*/
	HRESULT toJson() { return ERROR_SUCCESS; }

	//! Releases the memory held by the collection.
	void clear() {}
};
