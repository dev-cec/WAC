/*! \file
 *  \brief The first bytes of the files of the folders a user writes in (file_headers.h).
 */
#include "file_headers.h"

#include <algorithm>
#include <filesystem>
#include <map>
#include "audit.h"
#include "context.h"
#include "large_values.h"
#include "live_snapshot.h"
#include "mft.h"
#include "raw_hive.h"
#include "running_machine.h"
#include "tools.h"

namespace {

//! NTFS attribute flags of $DATA: its bytes on the disk are not the content's.
const uint16_t DATA_COMPRESSED = 0x0001, DATA_ENCRYPTED = 0x4000;

/*! A file chosen at collection, from the $MFT's working copy. */
struct HeaderCandidate {
	std::wstring volume;        //!< "C:"
	uint64_t entry = 0;
	uint16_t sequence = 0;
	std::wstring path;
	uint64_t size = 0;
	uint64_t latest = 0;        //!< latest date of its record (latestRecordDate)
	bool wof = false;           //!< compressed by the Windows Overlay Filter (wofCompressed)
};

//! The folders read on a volume, the collection's own output left out.
void foldersOf(const std::wstring& volume, std::vector<std::wstring>& read, std::wstring& output) {
	read.clear();
	for (const std::wstring& folder : conf.fileHeadersSettings.folders) read.push_back(volume + folder);
	std::error_code ec;
	output = std::filesystem::absolute(conf._outputDir, ec).wstring();
}

/*! The files in use of the configured folders of each fixed NTFS volume.
 *  @return S_FALSE if a volume's $MFT could not be read */
HRESULT listHeaderCandidates(std::vector<HeaderCandidate>& out) {
	HRESULT global = S_OK;
	for (const std::wstring& volume : fixedNtfsVolumes()) {
		Mft mft;
		const HRESULT loaded = mft.load(volume, extractedPath(volume + L"\\$MFT"));
		if (loaded != ERROR_SUCCESS) {
			log(2, L"🔥File headers: no $MFT of " + volume, loaded);
			global = S_FALSE;
			continue;
		}
		std::vector<std::wstring> folders;
		std::wstring output;
		foldersOf(volume, folders, output);
		const HRESULT walked = mft.forEachFile([&](const MftEntry& e, const std::wstring& path, bool complete) {
			// An incomplete path ("?\…") cannot be placed in a folder: left out.
			if (!e.inUse || e.directory || !e.sizeKnown || e.size == 0 || !complete) return;
			if (pathInFolder(path, output)) return;
			if (!std::any_of(folders.begin(), folders.end(), [&](const std::wstring& f) { return pathInFolder(path, f); })) return;
			out.push_back({ volume, e.entry, e.sequence, path, e.size, latestRecordDate(e), wofCompressed(e.streams) });
		});
		if (walked != ERROR_SUCCESS) global = S_FALSE;
	}
	return global;
}

//! One file's object for the snapshot: its record read again, then its first bytes.
Json readCandidate(const HeaderCandidate& c, std::map<std::wstring, uint32_t>& clusterSizes) {
	Json o = Json::obj();
	o.add(L"Volume", Json::str(c.volume));
	o.add(L"Entry", Json::num(c.entry));
	o.add(L"Sequence", Json::num(c.sequence));
	o.add(L"Path", Json::str(c.path));
	o.add(L"Size", Json::num(c.size));
	const std::wstring letter = c.volume.substr(0, 1);
	auto size = clusterSizes.find(letter);
	if (size == clusterSizes.end()) {
		RawVolumeLayout layout;
		size = clusterSizes.emplace(letter, SUCCEEDED(RawVolumeLayoutOf(letter, layout)) ? layout.clusterSize : 0).first;
	}
	std::vector<uint8_t> bytes;
	DeletedRecord record;
	if (size->second > 0 && SUCCEEDED(ReadMftRecordRaw(letter, c.entry, bytes))) record = parseDeletedRecord(bytes.data(), bytes.size());
	// Read again on the volume: the copy of the $MFT is minutes old, the file may have gone since.
	if (!record.fileRecord || !record.inUse || !record.baseRecord || record.directory || record.sequence != c.sequence) {
		o.add(L"State", Json::str(L"RecordChanged"));
		return o;
	}
	if (c.wof) {
		o.add(L"State", Json::str(L"WofCompressed"));
		return o;
	}
	const uint32_t clusterSize = size->second;
	const FileHead head = readFileHead(record.data, clusterSize, [&](uint64_t lcn, uint8_t* out) {
		return SUCCEEDED(ReadClustersRaw(letter, lcn, 1, out));
	});
	o.add(L"State", Json::str(head.state));
	o.add(L"Head", Json::str(headHex(head.head)));
	return o;
}

} // namespace

bool wofCompressed(const std::vector<std::wstring>& streams) {
	return std::any_of(streams.begin(), streams.end(), [](const std::wstring& s) { return _wcsicmp(s.c_str(), L"WofCompressedData") == 0; });
}

FileHead readFileHead(const DeletedData& data, uint32_t clusterSize,
                      const std::function<bool(uint64_t lcn, uint8_t* out)>& readCluster) {
	FileHead h;
	if (!data.found) { h.state = L"NoData"; return h; }
	if (data.flags & DATA_ENCRYPTED) { h.state = L"Encrypted"; return h; }
	if (data.flags & DATA_COMPRESSED) { h.state = L"Compressed"; return h; }
	const uint64_t wanted = std::min<uint64_t>(FILE_HEAD_BYTES, data.size);
	if (data.resident) {
		h.head.assign(data.residentBytes.begin(), data.residentBytes.begin() + (size_t)std::min<uint64_t>(wanted, data.residentBytes.size()));
		h.state = L"Read";
		return h;
	}
	// Beyond the valid data length the content is zeros by definition: nothing written there yet.
	if (data.initializedSize == 0) { h.state = L"NotWritten"; return h; }
	if (!data.runsDecoded || data.runs.empty() || clusterSize == 0) { h.state = L"Unreadable"; return h; }
	if (data.runs.front().lcn < 0) { h.state = L"Sparse"; return h; }
	std::vector<uint8_t> cluster(clusterSize);
	if (!readCluster((uint64_t)data.runs.front().lcn, cluster.data())) { h.state = L"Unreadable"; return h; }
	const uint64_t valid = std::min<uint64_t>({ wanted, data.initializedSize, clusterSize });
	h.head.assign(cluster.begin(), cluster.begin() + (size_t)valid);
	h.state = L"Read";
	return h;
}

HRESULT FileHeadersCollect() {
	std::vector<HeaderCandidate> candidates;
	const HRESULT listed = listHeaderCandidates(candidates);
	// The most recent first: max_files leaves out the oldest.
	std::stable_sort(candidates.begin(), candidates.end(),
	                 [](const HeaderCandidate& a, const HeaderCandidate& b) { return a.latest > b.latest; });
	const size_t room = (size_t)conf.fileHeadersSettings.maxFiles;
	const size_t read = std::min(candidates.size(), room), leftOut = candidates.size() - read;
	Json files = Json::arr();
	std::map<std::wstring, uint32_t> clusterSizes;
	for (size_t k = 0; k < read; ++k) {
		printProgressStep(L"FileHeaders", (unsigned)k + 1, (unsigned)read);
		files.push(readCandidate(candidates[k], clusterSizes));
	}
	printProgressEnd();
	const HRESULT written = writeLiveSnapshot("file_headers.json", files, L"first bytes of the files of the folders a user writes in, read raw");
	auditRecord(L"Raw reading of the first bytes of " + std::to_wstring(read) + L" file(s)"
	            + (leftOut ? L", " + std::to_wstring(leftOut) + L" older one(s) beyond max_files not read" : L""),
	            L"$MFT copy of every fixed NTFS volume; each record read again raw, then its first cluster; nothing written to the volume",
	            written, Footprint::VOLUME_BRUT);
	if (FAILED(written)) return written;
	return listed;
}

HRESULT FileHeaders::getData() {
	Json snapshot = Json::null();
	const HRESULT hresult = readLiveSnapshot("file_headers.json", snapshot);
	if (hresult != ERROR_SUCCESS) return hresult;
	if (snapshot.kind() != Json::Kind::Arr) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
	files_ = Json::arr();
	for (const auto& member : snapshot.members()) {
		Json file = Json::obj();
		for (const auto& field : member.second.members()) file.add(field.first, field.second);
		// Context: the file itself, by its path and its NTFS identity.
		long long entry = 0, sequence = 0;
		const Json* path = member.second.find(L"Path");
		RecordContext context;
		context.kind = ContextKind::Presence;
		if (path) context.subject.path = contextPath(path->text());
		if (path && snapshotInteger(member.second, L"Entry", entry) && snapshotInteger(member.second, L"Sequence", sequence))
			context.subject.ntfs = contextNtfs(path->text(), (unsigned long long)entry, (unsigned)sequence);
		addContext(file, context);
		files_.push(std::move(file));
	}
	return ERROR_SUCCESS;
}

HRESULT FileHeaders::toJson() { return writeJsonFile("file_headers.json", files_); }
void FileHeaders::clear() { files_ = Json::arr(); }
