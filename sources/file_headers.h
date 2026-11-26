/*! \file
 *  \brief THE FIRST BYTES of each file of the folders a user writes in
 *         (file_headers.json, B-095 lot 8).
 *
 *  WHY. A file's name says what Explorer will make of it, its first bytes
 *  what it is (ATT&CK T1036.008, masquerading the file type): an executable
 *  named invoice.pdf, an archive named photo.jpg, a script behind a
 *  document's icon. mft.json gives every name and no content; these bytes
 *  are the content's signature — MZ, PK, %PDF, the OLE header… Comparing
 *  them with the extension is WAE's.
 *
 *  WHICH FILES. The files in use, not empty, of the folders `folders`
 *  names (wac.yml; by default \\Users, \\ProgramData, \\Windows\\Temp,
 *  \\$Recycle.Bin, and before Vista \\Documents and Settings and \\RECYCLER,
 *  on each fixed NTFS volume): where a user, or a program
 *  run as one, can write. The collection's own output is never read. At
 *  most `max_files`, the most recent first (the latest date of their
 *  record): those beyond are counted and said in investigation.json.
 *
 *  HOW. At collection, from the $MFT's working copy: each file's record is
 *  read again raw on the volume — reused since, it is said so —, then its
 *  first 64 bytes: in the record for a resident file, else the first
 *  cluster of its first run. No file is opened through the system: no
 *  access date changes. A compressed or encrypted file's first bytes are
 *  not its content's, nor a file compressed by WOF (wofCompressed): its
 *  state says so, no head is written; a sparse or
 *  unwritten start reads zeros: said too. What was read is a sealed
 *  snapshot (live_snapshot.h), which the conversion writes as
 *  file_headers.json.
 */
#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>
#include <windows.h>
#include "deleted_files.h"
#include "json.h"

//! Bytes of a file's start written: enough for any file signature.
const size_t FILE_HEAD_BYTES = 64;

/*! What a file's start gave. */
struct FileHead {
	std::wstring state;          //!< "Read", "Compressed", "WofCompressed", "Encrypted", "Sparse", "NotWritten", "NoData", "Unreadable"
	std::vector<uint8_t> head;   //!< its first bytes, when read
};

/*! A file's first bytes, from its record's unnamed $DATA. Every read is
 *  bounded by the content's size, its valid data length and the cluster.
 *  @param data the attribute (parseDeletedRecord)
 *  @param clusterSize bytes per cluster
 *  @param readCluster reads one cluster at an LCN into a buffer of clusterSize bytes
 *  @return its state and head */
FileHead readFileHead(const DeletedData& data, uint32_t clusterSize,
                      const std::function<bool(uint64_t lcn, uint8_t* out)>& readCluster);

/*! Whether a file is compressed by the Windows Overlay Filter (CompactOS,
 *  compact /EXE): its unnamed $DATA is sparse from end to end, its content
 *  compressed in the named stream WofCompressedData — measured on Windows
 *  11, Defender's platform DLLs and OneDrive.exe. Its first clusters are
 *  zeros that are not its content: said, not read.
 *  @param streams the record's named $DATA streams (MftEntry::streams)
 *  @return true if one is WofCompressedData */
bool wofCompressed(const std::vector<std::wstring>& streams);

/*! --collect: reads the first bytes of the files of the configured folders
 *  of every fixed NTFS volume, and writes the snapshot the conversion reads.
 *  To be called after the $MFT's working copy exists.
 *  @return ERROR_SUCCESS, S_FALSE if a volume could not be read */
HRESULT FileHeadersCollect();

//! The files' first bytes (file_headers.json).
class FileHeaders {
public:
	HRESULT getData();          //!< @return ERROR_SUCCESS, or why the snapshot could not be read
	HRESULT toJson();           //!< @return the result of the write
	void clear();               //!< releases the list
private:
	Json files_ = Json::arr();
};
