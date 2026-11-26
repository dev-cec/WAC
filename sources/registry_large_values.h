/*! \file
 *  \brief THE LARGE VALUES of the registry: every value of the hives above a
 *         size, wherever it lies (registry_large_values.json, B-095 lot 7).
 *
 *  WHY. A payload stored in the registry (ATT&CK T1027.011, fileless
 *  storage): a script, a DLL or shellcode, encoded or encrypted, written
 *  into a value a launcher reads back and runs in memory. No file on the
 *  disk, and a key no other artefact reads — the other collectors know
 *  where Windows keeps its settings, not where an intruder hides his. What
 *  sets such a value apart is its size and its content: both are given.
 *
 *  WHAT IS WRITTEN. Each value of at least `min_bytes` (wac.yml): its hive,
 *  key, name, type and size, the key's last write, the SHA-256 and the
 *  Shannon entropy of the whole data (bits per byte: compressed, encrypted
 *  or random data comes near 8, text near 4 to 5), its first 64 bytes in
 *  hexadecimal, and the first characters of a string. Telling an encoded
 *  payload from a certificate or a cache is WAE's: WAC states the facts.
 *
 *  WHICH HIVES. SYSTEM, SOFTWARE, DEFAULT, and each profile's NTUSER.DAT and
 *  UsrClass.dat, read in the working copy as every registry artefact. SAM
 *  and SECURITY are never walked: their large values are the accounts'
 *  hashes and the LSA secrets, which WAC does not write (users.json writes
 *  the hashes on purpose, in their own form). A value named like a password
 *  (isPasswordValue) gets its size, type and fingerprint, never its bytes.
 *
 *  BOUNDS. At most `max_values` values, the hives in the order above: the
 *  number left out is logged and said in investigation.json, never silently
 *  dropped. A forged hive cannot loop the walk: its depth is bounded by
 *  Windows' own limit (512 levels).
 */
#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <windows.h>
#include "json.h"
#include "offline_registry.h"

/*! One large value. */
struct LargeRegistryValue {
	std::wstring hive;          //!< "SOFTWARE", "NTUSER.DAT"…
	std::wstring sid;           //!< the profile's account, for a user's hive
	std::wstring key;           //!< its key, from the hive's root
	std::wstring name;          //!< the value's name; empty for the key's default value
	DWORD type = 0;             //!< REG_BINARY, REG_SZ…
	uint64_t size = 0;          //!< bytes of its data
	FILETIME keyLastWriteUtc = { 0, 0 };
	std::wstring sha256;        //!< of the whole data
	double entropy = 0;         //!< Shannon entropy of the whole data, bits per byte
	bool secret = false;        //!< named like a password: no byte written
	std::vector<uint8_t> head;  //!< its first bytes (LARGE_VALUE_HEAD_BYTES)
	std::wstring textHead;      //!< a string's first characters (LARGE_VALUE_TEXT_CHARS)
	Json toJson() const;        //!< @return the value as a JSON object
};

//! Bytes of a value written in hexadecimal: enough for any file or encoding signature.
const size_t LARGE_VALUE_HEAD_BYTES = 64;
//! Characters of a string written: enough to tell Base64, a command line, a path.
const size_t LARGE_VALUE_TEXT_CHARS = 128;

/*! The Shannon entropy of bytes.
 *  @param data,size the bytes
 *  @return bits per byte, 0 to 8; 0 for no byte */
double shannonEntropy(const uint8_t* data, size_t size);

/*! What a value is, once read: its size checked against the bound.
 *  @param hive,sid,key,name,type,lastWrite where it lies
 *  @param data its data
 *  @return the value, its fingerprint and head computed */
LargeRegistryValue describeLargeValue(const std::wstring& hive, const std::wstring& sid, const std::wstring& key,
                                      const std::wstring& name, DWORD type, const FILETIME& lastWrite,
                                      const std::vector<BYTE>& data);

/*! Walks a hive and keeps the values of at least `minBytes`.
 *  @param root the hive's root
 *  @param hive,sid what records write
 *  @param minBytes the bound of wac.yml
 *  @param room values still allowed; decreased by each one kept
 *  @param out receives them
 *  @param leftOut counts those beyond the room
 *  @return the keys walked */
uint64_t collectLargeValues(ORHKEY root, const std::wstring& hive, const std::wstring& sid, uint64_t minBytes,
                            uint64_t& room, std::vector<LargeRegistryValue>& out, uint64_t& leftOut);

//! The large values of the hives (registry_large_values.json).
class RegistryLargeValues {
public:
	HRESULT getData();          //!< @return ERROR_SUCCESS, or why no hive could be read
	HRESULT toJson();           //!< @return the result of the write
	void clear();               //!< releases the values; the count left out stays, for the audit
	uint64_t leftOut() const { return leftOut_; }  //!< @return the values beyond max_values
private:
	std::vector<LargeRegistryValue> values_;
	uint64_t leftOut_ = 0;
};
