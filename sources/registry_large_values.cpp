/*! \file
 *  \brief The large values of the registry (registry_large_values.h).
 */
#include "registry_large_values.h"

#include <cmath>
#include "application_traces.h"
#include "context.h"
#include "offline_registry.h"
#include "registry_common.h"
#include "sha.h"
#include "tools.h"

namespace {

//! Windows' own bound on a key's depth: a forged hive cannot make the walk endless.
const unsigned KEY_DEPTH_MAX = 512;

//! @return the bytes in hexadecimal, two digits each, without separator
std::wstring hexOf(const std::vector<uint8_t>& bytes) {
	static const wchar_t DIGITS[] = L"0123456789ABCDEF";
	std::wstring out;
	out.reserve(bytes.size() * 2);
	for (uint8_t b : bytes) {
		out += DIGITS[b >> 4];
		out += DIGITS[b & 0x0F];
	}
	return out;
}

/*! The values of one key, then its subkeys.
 *  @return the keys walked */
uint64_t walk(ORHKEY key, const std::wstring& path, const FILETIME& written, unsigned depth,
              const std::wstring& hive, const std::wstring& sid, uint64_t minBytes,
              uint64_t& room, std::vector<LargeRegistryValue>& out, uint64_t& leftOut) {
	DWORD values = 0;
	if (ORQueryInfoKey(key, NULL, NULL, NULL, NULL, NULL, &values, NULL, NULL, NULL, NULL) == ERROR_SUCCESS)
		// Counted first: a value that cannot be read is skipped, not taken for the end.
		for (DWORD i = 0; i < values; ++i) {
			std::wstring name;
			DWORD type = 0;
			std::vector<BYTE> data;
			if (enumRegistryValue(key, i, name, type, data) != ERROR_SUCCESS || data.size() < minBytes) continue;
			if (room == 0) { ++leftOut; continue; }
			--room;
			out.push_back(describeLargeValue(hive, sid, path, name, type, written, data));
		}
	uint64_t walked = 1;
	if (depth >= KEY_DEPTH_MAX) {
		log(2, L"🔥Large registry values: " + hive + L"\\" + path + L" deeper than 512 levels, not walked further");
		return walked;
	}
	for (const Subkey& sub : subkeysOf(key)) {
		ORHKEY child = NULL;
		if (OROpenKey(key, sub.name.c_str(), &child) != ERROR_SUCCESS) continue;
		walked += walk(child, path.empty() ? sub.name : path + L"\\" + sub.name, sub.lastWriteUtc, depth + 1,
		               hive, sid, minBytes, room, out, leftOut);
		ORCloseKey(child);
	}
	return walked;
}

//! Opens a system hive of the working copy and walks it; a hive that cannot be opened is logged.
void walkSystemHive(const std::wstring& file, const std::wstring& hive, uint64_t minBytes, uint64_t& room,
                    std::vector<LargeRegistryValue>& out, uint64_t& leftOut, bool& read) {
	ORHKEY root = NULL;
	const DWORD opened = OROpenHive(file.c_str(), &root);
	if (opened != ERROR_SUCCESS) {
		log(2, L"🔥Large registry values: " + file, opened);
		return;
	}
	read = true;
	collectLargeValues(root, hive, L"", minBytes, room, out, leftOut);
	ORCloseHive(root);
}

} // namespace

double shannonEntropy(const uint8_t* data, size_t size) {
	if (size == 0) return 0;
	uint64_t counts[256] = { 0 };
	for (size_t i = 0; i < size; ++i) ++counts[data[i]];
	double entropy = 0;
	for (uint64_t count : counts) {
		if (count == 0) continue;
		const double p = (double)count / (double)size;
		entropy -= p * std::log2(p);
	}
	return entropy;
}

LargeRegistryValue describeLargeValue(const std::wstring& hive, const std::wstring& sid, const std::wstring& key,
                                      const std::wstring& name, DWORD type, const FILETIME& lastWrite,
                                      const std::vector<BYTE>& data) {
	LargeRegistryValue v;
	v.hive = hive;
	v.sid = sid;
	v.key = key;
	v.name = name;
	v.type = type;
	v.size = data.size();
	v.keyLastWriteUtc = lastWrite;
	Sha256Stream sha256;
	sha256.update(data.data(), data.size());
	v.sha256 = sha256.hexDigest();
	v.entropy = shannonEntropy(data.data(), data.size());
	v.secret = isPasswordValue(name);
	if (v.secret) return v;
	v.head.assign(data.begin(), data.begin() + (std::min)(data.size(), LARGE_VALUE_HEAD_BYTES));
	if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
		// UTF-16, bounded by the data: an odd last byte is left out, a null ends a string.
		const size_t chars = (std::min)(data.size() / 2, LARGE_VALUE_TEXT_CHARS);
		for (size_t i = 0; i < chars; ++i) {
			const wchar_t c = (wchar_t)(data[2 * i] | (data[2 * i + 1] << 8));
			if (c == 0 && type != REG_MULTI_SZ) break;
			v.textHead += c == 0 ? L'\n' : c;   // a REG_MULTI_SZ's strings, one per line
		}
	}
	return v;
}

uint64_t collectLargeValues(ORHKEY root, const std::wstring& hive, const std::wstring& sid, uint64_t minBytes,
                            uint64_t& room, std::vector<LargeRegistryValue>& out, uint64_t& leftOut) {
	return walk(root, L"", lastWrite(root), 0, hive, sid, minBytes, room, out, leftOut);
}

Json LargeRegistryValue::toJson() const {
	Json o = Json::obj();
	o.add(L"Hive", Json::str(hive));
	o.add(L"SID", Json::str(sid));
	o.add(L"Key", Json::str(key));
	o.add(L"Value", Json::str(name));
	o.add(L"Type", Json::str(registryTypeName(type)));
	o.add(L"Size", Json::num(size));
	addDate(o, L"KeyLastWrite", keyLastWriteUtc);
	o.add(L"Sha256", Json::str(sha256));
	o.add(L"Entropy", Json::real(std::round(entropy * 1000) / 1000));
	if (secret) o.add(L"HasPassword", Json::boolean(true));
	o.add(L"Head", Json::str(hexOf(head)));
	o.add(L"TextHead", Json::str(textHead));
	RecordContext context;
	context.actor.sid = sid;
	context.evidence = hiveEvidence(hive, sid);
	addContext(o, context);
	return o;
}

HRESULT RegistryLargeValues::getData() {
	const uint64_t minBytes = (uint64_t)conf.registryLargeValuesSettings.minBytes;
	uint64_t room = (uint64_t)conf.registryLargeValuesSettings.maxValues;
	bool read = false;
	const std::wstring config = conf.mountpoint + L"\\Windows\\system32\\config\\";
	for (const wchar_t* hive : { L"SYSTEM", L"SOFTWARE", L"DEFAULT" })
		walkSystemHive(config + hive, hive, minBytes, room, values_, leftOut_, read);
	forEachProfileHive(L"\\ntuser.dat", [&](ORHKEY root, const std::wstring& sid) {
		read = true;
		collectLargeValues(root, L"NTUSER.DAT", sid, minBytes, room, values_, leftOut_);
	});
	forEachProfileHive(L"\\AppData\\Local\\Microsoft\\Windows\\usrClass.dat", [&](ORHKEY root, const std::wstring& sid) {
		collectLargeValues(root, L"UsrClass.dat", sid, minBytes, room, values_, leftOut_);
	});
	if (leftOut_ > 0)
		log(1, L"⚠️Large registry values: " + std::to_wstring(leftOut_) + L" beyond max_values, not written");
	return read ? ERROR_SUCCESS : HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
}

HRESULT RegistryLargeValues::toJson() { return writeList("registry_large_values.json", values_); }
void RegistryLargeValues::clear() { values_.clear(); }   // leftOut_ stays: main reads it after the conversion
