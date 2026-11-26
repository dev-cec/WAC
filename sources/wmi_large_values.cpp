/*! \file
 *  \brief The large properties of the WMI repository (wmi_large_values.h).
 */
#include "wmi_large_values.h"

#include <algorithm>
#include <map>
#include "context.h"
#include "registry_common.h"
#include "tools.h"
#include "wmi_persistence.h"

namespace {

//! An instance's Name longer than this is a value, not a name: not repeated.
const size_t INSTANCE_NAME_MAX = 256;

//! @param text a string @return it in UTF-16 little-endian, without terminator
void appendUtf16(const std::wstring& text, std::vector<uint8_t>& bytes) {
	for (wchar_t c : text) {
		bytes.push_back((uint8_t)(c & 0xFF));
		bytes.push_back((uint8_t)((c >> 8) & 0xFF));
	}
}

} // namespace

bool wmiValueBytes(uint8_t type, bool array, const Json& value, std::vector<uint8_t>& bytes,
                   LargeValueText& text, std::wstring& typeName) {
	const uint8_t STRING = 0x08, SINT8 = 0x10, UINT8 = 0x11;
	bytes.clear();
	if (type == STRING && !array) {
		if (value.kind() != Json::Kind::Str) return false;
		appendUtf16(value.text(), bytes);
		text = LargeValueText::String;
		typeName = L"string";
		return true;
	}
	if (!array || value.kind() != Json::Kind::Arr) return false;
	if (type == STRING) {
		bool first = true;
		for (const auto& [unused, item] : value.members()) {
			if (!first) { bytes.push_back(0); bytes.push_back(0); }
			appendUtf16(item.text(), bytes);
			first = false;
		}
		text = LargeValueText::MultiString;
		typeName = L"string[]";
		return true;
	}
	if (type == UINT8 || type == SINT8) {
		for (const auto& [unused, item] : value.members()) bytes.push_back((uint8_t)_wtoi(item.text().c_str()));
		text = LargeValueText::None;
		typeName = type == UINT8 ? L"uint8[]" : L"sint8[]";
		return true;
	}
	return false;
}

void collectLargeWmiValues(const std::vector<const CimClass*>& chain, const CimValues& values, const CimValues& inherited,
                           const std::wstring& space,
                           bool classDefault, uint64_t minBytes, uint64_t& room, std::vector<LargeWmiValue>& out,
                           uint64_t& leftOut) {
	if (chain.empty()) return;
	// Each property's type, a subclass's definition replacing its ancestor's.
	std::map<std::wstring, const CimProperty*> types;
	for (const CimClass* c : chain)
		for (const CimProperty& p : c->properties) types[p.name] = &p;
	std::wstring instanceName;
	for (const auto& [name, value] : values)
		if (name == L"Name" && value.kind() == Json::Kind::Str && value.text().size() <= INSTANCE_NAME_MAX) instanceName = value.text();
	for (const auto& [name, value] : values) {
		const auto type = types.find(name);
		if (type == types.end()) continue;
		const bool fromClass = std::any_of(inherited.begin(), inherited.end(), [&](const std::pair<std::wstring, Json>& d) {
			return d.first == name && d.second.dump() == value.dump();
		});
		if (fromClass) continue;
		std::vector<uint8_t> bytes;
		LargeValueText text = LargeValueText::None;
		std::wstring typeName;
		if (!wmiValueBytes(type->second->type, type->second->array, value, bytes, text, typeName) || bytes.size() < minBytes) continue;
		if (room == 0) { ++leftOut; continue; }
		--room;
		LargeWmiValue v;
		v.space = space;
		v.className = chain.back()->name;
		v.classDefault = classDefault;
		if (!classDefault) v.instanceName = instanceName;
		v.property = name;
		v.cimType = typeName;
		v.facts = largeValueFacts(name, bytes, text);
		out.push_back(std::move(v));
	}
}

Json LargeWmiValue::toJson() const {
	Json o = Json::obj();
	o.add(L"Namespace", Json::str(space));
	o.add(L"Class", Json::str(className));
	o.add(L"Source", Json::str(classDefault ? L"ClassDefault" : L"Instance"));
	o.add(L"Instance", Json::str(instanceName));
	o.add(L"Property", Json::str(property));
	o.add(L"CimType", Json::str(cimType));
	facts.addTo(o);
	RecordContext context;
	context.evidence = wmiRepositoryEvidence();
	addContext(o, context);
	return o;
}

HRESULT WmiLargeValues::getData() {
	CimRepository repository;
	const HRESULT opened = openCollectedWmiRepository(repository);
	if (opened != ERROR_SUCCESS) return opened;
	const uint64_t minBytes = (uint64_t)conf.wmiLargeValuesSettings.minBytes;
	uint64_t room = (uint64_t)conf.wmiLargeValuesSettings.maxValues;
	for (const std::wstring& space : repository.namespaces()) {
		const std::vector<std::string> withInstances = repository.classHashesWithInstances(space);
		for (const std::string& hash : repository.classHashes(space)) {
			const std::vector<const CimClass*> chain = repository.classChain(space, hash);
			if (chain.empty()) continue;
			CimValues defaults;
			if (parseCimClassDefaults(chain, defaults))
				collectLargeWmiValues(chain, defaults, {}, space, true, minBytes, room, values_, leftOut_);
			if (!std::binary_search(withInstances.begin(), withInstances.end(), hash)) continue;
			for (const CimValues& values : repository.instances(space, hash, chain))
				collectLargeWmiValues(chain, values, defaults, space, false, minBytes, room, values_, leftOut_);
		}
	}
	if (leftOut_ > 0)
		log(1, L"⚠️Large WMI values: " + std::to_wstring(leftOut_) + L" beyond max_values, not written");
	return ERROR_SUCCESS;
}

HRESULT WmiLargeValues::toJson() { return writeList("wmi_large_values.json", values_); }
void WmiLargeValues::clear() { values_.clear(); }   // leftOut_ stays: main reads it after the conversion
