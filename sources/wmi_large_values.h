/*! \file
 *  \brief THE LARGE PROPERTIES of the WMI repository: every string or byte
 *         array above a size, in an instance or in a class definition
 *         (wmi_large_values.json, B-095 lot 7).
 *
 *  WHY. WMI is a store a script can write and read back without a file
 *  (ATT&CK T1027.011): a payload kept in a property — of an instance, or as
 *  the default value of a class the intruder defines, with no instance at
 *  all —, then fetched by a launcher and run in memory. wmi_persistence.json
 *  names the subscriptions; nothing else reads the rest of the repository.
 *
 *  WHAT IS WRITTEN. Each string, string array, or byte array (uint8,
 *  sint8) of at least `min_bytes` (wac.yml): its namespace, class, whether
 *  it is an instance's or the class's own default, the instance's Name
 *  when it has one, the property, its CIM type, and the facts every large
 *  value gets (large_values.h). A string is measured as UTF-16, the form a
 *  WMI client reads it in; a string array as its strings separated by
 *  nulls; a byte array as its bytes. Numbers, dates and references are not
 *  where a payload is kept: left out.
 *
 *  READ OFFLINE, from the repository the collection copied raw
 *  (cim_repository.h): no WMI query, no trace. At most `max_values`
 *  properties; those beyond are counted in conversion.json.
 */
#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <windows.h>
#include "cim_repository.h"
#include "large_values.h"

/*! One large property. */
struct LargeWmiValue {
	std::wstring space;         //!< the namespace, "root\\cimv2"
	std::wstring className;
	bool classDefault = false;  //!< the class definition's own default, not an instance's value
	std::wstring instanceName;  //!< the instance's Name property, when it has a short one
	std::wstring property;
	std::wstring cimType;       //!< "string", "string[]", "uint8[]", "sint8[]"
	LargeValueFacts facts;      //!< size, fingerprint, entropy, first bytes
	Json toJson() const;        //!< @return the property as a JSON object
};

/*! The bytes a property is measured on, by its CIM type (see the file's header).
 *  @param type,array its CIM type
 *  @param value its decoded value
 *  @param bytes receives them
 *  @param text receives how they read as text
 *  @param typeName receives the type's name
 *  @return false for a type a payload is not kept in */
bool wmiValueBytes(uint8_t type, bool array, const Json& value, std::vector<uint8_t>& bytes,
                   LargeValueText& text, std::wstring& typeName);

/*! Keeps the large properties of one set of values.
 *  @param chain the class and its ancestors, the root first (the types)
 *  @param values the values, an instance's or the class's defaults
 *  @param inherited for an instance, its class's own defaults: a value equal
 *         to one is the class's, already written as such — not repeated
 *  @param space,classDefault where they come from
 *  @param minBytes the bound of wac.yml
 *  @param room properties still allowed; decreased by each one kept
 *  @param out receives them
 *  @param leftOut counts those beyond the room */
void collectLargeWmiValues(const std::vector<const CimClass*>& chain, const CimValues& values, const CimValues& inherited,
                           const std::wstring& space,
                           bool classDefault, uint64_t minBytes, uint64_t& room, std::vector<LargeWmiValue>& out,
                           uint64_t& leftOut);

//! The large properties of the WMI repository (wmi_large_values.json).
class WmiLargeValues {
public:
	HRESULT getData();          //!< @return ERROR_SUCCESS, or why the repository cannot be read
	HRESULT toJson();           //!< @return the result of the write
	void clear();               //!< releases the values; the count left out stays, for the audit
	uint64_t leftOut() const { return leftOut_; }  //!< @return the properties beyond max_values
private:
	std::vector<LargeWmiValue> values_;
	uint64_t leftOut_ = 0;
};
