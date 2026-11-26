/*! \file
 *  \brief WHAT A LARGE VALUE IS, whatever holds it: a registry value
 *         (registry_large_values.h) or a WMI property (wmi_large_values.h).
 *
 *  WHY ONE DESCRIPTION. A payload stored where no file is (ATT&CK T1027.011)
 *  is told by its size and its content, wherever it lies. Both sources write
 *  the same facts, under the same names, for WAE to judge them alike: the
 *  size, the SHA-256 and the Shannon entropy of the whole data (bits per
 *  byte: compressed, encrypted or random data comes near 8, text near 4 to
 *  5), its first 64 bytes in hexadecimal, a string's first characters. A
 *  value named like a password (isPasswordValue) gets its size and
 *  fingerprint, never its bytes.
 *
 *  Portable C++, without windows.h.
 */
#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include "json.h"

//! Bytes of a value written in hexadecimal: enough for any file or encoding signature.
const size_t LARGE_VALUE_HEAD_BYTES = 64;
//! Characters of a string written: enough to tell Base64, a command line, a path.
const size_t LARGE_VALUE_TEXT_CHARS = 128;

//! How a value's bytes read as text.
enum class LargeValueText {
	None,          //!< binary: no text
	String,        //!< UTF-16, up to its first null
	MultiString    //!< UTF-16 strings separated by nulls: one per line
};

/*! The facts of one large value. */
struct LargeValueFacts {
	uint64_t size = 0;          //!< bytes of its data
	std::wstring sha256;        //!< of the whole data
	double entropy = 0;         //!< Shannon entropy of the whole data, bits per byte
	bool secret = false;        //!< named like a password: no byte written
	std::vector<uint8_t> head;  //!< its first bytes (LARGE_VALUE_HEAD_BYTES)
	std::wstring textHead;      //!< a string's first characters (LARGE_VALUE_TEXT_CHARS)
	/*! Adds them to a record: Size, Sha256, Entropy, HasPassword, Head, TextHead.
	 *  @param o the record's object */
	void addTo(Json& o) const;
};

/*! A value's or a file's first bytes as records write them (`Head`).
 *  @param bytes the bytes
 *  @return two upper-case hexadecimal digits per byte, without separator */
std::wstring headHex(const std::vector<uint8_t>& bytes);

/*! The Shannon entropy of bytes.
 *  @param data,size the bytes
 *  @return bits per byte, 0 to 8; 0 for no byte */
double shannonEntropy(const uint8_t* data, size_t size);

/*! The facts of a value, from its whole data.
 *  @param name its name, to tell a secret
 *  @param data its bytes
 *  @param text how they read as text
 *  @return its facts */
LargeValueFacts largeValueFacts(const std::wstring& name, const std::vector<uint8_t>& data, LargeValueText text);
