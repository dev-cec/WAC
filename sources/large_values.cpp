/*! \file
 *  \brief The facts of a large value (large_values.h).
 */
#include "large_values.h"

#include <algorithm>
#include <cmath>
#include "application_traces.h"
#include "sha.h"

namespace {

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

LargeValueFacts largeValueFacts(const std::wstring& name, const std::vector<uint8_t>& data, LargeValueText text) {
	LargeValueFacts f;
	f.size = data.size();
	Sha256Stream sha256;
	sha256.update(data.data(), data.size());
	f.sha256 = sha256.hexDigest();
	f.entropy = shannonEntropy(data.data(), data.size());
	f.secret = isPasswordValue(name);
	if (f.secret) return f;
	f.head.assign(data.begin(), data.begin() + (std::min)(data.size(), LARGE_VALUE_HEAD_BYTES));
	if (text == LargeValueText::None) return f;
	// UTF-16, bounded by the data: an odd last byte is left out, a null ends a string.
	const size_t chars = (std::min)(data.size() / 2, LARGE_VALUE_TEXT_CHARS);
	for (size_t i = 0; i < chars; ++i) {
		const wchar_t c = (wchar_t)(data[2 * i] | (data[2 * i + 1] << 8));
		if (c == 0 && text == LargeValueText::String) break;
		f.textHead += c == 0 ? L'\n' : c;   // a multi-string's strings, one per line
	}
	return f;
}

void LargeValueFacts::addTo(Json& o) const {
	o.add(L"Size", Json::num(size));
	o.add(L"Sha256", Json::str(sha256));
	// Three decimals: the entropy of the whole data, not a measurement finer than that.
	o.add(L"Entropy", Json::real(std::round(entropy * 1000) / 1000));
	if (secret) o.add(L"HasPassword", Json::boolean(true));
	o.add(L"Head", Json::str(hexOf(head)));
	o.add(L"TextHead", Json::str(textHead));
}
