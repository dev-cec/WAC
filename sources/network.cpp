/*! \file
 *  \brief The network state, observed live (see network.h).
 */
// Winsock's headers FIRST: included after windows.h, they clash with the old
// winsock.h it brings. Only their types are used — no Winsock function is
// called, and no network library is imported (build-windows.sh checks it).
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windns.h>
#include <wbemcli.h>
#include "network.h"
#include "context.h"
#include "system_library.h"
#include "ip_address.h"
#include "live_snapshot.h"
#include <algorithm>
#include <cstring>
#include <map>

namespace {

/*! AllocateAndGetTcpExTableFromStack and its UDP twin: the tables WITH THEIR
 *  OWNERS on Windows XP and Server 2003 before the service packs that brought
 *  GetExtendedTcpTable — and removed by Vista. They allocate the table on the
 *  heap given; the caller frees it. Declared here: the SDK headers no longer
 *  carry them. */
using StackTable = DWORD (WINAPI*)(void** table, BOOL sorted, HANDLE heap, DWORD heapFlags, DWORD family);

//! One row of the TCP table of AllocateAndGetTcpExTableFromStack (MIB_TCPROW_EX).
struct StackTcpRow { DWORD state, localAddress, localPort, remoteAddress, remotePort, processId; };
//! One row of the UDP table of AllocateAndGetUdpExTableFromStack (MIB_UDPROW_EX).
struct StackUdpRow { DWORD localAddress, localPort, processId; };

/*! One element of the list DnsGetCacheDataTable returns. Undocumented: only
 *  its first three members, on which the public descriptions agree (ReactOS's
 *  windns_undoc.h among them), are declared and read — after them, ReactOS
 *  has a second type where others have a data length. */
struct DnsCacheListEntry {
	DnsCacheListEntry* next;   //!< the next entry, null at the end
	PWSTR name;                //!< the name
	WORD type;                 //!< its record type
};
//! DnsGetCacheDataTable: TRUE with the head of the list.
using DnsCacheTable = BOOL (WINAPI*)(DnsCacheListEntry** head);
//! The longest name accepted: a DNS name has 255 octets at most, written in full.
const size_t DNS_NAME_MAX = 1024;
//! A list longer than this is no cache: a loop in it would never end.
const size_t DNS_CACHE_MAX = 1000000;

/*! Reads the DNS client's cache through dnsapi.dll, loaded from System32
 *  and released after. Each name is copied, then each element and its name
 *  freed by DnsFree (DnsFreeFlat), the release dnsapi documents for what it
 *  allocates. @return false if the cache could not be read */
bool readDnsCache(std::vector<DnsCacheEntry>& entries) {
	const HMODULE module = loadSystemLibrary(L"dnsapi.dll");
	if (!module) return false;
	DnsCacheTable table = nullptr;
	decltype(&DnsFree) release = nullptr;
	DnsCacheListEntry* head = nullptr;
	const bool read = resolveExport(module, "DnsGetCacheDataTable", table) && resolveExport(module, "DnsFree", release)
	                  && table(&head);
	size_t count = 0;
	for (DnsCacheListEntry* entry = head; entry && count++ < DNS_CACHE_MAX;) {   // past it, the rest is left
		DnsCacheListEntry* const next = entry->next;
		if (entry->name) {
			const size_t length = wcsnlen(entry->name, DNS_NAME_MAX);
			if (length > 0 && length < DNS_NAME_MAX) entries.push_back({ std::wstring(entry->name, length), dnsTypeName(entry->type) });
		}
		if (entry->name) release(entry->name, DnsFreeFlat);
		release(entry, DnsFreeFlat);
		entry = next;
	}
	FreeLibrary(module);
	return read;
}

/* THE DNS CACHE THROUGH WMI, where dnsapi refuses WAC. A recent Windows 11
   (build 26300 measured) lists its cache to two callers only: dnsapi compares
   the module that calls DnsGetCacheRecords with "ipconfig.exe" and
   "dnsclientcim.dll" — WMI's provider of MSFT_DNSClientCache, the class
   Get-DnsClientCache reads — and answers any other with an empty list, and
   DnsGetCacheDataTable with FALSE. That check is not worked around: the
   cache is asked of WMI, a documented class (root/StandardCimv2), only when
   DnsGetCacheDataTable failed. The footprint is WMI's: the provider host
   (WmiPrvSE) loads dnsclientcim.dll, and the query is logged in
   Microsoft-Windows-WMI-Activity/Operational. */

//! The WMI locator (wbemcli.h): defined here, so no import library brings it.
const CLSID WBEM_LOCATOR = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
//! IWbemLocator.
const IID WBEM_LOCATOR_INTERFACE = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
//! The longest text read from WMI: a name or a record's data, a few hundred characters at most.
const size_t WMI_TEXT_MAX = 4096;
//! How long one row of the query is waited for, in milliseconds: a WMI that hangs does not hang WAC.
const long WMI_ROW_TIMEOUT = 30000;

/*! The COM and BSTR functions the WMI reading calls, resolved at run time
 *  from System32: WAC.exe imports neither ole32 nor oleaut32, and loads them
 *  only on that path. They are not unloaded: threads COM started may still
 *  run in them after CoUninitialize. */
struct ComLibrary {
	decltype(&CoInitializeEx) initialize = nullptr;
	decltype(&CoUninitialize) uninitialize = nullptr;
	decltype(&CoCreateInstance) createInstance = nullptr;
	decltype(&CoSetProxyBlanket) setProxyBlanket = nullptr;
	decltype(&SysAllocString) allocString = nullptr;
	decltype(&SysFreeString) freeString = nullptr;
	decltype(&VariantClear) clearVariant = nullptr;

	//! @return true if every function was found
	bool load() {
		const HMODULE ole32 = loadSystemLibrary(L"ole32.dll"), oleaut32 = loadSystemLibrary(L"oleaut32.dll");
		return ole32 && oleaut32 && resolveExport(ole32, "CoInitializeEx", initialize)
		       && resolveExport(ole32, "CoUninitialize", uninitialize) && resolveExport(ole32, "CoCreateInstance", createInstance)
		       && resolveExport(ole32, "CoSetProxyBlanket", setProxyBlanket) && resolveExport(oleaut32, "SysAllocString", allocString)
		       && resolveExport(oleaut32, "SysFreeString", freeString) && resolveExport(oleaut32, "VariantClear", clearVariant);
	}
};

/*! A property of a WMI object: its text, or its integer.
 *  @param row the object
 *  @param name the property
 *  @param com the functions
 *  @param text receives a string's text, bounded
 *  @param number receives an integer's value
 *  @return true if the property is a string (text) or an integer (number) */
bool wmiProperty(IWbemClassObject* row, const wchar_t* name, ComLibrary& com, std::wstring* text, unsigned long* number) {
	VARIANT value;
	value.vt = VT_EMPTY;   // what VariantInit does
	bool found = false;
	if (SUCCEEDED(row->Get(name, 0, &value, nullptr, nullptr))) {
		if (text && value.vt == VT_BSTR && value.bstrVal) {
			text->assign(value.bstrVal, wcsnlen(value.bstrVal, WMI_TEXT_MAX));
			found = true;
		}
		else if (number && (value.vt == VT_I4 || value.vt == VT_UI4)) { *number = (unsigned long)value.lVal; found = true; }
		else if (number && (value.vt == VT_I2 || value.vt == VT_UI2)) { *number = (unsigned short)value.iVal; found = true; }
		else if (number && value.vt == VT_UI1) { *number = value.bVal; found = true; }
	}
	com.clearVariant(&value);
	return found;
}

/*! One row of MSFT_DNSClientCache as a cache entry.
 *  @param row the WMI object
 *  @param com the functions
 *  @return the entry: Entry its name, Name its record's own when it differs */
DnsCacheEntry dnsEntryOf(IWbemClassObject* row, ComLibrary& com) {
	DnsCacheEntry e;
	std::wstring recordName;
	unsigned long number = 0;
	wmiProperty(row, L"Entry", com, &e.name, nullptr);
	if (wmiProperty(row, L"Name", com, &recordName, nullptr) && _wcsicmp(recordName.c_str(), e.name.c_str()) != 0)
		e.recordName = recordName;
	if (wmiProperty(row, L"Type", com, nullptr, &number)) e.type = dnsTypeName(number);
	if (wmiProperty(row, L"Status", com, nullptr, &number)) e.status = dnsStatusName(number);
	if (wmiProperty(row, L"Section", com, nullptr, &number)) e.section = dnsSectionName(number);
	if (wmiProperty(row, L"TimeToLive", com, nullptr, &number)) { e.timeToLive = number; e.timeToLiveKnown = true; }
	wmiProperty(row, L"Data", com, &e.data, nullptr);
	return e;
}

/*! Runs the query of MSFT_DNSClientCache, COM initialised.
 *  @param com the functions
 *  @param entries receives the rows
 *  @return false if WMI did not answer it whole */
bool queryDnsCache(ComLibrary& com, std::vector<DnsCacheEntry>& entries) {
	IWbemLocator* locator = nullptr;
	if (FAILED(com.createInstance(WBEM_LOCATOR, nullptr, CLSCTX_INPROC_SERVER, WBEM_LOCATOR_INTERFACE,
	                              reinterpret_cast<void**>(&locator))))
		return false;
	const BSTR space = com.allocString(L"ROOT\\StandardCimv2"), language = com.allocString(L"WQL"),
	           query = com.allocString(L"SELECT Entry, Name, Type, Status, Section, TimeToLive, Data FROM MSFT_DNSClientCache");
	IWbemServices* services = nullptr;
	IEnumWbemClassObject* rows = nullptr;
	// The impersonation the provider needs to answer for the caller's rights.
	bool read = space && language && query
	            && SUCCEEDED(locator->ConnectServer(space, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services))
	            && SUCCEEDED(com.setProxyBlanket(services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL,
	                                             RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE))
	            && SUCCEEDED(services->ExecQuery(language, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
	                                             nullptr, &rows));
	while (read) {
		IWbemClassObject* row = nullptr;
		ULONG returned = 0;
		const HRESULT next = rows->Next(WMI_ROW_TIMEOUT, 1, &row, &returned);
		if (returned == 0) { read = next == WBEM_S_FALSE; break; }   // the end, or a timeout or an error
		DnsCacheEntry entry = dnsEntryOf(row, com);
		if (!entry.name.empty() && entries.size() < DNS_CACHE_MAX) entries.push_back(std::move(entry));
		row->Release();
	}
	if (rows) rows->Release();
	if (services) services->Release();
	locator->Release();
	com.freeString(query);
	com.freeString(language);
	com.freeString(space);
	return read;
}

/*! Reads the DNS client's cache through WMI (MSFT_DNSClientCache), COM
 *  initialised and released in this thread.
 *  @param entries receives the rows
 *  @return false if it could not be read: no WMI class (before Windows 8),
 *          a thread already in another COM apartment, WMI refusing */
bool readDnsCacheFromWmi(std::vector<DnsCacheEntry>& entries) {
	ComLibrary com;
	if (!com.load()) return false;
	// RPC_E_CHANGED_MODE: this thread is someone else's apartment, not changed.
	if (FAILED(com.initialize(nullptr, COINIT_MULTITHREADED))) return false;
	const bool read = queryDnsCache(com, entries);
	com.uninitialize();
	return read;
}

//! The iphlpapi functions used, resolved at run time (see network.h).
struct IpHelper {
	HMODULE module = nullptr;
	decltype(&GetExtendedTcpTable) tcpTable = nullptr;
	decltype(&GetExtendedUdpTable) udpTable = nullptr;
	decltype(&GetIpNetTable2) neighbourTable = nullptr;
	decltype(&GetIpForwardTable2) routeTable = nullptr;
	decltype(&FreeMibTable) freeTable = nullptr;
	decltype(&GetAdaptersAddresses) adapters = nullptr;
	// Before Vista (see readConnectionsFromStack, readArpTable, readIpv4Routes).
	StackTable tcpStackTable = nullptr;
	StackTable udpStackTable = nullptr;
	decltype(&GetIpNetTable) arpTable = nullptr;
	decltype(&GetIpForwardTable) ipv4RouteTable = nullptr;
	decltype(&GetAdaptersInfo) adaptersInfo = nullptr;   //!< XP's gateways and DHCP server (readInterfaces)
	~IpHelper() { if (module) FreeLibrary(module); }
};

/*! Loads iphlpapi.dll from System32 — never from the current folder — and its
 *  functions. @return ERROR_SUCCESS, or why it could not be loaded */
HRESULT load(IpHelper& api) {
	api.module = loadSystemLibrary(L"iphlpapi.dll");
	if (!api.module) return HRESULT_FROM_WIN32(GetLastError());
	/* EACH TABLE HAS ITS OWN FUNCTIONS, and an older Windows lacks some: the
	   tables with owners came with XP SP2, the neighbour and route tables of
	   both families with Vista. One missing function used to give up the
	   whole network state ("the specified procedure could not be found",
	   under XP SP1); now each table is read by the function this Windows has,
	   and listed in TablesNotRead when it has none. Only a Windows offering
	   none of them fails. */
	const bool tcp = resolveExport(api.module, "GetExtendedTcpTable", api.tcpTable);
	const bool udp = resolveExport(api.module, "GetExtendedUdpTable", api.udpTable);
	const bool neighbours = resolveExport(api.module, "GetIpNetTable2", api.neighbourTable);
	const bool routes = resolveExport(api.module, "GetIpForwardTable2", api.routeTable);
	const bool release = resolveExport(api.module, "FreeMibTable", api.freeTable);
	const bool adapters = resolveExport(api.module, "GetAdaptersAddresses", api.adapters);
	/* What Windows XP and Server 2003 offer instead, IPv4 only: asked for only
	   where the function above is missing. */
	/* The stack's tables are resolved even where GetExtendedTcpTable exists:
	   XP SP2 and SP3 have it, without the module classes nor IPv6 that WAC
	   asks for (Vista's), and their connections were not read at all
	   (measured on Windows XP SP3). */
	const bool stack = resolveExport(api.module, "AllocateAndGetTcpExTableFromStack", api.tcpStackTable)
	                   && resolveExport(api.module, "AllocateAndGetUdpExTableFromStack", api.udpStackTable);
	const bool arp = !(neighbours && release) && resolveExport(api.module, "GetIpNetTable", api.arpTable);
	const bool ipv4Routes = !(routes && release) && resolveExport(api.module, "GetIpForwardTable", api.ipv4RouteTable);
	resolveExport(api.module, "GetAdaptersInfo", api.adaptersInfo);
	const bool any = (tcp && udp) || (neighbours && release) || (routes && release) || adapters || stack || arp || ipv4Routes;
	return any ? ERROR_SUCCESS : HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
}

/*! A table whose size is asked first, then read — retried, since it may grow
 *  between the two calls. @return the table, empty if it could not be read */
template <typename Call>
std::vector<uint8_t> readTable(Call call) {
	for (int attempt = 0; attempt < 4; ++attempt) {
		ULONG size = 0;
		DWORD result = call(nullptr, &size);
		if (result != ERROR_INSUFFICIENT_BUFFER && result != ERROR_BUFFER_OVERFLOW) return {};
		std::vector<uint8_t> table(size + 4096);          // some room for rows added meanwhile
		size = (ULONG)table.size();
		result = call(table.data(), &size);
		if (result == NO_ERROR) return table;
		if (result != ERROR_INSUFFICIENT_BUFFER && result != ERROR_BUFFER_OVERFLOW) return {};
	}
	return {};
}

//! A port as the tables hold it: network order, in the low 16 bits.
unsigned port(DWORD raw) { return ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF); }

//! An IPv4 address as the tables hold it: network order in a DWORD.
std::wstring ipv4(DWORD address) {
	uint8_t bytes[4];
	std::memcpy(bytes, &address, 4);
	return Ipv4Text(bytes);
}

//! MIB_TCP_STATE: an ENUMERATION (1 to 12), not a field of bits.
std::wstring tcpState(DWORD state) {
	static const wchar_t* const NAMES[] = { L"", L"CLOSED", L"LISTEN", L"SYN_SENT", L"SYN_RCVD", L"ESTABLISHED",
	                                         L"FIN_WAIT1", L"FIN_WAIT2", L"CLOSE_WAIT", L"CLOSING", L"LAST_ACK",
	                                         L"TIME_WAIT", L"DELETE_TCB" };
	return state >= 1 && state <= 12 ? NAMES[state] : L"";
}

//! NL_NEIGHBOR_STATE: an ENUMERATION (0 to 6), not a field of bits.
std::wstring neighbourState(int state) {
	static const wchar_t* const NAMES[] = { L"Unreachable", L"Incomplete", L"Probe", L"Delay", L"Stale", L"Reachable", L"Permanent" };
	return state >= 0 && state <= 6 ? NAMES[state] : L"";
}

//! An address of the IP Helper tables (SOCKADDR_INET): IPv4 or IPv6.
std::wstring address(const SOCKADDR_INET& a) {
	if (a.si_family == AF_INET) return Ipv4Text(reinterpret_cast<const uint8_t*>(&a.Ipv4.sin_addr));
	if (a.si_family == AF_INET6) return Ipv6Text(reinterpret_cast<const uint8_t*>(&a.Ipv6.sin6_addr));
	return std::wstring();
}

//! An address of GetAdaptersAddresses (SOCKET_ADDRESS), bounded by its announced length.
std::wstring address(const SOCKET_ADDRESS& a) {
	if (!a.lpSockaddr) return std::wstring();
	if (a.lpSockaddr->sa_family == AF_INET && a.iSockaddrLength >= (INT)sizeof(sockaddr_in))
		return Ipv4Text(reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in*>(a.lpSockaddr)->sin_addr));
	if (a.lpSockaddr->sa_family == AF_INET6 && a.iSockaddrLength >= (INT)sizeof(sockaddr_in6))
		return Ipv6Text(reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in6*>(a.lpSockaddr)->sin6_addr));
	return std::wstring();
}

//! The addresses of a list of GetAdaptersAddresses.
template <typename Entry>
std::vector<std::wstring> addresses(const Entry* first) {
	std::vector<std::wstring> list;
	for (const Entry* e = first; e; e = e->Next) {
		std::wstring text = address(e->Address);
		if (!text.empty()) list.push_back(std::move(text));
	}
	return list;
}

//! A list of texts as a JSON array.
Json textArray(const std::vector<std::wstring>& texts) {
	Json list = Json::arr();
	for (const std::wstring& t : texts) list.push(Json::str(t));
	return list;
}

//! A table AllocateAndGet…FromStack allocated on the process heap, freed with it.
struct StackTableMemory {
	void* table = nullptr;
	~StackTableMemory() { if (table) HeapFree(GetProcessHeap(), 0, table); }
	/*! The rows the allocation really holds: the count the table announces,
	 *  bounded by the size of its block. */
	template <typename Row>
	std::vector<Row> rows() const {
		std::vector<Row> list;
		const SIZE_T size = table ? HeapSize(GetProcessHeap(), 0, table) : (SIZE_T)-1;
		if (size == (SIZE_T)-1 || size < sizeof(DWORD)) return list;
		DWORD announced = 0;
		std::memcpy(&announced, table, sizeof(announced));
		const size_t held = std::min<size_t>(announced, (size - sizeof(DWORD)) / sizeof(Row));
		list.resize(held);
		if (held) std::memcpy(list.data(), static_cast<const uint8_t*>(table) + sizeof(DWORD), held * sizeof(Row));
		return list;
	}
};

/*! The TCP and UDP tables of Windows XP and Server 2003, IPv4, with their
 *  owners; these versions keep no creation time. @return false if one of the
 *  two could not be read */
bool readConnectionsFromStack(const IpHelper& api, std::vector<Connection>& connections) {
	StackTableMemory tcp, udp;
	if (api.tcpStackTable(&tcp.table, FALSE, GetProcessHeap(), 0, AF_INET) != NO_ERROR || !tcp.table) return false;
	if (api.udpStackTable(&udp.table, FALSE, GetProcessHeap(), 0, AF_INET) != NO_ERROR || !udp.table) return false;
	/* A LISTENING socket has no remote port, and these tables leave whatever
	   was in memory there (seen under XP SP1: 20675, 63591… where netstat
	   prints 0): Windows documents the field as meaningless in that state. */
	for (const StackTcpRow& r : tcp.rows<StackTcpRow>())
		connections.push_back({ L"TCP", ipv4(r.localAddress), port(r.localPort), ipv4(r.remoteAddress),
		                        r.state == MIB_TCP_STATE_LISTEN ? 0 : port(r.remotePort), tcpState(r.state), r.processId, FILETIME{ 0, 0 } });
	for (const StackUdpRow& r : udp.rows<StackUdpRow>())
		connections.push_back({ L"UDP", ipv4(r.localAddress), port(r.localPort), L"", 0, L"", r.processId, FILETIME{ 0, 0 } });
	return true;
}

//! MIB_IPNET_TYPE of the ARP table of before Vista: an ENUMERATION (1 to 4).
std::wstring arpEntryType(DWORD type) {
	static const wchar_t* const NAMES[] = { L"", L"Other", L"Invalid", L"Dynamic", L"Static" };
	return type >= 1 && type <= 4 ? NAMES[type] : L"";
}

/*! The ARP cache through GetIpNetTable, IPv4 — what Windows XP and Server
 *  2003 offer. An empty cache (ERROR_NO_DATA) is a table read.
 *  @return false if it could not be read */
bool readArpTable(const IpHelper& api, std::vector<Neighbour>& neighbours) {
	ULONG size = 0;
	DWORD result = api.arpTable(nullptr, &size, FALSE);
	if (result == ERROR_NO_DATA) return true;
	if (result != ERROR_INSUFFICIENT_BUFFER) return false;
	std::vector<uint8_t> buffer(size + 4096);          // some room for rows added meanwhile
	size = (ULONG)buffer.size();
	result = api.arpTable(reinterpret_cast<PMIB_IPNETTABLE>(buffer.data()), &size, FALSE);
	if (result == ERROR_NO_DATA) return true;
	if (result != NO_ERROR) return false;
	const auto* table = reinterpret_cast<const MIB_IPNETTABLE*>(buffer.data());
	const size_t held = std::min<size_t>(table->dwNumEntries, (buffer.size() - offsetof(MIB_IPNETTABLE, table)) / sizeof(MIB_IPNETROW));
	for (size_t k = 0; k < held; ++k) {
		const MIB_IPNETROW& r = table->table[k];
		Neighbour n;
		n.address = ipv4(r.dwAddr);
		n.hardwareAddress = HardwareAddressText(r.bPhysAddr, std::min<ULONG>(r.dwPhysAddrLen, sizeof(r.bPhysAddr)));
		n.type = arpEntryType(r.dwType);
		n.interfaceIndex = r.dwIndex;
		neighbours.push_back(std::move(n));
	}
	return true;
}

//! The length of an IPv4 mask as the tables hold it: its bits set.
unsigned prefixLength(DWORD mask) {
	unsigned length = 0;
	for (; mask; mask &= mask - 1) ++length;
	return length;
}

/*! The IPv4 routing table through GetIpForwardTable — what Windows XP and
 *  Server 2003 offer. @return false if it could not be read */
bool readIpv4Routes(const IpHelper& api, std::vector<Route>& routes) {
	const std::vector<uint8_t> buffer = readTable([&](void* t, ULONG* s) {
		return api.ipv4RouteTable(reinterpret_cast<PMIB_IPFORWARDTABLE>(t), s, FALSE); });
	if (buffer.empty()) return false;
	const auto* table = reinterpret_cast<const MIB_IPFORWARDTABLE*>(buffer.data());
	const size_t held = std::min<size_t>(table->dwNumEntries, (buffer.size() - offsetof(MIB_IPFORWARDTABLE, table)) / sizeof(MIB_IPFORWARDROW));
	for (size_t k = 0; k < held; ++k) {
		const MIB_IPFORWARDROW& r = table->table[k];
		routes.push_back({ ipv4(r.dwForwardDest) + L"/" + std::to_wstring(prefixLength(r.dwForwardMask)),
		                   ipv4(r.dwForwardNextHop), r.dwForwardIfIndex, r.dwForwardMetric1 });
	}
	return true;
}

/*! The rows a table holds: the count it announces, bounded by the buffer
 *  actually read. @tparam Table the table, @tparam Row its row type */
template <class Table, class Row>
size_t rowsHeld(const std::vector<uint8_t>& buffer) {
	if (buffer.size() < offsetof(Table, table)) return 0;
	const auto* t = reinterpret_cast<const Table*>(buffer.data());
	return std::min<size_t>(t->dwNumEntries, (buffer.size() - offsetof(Table, table)) / sizeof(Row));
}

/*! Reads the TCP and UDP tables, IPv4 and IPv6, with their owners and
 *  creation times. @return false if one of the four could not be read */
bool readConnections(const IpHelper& api, std::vector<Connection>& connections) {
	auto tcp = [&](ULONG family) { return readTable([&](void* t, ULONG* s) { return api.tcpTable(t, s, FALSE, family, TCP_TABLE_OWNER_MODULE_ALL, 0); }); };
	auto udp = [&](ULONG family) { return readTable([&](void* t, ULONG* s) { return api.udpTable(t, s, FALSE, family, UDP_TABLE_OWNER_MODULE, 0); }); };
	const std::vector<uint8_t> tcp4 = tcp(AF_INET), tcp6 = tcp(AF_INET6), udp4 = udp(AF_INET), udp6 = udp(AF_INET6);
	if (!tcp4.empty()) {
		const auto* t = reinterpret_cast<const MIB_TCPTABLE_OWNER_MODULE*>(tcp4.data());
		for (size_t k = 0, rows = rowsHeld<MIB_TCPTABLE_OWNER_MODULE, MIB_TCPROW_OWNER_MODULE>(tcp4); k < rows; ++k) {
			const MIB_TCPROW_OWNER_MODULE& r = t->table[k];
			connections.push_back({ L"TCP", ipv4(r.dwLocalAddr), port(r.dwLocalPort), ipv4(r.dwRemoteAddr),
			                        port(r.dwRemotePort), tcpState(r.dwState), r.dwOwningPid, filetimeFromTicks((uint64_t)r.liCreateTimestamp.QuadPart) });
		}
	}
	if (!tcp6.empty()) {
		const auto* t = reinterpret_cast<const MIB_TCP6TABLE_OWNER_MODULE*>(tcp6.data());
		for (size_t k = 0, rows = rowsHeld<MIB_TCP6TABLE_OWNER_MODULE, MIB_TCP6ROW_OWNER_MODULE>(tcp6); k < rows; ++k) {
			const MIB_TCP6ROW_OWNER_MODULE& r = t->table[k];
			connections.push_back({ L"TCP6", Ipv6Text(r.ucLocalAddr), port(r.dwLocalPort), Ipv6Text(r.ucRemoteAddr),
			                        port(r.dwRemotePort), tcpState(r.dwState), r.dwOwningPid, filetimeFromTicks((uint64_t)r.liCreateTimestamp.QuadPart) });
		}
	}
	if (!udp4.empty()) {
		const auto* t = reinterpret_cast<const MIB_UDPTABLE_OWNER_MODULE*>(udp4.data());
		for (size_t k = 0, rows = rowsHeld<MIB_UDPTABLE_OWNER_MODULE, MIB_UDPROW_OWNER_MODULE>(udp4); k < rows; ++k) {
			const MIB_UDPROW_OWNER_MODULE& r = t->table[k];
			connections.push_back({ L"UDP", ipv4(r.dwLocalAddr), port(r.dwLocalPort), L"", 0, L"", r.dwOwningPid,
			                        filetimeFromTicks((uint64_t)r.liCreateTimestamp.QuadPart) });
		}
	}
	if (!udp6.empty()) {
		const auto* t = reinterpret_cast<const MIB_UDP6TABLE_OWNER_MODULE*>(udp6.data());
		for (size_t k = 0, rows = rowsHeld<MIB_UDP6TABLE_OWNER_MODULE, MIB_UDP6ROW_OWNER_MODULE>(udp6); k < rows; ++k) {
			const MIB_UDP6ROW_OWNER_MODULE& r = t->table[k];
			connections.push_back({ L"UDP6", Ipv6Text(r.ucLocalAddr), port(r.dwLocalPort), L"", 0, L"", r.dwOwningPid,
			                        filetimeFromTicks((uint64_t)r.liCreateTimestamp.QuadPart) });
		}
	}
	return !tcp4.empty() && !tcp6.empty() && !udp4.empty() && !udp6.empty();
}

//! Reads the ARP and NDP caches. @return false if they could not be read
bool readNeighbours(const IpHelper& api, std::vector<Neighbour>& neighbours) {
	PMIB_IPNET_TABLE2 table = nullptr;
	if (api.neighbourTable(AF_UNSPEC, &table) != NO_ERROR || !table) return false;
	for (ULONG k = 0; k < table->NumEntries; ++k) {
		const MIB_IPNET_ROW2& r = table->Table[k];
		const ULONG length = std::min<ULONG>(r.PhysicalAddressLength, sizeof(r.PhysicalAddress));
		neighbours.push_back({ address(r.Address), HardwareAddressText(r.PhysicalAddress, length),
		                       neighbourState((int)r.State), L"", r.InterfaceIndex, r.IsRouter != FALSE });
	}
	api.freeTable(table);
	return true;
}

//! Reads the routing table. @return false if it could not be read
bool readRoutes(const IpHelper& api, std::vector<Route>& routes) {
	PMIB_IPFORWARD_TABLE2 table = nullptr;
	if (api.routeTable(AF_UNSPEC, &table) != NO_ERROR || !table) return false;
	for (ULONG k = 0; k < table->NumEntries; ++k) {
		const MIB_IPFORWARD_ROW2& r = table->Table[k];
		routes.push_back({ address(r.DestinationPrefix.Prefix) + L"/" + std::to_wstring(r.DestinationPrefix.PrefixLength),
		                   address(r.NextHop), r.InterfaceIndex, r.Metric });
	}
	api.freeTable(table);
	return true;
}

//! An address of an IP_ADDR_STRING (dotted IPv4), bounded by its array; "" for none.
std::wstring dottedAddress(const IP_ADDR_STRING& a) {
	const size_t length = strnlen(a.IpAddress.String, sizeof(a.IpAddress.String));
	const std::wstring text(a.IpAddress.String, a.IpAddress.String + length);
	return text == L"0.0.0.0" ? std::wstring() : text;
}

/*! Windows XP and Server 2003: GetAdaptersAddresses gives neither the
 *  gateways nor the DHCP server there (its structure ends before them);
 *  GetAdaptersInfo does, IPv4 only, by the interface's index. Asked for only
 *  there — a later Windows is read as before —; without it, the default
 *  route of XP named a next hop no interface had (measured on Windows XP SP1). */
void addPreVistaGateways(const IpHelper& api, std::vector<NetworkInterface>& interfaces) {
	if (!api.adaptersInfo) return;
	const std::vector<uint8_t> buffer = readTable([&](void* t, ULONG* s) {
		return api.adaptersInfo(reinterpret_cast<PIP_ADAPTER_INFO>(t), s); });
	if (buffer.empty()) return;
	for (auto* a = reinterpret_cast<const IP_ADAPTER_INFO*>(buffer.data()); a; a = a->Next)
		for (NetworkInterface& i : interfaces) {
			if (i.interfaceIndex != a->Index) continue;
			if (i.gateways.empty())
				for (const IP_ADDR_STRING* g = &a->GatewayList; g; g = g->Next) {
					const std::wstring gateway = dottedAddress(*g);
					if (!gateway.empty()) i.gateways.push_back(gateway);
				}
			if (i.dhcp && i.dhcpServer.empty() && a->DhcpEnabled) i.dhcpServer = dottedAddress(a->DhcpServer);
		}
}

//! Reads the interfaces and their configuration. @return false if they could not be read
bool readInterfaces(const IpHelper& api, std::vector<NetworkInterface>& interfaces) {
	if (!api.adapters) return false;
	/* The gateways are a flag of Windows Vista: asked for first, and the
	   table read without them if this Windows does not know the flag. */
	std::vector<uint8_t> buffer;
	for (const ULONG gateways : { (ULONG)GAA_FLAG_INCLUDE_GATEWAYS, 0UL }) {
		const ULONG flags = gateways | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
		buffer = readTable([&](void* t, ULONG* s) {
			return api.adapters(AF_UNSPEC, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(t), s); });
		if (!buffer.empty()) break;
	}
	if (buffer.empty()) return false;
	/* EACH ADAPTER STATES ITS OWN LENGTH, and the structure grew with the
	   versions: Windows XP's ends before the gateways and the DHCP server
	   that Vista added. A field is read only if this adapter's structure
	   holds it — read past its end, it was whatever followed in the buffer,
	   taken for a pointer: WAC32 crashed under Windows XP SP1. */
	const auto holds = [](const IP_ADAPTER_ADDRESSES* a, size_t offset, size_t size) { return offset + size <= a->Length; };
	bool gatewaysUnread = false;   // a structure of before Vista, without the gateways
	for (auto* a = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data()); a; a = a->Next) {
		NetworkInterface i;
		i.name = a->FriendlyName ? a->FriendlyName : L"";
		i.description = a->Description ? a->Description : L"";
		i.interfaceIndex = a->IfIndex;
		i.hardwareAddress = HardwareAddressText(a->PhysicalAddress, std::min<ULONG>(a->PhysicalAddressLength, sizeof(a->PhysicalAddress)));
		i.up = a->OperStatus == IfOperStatusUp;
		i.addresses = addresses(a->FirstUnicastAddress);
		if (holds(a, offsetof(IP_ADAPTER_ADDRESSES, FirstGatewayAddress), sizeof(a->FirstGatewayAddress)))
			i.gateways = addresses(a->FirstGatewayAddress);
		else gatewaysUnread = true;
		i.dnsServers = addresses(a->FirstDnsServerAddress);
		i.dnsSuffix = a->DnsSuffix ? a->DnsSuffix : L"";
		i.dhcp = a->Dhcpv4Enabled != 0;
		if (i.dhcp && holds(a, offsetof(IP_ADAPTER_ADDRESSES, Dhcpv4Server), sizeof(a->Dhcpv4Server)))
			i.dhcpServer = address(a->Dhcpv4Server);
		interfaces.push_back(std::move(i));
	}
	if (gatewaysUnread) addPreVistaGateways(api, interfaces);
	return true;
}

} // namespace

Json Connection::toJson() const {
	Json o = Json::obj();
	o.add(L"Protocol", Json::str(protocol));
	o.add(L"LocalAddress", Json::str(localAddress));
	o.add(L"LocalPort", Json::num(localPort));
	o.add(L"RemoteAddress", Json::str(remoteAddress));
	if (!remoteAddress.empty()) o.add(L"RemotePort", Json::num(remotePort));
	o.add(L"State", Json::str(state));
	o.add(L"ProcessId", Json::num(processId));
	// Raw ticks, as sessions.json: the conversion writes them local (the
	// examined machine's offset at that date) and UTC.
	const unsigned long long ticks = ticksFromFiletime(createdUtc);
	if (ticks) o.add(L"Created100ns", Json::num(ticks));
	return o;
}

Json Neighbour::toJson() const {
	Json o = Json::obj();
	o.add(L"Address", Json::str(address));
	o.add(L"HardwareAddress", Json::str(hardwareAddress));
	o.add(L"State", Json::str(state));
	o.add(L"Type", Json::str(type));
	o.add(L"InterfaceIndex", Json::num(interfaceIndex));
	if (router) o.add(L"Router", Json::boolean(true));
	return o;
}

Json NetworkInterface::toJson() const {
	Json o = Json::obj();
	o.add(L"Name", Json::str(name));
	o.add(L"Description", Json::str(description));
	o.add(L"InterfaceIndex", Json::num(interfaceIndex));
	o.add(L"HardwareAddress", Json::str(hardwareAddress));
	o.add(L"Up", Json::boolean(up));
	o.add(L"Addresses", textArray(addresses));
	o.add(L"Gateways", textArray(gateways));
	o.add(L"DnsServers", textArray(dnsServers));
	o.add(L"DnsSuffix", Json::str(dnsSuffix));
	o.add(L"Dhcp", Json::boolean(dhcp));
	o.add(L"DhcpServer", Json::str(dhcpServer));
	return o;
}

std::wstring dnsTypeName(unsigned type) {
	switch (type) {
	case DNS_TYPE_A: return L"A";
	case DNS_TYPE_NS: return L"NS";
	case DNS_TYPE_CNAME: return L"CNAME";
	case DNS_TYPE_SOA: return L"SOA";
	case DNS_TYPE_PTR: return L"PTR";
	case DNS_TYPE_MX: return L"MX";
	case DNS_TYPE_TEXT: return L"TXT";
	case DNS_TYPE_AAAA: return L"AAAA";
	case DNS_TYPE_SRV: return L"SRV";
	case 64: return L"SVCB";    // RFC 9460, newer than the SDK's windns.h
	case 65: return L"HTTPS";
	case DNS_TYPE_ANY: return L"ANY";
	default: return std::to_wstring(type);
	}
}

std::wstring dnsStatusName(unsigned long status) {
	switch (status) {
	case 0: return L"Success";
	case DNS_ERROR_RCODE_NAME_ERROR: return L"NameError";
	case DNS_INFO_NO_RECORDS: return L"NoRecords";
	default: return std::to_wstring(status);
	}
}

std::wstring dnsSectionName(unsigned long section) {
	switch (section) {
	case 1: return L"Answer";
	case 2: return L"Authority";
	case 3: return L"Additional";
	default: return std::to_wstring(section);
	}
}

Json DnsCacheEntry::toJson() const {
	Json o = Json::obj();
	o.add(L"Name", Json::str(name));
	o.add(L"Type", Json::str(type));
	o.add(L"RecordName", Json::str(recordName));
	o.add(L"Data", Json::str(data));
	o.add(L"Section", Json::str(section));
	o.add(L"Status", Json::str(status));
	if (timeToLiveKnown) o.add(L"TimeToLive", Json::num((unsigned long long)timeToLive));
	return o;
}

Json Route::toJson() const {
	Json o = Json::obj();
	o.add(L"Destination", Json::str(destination));
	o.add(L"NextHop", Json::str(nextHop));
	o.add(L"InterfaceIndex", Json::num(interfaceIndex));
	o.add(L"Metric", Json::num(metric));
	return o;
}

HRESULT NetworkState::getData() {
	log(3, L"🔈network getData");
	// The DNS cache first: it does not depend on iphlpapi.
	// WMI only where dnsapi refuses WAC (see readDnsCacheFromWmi).
	if (readDnsCache(dnsCache)) dnsCacheReadBy = L"DnsGetCacheDataTable";
	else {
		dnsCache.clear();
		if (readDnsCacheFromWmi(dnsCache)) dnsCacheReadBy = L"MSFT_DNSClientCache";
		else {
			dnsCache.clear();
			tablesNotRead.push_back(L"DnsCache");
		}
	}
	IpHelper api;
	const HRESULT hresult = load(api);
	if (hresult != ERROR_SUCCESS) {
		log(2, L"🔥LoadLibraryExW iphlpapi.dll", hresult);
		return hresult;
	}
	/* EACH TABLE BY THE FUNCTION THIS WINDOWS HAS: the one of Vista and later,
	   both address families; else the one of Windows XP and Server 2003, which
	   knows IPv4 only — said in TablesIpv4Only, so that the absence of an IPv6
	   row is not read as "no IPv6 connection". */
	/* The current functions first; where they are missing, or fail (XP SP2
	   and SP3 have GetExtendedTcpTable without Vista's classes), the older
	   ones, IPv4 only. */
	const auto read = [&](const wchar_t* table, bool current, bool older, auto&& readCurrent, auto&& readOlder) {
		if (current && readCurrent()) return;
		if (older && readOlder()) tablesIpv4Only.push_back(table);
		else tablesNotRead.push_back(table);
	};
	read(L"Connections", api.tcpTable && api.udpTable, api.tcpStackTable && api.udpStackTable,
	     [&] { return readConnections(api, connections); },
	     [&] { connections.clear(); return readConnectionsFromStack(api, connections); });   // no partial rows kept
	read(L"Neighbours", api.neighbourTable && api.freeTable, api.arpTable != nullptr,
	     [&] { return readNeighbours(api, neighbours); }, [&] { return readArpTable(api, neighbours); });
	if (!readInterfaces(api, interfaces)) tablesNotRead.push_back(L"Interfaces");
	read(L"Routes", api.routeTable && api.freeTable, api.ipv4RouteTable != nullptr,
	     [&] { return readRoutes(api, routes); }, [&] { return readIpv4Routes(api, routes); });
	return ERROR_SUCCESS;
}

HRESULT NetworkState::snapshot() {
	log(3, L"🔈network snapshot");
	Json state = Json::obj();
	Json list = Json::arr();
	for (const Connection& c : connections) list.push(c.toJson());
	state.add(L"Connections", std::move(list));
	list = Json::arr();
	for (const Neighbour& n : neighbours) list.push(n.toJson());
	state.add(L"Neighbours", std::move(list));
	list = Json::arr();
	for (const NetworkInterface& i : interfaces) list.push(i.toJson());
	state.add(L"Interfaces", std::move(list));
	list = Json::arr();
	for (const Route& r : routes) list.push(r.toJson());
	state.add(L"Routes", std::move(list));
	list = Json::arr();
	for (const DnsCacheEntry& d : dnsCache) list.push(d.toJson());
	state.add(L"DnsCache", std::move(list));
	state.add(L"DnsCacheReadBy", Json::str(dnsCacheReadBy));
	state.add(L"TablesNotRead", textArray(tablesNotRead));
	state.add(L"TablesIpv4Only", textArray(tablesIpv4Only));
	return writeLiveSnapshot("network.json", state, L"network state (TCP/UDP tables, neighbours, interfaces, routes)");
}

void NetworkState::clear() {
	log(3, L"🔈network clear");
	connections.clear();
	neighbours.clear();
	interfaces.clear();
	routes.clear();
	dnsCache.clear();
	dnsCacheReadBy.clear();
	tablesNotRead.clear();
	tablesIpv4Only.clear();
}

HRESULT writeNetworkFromSnapshot() {
	Json snapshot = Json::null();
	const HRESULT hresult = readLiveSnapshot("network.json", snapshot);
	if (hresult != ERROR_SUCCESS) return hresult;
	// The processes observed, by PID: the owner of a connection named as
	// observed at the same collection.
	std::map<std::wstring, std::wstring> names, images;
	Json processes = Json::null();
	if (readLiveSnapshot("processes.json", processes) == ERROR_SUCCESS)
		for (const auto& process : processes.members()) {
			const Json* pid = process.second.find(L"ProcessId");
			const Json* name = process.second.find(L"Name");
			const Json* image = process.second.find(L"ImagePath");
			if (pid && name) names[pid->text()] = name->text();
			if (pid && image) images[pid->text()] = image->text();
		}
	// Each connection with its process name after its PID, and its creation
	// time local and UTC in place of the raw ticks; the other tables as observed.
	Json published = Json::obj();
	for (const auto& table : snapshot.members()) {
		if (table.first == L"DnsCache") {
			// B-095: each name resolved lately, a host the machine reached or was to reach.
			Json list = Json::arr();
			for (const auto& entry : table.second.members()) {
				Json o = entry.second;
				RecordContext context;
				context.kind = ContextKind::Network;
				if (const Json* name = entry.second.find(L"Name")) context.subject.host = name->text();
				addContext(o, context);
				list.push(std::move(o));
			}
			published.add(table.first, std::move(list));
			continue;
		}
		if (table.first != L"Connections") { published.add(table.first, table.second); continue; }
		Json list = Json::arr();
		for (const auto& connection : table.second.members()) {
			Json o = Json::obj();
			/* B-093: the connection, by its remote machine, and the process
			   that held it — by its image's path, as observed at the same
			   collection: the name alone relates to every program so named. */
			RecordContext context;
			context.kind = ContextKind::Network;
			const Json* remote = connection.second.find(L"RemoteAddress");
			const Json* remotePort = connection.second.find(L"RemotePort");
			const Json* pid = connection.second.find(L"ProcessId");
			long long number = 0;
			// A listening socket's remote "0.0.0.0" or "::" is no machine.
			if (remote && !remote->text().empty() && remote->text() != L"0.0.0.0" && remote->text() != L"::") {
				context.subject.address = remote->text();
				context.how.remoteAddress = remote->text();
			}
			if (remotePort && snapshotInteger(*remotePort, number)) {
				context.how.remotePort = (unsigned)number;
				context.how.remotePortKnown = true;
			}
			if (pid && snapshotInteger(*pid, number)) {
				context.actor.process.pid = (unsigned long long)number;
				context.actor.process.pidKnown = true;
				const auto image = images.find(pid->text());
				if (image != images.end()) context.actor.process.path = contextPath(image->second);
			}
			for (const auto& field : connection.second.members()) {
				long long ticks = 0;
				if (field.first != L"Created100ns") o.add(field.first, field.second);
				else if (snapshotInteger(field.second, ticks) && ticks > 0) {
					const FILETIME created = filetimeFromTicks(ticks);
					o.add(L"Created",    Json::str(utcTimeToIso8601Local(created)));
					o.add(L"CreatedUtc", Json::str(timeToIso8601Utc(created)));
				}
				if (field.first == L"ProcessId") {
					const auto found = names.find(field.second.text());
					if (found != names.end()) o.add(L"Process", Json::str(found->second));
				}
			}
			addContext(o, context);
			list.push(std::move(o));
		}
		published.add(table.first, std::move(list));
	}
	return writeJsonFile("network.json", published);
}
