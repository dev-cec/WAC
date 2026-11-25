/*! \file
 *  \brief THE NETWORK STATE of the examined machine, observed live: who talks
 *         to whom, and through what.
 *
 *  WHY. A connection to a command server, a port opened by an implant, a
 *  gateway or a DNS server changed to intercept the traffic: none of it is
 *  in a file or a hive. Only the running system knows it, at the moment of
 *  the collection. Four tables, in the order an analyst reads them:
 *    - Connections: TCP connections and UDP ports, IPv4 and IPv6, their state,
 *      the process that owns each (its PID, named at conversion from the
 *      processes observed) and WHEN each was created — Windows keeps that
 *      time, and it dates a connection the process list alone does not;
 *    - Neighbours: the ARP (IPv4) and NDP (IPv6) caches — the machines of the
 *      local network this one spoke with lately, a lateral movement's trail;
 *    - Interfaces: addresses, gateways, DNS servers, DHCP;
 *    - Routes: the routing table, where a route added to divert traffic shows;
 *    - DnsCache: the names the DNS client resolved lately, and the hosts
 *      file's (B-095) — the trail of a beacon, of a domain generation
 *      algorithm, judged by the names themselves.
 *
 *  THE FOOTPRINT. Reads of the TCP/IP stack's state, through iphlpapi:
 *  in-memory queries, no packet sent, no event logged. iphlpapi.dll is
 *  loaded at run time, from System32, and only when this artefact is asked
 *  for (wac.yml, artefacts.network): WAC.exe imports no network library, and
 *  Winsock is not used at all — the addresses are formatted by WAC
 *  (ip_address.h). The DNS cache is read the same way through dnsapi.dll
 *  (DnsGetCacheDataTable): the DNS client service lists its cache over a
 *  local call, no name is resolved, no packet sent. That function is not
 *  documented: only what the public descriptions agree on is read — the
 *  next entry, the name, the first record type. A recent Windows 11 refuses
 *  it to any caller but ipconfig and WMI's provider: there, and only there,
 *  the cache is asked of WMI (MSFT_DNSClientCache, documented), which gives
 *  each record's data, section, status and time to live too — COM loaded at
 *  that moment, from System32, and the query logged by WMI-Activity.
 *  DnsCacheReadBy says which. Both are confronted on Windows with
 *  Get-DnsClientCache.
 *
 *  WHAT IT DOES NOT SEE: a connection already closed (its trace, if any, is
 *  in the event logs), nor one a kernel rootkit hides from the stack's
 *  tables. Recorded as a sealed live snapshot (live_snapshot.h), converted
 *  here or on an analysis workstation.
 */
#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include "tools.h"

// The iphlpapi types stay in network.cpp: their headers (winsock2.h) must come
// before windows.h, which every other header of WAC includes first.

/*! One TCP connection or UDP port, and the process that owns it. */
struct Connection {
	std::wstring protocol;          //!< TCP, TCP6, UDP or UDP6
	std::wstring localAddress;      //!< local address, as text (ip_address.h)
	unsigned localPort = 0;         //!< local port
	std::wstring remoteAddress;     //!< remote address; empty for UDP, which has none
	unsigned remotePort = 0;        //!< remote port, TCP only
	std::wstring state;             //!< TCP state spelled out; empty for UDP
	DWORD processId = 0;            //!< owning process (0: the System Idle Process, e.g. TIME_WAIT)
	FILETIME createdUtc = { 0 };    //!< creation of the socket, UTC; zero if Windows gives none

	/*! Converts the connection to JSON, as observed: the creation time as raw
	 *  ticks (Created100ns), formatted by writeNetworkFromSnapshot.
	 *  @return its JSON object. */
	Json toJson() const;
};

/*! One entry of the ARP (IPv4) or NDP (IPv6) cache. */
struct Neighbour {
	std::wstring address;           //!< IP address of the neighbour
	std::wstring hardwareAddress;   //!< its hardware (MAC) address
	std::wstring state;             //!< NL_NEIGHBOR_STATE spelled out; empty when read by the ARP table of before Vista
	std::wstring type;              //!< kind of ARP entry (Dynamic, Static…): what Windows XP and Server 2003 give instead of a state
	ULONG interfaceIndex = 0;       //!< interface it was seen on
	bool router = false;            //!< true if it announced itself as a router

	/*! Converts the neighbour to JSON. @return its JSON object. */
	Json toJson() const;
};

/*! One network interface and its configuration. */
struct NetworkInterface {
	std::wstring name;              //!< friendly name ("Ethernet")
	std::wstring description;       //!< adapter description
	ULONG interfaceIndex = 0;       //!< index, as the neighbours and routes cite it
	std::wstring hardwareAddress;   //!< hardware (MAC) address
	bool up = false;                //!< operational state
	std::vector<std::wstring> addresses;  //!< unicast addresses
	std::vector<std::wstring> gateways;   //!< default gateways
	std::vector<std::wstring> dnsServers; //!< DNS servers
	std::wstring dnsSuffix;         //!< DNS suffix
	bool dhcp = false;              //!< IPv4 configured by DHCP
	std::wstring dhcpServer;        //!< the DHCP server, when dhcp

	/*! Converts the interface to JSON. @return its JSON object. */
	Json toJson() const;
};

/*! One entry of the routing table. */
struct Route {
	std::wstring destination;       //!< prefix, "address/length"
	std::wstring nextHop;           //!< next hop
	ULONG interfaceIndex = 0;       //!< interface the route goes through
	ULONG metric = 0;               //!< metric of the route

	/*! Converts the route to JSON. @return its JSON object. */
	Json toJson() const;
};

/*! One name of the DNS client's cache. Through dnsapi, its name and type
 *  only; through WMI (MSFT_DNSClientCache), the record too. */
struct DnsCacheEntry {
	std::wstring name;              //!< the name, as the cache holds it
	std::wstring type;              //!< its record type: A, AAAA, CNAME, PTR…, the number for another
	std::wstring recordName;        //!< WMI: the record's own name, when it is not the entry's (a CNAME's target answered)
	std::wstring data;              //!< WMI: the record's data as Windows writes it (an address, a name)
	std::wstring section;           //!< WMI: Answer, Authority, Additional
	std::wstring status;            //!< WMI: Success, NameError (a name that does not exist), NoRecords; the number for another
	unsigned long timeToLive = 0;   //!< WMI: seconds the entry has left
	bool timeToLiveKnown = false;   //!< timeToLive was given
	/*! Converts the entry to JSON. @return its JSON object. */
	Json toJson() const;
};

/*! The name of a DNS record type (windns.h).
 *  @param type the type's number
 *  @return A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV, SVCB, HTTPS, ANY; the
 *          number for another */
std::wstring dnsTypeName(unsigned type);

/*! The name of a DNS cache entry's status (MSFT_DNSClientCache.Status).
 *  @param status 0, or the DNS error the cache keeps for the name
 *  @return Success, NameError (9003), NoRecords (9501); the number for another */
std::wstring dnsStatusName(unsigned long status);

/*! The name of a DNS record's section (MSFT_DNSClientCache.Section).
 *  @param section 1, 2 or 3
 *  @return Answer, Authority, Additional; the number for another */
std::wstring dnsSectionName(unsigned long section);

/*! The network state while the collection runs. */
struct NetworkState {
	std::vector<Connection> connections;       //!< TCP and UDP, IPv4 and IPv6
	std::vector<Neighbour> neighbours;         //!< ARP and NDP caches
	std::vector<NetworkInterface> interfaces;  //!< interfaces and their configuration
	std::vector<Route> routes;                 //!< routing table
	std::vector<DnsCacheEntry> dnsCache;       //!< the DNS client's cache
	//! How it was read: DnsGetCacheDataTable, or MSFT_DNSClientCache where dnsapi refuses WAC; empty if not read
	std::wstring dnsCacheReadBy;
	/*! The tables Windows refused to give: recorded, since a table not read is
	 *  not an empty table. */
	std::vector<std::wstring> tablesNotRead;
	/*! The tables read by the functions of Windows XP and Server 2003, which
	 *  know IPv4 only: no IPv6 row in them, whatever the machine holds. */
	std::vector<std::wstring> tablesIpv4Only;

	/*! Loads iphlpapi.dll from System32 and reads the four tables, then
	 *  dnsapi.dll for the DNS cache.
	 *  @return S_OK (a table not read is in tablesNotRead), or why iphlpapi
	 *          could not be loaded. */
	HRESULT getData();

	/*! Records the network state as a live snapshot (live_snapshot.h), which
	 *  writeNetworkFromSnapshot publishes.
	 *  @return the result of the write. */
	HRESULT snapshot();

	//! Releases the memory held by the tables.
	void clear();
};

/*! Publishes `network.json` from the live snapshot of the collection: each
 *  connection with the name of its process, from the processes snapshot when
 *  there is one, and its creation time local and UTC.
 *  @return ERROR_SUCCESS, or the reason the snapshot could not be read or written */
HRESULT writeNetworkFromSnapshot();
