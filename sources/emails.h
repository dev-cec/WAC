/*! \file
 *  \brief The mail of every profile: Outlook's PST and OST files, their
 *         messages and attachments (emails.json).
 *
 *  WHAT THE ARTEFACT PROVES. What a user sent and received, to whom, when,
 *  and what was attached: a document leaving by mail, a phishing message and
 *  its attachment, an intruder's exchanges from the account.
 *
 *  THE SOURCES. Outlook keeps its mailboxes as PST files (archives, POP
 *  accounts: `Documents\\Outlook Files`) and OST files (the offline copy of an
 *  Exchange or Microsoft 365 mailbox: `AppData\\Local\\Microsoft\\Outlook`),
 *  read by pst_file.h and pst_messages.h. The files Outlook opened from a
 *  message are in `INetCache\\Content.Outlook`, the new Outlook's (olk.exe)
 *  local data in `AppData\\Local\\Microsoft\\Olk`: collected as they are,
 *  not decoded — no sample of the latter to check a decoder on.
 *  Thunderbird keeps each folder as an mbox file in its profiles
 *  (`AppData\\Roaming\\Thunderbird\\Profiles`), read by mbox_mail.h; the
 *  profiles are collected whole — the address book and the settings with the
 *  mail.
 *
 *  THE OUTPUT. A record per mailbox file — its kind, version, the number of
 *  messages read and of those that could not be — and a record per message:
 *  its folder, class, subject, sender, recipients, times, Internet message
 *  identifier and transport headers. Each body (text, HTML) and each
 *  attachment is written next to the JSON, under
 *  `emails\\<SID>\\<file>\\<message>\\`, and the JSON gives its SHA-256. The
 *  attachment's own name, chosen by whoever sent it, is never a path: the
 *  file is named by its rank, with the name's extension when it is a plain
 *  one; the name itself is in the JSON.
 *
 *  THE ASSOCIATED MESSAGES. Each folder of a PST or OST also holds messages
 *  the reader never sees (FAI): Outlook's rules in the Inbox, the forms
 *  published in a folder, its views. An attacker who holds the mailbox
 *  leaves there a rule that starts a program or forwards the mail, or a form
 *  that runs a script (ATT&CK T1137.005, T1137.003). Each is a record of
 *  type AssociatedMessage, with the same fields as a message (its class
 *  tells what it is, a form's script is among its attachments); a rule adds
 *  its name, provider, rank, state, and its condition and actions as stored,
 *  exported next to the JSON. Its linking context is a Configuration, not an
 *  arrival.
 */
#pragma once

#include <windows.h>
#include "tools.h"

/*! The mail of every profile (emails.json). */
class Emails {
public:
	/*! Reads the mailbox files extracted from every profile and writes their
	 *  bodies and attachments next to the JSON.
	 *  @return ERROR_SUCCESS, even without any mailbox: none is an answer */
	HRESULT getData();
	/*! Writes emails.json.
	 *  @return the result of the write */
	HRESULT toJson();
	//! Releases the records read.
	void clear();
private:
	/*! The mbox folders of one profile's Thunderbird profiles.
	 *  @param sid the Windows profile's SID
	 *  @param profile its path */
	void readThunderbird(const std::wstring& sid, const std::wstring& profile);
	Json records_ = Json::arr();
};

//! Outlook's PST folder, relative to a profile.
extern const wchar_t OUTLOOK_FILES_FOLDER[];
//! Outlook's OST (and older PST) folder, relative to a profile.
extern const wchar_t OUTLOOK_DATA_FOLDER[];
//! The files Outlook opened from a message, relative to a profile.
extern const wchar_t OUTLOOK_OPENED_FOLDER[];
//! Thunderbird's profiles, relative to a Windows profile.
extern const wchar_t THUNDERBIRD_FOLDER[];
//! The new Outlook's (olk.exe) local data, relative to a profile: collected, not decoded.
extern const wchar_t OUTLOOK_NEW_FOLDER[];

/*! Adds a message's linking context (B-087), the same for a PST and an mbox
 *  message: what arrived are its attachments — each by its name and the
 *  SHA-256 of its bytes, the whole file —, sent by its sender, to the
 *  profile's account; the mailbox is the evidence.
 *  @param record the message's record, its fields already in
 *  @param sid the profile's account
 *  @param mailbox the mailbox on the examined machine */
void addMessageContext(Json& record, const std::wstring& sid, const std::wstring& mailbox);

/*! A file name's extension, if it is a plain one (1 to 8 letters or digits),
 *  for naming an exported attachment; empty otherwise.
 *  @param name the attachment's name, as the message gives it
 *  @return the extension without its dot, lower case */
std::wstring plainExtension(const std::wstring& name);
