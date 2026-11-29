#!/usr/bin/env python3
"""check-json.py — checks WAC's JSON output.

Two checks:
  1. JSON validity of every file;
  2. consistency of the Windows paths — a path that went through a double
     escaping shows up, AFTER parsing, with doubled backslashes.

What is NOT checked here: the accuracy and the completeness of the data. A valid
JSON file may hold wrong values (wrong field, misinterpreted date) or be
truncated by a premature stop of the collection — it is run-wac-test.sh that
checks WAC ran to the end.

Non-zero exit if at least one file is invalid or inconsistent.
"""
import ntpath
import urllib.parse
import hashlib, ipaddress, json, sys, glob, os, re, collections, uuid, datetime

def md4(data):
    """MD4 (RFC 1320), pure Python: OpenSSL 3 drops it from hashlib, and the NT
    hash is MD4 of the password in UTF-16LE. Used only to confront WAC's
    decrypted NT hash with a witness account's known password."""
    def lrot(x, n): return ((x << n) | (x >> (32 - n))) & 0xffffffff
    msg = bytearray(data)
    bitlen = (8 * len(data)) & 0xffffffffffffffff
    msg.append(0x80)
    while len(msg) % 64 != 56: msg.append(0)
    msg += bitlen.to_bytes(8, "little")
    a, b, c, d = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
    for off in range(0, len(msg), 64):
        x = [int.from_bytes(msg[off + 4 * i:off + 4 * i + 4], "little") for i in range(16)]
        aa, bb, cc, dd = a, b, c, d
        for k, s in zip(range(16), [3, 7, 11, 19] * 4):          # round 1
            v = (a + ((b & c) | (~b & d)) + x[k]) & 0xffffffff
            a, b, c, d = d, lrot(v, s), b, c
        order2 = [i + j for j in range(4) for i in (0, 4, 8, 12)]
        for k, s in zip(order2, [3, 5, 9, 13] * 4):              # round 2
            v = (a + ((b & c) | (b & d) | (c & d)) + x[k] + 0x5a827999) & 0xffffffff
            a, b, c, d = d, lrot(v, s), b, c
        order3 = [i + j for j in (0, 2, 1, 3) for i in (0, 8, 4, 12)]
        for k, s in zip(order3, [3, 9, 11, 15] * 4):             # round 3
            v = (a + (b ^ c ^ d) + x[k] + 0x6ed9eba1) & 0xffffffff
            a, b, c, d = d, lrot(v, s), b, c
        a = (a + aa) & 0xffffffff; b = (b + bb) & 0xffffffff
        c = (c + cc) & 0xffffffff; d = (d + dd) & 0xffffffff
    return b"".join(v.to_bytes(4, "little") for v in (a, b, c, d))



# A double escaping is recognised on a PATH pattern, not on free text: the
# content of an event (PowerShell script, regular expression, command line) may
# legitimately hold "\\" — for instance 'TIP\\(?:' where "\\" is PowerShell's
# escaping of a literal backslash. Only the patterns where the doubling is
# certainly wrong are therefore reported.
FAULTY_PATTERNS = (
    # A drive: one letter, not the end of a word ("Path:\\?\C:" in MPLog is a
    # label then the Win32 namespace prefix, as Defender writes it).
    re.compile(r'(?<![A-Za-z])[A-Za-z]:\\\\(?![?.]\\)'),   # C:\\Windows  (drive)
    re.compile(r'^\\\\\\\\[A-Za-z0-9]'),   # \\\\server  (UNC already doubled)
    re.compile(r'\\\\\\\\(?:Device|REGISTRY|SystemRoot|\?\?)\\\\', re.I),
)

# Values Windows itself stores doubled, rendered as they are. The
# BVTConsumer that Vista and Windows 7 ship in root\subscription has the
# working directory "C:\\tools\\kernrate" (its MOF escaped twice): wmic
# shows it so under Windows 7 (2026-10-21).
GENUINE_DOUBLED = {r"C:\\tools\\kernrate"}
# A WMI-Activity event quotes the query it ran, and a WQL string doubles its
# backslashes: Get-WinEvent shows it so under Server 2012 R2 (2026-11-04).
WQL_QUERY = "IWbemServices::ExecQuery"

# The groups of the applications' traces (application_traces.cpp): their Text is a
# line as the product wrote it.
TRACE_GROUPS = {"antivirus", "cloud_storage", "file_transfer", "messaging", "remote_administration",
                "server_applications", "server_logs", "ssh", "system_traces", "virtualisation", "vpn"}

def inconsistencies(value):
    """Returns the list of doubly escaped path patterns in the value."""
    if value in GENUINE_DOUBLED or WQL_QUERY in value:
        return []
    return [m.group(0) for pattern in FAULTY_PATTERNS for m in pattern.finditer(value)]

def walk(obj, path=""):
    """Yields (json_path, value) for every string, depth first."""
    if isinstance(obj, dict):
        for key, val in obj.items():
            yield from walk(val, f"{path}.{key}")
    elif isinstance(obj, list):
        for val in obj:
            yield from walk(val, path)
    elif isinstance(obj, str):
        yield path, obj

def check_configuration(folder):
    """A collection driven by wac.yml, WAC.exe run without any option: it must
    follow the file and record it. Independent of WAC's reading: the file's
    content recorded in investigation.json (Tool.Configuration) is read here
    line by line, its SHA-256 recomputed, and each switch checked against what
    the exhibit store holds."""
    import hashlib, re
    inv = load(folder, "investigation.json")
    cfg = ((inv or {}).get("Tool") or {}).get("Configuration") if isinstance(inv, dict) else None
    if not isinstance(cfg, dict) or cfg.get("Applied") is not True:
        print(f"  ❌ investigation.json does not record an applied configuration: {cfg!r}"[:160])
        return 1
    content = str(cfg.get("Content") or "")
    if hashlib.sha256(content.encode("utf-8")).hexdigest().upper() != str(cfg.get("SHA256")):
        print("  ❌ recorded SHA-256 is not the one of the recorded content")
        return 1
    # Each setting by its full name ("artefacts.deleted_files.enabled"): the
    # sections open by indentation, as deep as the file goes; list items are
    # left out.
    settings, sections = {}, []
    for line in content.splitlines():
        m = re.match(r"^(\s*)([a-z_]+):\s*([^#]*?)\s*(#.*)?$", line)
        if not m:
            continue
        indent = len(m.group(1))
        while sections and sections[-1][0] >= indent:
            sections.pop()
        name = ".".join([k for _, k in sections] + [m.group(2)])
        if m.group(3):
            settings[name] = m.group(3)
        else:
            sections.append((indent, m.group(2)))
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    paths = [str(i.get("SourcePath", "")).lower() for i in items]
    wrong = []
    # A collection converts nothing (B-047): investigation.json is its only JSON.
    converted = [f for f in os.listdir(folder) if f.endswith(".json") and f != "investigation.json"]
    if converted:
        wrong.append(f"a collection, yet converted: {converted[:3]}")
    if settings.get("binary") == "none" and any("--binary" in str(i.get("Method", "")) for i in items):
        wrong.append("binary: none, yet executables collected")
    rules = [("artefacts.prefetch", lambda p: "\\windows\\prefetch\\" in p),
             ("artefacts.jump_lists", lambda p: "automaticdestinations" in p or "customdestinations" in p),
             ("artefacts.sessions", lambda p: p.startswith("live observation: logon sessions")),
             ("artefacts.network", lambda p: p.startswith("live observation: network state")),
             ("artefacts.amcache", lambda p: p.endswith("\\amcache.hve")),
             ("artefacts.registry_backups", lambda p: "\\config\\regback\\" in p)]
    for key, matches in rules:
        present = any(matches(p) for p in paths)
        if settings.get(key) == "false" and present:
            wrong.append(f"{key}: false, yet collected")
        if settings.get(key) == "true" and not present:
            wrong.append(f"{key}: true, yet absent")
    # Dependencies (B-042): not artefacts, taken when an artefact asked for
    # reads them — and only then. A key missing from the file is true.
    def asked(*keys):
        return any(settings.get("artefacts." + k) != "false" for k in keys)
    # The System log (and TZUtil's) is the time zone's history: taken always,
    # every local time of the collection reads it (time_zone_history.h).
    def zone_log(p):
        name = p.rsplit("\\", 1)[-1]
        return name in ("system.evtx", "sysevent.evt", "microsoft-windows-tzutil%4operational.evtx") \
            or name.startswith("archive-system-")
    dependencies = [("event logs", lambda p: (p.endswith(".evtx") or p.endswith(".evt")) and not zone_log(p),
                     asked("events", "rdp_server")),
                    ("user hives", lambda p: p.endswith("\\ntuser.dat"),
                     asked("muicache", "userassist", "run_keys", "shellbags", "mru", "mru_apps", "persistence",
                           "office_trust_records", "typed_paths", "word_wheel_query", "run_mru", "root_certificates",
                           "internet_settings", "installed_programs", "explorer_recent_docs", "mount_points",
                           "program_usage", "user_shell_folders", "web_client", "rdp_client", "shortcuts"))]
    for name, matches, needed in dependencies:
        present = any(matches(p) for p in paths)
        if present != needed:
            wrong.append(f"{name}: {'collected' if present else 'absent'} although "
                         f"{'an' if needed else 'no'} artefact asked for reads them")
    if items and not any(zone_log(p) for p in paths):
        wrong.append("the System log, the time zone's history, absent")
    if not items:
        wrong.append("no exhibit store manifest")
    if wrong:
        print(f"  ❌ the collection does not follow wac.yml: {wrong}")
        return 1
    print(f"  ✅ collection follows wac.yml ({len(settings)} setting(s) checked against {len(items)} exhibit(s)), "
          f"file recorded with its SHA-256")
    return 0


# First build of Windows 10.
WINDOWS_10 = 10240

# From Windows 10 on, the whole cycle validates WAC and every artefact of the
# test machine is decoded.
VALIDATED_SINCE_BUILD = WINDOWS_10

# Windows Vista's first build: before it, the pre-Vista forms (XP) are expected.
VISTA_BUILD = 6000

# The Prefetch versions WAC decodes: 17 (XP), 23 (Vista, 7), 26 (Windows 8.1), 30 and 31.
DECODED_PREFETCH_VERSIONS = {17, 23, 26, 30, 31}

# WHAT WAC DECLARES ON THE OLDER TEST VMs (WAC_VM=win81-test, win8-test, win7-test), as
# measured on each: the artefacts their Windows does not have, and those whose
# form there WAC has no decoder for. A regression guard — an artefact that
# joins or leaves a list shows —, not an independent proof of the lists: that
# one is the table's own test (artefact_catalogue_test.cpp).
# PSReadLine's history is looked for from Windows 7 (PowerShell 3 and later
# install there): absent from none of these lists, its witness is confronted.
# Entra ID's join and Intune's extension (cloud_identity, intune_logs) exist
# from Windows 10 on, as the artefact table says: absent before (B-052).
# Windows 10 1607 (Server 2016) predates the BAM (1709, build 16299) and the
# activities cache (1803, build 17134), as the artefact table says: measured
# on Server 2016.
OLDER_VERSION_STATUSES = {
    14393: ("Windows 10", {"activities_cache.json", "bams.json"}, set()),
    9200: ("Windows 8",
           {"activities_cache.json", "bams.json", "cloud_identity.json", "intune_logs.json"},
           set()),
    9600: ("Windows 8.1",
           {"activities_cache.json", "bams.json", "cloud_identity.json", "intune_logs.json"},
           set()),
    7601: ("Windows 7",
           {"activities_cache.json", "bams.json", "cloud_identity.json", "defender_detections.json", "defender_log.json",
            "defender_quarantine.json", "intune_logs.json", "srum.json", "user_access_log.json"},
           set()),
}


# The server of the same kernel as each measured client build, as WAC names
# it: the journal names the edition Windows is, the lists stay those of the
# kernel (measured on Server 2012 R2: those of Windows 8.1).
SERVER_RELEASES = {9200: "Windows Server 2012", 9600: "Windows Server 2012 R2", 7601: "Windows Server 2008 R2",
                   14393: "Windows Server 2016"}

# The first server build whose sources WAC calls "expected" (artefact_catalogue.cpp:
# SERVER_EXPECTED_SINCE_BUILD): an older server's missing source is only not collected.
SERVER_EXPECTED_SINCE_BUILD = 20348


def skipped_unplaced(folder, section, reference):
    """True, with the line that says so, when a check has no reference because
    the witnesses of its section were not placed: nothing to confront."""
    if reference or not witness_not_placed(folder, section):
        return False
    print(f"  ⏭️  {section}.json: no reference (witnesses of {section} not placed): not confronted")
    return True


def live_key_count(folder, name):
    """The number of keys the live registry held for a source, as
    place-file-artefacts.ps1 counted them (`name=count`), or None when the
    cycle did not count them."""
    try:
        with open(os.path.join(folder, "reference", "file-artefacts.txt"), encoding="utf-8", errors="replace") as f:
            counts = [l.strip()[len(name) + 1:] for l in f if l.startswith(name + "=")]
    except OSError:
        return None
    return int(counts[-1]) if counts and counts[-1].isdigit() else None


def chrome_wrote_search(folder, term):
    """True when the History of "wac" collected raw holds the search term, or
    cannot be read: the witness search goes out to google.com, and when that
    fails Chrome writes no term at all (measured: Windows 11, 2026-10-20). A
    witness the browser never wrote is not one WAC can miss. Opened read-only
    and immutable, the exhibit is not altered."""
    import sqlite3
    history = os.path.join(folder, store_folder(folder), "Users", "wac", "AppData", "Local", "Google", "Chrome",
                           "User Data", "Default", "History")
    if not os.path.exists(history):
        return True
    try:
        with sqlite3.connect(f"file:{urllib.parse.quote(history)}?mode=ro&immutable=1", uri=True) as db:
            return bool(db.execute("SELECT 1 FROM keyword_search_terms WHERE term = ?", (term,)).fetchone())
    except sqlite3.Error:
        return True


def witness_not_placed(folder, section):
    """True when place-file-artefacts.ps1 said the witnesses of that section
    were not placed (witness_failed=): their checks then have nothing to
    confront, and say so rather than fail — a Windows 10 cmdlet missing from
    an older VM, for instance."""
    try:
        with open(os.path.join(folder, "reference", "file-artefacts.txt"), encoding="utf-8", errors="replace") as f:
            return any(l.startswith("witness_failed=") and section in l.split("|", 1)[0][len("witness_failed="):].split(",")
                       for l in f)
    except OSError:
        return False


def examined_build(folder):
    """The build Windows gives of itself (reference/windows-version.txt), or
    None when the cycle did not record it."""
    try:
        with open(os.path.join(folder, "reference", "windows-version.txt"), encoding="utf-8", errors="replace") as f:
            match = re.search(r"windows=(\d+)\|", f.read())
    except OSError:
        return None
    return int(match.group(1)) if match else None


def server_edition(folder):
    """Whether the cycle ran on a server edition (reference/windows-version.txt
    gives Windows' ProductType after the build: 1 for a workstation). A
    server lacks some sources a client always has — measured on Server 2022:
    no application Prefetch, no network usage in SRUM, no BAM entry of
    SYSTEM, no thumbnail written for a picture Explorer shows."""
    try:
        with open(os.path.join(folder, "reference", "windows-version.txt"), encoding="utf-8", errors="replace") as f:
            match = re.search(r"windows=\d+\|(\d+)", f.read())
    except OSError:
        return False
    return bool(match) and match.group(1) != "1"


def older_version(folder):
    """Whether the cycle ran on a Windows older than those it validates WAC on:
    statuses that are faults on Windows 10 and 11 are expected there."""
    build = examined_build(folder)
    return build is not None and build < VALIDATED_SINCE_BUILD


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--configuration":
        sys.exit(check_configuration(sys.argv[2]))
    if len(sys.argv) > 2 and sys.argv[1] == "--expected-missing":
        sys.exit(check_expected_missing(sys.argv[2]))
    folder = sys.argv[1] if len(sys.argv) > 1 else "."
    ok = invalid = inconsistent = 0

    for file in sorted(glob.glob(os.path.join(folder, "*.json"))):
        name = os.path.basename(file)
        try:
            with open(file, encoding="utf-8-sig") as f:
                data = json.load(f)
        except Exception as e:
            print(f"  ❌ {name:<34} INVALID: {str(e)[:70]}")
            invalid += 1
            continue

        count = len(data) if isinstance(data, list) else 1

        # An artefact whose collection failed: not a format error, but it must
        # show — otherwise a missing artefact goes unnoticed.
        if isinstance(data, dict) and data.get("CollectionStatus") == "NotCollected":
            print(f"  ⏭️  {name:<34} NOT COLLECTED — {data.get('Error', '?')}")
            ok += 1
            continue
        # Switched off by wac.yml (run-wac-test.sh --only): nothing to check.
        if isinstance(data, dict) and data.get("CollectionStatus") == "NotRequested":
            print(f"  ⏭️  {name:<34} not requested")
            ok += 1
            continue

        # Absent from the examined version of Windows (B-039): nothing to check.
        if isinstance(data, dict) and data.get("CollectionStatus") == "AbsentFromThisVersion":
            print(f"  ⏭️  {name:<34} absent from this version of Windows ({data.get('WindowsRelease', '?')})")
            ok += 1
            continue

        # A source in a format WAC has no decoder for (B-039): Windows 10 and
        # 11 have none such — the witnesses of that status are pieces, not
        # artefacts. On an older test VM, the artefacts measured as such are
        # expected; any other is a fault.
        if isinstance(data, dict) and data.get("CollectionStatus") == "UnsupportedFormat":
            expected = OLDER_VERSION_STATUSES.get(examined_build(folder), ("", set(), set()))[2]
            form = data.get("FormatName") or data.get("FormatSignature") or "?"
            if name in expected:
                print(f"  ⏭️  {name:<34} format of this version of Windows not decoded ({form})")
                ok += 1
            else:
                print(f"  ❌ {name:<34} UNSUPPORTED FORMAT — {form}")
                invalid += 1
            continue

        # A source every Windows has, not found (B-039): the test machine lacks
        # none, so this is a fault here — the dedicated step checks the status.
        if isinstance(data, dict) and data.get("CollectionStatus") == "ExpectedButMissing":
            print(f"  ❌ {name:<34} EXPECTED BUT MISSING — {data.get('ExpectedLocation', '?')}")
            invalid += 1
            continue

        # A line of an application's log, as the product wrote it (Tailscale's Go
        # quotes its paths with doubled backslashes): its text is not WAC's.
        verbatim = name[:-5] in TRACE_GROUPS
        # A large registry value's first characters, as the value holds them
        # (Windows keeps JSON there, its paths escaped): its text is not WAC's either.
        faults = [(p, v, m) for p, v in walk(data)
                            if not (verbatim and p == ".Text")
                            and not (name == "registry_large_values.json" and p == ".TextHead")
                            for m in [inconsistencies(v)] if m]

        if faults:
            print(f"  ⚠️  {name:<34} {count:>6} entries — "
                  f"doubly escaped path in {len(faults)} value(s)")
            for p, v, patterns in faults[:3]:
                print(f"        {p} → {patterns[0]!r} in {v[:70]!r}")
            inconsistent += 1
        else:
            print(f"  ✅ {name:<34} {count:>6} entries")
            ok += 1

    print(f"\n{ok} passed, {inconsistent} with a doubly escaped path, "
          f"{invalid} invalid")

    inconsistent += cross_checks(folder)
    return 1 if (invalid or inconsistent) else 0


def load(folder, name):
    """Loads an output JSON file, or None if it is absent, unreadable, or
    switched off by the configuration — its checks are then skipped, as for an
    absent file (run-wac-test.sh --only collects a few artefacts)."""
    path = os.path.join(folder, name)
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8-sig") as f:
            data = json.load(f)
    except Exception:
        return None
    if isinstance(data, dict) and data.get("CollectionStatus") in ("NotRequested", "AbsentFromThisVersion"):
        return None
    # The exhibits read through a shadow copy have the same source path as the
    # volume's: kept apart, under ShadowCopyItems, so that a check looking an
    # exhibit up by its path finds the volume's as it is now. The manifest's own
    # integrity (seal, fingerprints, counts) reads the file whole.
    if name.endswith("MANIFEST.json") and isinstance(data, dict) and isinstance(data.get("Items"), list):
        data["ShadowCopyItems"] = [i for i in data["Items"] if i.get("ShadowCopyId")]
        data["Items"] = [i for i in data["Items"] if not i.get("ShadowCopyId")]
    return data


def switched_off(folder, *names):
    """Whether every named artefact was switched off by wac.yml (its JSON says
    NotRequested): a check that needs them is skipped, not failed — an
    absent file, on the other hand, stays a fault where a check expects it."""
    for name in names:
        try:
            with open(os.path.join(folder, name), encoding="utf-8-sig") as f:
                data = json.load(f)
        except Exception:
            return False
        if not (isinstance(data, dict) and data.get("CollectionStatus") in ("NotRequested", "AbsentFromThisVersion")):
            return False
    return True


def guarded(check, *args):
    """Runs one check; a crash is that check's failure, shown by name — it used
    to stop the whole script, and every later check went silently unrun."""
    try:
        return check(*args)
    except Exception as e:
        print(f"  ❌ {check.__name__} crashed: {type(e).__name__}: {e}")
        return 1


def cross_checks(folder):
    """CONSISTENCY checks between artefacts.

    These checks catch defects that neither the syntax nor the validity of the
    paths reveal: a correctly formatted date may name the wrong instant. The case
    that motivated this block: every session started two hours BEFORE the
    system's boot — the symptom of a double time shift (a UTC value treated as
    local) on `sessions`, invisible otherwise.

    Returns the number of inconsistencies found.
    """
    print("\n-- Consistency between artefacts --")
    found = 0

    osj = load(folder, "OperatingSystem.json")
    sessions = load(folder, "Sessions.json")

    boot = (osj or {}).get("LastBootUpTimeUtc") if isinstance(osj, dict) else None
    if not boot:
        print("  ⏭️  boot time absent: sessions/boot check skipped")
    elif not isinstance(sessions, list):
        print("  ⏭️  Sessions.json absent: sessions/boot check skipped")
    else:
        # A session cannot start before the system's boot.
        # STRICT comparison: the boot time comes from the kernel (BootTime -
        # BootTimeBias), on the same clock as the logons. The comment used to
        # announce a 60 s tolerance that the code did not apply; that is what
        # revealed the GetTickCount64 estimate, 3.5 s off after a clock
        # adjustment.
        before = sorted({s.get("StartTimeUtc") for s in sessions
                         if s.get("StartTimeUtc") and instant(s["StartTimeUtc"]) < instant(boot)})
        if before:
            print(f"  ❌ {len(before)} session(s) start BEFORE the boot ({boot})")
            for v in before[:3]:
                print(f"        StartTimeUtc = {v}")
            print("        → probable time shift on sessions or on the boot")
            found += 1
        else:
            print(f"  ✅ no session earlier than the boot ({boot})")
    found += guarded(check_boot_kernel_general, folder, boot)

    found += guarded(check_date_pairs, folder, osj)

    found += guarded(check_services, folder)
    found += guarded(check_users, folder)
    found += guarded(check_local_groups, folder)
    found += guarded(check_account_rights, folder)
    found += guarded(check_processes, folder)
    found += guarded(check_network, folder, boot)
    found += guarded(check_prefetchs, folder)
    found += guarded(check_prefetch_runs, folder)
    found += guarded(check_amcache_windows8, folder)
    found += guarded(check_amcache_inventory_databases, folder)
    found += guarded(check_context_volumes, folder)
    found += guarded(check_context_executions, folder)
    found += guarded(check_context_events, folder)
    found += guarded(check_context_arrivals, folder)
    found += guarded(check_context_persistence, folder)
    found += guarded(check_context_filesystem, folder)
    found += guarded(check_context_accesses, folder)
    found += guarded(check_context_accounts, folder)
    found += guarded(check_context_devices, folder)
    found += guarded(check_context_network, folder)
    found += guarded(check_context_traces, folder)
    found += guarded(check_context_files, folder)
    found += guarded(check_no_lone_surrogates, folder)
    found += guarded(check_prefetch_mft_references, folder)
    found += guarded(check_cited_fingerprints, folder)
    found += guarded(check_shimcache_dates, folder)
    found += guarded(check_jumplist_entries, folder)
    found += guarded(check_events, folder)
    found += guarded(check_hive_replay, folder)
    found += guarded(check_hive_recovery, folder)
    found += guarded(check_examined_version, folder)
    found += guarded(check_exhibit_store, folder)
    found += guarded(check_mft_references, folder)
    found += guarded(check_mft_timeline, folder)
    found += guarded(check_small_file_artefacts, folder)
    found += guarded(check_mft_entries, folder)
    found += guarded(check_mounted_devices, folder)
    found += guarded(check_date_precision, folder)
    found += guarded(check_shell_item_dates, folder)
    found += guarded(check_utc_sources, folder)
    found += guarded(check_key_names, folder)
    found += guarded(check_account_names, folder)
    found += guarded(check_guid_names, folder)
    found += guarded(check_collected_executables, folder)
    found += guarded(check_catalogs_recorded, folder)
    found += guarded(check_package_verification, folder)
    found += guarded(check_file_artefact_dates, folder)
    found += guarded(check_symbol_server_keys, folder)
    found += guarded(check_binary_all, folder)
    found += guarded(check_timestomping, folder)
    found += guarded(check_macro_document, folder)
    found += guarded(check_embedded_signers, folder)
    found += guarded(check_third_party_chains, folder)
    found += guarded(check_vulnerable_driver, folder)
    found += guarded(check_web_client, folder)
    found += guarded(check_browser_extensions, folder)
    found += guarded(check_active_directory, folder)
    found += guarded(check_group_policies, folder)
    found += guarded(check_controller_events, folder)
    found += guarded(check_server_roles, folder)
    found += guarded(check_application_traces, folder)
    found += guarded(check_registry_large_values, folder)
    found += guarded(check_wmi_large_values, folder)
    found += guarded(check_file_headers, folder)
    found += guarded(check_xp_layout_traces, folder)
    found += guarded(check_third_party_measured, folder)
    found += guarded(check_time_zone_history, folder)
    found += guarded(check_assumed_time_zones, folder)
    found += guarded(check_zone_in_force, folder)
    found += guarded(check_user_access_log, folder)
    found += guarded(check_web_server, folder)
    found += guarded(check_web_installations, folder)
    found += guarded(check_activities_cache, folder)
    found += guarded(check_search_index, folder)
    found += guarded(check_event_messages, folder)
    found += guarded(check_exhibit_reads_after_copy, folder)
    found += guarded(check_rdp, folder)
    found += guarded(check_thumbcache, folder)
    found += guarded(check_emails, folder)
    found += guarded(check_sysmon, folder)
    found += guarded(check_prefetch_libscca, folder)
    found += guarded(check_thunderbird, folder)
    found += guarded(check_shadow_copies, folder)
    found += guarded(check_powershell_profiles, folder)
    found += guarded(check_deleted_files, folder)
    found += guarded(check_deleted_index_slack, folder)
    found += guarded(check_deleted_carving, folder)
    found += guarded(check_deleted_fat, folder)
    return found


def check_shadow_copies(folder):
    """shadow_copies.json and the files read through a copy (B-014), against
    Windows itself: every copy Windows lists for C: (Win32_ShadowCopy) with
    its identifier and creation time, no more, no less; and, for the copy the
    harness made, the SHA-256 Windows computes of a few files through the
    copy's own device — the manifest's for the same files, read raw by WAC
    through the catalog and stores, must be the same."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        lines = [l.strip() for l in f]
    listed = [l[len("shadowcopy="):].split("|") for l in lines if l.startswith("shadowcopy=")]
    files = [l[len("shadowfile="):].split("|") for l in lines if l.startswith("shadowfile=")]
    unread = [l[len("shadowfile_failed="):][:120] for l in lines if l.startswith("shadowfile_failed=")]
    copies = load(folder, "shadow_copies.json")
    if not listed or not isinstance(copies, list):
        if not skipped_unplaced(folder, "shadow_copies", listed):
            print("  ⏭️  shadow_copies.json or Windows' list of the copies absent: not confronted")
        return 0
    found = 0
    # A copy deleted whose store Windows keeps for the older ones is no longer
    # listed by Windows: WAC must say so (Deleted), and only of those.
    # Windows deletes the oldest copy on its own when their space is full
    # (VolSnap 33): a copy listed before the collection and gone after it may
    # be gone when WAC read the catalog. Only those listed before and after
    # are expected; none listed by neither is admitted.
    after_path = os.path.join(folder, "reference", "shadow-copies-after.txt")
    if os.path.exists(after_path):
        with open(after_path, encoding="utf-8-sig", errors="replace") as f:
            after = {l.strip()[len("shadowcopy_after="):].lower() for l in f if l.startswith("shadowcopy_after=")}
        purged = [i for i, _, _ in listed if i.lower() not in after]
        listed = [l for l in listed if l[0].lower() in after]
    else:
        purged = []
    mine = {str(c.get("ShadowCopyId", "")).lower(): c for c in copies
            if c.get("Volume", "").upper() == "C:" and not c.get("Deleted")}
    for i in purged:
        mine.pop(i.lower(), None)   # read before Windows purged it: not a fault
    deleted = [c for c in copies if c.get("Volume", "").upper() == "C:" and c.get("Deleted")]
    wrong = [f"{i}: Windows {utc}, WAC {mine.get(i.lower(), {}).get('CreationTimeUtc')}"
             for i, _, utc in listed if str(mine.get(i.lower(), {}).get("CreationTimeUtc", ""))[:19] != utc]
    wrong += [f"{c.get('ShadowCopyId')} said deleted, Windows lists it" for c in deleted
              if any(i.lower() == str(c.get("ShadowCopyId", "")).lower() for i, _, _ in listed)]
    if wrong or len(mine) != len(listed):
        print(f"  ❌ shadow_copies.json: {len(mine)} copy(ies) of C: not deleted, Windows lists {len(listed)}; {wrong[:3]}")
        found += 1
    else:
        print(f"  ✅ shadow_copies.json: the {len(listed)} shadow copy(ies) Windows lists for C:, identifier and creation time"
              + (f"; {len(deleted)} deleted, its store kept, said so" if deleted else "")
              + (f"; {len(purged)} purged by Windows during the cycle" if purged else ""))
    # The harness's own copy purged by Windows before the collection read
    # it (its space short: in the VM, the first collection writes its output,
    # recovered deleted files included, on C:): nothing of it to confront.
    harness = {c.lower() for c, _, _ in files}
    if harness and harness <= {i.lower() for i in purged}:
        print("  ⏭️  the harness's shadow copy purged by Windows during the cycle: its files and witnesses not confronted")
        return found
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("ShadowCopyItems", []) if isinstance(manifest, dict) else []
    differing = []
    for copy, source, digest in files:
        item = next((i for i in items if str(i.get("ShadowCopyId", "")).lower() == copy.lower()
                     and str(i.get("SourcePath", "")).lower() == source.lower() and i.get("Result") == "OK"), None)
        algorithm = "SHA256" if len(digest) == 64 else "SHA1"   # SHA-1 where certutil knows no other (Vista)
        if not item or str(item.get(algorithm, "")).upper() != digest.upper():
            differing.append(f"{source}: Windows {digest[:16]}…, WAC {str((item or {}).get(algorithm, 'absent'))[:16]}")
    found += check_shadow_copy_content(folder, lines)
    if not files or differing:
        print(f"  ❌ exhibits: files of the harness's shadow copy as Windows reads them: "
              f"{differing[:3] or unread[:2] or 'no reference'}")
        found += 1
    else:
        print(f"  ✅ exhibits: {len(files)} file(s) of the harness's shadow copy read raw, "
              f"{'SHA-256' if len(files[0][2]) == 64 else 'SHA-1'} identical to Windows' reading through the copy's device")
    return found


def check_shadow_copy_content(folder, lines):
    """What the harness erased after its shadow copy — a Run value, an event
    of a log cleared — must be in shadow_copy_registry.json and
    shadow_copy_events.json, under that copy, and no longer in run.json and
    events.json: what a copy keeps and the volume no longer holds."""
    found = 0
    run = next((l[len("shadowrun="):].split("|") for l in lines if l.startswith("shadowrun=")), None)
    event = next((l[len("shadowevent="):].split("|") for l in lines if l.startswith("shadowevent=")), None)
    registry, events = load(folder, "shadow_copy_registry.json"), load(folder, "shadow_copy_events.json")
    if run and isinstance(registry, list):
        copy, name, value = run
        kept = [r for r in registry if r.get("Artefact") == "run.json" and str(r.get("ShadowCopyId", "")).lower() == copy.lower()
                and (r.get("Entry") or {}).get("Name") == name and (r.get("Entry") or {}).get("Value") == value]
        now = [r for r in load(folder, "run.json") or [] if r.get("Name") == name]
        ok = len(kept) == 1 and not now
        print(f"  {'✅' if ok else '❌'} shadow_copy_registry.json: the Run value {name} erased after the copy, "
              + ("kept by it and gone from run.json" if ok else f"{len(kept)} kept, {len(now)} still in run.json"))
        found += 0 if ok else 1
    if event and isinstance(events, list):
        copy, channel, token = event
        kept = [e for e in events if str(e.get("ShadowCopyId", "")).lower() == copy.lower() and token in json.dumps(e)]
        now = [e for e in load(folder, "events.json") or [] if e.get("EvtSystemChannel") == channel and token in json.dumps(e)]
        ok = len(kept) == 1 and not now
        print(f"  {'✅' if ok else '❌'} shadow_copy_events.json: the event of {channel} cleared after the copy, "
              + ("kept by it and gone from events.json" if ok else f"{len(kept)} kept, {len(now)} still in events.json"))
        found += 0 if ok else 1
    if (run or event) and not (isinstance(registry, list) and isinstance(events, list)):
        print("  ❌ shadow_copy_registry.json or shadow_copy_events.json absent")
        found += 1
    return found


def check_powershell_profiles(folder):
    """powershell_profiles.json: the profiles the harness wrote — one for
    every user in $PSHOME, one for "wac" in its documents — found with their
    SHA-256 (Windows' Get-FileHash), their scope and their text."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        witnesses = [l.strip()[len("psprofile="):].split("|") for l in f if l.startswith("psprofile=")]
    profiles = load(folder, "powershell_profiles.json")
    if not witnesses or not isinstance(profiles, list):
        if not skipped_unplaced(folder, "powershell_profiles", witnesses):
            print("  ⏭️  powershell_profiles.json or its witnesses absent: profiles not confronted")
        return 0
    wrong = []
    for file, digest, token in witnesses:
        mine = next((p for p in profiles if str(p.get("Path", "")).lower() == file.lower()), None)
        scope = "User" if "\\users\\" in file.lower() else "Machine"
        if not mine or str(mine.get("Sha256", "")).upper() != digest.upper() or mine.get("Scope") != scope \
                or token not in str(mine.get("Content", "")):
            wrong.append(f"{file}: {mine}")
    if wrong:
        print(f"  ❌ powershell_profiles.json: {wrong[0][:200]}")
        return 1
    print(f"  ✅ powershell_profiles.json: the {len(witnesses)} witness profile(s), scope, SHA-256 and text as written")
    return 0


def check_deleted_index_slack(folder):
    """deleted_files.json, level 2: the harness moved 150 files from a folder
    to another; the first one's index blocks, released, keep their former
    names. At least one must be listed from the slack (Source IndexSlack),
    under its former path, its CurrentPath the new one, its record the one
    mft.json gives that new path — read in the record, not in the index.
    Every name the slack gives is checked: its CurrentPath, when there is one,
    belongs to its record in mft.json."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        witness = next((l.strip()[len("slack="):].split("|") for l in f if l.startswith("slack=")), None)
    files = load(folder, "deleted_files.json")
    if not witness or not isinstance(files, list):
        if not skipped_unplaced(folder, "deleted_files", witness):
            print("  ⏭️  deleted_files.json or the slack witness absent: level 2 not confronted")
        return 0
    source, target, token, count = witness
    slack = [x for x in files if x.get("Source") == "IndexSlack"]
    if not slack and not any(x.get("Source") == "MftRecord" for x in files):
        print("  ⏭️  deleted_files.json without level 2 (level: 1): slack not confronted")
        return 0
    mft = load(folder, "mft.json")
    entry_of = {str(e.get("Path", "")).lower(): e.get("Entry") for e in mft or [] if not e.get("Deleted")}
    wrong, mine = [], []
    for x in slack:
        now = str(x.get("CurrentPath", "")).lower()
        if now and now in entry_of and entry_of[now] != x.get("Entry"):
            wrong.append(f"{x.get('Path')}: record {x.get('Entry')}, mft.json gives {now} record {entry_of[now]}")
        if str(x.get("Path", "")).lower().startswith(source.lower() + "\\") and token in str(x.get("Path", "")):
            mine.append(x)
    for x in mine:
        name = str(x.get("Path", "")).rsplit("\\", 1)[-1]
        if str(x.get("CurrentPath", "")).lower() != (target + "\\" + name).lower():
            wrong.append(f"{x.get('Path')}: CurrentPath {x.get('CurrentPath')} instead of {target}\\{name}")
    if wrong:
        print(f"  ❌ deleted_files.json (level 2): {wrong[0][:220]}" + (f" (+{len(wrong) - 1})" if len(wrong) > 1 else ""))
        return 1
    if not mine:
        print(f"  ❌ deleted_files.json (level 2): none of the {count} names moved out of {source} found in the slack")
        return 1
    print(f"  ✅ deleted_files.json (level 2): {len(mine)} of the {count} names moved out of {source} found in the "
          f"slack of its index, their record and current path as mft.json gives them; {len(slack)} former name(s) in all")
    return 0


def check_deleted_carving(folder):
    """deleted_files.json, level 3: the harness wrote an executable and a PDF,
    truncated them to nothing, then deleted them — their bytes left in the
    free clusters only, their record naming none. Each must be carved, of its
    format, at its exact size, with the SHA-256 Windows (or the host, for XP)
    computed of it. Skipped when the collection did not carve (level < 3)."""
    # The witnesses place-file-artefacts.ps1 wrote, or those of the XP
    # harness (run-wac-test-xp.sh, computed on the host).
    witnesses = []
    for name in ("file-artefacts.txt", "carving.txt"):
        path = os.path.join(folder, "reference", name)
        if os.path.exists(path):
            with open(path, encoding="utf-8-sig", errors="replace") as f:
                witnesses += [l.strip()[len("carved="):].split("|") for l in f if l.startswith("carved=")]
    files = load(folder, "deleted_files.json")
    if not witnesses or not isinstance(files, list):
        return 0
    carved = [x for x in files if x.get("Source") == "Carved"]
    if not carved:
        print("  ⏭️  deleted_files.json without carving (level below 3): carving witnesses not confronted")
        return 0
    missing = []
    for file, size, digest, kind in witnesses:
        if not any(str(x.get("RecoveredSHA256", "")).upper() == digest.upper() and x.get("Format") == kind
                   and int(x.get("Size", -1)) == int(size) for x in carved):
            missing.append(f"{file.rsplit(chr(92), 1)[-1]} ({kind}, {size} bytes)")
    if missing:
        print(f"  ❌ deleted_files.json (level 3): not carved with its size and SHA-256: {', '.join(missing)}; "
              f"{len(carved)} file(s) carved in all")
        return 1
    formats = {}
    for x in carved:
        formats[x.get("Format")] = formats.get(x.get("Format"), 0) + 1
    print(f"  ✅ deleted_files.json (level 3): the {len(witnesses)} truncated witness(es) carved, format, size and SHA-256 "
          f"as written; {len(carved)} file(s) carved in all {formats}")
    return 0


def check_deleted_fat(folder):
    """deleted_files.json on the FAT32 and exFAT keys: a text the harness
    deleted, its first cluster and size in its entry, its chain erased —
    recovered with the SHA-256 Windows computed, its state saying the
    contiguity it assumed (RecoveredIfContiguous), or Recovered when exFAT
    knew the file unfragmented."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        witnesses = [l.strip()[len("fatdeleted="):].split("|") for l in f if l.startswith("fatdeleted=")]
    files = load(folder, "deleted_files.json")
    if not witnesses or not isinstance(files, list):
        return 0
    wrong = []
    for file, size, digest in witnesses:
        mine = next((x for x in files if x.get("Source") == "FatEntry" and str(x.get("Path", "")).lower() == file.lower()), None)
        if not mine:
            wrong.append(f"{file}: not listed")
        elif mine.get("State") not in ("Recovered", "RecoveredIfContiguous") \
                or str(mine.get("RecoveredSHA256", "")).upper() != digest.upper() or int(mine.get("Size", -1)) != int(size):
            wrong.append(f"{file}: {mine.get('State')}, SHA-256 {mine.get('RecoveredSHA256')} instead of {digest}")
    if wrong:
        print(f"  ❌ deleted_files.json (FAT): {wrong[0][:220]}" + (f" (+{len(wrong) - 1})" if len(wrong) > 1 else ""))
        return 1
    states = sorted({x.get("State") for x in files if x.get("Source") == "FatEntry"})
    print(f"  ✅ deleted_files.json (FAT): the {len(witnesses)} deleted witness(es) of the FAT32 and exFAT keys recovered "
          f"with their SHA-256; states met {states}")
    return 0


def reused_records(folder):
    """The deleted files' records given to another file since: the record the
    change journal gives each deleted path (its last FILE_DELETE or rename into
    $Extend\\$Deleted), when mft.json shows it under another path — in use, or
    deleted again (Vista: a witness's record held $FlushFS.Now, itself deleted).
    @return {former path (lower case): record number}"""
    usn, mft = load(folder, "usn_journal.json"), load(folder, "mft.json")
    if not isinstance(usn, list) or not isinstance(mft, list):
        return {}
    by_path = {}
    for r in usn:
        reasons = str(r.get("Reasons", ""))
        if "FILE_DELETE" in reasons or "RENAME_OLD_NAME" in reasons:
            by_path[str(r.get("Path", "")).lower()] = (r.get("Volume"), r.get("FileEntry"))
    wanted = set(by_path.values())
    now = {(e.get("Volume"), e.get("Entry")): str(e.get("Path", "")).lower() for e in mft
           if (e.get("Volume"), e.get("Entry")) in wanted}
    return {path: key[1] for path, key in by_path.items() if key in now and now[key] != path}


def check_deleted_files(folder):
    """deleted_files.json: the files the harness wrote through to the disk,
    then deleted, found by their former path. What must hold everywhere: a
    content declared Recovered is the file's — its SHA-256 the one Windows
    computed before the deletion; anything else would be a false content
    published as true. Then each witness as the rule wants it: copied (text,
    unsigned executable, its exhibit in the manifest with the same SHA-256),
    or fingerprinted only (notepad.exe, authentic). A witness whose clusters
    the disk zeroed (TRIM) or another file took is said so, not failed: what
    the state says is then checked instead. Every file of the JSON: a Partial
    one lists its holes, a recovered size never exceeds the file's."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        lines = [l.strip() for l in f]
    witnesses = [l[len("deleted="):].split("|") for l in lines if l.startswith("deleted=")]
    # Whether the later file covered the overwritten witness's clusters, as fsutil says.
    overlap = next((l.rsplit("|", 1)[-1] for l in lines if l.startswith("overwrite=")), "unknown")
    files = load(folder, "deleted_files.json")
    if not witnesses or not isinstance(files, list):
        if not skipped_unplaced(folder, "deleted_files", witnesses):
            print("  ⏭️  deleted_files.json or its witnesses absent: deleted files not confronted")
        return 0
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    stored = {str(i.get("SourcePath", "")).lower(): i for i in items}
    judged = any("--binary" in str(i.get("Method", "")) for i in items)
    wrong, lost, found, reused, claims_seen = [], [], 0, None, ""
    for f in files:
        state = f.get("State")
        if state in ("Recovered", "Partial") and int(f.get("RecoveredBytes", -1)) > int(f.get("Size", 0)):
            wrong.append(f"{f.get('Path')}: more recovered than its size")
        if state == "Partial" and not f.get("MissingRanges"):
            wrong.append(f"{f.get('Path')}: Partial without its holes")
        if f.get("Copied") and str(stored.get(str(f.get("Exhibit", "")).lower(), {}).get("SHA256", "")).upper() \
                != str(f.get("RecoveredSHA256", "")).upper():
            wrong.append(f"{f.get('Path')}: exhibit {f.get('Exhibit')} absent from the manifest, or another SHA-256")
    for file, size, digest, expected, token in witnesses:
        # By its path, or by the path it had before Windows 10 moved it to $Extend\$Deleted.
        mine = next((x for x in files if file.lower() in (str(x.get("Path", "")).lower(),
                                                          str(x.get("FormerPath", "")).lower())), None)
        if not mine:
            # Its record given to another file before the $MFT was copied —
            # NTFS gives freed records first: on C:, the VMs without a data
            # volume reuse them within the half hour between two collections.
            # Said so when the change journal and mft.json show it, else a fault.
            if reused is None:
                reused = reused_records(folder)
            entry = reused.get(file.lower())
            if entry:
                lost.append(f"{file.rsplit(chr(92), 1)[-1]} record {entry} reused since")
            else:
                wrong.append(f"{file}: not listed")
            continue
        state = mine.get("State")
        if state == "Recovered" and str(mine.get("RecoveredSHA256", "")).upper() != digest.upper():
            wrong.append(f"{file}: Recovered, yet SHA-256 {mine.get('RecoveredSHA256')} instead of {digest}")
            continue
        if expected == "overwritten":
            # Written over after its deletion by a file deleted in turn: a hole
            # where that later record claims its clusters, or its own content
            # when the later file landed elsewhere — never another content.
            if state in ("Partial", "Overwritten") and "claimed" in str(mine.get("Reason", "")):
                claims_seen = f"deleted-overwritten.txt {state}, {len(mine.get('MissingRanges') or [])} hole(s) claimed since"
            elif state == "Recovered" and overlap == "yes":
                wrong.append(f"{file}: written over after its deletion (Windows' extents), yet Recovered whole")
            elif state == "Recovered":
                claims_seen = f"deleted-overwritten.txt recovered whole: the later file landed elsewhere ({overlap})"
            else:
                lost.append(f"deleted-overwritten.txt {state}")
            continue
        if state != "Recovered":
            lost.append(f"{file.rsplit(chr(92), 1)[-1]} {state}")
            continue
        found += 1
        if int(mine.get("Size", -1)) != int(size):
            wrong.append(f"{file}: size {mine.get('Size')} instead of {size}")
        # Authentic: listed, not copied — when the collection judged the
        # executables (--binary); under binary: none nothing is judged, all copied.
        if expected == "cleared" and not judged:
            expected = "copied"
        if expected == "copied" and not (mine.get("Copied") and mine.get("Exhibit")):
            wrong.append(f"{file}: not copied ({mine.get('NotCopied')})")
            continue
        if expected == "cleared" and (mine.get("Copied") or not mine.get("Signature")):
            wrong.append(f"{file}: authentic, yet copied or without its signature")
    if wrong:
        print(f"  ❌ deleted_files.json: {wrong[0][:220]}" + (f" (+{len(wrong) - 1})" if len(wrong) > 1 else ""))
        return 1
    if found == 0 and all("reused since" in l for l in lost):
        print(f"  ⏭️  deleted_files.json: every witness's record reused before the collection ({', '.join(lost)}): "
              f"nothing to confront; {len(files)} file(s) coherent")
        return 0
    if found == 0:
        print(f"  ❌ deleted_files.json: no witness recovered ({', '.join(lost)})")
        return 1
    print(f"  ✅ deleted_files.json: {found} of {len([w for w in witnesses if w[3] != 'overwritten'])} deleted witness(es) recovered with their SHA-256, "
          f"copied or fingerprinted as the rule wants" + (f"; {claims_seen}" if claims_seen else "")
          + (f"; not recovered: {', '.join(lost)}" if lost else "")
          + f"; {len(files)} file(s) coherent")
    return 0


def check_embedded_signers(folder):
    """For a collected binary signed by a third party, the manifest records who
    signed (EmbeddedSigner) and whether the file is as signed
    (EmbeddedSignatureIntact) — information for the analyst. Independent
    source: Get-AuthenticodeSignature on the third-party binaries of the VM
    (reference/third-party-signatures.txt): the signer's name must be in the
    subject Windows reads, and a file WAC says intact must not be a
    HashMismatch for Windows.
    """
    reference_path = os.path.join(folder, "reference", "third-party-signatures.txt")
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    signed = {str(i.get("SourcePath", "")).lower(): i for i in items if i.get("EmbeddedSigner")}
    if not os.path.exists(reference_path) or not signed:
        print("  ⏭️  no third-party signer recorded, or no reference: embedded signers not checked")
        return 0
    compared, wrong = 0, []
    with open(reference_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split("|", 2)
            if len(parts) != 3 or parts[0].lower() not in signed:
                continue
            item = signed[parts[0].lower()]
            compared += 1
            name = str(item["EmbeddedSigner"]).split(",")[0].strip()
            if name.lower() not in parts[2].lower():
                wrong.append(f"{parts[0]}: WAC signer {name!r}, Windows {parts[2][:60]!r}")
            if item.get("EmbeddedSignatureIntact") is True and parts[1] == "HashMismatch":
                wrong.append(f"{parts[0]}: intact for WAC, HashMismatch for Windows")
    if not compared:
        print("  ⏭️  no third-party signed binary in common with the reference: not checked")
        return 0
    if wrong:
        print(f"  ❌ {len(wrong)} embedded signer(s) out of {compared} differ from Windows':")
        for w in wrong[:5]:
            print(f"        {w}")
        return 1
    print(f"  ✅ {compared} third-party signed binaries: signer and integrity agree with Get-AuthenticodeSignature")
    return 0


def check_third_party_chains(folder):
    """With a trust set next to WAC.exe (prepared in the VM by --update-trust),
    the chain of every intact third-party signature is checked against it
    (EmbeddedChainTrusted). The log must say which set was used. Independent
    source: Get-AuthenticodeSignature on the third-party binaries of the VM.
    The rule that matters: a chain WAC trusts must be Valid for Windows — the
    reverse only informs, WAC being stricter (RSA only, no machine roots).
    """
    inv = load(folder, "investigation.json")
    ops = (inv or {}).get("Operations") if isinstance(inv, dict) else None
    trust_ops = [str(o.get("Operation") or "") for o in ops or [] if "rust set" in str(o.get("Operation") or "")]
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    checked = {str(i.get("SourcePath", "")).lower(): i for i in items if "EmbeddedChainTrusted" in i}
    if not trust_ops:
        print("  ⏭️  no trust set recorded in the log (run without --binary?): third-party chains not checked")
        return 0
    if trust_ops[0].startswith("No usable trust set"):
        # The XP harness prepares none: --update-trust needs the network and a
        # Windows that downloads, which the XP VM is not (run-wac-test-xp.sh).
        if (examined_build(folder) or VISTA_BUILD) < VISTA_BUILD:
            print("  ⏭️  no trust set on the XP harness: third-party chains not checked")
            return 0
        print(f"  ❌ the trust set was not usable: {trust_ops[0][:120]}")
        return 1
    # The third-party binaries are those the services, drivers, processes and
    # tasks name: with all of them switched off, none is fingerprinted.
    if not checked and switched_off(folder, "services.json", "processes.json", "ScheduledTasks.json"):
        print("  ⏭️  services, processes and tasks not requested: third-party chains not checked")
        return 0
    if not checked:
        print("  ❌ trust set usable, yet no third-party chain checked in the manifest")
        return 1
    reference_path = os.path.join(folder, "reference", "third-party-signatures.txt")
    if not os.path.exists(reference_path):
        trusted = sum(1 for i in checked.values() if i.get("EmbeddedChainTrusted") is True)
        print(f"  ⏭️  {len(checked)} third-party chain(s) checked, {trusted} trusted; "
              "no Windows reference in this output: not compared")
        return 0
    compared, false_trust, stricter = 0, [], []
    with open(reference_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split("|", 2)
            if len(parts) != 3 or parts[0].lower() not in checked:
                continue
            item = checked[parts[0].lower()]
            compared += 1
            if item.get("EmbeddedChainTrusted") is True and parts[1] != "Valid":
                false_trust.append(f"{parts[0]}: trusted by WAC ({item.get('EmbeddedChainRoot')}), {parts[1]} for Windows")
            if item.get("EmbeddedChainTrusted") is False and parts[1] == "Valid":
                stricter.append(f"{parts[0]}: {item.get('EmbeddedChainReason')}")
    trusted = sum(1 for i in checked.values() if i.get("EmbeddedChainTrusted") is True)
    print(f"  ℹ️  {len(checked)} third-party chain(s) checked, {trusted} trusted; {compared} in the reference")
    # The rule of the collection: under --binary, a chain that holds clears the binary (not copied),
    # one that does not has it copied; under --binary-all everything is copied.
    binary_all = any("--binary-all" in str(i.get("Method", "")) for i in items)
    misapplied = []
    for path, item in checked.items():
        stored = item.get("ContentStored") is not False
        if binary_all and not stored:
            misapplied.append(f"{path}: not copied under --binary-all")
        elif not binary_all and item.get("EmbeddedChainTrusted") is True and stored:
            misapplied.append(f"{path}: chain trusted, yet copied")
        elif not binary_all and item.get("EmbeddedChainTrusted") is False and not stored \
                and "medium full" not in str(item.get("Method", "")) \
                and not str(item.get("Signature", "")).startswith(("Microsoft", "Package")):
            # (authenticated otherwise — catalog, Store package — a binary is rightly not copied)
            misapplied.append(f"{path}: chain not trusted, yet not copied")
    if misapplied:
        print(f"  ❌ {len(misapplied)} third-party binaries against the collection rule:")
        for w in misapplied[:5]:
            print(f"        {w}")
        return 1
    for w in stricter[:5]:
        print(f"  ℹ️  refused by WAC, Valid for Windows: {w}")
    if false_trust:
        print(f"  ❌ {len(false_trust)} chain(s) trusted by WAC and not by Windows:")
        for w in false_trust[:5]:
            print(f"        {w}")
        return 1
    if not compared:
        print("  ⏭️  no checked chain in common with the reference")
        return 0
    print(f"  ✅ {compared} third-party chains: none trusted by WAC that Windows does not trust")
    return 0


def check_vulnerable_driver(folder):
    """A vulnerable driver placed in the VM (reference/vulnerable-driver.txt):
    signed, its chain holds — and it must still not be cleared: the manifest
    must say its chain is not trusted, because it is a listed driver."""
    reference_path = os.path.join(folder, "reference", "vulnerable-driver.txt")
    if not os.path.exists(reference_path):
        print("  ⏭️  no vulnerable driver placed: not checked")
        return 0
    with open(reference_path, encoding="utf-8", errors="replace") as f:
        path = f.read().strip().lower()
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    found = [i for i in items if str(i.get("SourcePath", "")).lower() == path]
    if not found:
        print(f"  ⏭️  vulnerable driver absent from the manifest (removed by Defender?): {path}")
        return 0
    item = found[0]
    reason = str(item.get("EmbeddedChainReason") or "")
    # The trust set without its driver lists (--update-trust could not fetch
    # them: Windows 7 without KB3140245 has no TLS 1.2 in WinHTTP): nothing
    # names the driver, its chain must only not be cleared.
    investigation = load(folder, "investigation.json")
    if "driver list missing" in json.dumps(investigation) and item.get("EmbeddedChainTrusted") is False:
        print(f"  ⏭️  vulnerable driver: the trust set has no driver list (not downloadable here); not cleared all the same ({reason[:80]})")
        return 0
    if item.get("EmbeddedChainTrusted") is not False or "vulnerable" not in reason:
        print(f"  ❌ vulnerable driver not recognised: trusted={item.get('EmbeddedChainTrusted')}, reason={reason!r}")
        return 1
    if item.get("ContentStored") is False:
        print("  ❌ vulnerable driver recognised, yet not copied")
        return 1
    print(f"  ✅ vulnerable driver recognised despite its valid chain, and copied: {reason[:80]}")
    return 0


def check_macro_document(folder):
    """A macro document of the user must be collected by --collect --binary:
    no Microsoft catalog can list it, and a malicious macro must stay
    available to a later analysis. The harness leaves one in the test
    profile (reference/macro-document.txt).
    """
    reference_path = os.path.join(folder, "reference", "macro-document.txt")
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    if not os.path.exists(reference_path) or not any("--collect --binary" in str(i.get("Method", "")) for i in items):
        print("  ⏭️  no macro document prepared, or not a --collect --binary collection: not checked")
        return 0
    with open(reference_path, encoding="utf-8", errors="replace") as f:
        path = f.read().strip().lower()
    item = next((i for i in items if str(i.get("SourcePath", "")).lower() == path), None)
    if not item or item.get("Result") != "OK" or item.get("ContentStored") is False \
            or not (item.get("ExhibitPath") and item.get("MD5") and item.get("SHA1") and item.get("SHA256")):
        print(f"  ❌ macro document of the user NOT collected with its three fingerprints ({path})")
        return 1
    print(f"  ✅ macro document of the user collected, with MD5, SHA-1 and SHA-256 ({ntpath.basename(path)})")
    return 0


def check_timestomping(folder):
    """Dates forged after the fact must show. The harness forges those of a
    script back to 2001 (make SetFileTime do it, as an intruder would): the
    manifest must carry 2001 in $STANDARD_INFORMATION (SourceCreatedUtc) and
    the real creation in $FILE_NAME (SourceFileNameCreatedUtc), which
    SetFileTime does not touch.
    """
    reference_path = os.path.join(folder, "reference", "stomped.txt")
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    if not os.path.exists(reference_path) or not items:
        print("  ⏭️  no timestomped file prepared: $FILE_NAME dates not checked")
        return 0
    with open(reference_path, encoding="utf-8", errors="replace") as f:
        path = f.read().strip().lower()
    item = next((i for i in items if str(i.get("SourcePath", "")).lower() == path and i.get("Result") == "OK"), None)
    if not item:
        print(f"  ❌ timestomped file absent from the manifest ({path})")
        return 1
    standard = str(item.get("SourceCreatedUtc", ""))
    file_name = str(item.get("SourceFileNameCreatedUtc", ""))
    if not standard.startswith("2001-") or not file_name or file_name.startswith("2001-"):
        print(f"  ❌ timestomping not visible: $STANDARD_INFORMATION {standard or '-'}, $FILE_NAME {file_name or '-'}")
        return 1
    print(f"  ✅ timestomping visible: $STANDARD_INFORMATION {standard[:10]}, $FILE_NAME {file_name[:19]}")
    return 0


def check_symbol_server_keys(folder):
    """An authentic binary that was not copied must be retrievable: the
    manifest records its build (TimeDateStamp, SizeOfImage), the key of
    Microsoft's symbol server. Independent source: the same two fields read
    in the header of each executable of System32 by PowerShell
    (reference/pe-build.txt).
    """
    reference_path = os.path.join(folder, "reference", "pe-build.txt")
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    keyed = {str(i.get("SourcePath", "")).lower(): i for i in items if i.get("PeTimeDateStamp")}
    if not os.path.exists(reference_path) or not keyed:
        print("  ⏭️  no PE build in the manifest, or no reference: retrieval keys not checked")
        return 0
    compared, wrong = 0, []
    with open(reference_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split("|")
            if len(parts) != 3 or parts[0] not in keyed:
                continue
            compared += 1
            item = keyed[parts[0]]
            if item["PeTimeDateStamp"].upper() != parts[1].upper() or item.get("PeSizeOfImage", "").lower() != parts[2].lower():
                wrong.append(f"{parts[0]}: WAC {item['PeTimeDateStamp']}/{item.get('PeSizeOfImage')}, header {parts[1]}/{parts[2]}")
    if not compared:
        print("  ⏭️  no System32 executable in the manifest: retrieval keys not checked")
        return 0
    if wrong:
        print(f"  ❌ {len(wrong)} retrieval key(s) out of {compared} differ from the PE header:")
        for w in wrong[:5]:
            print(f"        {w}")
        return 1
    print(f"  ✅ {compared} retrieval keys (TimeDateStamp, SizeOfImage) equal to the PE headers of System32")
    return 0


def check_binary_all(folder):
    """--binary-all copies every executable, authenticated or not, and records
    the signature check of each (SignatureVerified, with Signature or
    SignatureReason) — differential files, which are no executables, apart.
    """
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    concerned = [i for i in items if "--collect --binary-all" in str(i.get("Method", "")) and i.get("Result") == "OK"]
    if not concerned:
        print("  ⏭️  not a --binary-all collection: its checks skipped")
        return 0
    not_copied = [i["SourcePath"] for i in concerned
                  if i.get("ContentStored") is False and "medium full" not in i.get("Method", "")]
    no_verdict = [i["SourcePath"] for i in concerned
                  if "SignatureVerified" not in i and "differential file" not in i.get("Method", "")]
    found = 0
    if not_copied:
        print(f"  ❌ --binary-all: {len(not_copied)} executable(s) not copied, e.g. {not_copied[:3]}")
        found += 1
    if no_verdict:
        print(f"  ❌ --binary-all: {len(no_verdict)} executable(s) without a recorded signature verdict, e.g. {no_verdict[:3]}")
        found += 1
    if not found:
        valid = sum(1 for i in concerned if i.get("SignatureVerified") is True)
        print(f"  ✅ --binary-all: {len(concerned)} executable(s) copied, each with its verdict "
              f"({valid} signature(s) valid)")
    return found


def check_file_artefact_dates(folder):
    """The dates of a file artefact are those of the file on the examined
    machine, not of its working copy. Independent source: the last write of
    each Prefetch file as Windows gives it (reference/prefetch-times.txt),
    against ModifiedUtc in prefetchs.json.

    What it caught: the dates were read on the working copy, and the 335
    Prefetch files of a collection all bore the minute of the collection.
    A Prefetch rewritten between the collection and the reference (a program
    run meanwhile) legitimately differs: it is admitted when one of the two
    dates comes after the earlier of the two readings — the collection's
    start, the moment Windows was asked (taken|) —, and while most dates
    still match: a share of 90 % failed on Windows 7, whose Superfetch
    rewrites a third of its few Prefetch files within minutes; the separate
    collection, later than the reference, sees the rewrites the other way.
    """
    reference_path = os.path.join(folder, "reference", "prefetch-times.txt")
    prefetchs = load(folder, "prefetchs.json")
    if not os.path.exists(reference_path) or not isinstance(prefetchs, list):
        print("  ⏭️  Prefetch reference or prefetchs.json absent: file artefact dates not checked")
        return 0
    with open(reference_path, encoding="utf-8", errors="replace") as f:
        windows = dict(line.strip().split("|", 1) for line in f if "|" in line)
    investigation = load(folder, "investigation.json")
    started = ((investigation or {}).get("Collection") or {}).get("StartUtc", "") if isinstance(investigation, dict) else ""
    taken = windows.pop("taken", "")
    since = min(d for d in (started, taken) if d) if (started or taken) else ""
    compared = same = rewritten = 0
    examples = []
    for p in prefetchs:
        name = ntpath.basename(str(p.get("Path", "")))
        if name not in windows or not p.get("ModifiedUtc"):
            continue
        compared += 1
        if p["ModifiedUtc"] == windows[name]:
            same += 1
        elif since and max(windows[name], p["ModifiedUtc"]) > since:
            rewritten += 1
        elif len(examples) < 3:
            examples.append(f"{name}: WAC {p['ModifiedUtc']}, Windows {windows[name]}")
    if not compared:
        print("  ⏭️  no Prefetch in common with the reference: dates not checked")
        return 0
    if same + rewritten < compared or same < compared / 2:
        print(f"  ❌ Prefetch dates: {same}/{compared} equal to Windows', {rewritten} rewritten between the two readings "
              f"— dates of the working copy?")
        for e in examples:
            print(f"        {e}")
        return 1
    print(f"  ✅ Prefetch dates: {same}/{compared} equal to Windows' to the 100 ns "
          f"({rewritten} rewritten between the two readings)")
    return 0


def check_package_verification(folder):
    """A file of a signed Store package is not collected when its blocks match
    the package's signed block map. The harness copies a package's signature
    and block map with three scripts (make-fake-package.ps1): the untouched one
    must be authenticated through the package, the modified one and the
    intruder — absent from the block map — must be collected.
    """
    reference_path = os.path.join(folder, "reference", "fake-package.txt")
    if not os.path.exists(reference_path):
        print("  ⏭️  reference/fake-package.txt absent: package verification not checked")
        return 0
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    by_path = {str(i.get("SourcePath", "")).lower(): i for i in items}
    faults = []
    with open(reference_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if "|" not in line:
                continue
            case, path = line.strip().split("|", 1)
            item = by_path.get(path.lower())
            if not item or item.get("Result") != "OK":
                faults.append(f"{case}: absent from the manifest ({path})")
            # The verdict decides; the copy follows it, except under --binary-all
            # where everything is copied.
            elif case == "untouched":
                if item.get("SignatureVerified") is not True or not str(item.get("Signature", "")).startswith("Package"):
                    faults.append(f"untouched: not authenticated through its package ({path})")
                elif item.get("ContentStored") is not False and "--binary-all" not in str(item.get("Method", "")):
                    faults.append(f"untouched: authenticated, yet copied without --binary-all ({path})")
            elif item.get("SignatureVerified") is not False:
                faults.append(f"{case}: authenticated, though its package does not vouch for it ({path})")
            elif item.get("ContentStored") is False:
                faults.append(f"{case}: NOT collected, though its package does not vouch for it ({path})")
    if faults:
        print(f"  ❌ package verification: {len(faults)} fault(s)")
        for fault in faults:
            print(f"        {fault}")
        return 1
    print("  ✅ package verification: untouched file authenticated, modified file and intruder collected")
    return 0


def check_catalogs_recorded(folder):
    """A binary authenticated through a catalog is not collected: the catalog
    is what justifies it, and must be in the exhibit store for a third party
    to check the decision. Every "Microsoft (catalog X)" verdict — in the
    artefacts or in the manifest — must name a catalog the manifest holds.
    What it caught: the prefix looked for ("catalogue ") no longer matched the
    label ("catalog "), and no justifying catalog was ever recorded.
    """
    import re
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    recorded = {str(i.get("SourcePath", "")).lower() for i in items
                if i.get("Result") == "OK" and i.get("ContentStored") is not False}
    recorded_names = {ntpath.basename(p) for p in recorded}
    pattern = re.compile(r"Microsoft \(catalog (.+?)\)")
    cited = set()
    sources = [i.get("Signature") for i in items]
    for file in glob.glob(os.path.join(folder, "*.json")):
        try:
            with open(file, encoding="utf-8-sig") as f:
                sources += [v for _, v in walk(json.load(f)) if isinstance(v, str)]
        except Exception:
            continue
    for value in sources:
        for match in pattern.finditer(str(value or "")):
            cited.add(match.group(1).lower())
    if not cited:
        print("  ⏭️  no catalog verdict: recording of the catalogs not checked")
        return 0
    missing = sorted(c for c in cited
                     if c not in recorded and ntpath.basename(c) not in recorded_names)
    if missing:
        print(f"  ❌ {len(missing)} catalog(s) out of {len(cited)} justify an authentication "
              f"but are not in the exhibit store, e.g. {missing[:3]}")
        return 1
    print(f"  ✅ the {len(cited)} catalog(s) that justify an authentication are all in the exhibit store")
    return 0


def check_collected_executables(folder):
    """--collect --binary must take EVERY executable of the volume: which ones
    the artefacts cite is only known at conversion, on another machine.

    Independent reference: the executables, libraries and drivers of System32
    and SysWOW64 as Windows lists them (reference/executables.txt), each of
    which must be a source path of the manifest. What it caught: directories
    whose $INDEX_ROOT NTFS had moved to an extension record (those carrying a
    $TXF_DATA, thousands in WinSxS) were reported unreadable by the raw
    reader, and their files never collected.
    """
    reference_path = os.path.join(folder, "reference", "executables.txt")
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    if not any("--collect --binary" in str(i.get("Method", "")) for i in items):
        print("  ⏭️  not a --collect --binary collection: completeness of the executables skipped")
        return 0
    if not os.path.exists(reference_path):
        print("  ⏭️  reference/executables.txt absent: completeness of the executables skipped")
        return 0
    with open(reference_path, encoding="utf-8", errors="replace") as f:
        reference = {line.strip().lower() for line in f if line.strip()}
    collected = {str(i.get("SourcePath", "")).lower() for i in items if i.get("Result") == "OK"}
    missing = sorted(reference - collected)
    if missing:
        print(f"  ❌ {len(missing)} executable(s) of System32/SysWOW64 out of {len(reference)} "
              f"not collected, e.g.:")
        for m in missing[:5]:
            print(f"        {m}")
        return 1
    print(f"  ✅ the {len(reference)} executables of System32/SysWOW64 are all collected")
    return check_authenticated_executables(folder, items)


def check_authenticated_executables(folder, items):
    """An executable WAC authenticates as Microsoft is fingerprinted and NOT
    copied: a wrong verdict would leave an intruder's binary out of the
    exhibit store. Independent source: Windows' own verification of the
    executables of System32, in reference/authenticode.txt
    ("path|Status|Subject|Catalog", authenticode-reference.ps1):
    Get-AuthenticodeSignature, and for a file it does not call Valid the
    catalog Windows itself finds for it.

    Every executable WAC declares authentic must be "Valid" and signed by
    Microsoft for Windows, or held by a catalog Windows finds — the word of a
    PowerShell before 5.1, which reads embedded signatures only. The reverse —
    valid for Windows, collected by WAC — costs room but loses nothing: it is
    counted, not failed.
    """
    reference_path = os.path.join(folder, "reference", "authenticode.txt")
    if not os.path.exists(reference_path):
        print("  ⏭️  reference/authenticode.txt absent: signature verdicts not checked")
        return 0
    windows = {}
    with open(reference_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split("|")
            if len(parts) >= 3:
                windows[parts[0].lower()] = (parts[1], parts[2], parts[3] if len(parts) >= 4 else "")
    verdict = {str(i.get("SourcePath", "")).lower(): i for i in items if i.get("Result") == "OK"}
    # Before PowerShell 5.1 (Windows 8.1 and earlier), Get-AuthenticodeSignature
    # reads the embedded signature only: a file signed by a catalog — most of
    # System32 — comes out "NotSigned", and says nothing against WAC's verdict.
    # The catalog column, when the reference has it, is Windows' own lookup.
    catalogs_unseen = older_version(folder)
    wrong, stored_valid, compared, unseen, by_catalog = [], 0, 0, 0, 0
    for path, (status, subject, catalog) in windows.items():
        item = verdict.get(path)
        if not item:
            continue
        if catalogs_unseen and status == "NotSigned" and not catalog:
            unseen += 1
            continue
        compared += 1
        microsoft_for_windows = (status == "Valid" and "microsoft" in subject.lower()) or bool(catalog)
        by_catalog += status != "Valid" and bool(catalog)
        if item.get("ContentStored") is False and str(item.get("Signature", "")).startswith("Microsoft"):
            if not microsoft_for_windows:
                wrong.append(f"{path} ({status}, {subject[:40]})")
        elif microsoft_for_windows and item.get("ContentStored") is not False:
            stored_valid += 1
    if wrong:
        print(f"  ❌ {len(wrong)} executable(s) declared authentic Microsoft by WAC, not by Windows:")
        for w in wrong[:5]:
            print(f"        {w}")
        return 1
    print(f"  ✅ {compared} System32 executables compared with Get-AuthenticodeSignature: every one WAC "
          f"authenticated is Microsoft-valid for Windows ({stored_valid} valid for Windows yet collected)"
          + (f"; {by_catalog} of them by the catalog Windows finds, its PowerShell reading embedded signatures only" if by_catalog else "")
          + (f"; {unseen} signed by a catalog, which this older PowerShell does not read: not confronted" if unseen else ""))
    return 0


def check_events(folder):
    """Consistency of the event logs, decoded offline from the .evtx files.

    BinXML decoding is WAC's most fragile part: a one-byte shift on a name offset,
    or a badly resolved template, does not produce an error — it produces events
    with empty fields or displaced values, in a perfectly valid JSON. Four
    independent checks:

      - `EvtSystemComputer` must match the name read in `OperatingSystem.json`,
        which comes from the SYSTEM hive: two unrelated sources, hence a real
        confrontation;
      - an event without a provider or a channel signals a decoding that drifted;
      - the record identifiers must be UNIQUE per file. WAC walks every physical
        chunk of the file and not those declared by the header (that is what
        makes it read the records a badly closed log does not count); the risk
        specific to that choice is re-reading a stale chunk of a circular log,
        which would show here;
      - no event can be later than the collection.
    """
    d = load(folder, "events.json")
    if not isinstance(d, list) or not d:
        print("  ⏭️  events.json absent or empty: check skipped")
        return 0
    found = 0

    # 1. machine name, confronted with an unrelated source
    osj = load(folder, "OperatingSystem.json")
    expected = {str(v).upper() for k, v in (osj or {}).items()
                if isinstance(osj, dict) and k in ("CSName", "NetbiosName", "ComputerName") and v}
    names = collections.Counter(str(e.get("EvtSystemComputer") or "").split(".")[0].upper()
                                for e in d if e.get("EvtSystemComputer"))
    if not expected:
        print("  ⏭️  machine name absent from OperatingSystem.json: check skipped")
    elif not names:
        print("  ❌ events.json: no event carries a machine name")
        found += 1
    else:
        foreign = {n: c for n, c in names.items() if n not in expected}
        share = sum(foreign.values()) / sum(names.values())
        majority = names.most_common(1)[0][0]
        if majority not in expected:
            print(f"  ❌ events.json: the MAJORITY machine name is "
                  f"{majority!r}, absent from OperatingSystem.json {sorted(expected)}")
            found += 1
        elif foreign:
            # A machine rename, or events forwarded from another workstation (WEC
            # collector), legitimately leave old names in the logs: that is
            # information, not a defect.
            print(f"  ✅ events.json: majority name matches ({majority}), "
                  f"{share:.0%} of events under {len(foreign)} other name(s) "
                  f"{list(foreign)[:2]} — rename or forwarded events")
        else:
            print(f"  ✅ events.json: machine name matches OperatingSystem.json "
                  f"({sum(names.values())} event(s))")

    # 2. structuring fields filled
    noProvider = sum(1 for e in d if not e.get("EvtSystemProviderName"))
    noChannel  = sum(1 for e in d if not e.get("EvtSystemChannel"))
    noDate     = sum(1 for e in d if not e.get("EvtSystemTimeCreated"))
    # Threshold at one per thousand: a few badly decoded records among tens of
    # thousands are to be reported but do not condemn the collection, whereas a
    # higher proportion betrays a drift of the decoding. WAC logs the raw XML of
    # those records, which makes them diagnosable one by one.
    worst = max(noProvider, noDate)
    if noChannel or worst * 1000 > len(d):
        print(f"  ❌ events.json: {noProvider} without a provider, {noChannel} without a channel, "
              f"{noDate} without a date out of {len(d)} — BinXML decoding to be checked")
        found += 1
    elif worst:
        # A record may legitimately carry NO data: its substitutions are all
        # null, and the format then prescribes omitting the matching elements.
        # Checked on a real case: the record's 18 substitution values were null.
        # So it is not a reading defect, but it must stay visible.
        print(f"  ℹ️  events.json: {worst} record(s) out of {len(d)} without an "
              f"identifier or a date — null substitutions in the log itself")
    else:
        print(f"  ✅ events.json: {len(d)} event(s), provider/channel/date filled")

    # 3. uniqueness of the identifiers per SOURCE FILE, and not per channel
    #
    # One channel can be carried by several files — the current log and its
    # archives — whose record numbers legitimately overlap. The real invariant is
    # uniqueness WITHIN ONE FILE: the same number twice in a file means a stale
    # chunk of a circular log was re-read, which is the risk specific to the
    # choice of walking every physical chunk.
    if not any(e.get("EvtSourceLog") for e in d):
        print("  ⏭️  events.json: provenance absent, uniqueness check skipped")
    else:
        seen = collections.defaultdict(set)
        duplicates = collections.Counter()
        for e in d:
            src, rid = e.get("EvtSourceLog"), e.get("EvtSystemEventRecordId")
            if src is None or rid is None:
                continue
            if rid in seen[src]:
                duplicates[src] += 1
            seen[src].add(rid)
        if duplicates:
            print(f"  ❌ events.json: identifiers repeated WITHIN ONE FILE "
                  f"({len(duplicates)} file(s)) {duplicates.most_common(3)} — "
                  f"a stale chunk was probably re-read")
            found += 1
        else:
            print(f"  ✅ events.json: identifiers unique in each of the "
                  f"{len(seen)} log file(s)")
        # Overlaps BETWEEN files of one channel are normal: they are counted for
        # information, since they signal the presence of archives.
        byChannel = set()
        overlap = 0
        for e in d:
            key = (e.get("EvtSystemChannel"), e.get("EvtSystemEventRecordId"))
            if key[0] is None or key[1] is None: continue
            if key in byChannel: overlap += 1
            byChannel.add(key)
        if overlap:
            print(f"  ℹ️  events.json: {overlap} event(s) of the same channel and "
                  f"number coming from different files (current log + archive)")

    # 4. plain-text messages: proportion and consistency
    #
    # The message is rebuilt from the provider's resources, a chain of five links
    # (registry, PE, WEVT_TEMPLATE, MESSAGETABLE, substitution). If one breaks, the
    # field disappears without an error — hence this proportion check. A message
    # that keeps an unsubstituted "%1" mark signals, for its part, missing data.
    withMsg = [e for e in d if e.get("EvtEventMessage")]
    if not withMsg:
        print("  ⚠️  events.json: no plain-text message — resolution chain "
              "to be checked (registry, PE resources, WEVT_TEMPLATE)")
    else:
        # What comes from the DATA is not a mark of the template: an encoded URL
        # ("P4=CQ%2bHw") made 47 BITS messages count wrongly. The values are
        # therefore removed from the message before the search.
        def leftover(e):
            m = str(e.get("EvtEventMessage"))
            for v in sorted((str(x.get("Value", "")) for x in (e.get("EvtEventData") or [])
                             if isinstance(x, dict)), key=len, reverse=True):
                if len(v) > 1 and not re.fullmatch(r"%%\d+", v):
                    m = m.replace(v, "")
            return m
        # An HRESULT of a facility other than Win32's (FACILITY_NULL 0, FACILITY_WIN32 7)
        # has no text in the system's message table: measured on Server 2016,
        # %%3239247874 (0xC1130002) of Service Control Manager's event 7023, which
        # Windows renders with an empty message and FormatMessage calls unknown.
        def textless(n):
            n = int(n)
            return n >= 0x80000000 and (n >> 16) & 0x7FF not in (0, 7)
        references = [e for e in withMsg if any(not textless(n) for n in re.findall(r"%%(\d+)", leftover(e)))]
        without_text = [e for e in withMsg if re.search(r"%%\d", leftover(e)) and e not in references]
        marks = [e for e in withMsg if re.search(r"(?<!%)%\d", leftover(e))]
        print(f"  ✅ events.json: {len(withMsg)} plain-text message(s) "
              f"({100*len(withMsg)/len(d):.0f}% of the events)")
        # "%%1842" left as it is: the label exists in the provider's parameter
        # file, and WAC did not resolve it.
        if references:
            providers = collections.Counter(e.get("EvtSystemProviderName") for e in references)
            print(f"  ❌ events.json: {len(references)} message(s) keep an unresolved "
                  f"%%nnnn reference — the provider's parameter file "
                  f"{providers.most_common(2)}")
            found += 1
        if without_text:
            print(f"  ℹ️  events.json: {len(without_text)} message(s) keep an error code Windows has no text for "
                  f"{sorted({m for e in without_text for m in re.findall(r'%%(\d+)', leftover(e))})[:3]}")
        # "%3" left as it is: the event does not carry the data. A fact, not a
        # defect — the mark is kept visible so that the sentence does not look
        # complete.
        if marks:
            print(f"  ℹ️  events.json: {len(marks)} message(s) keep a %N mark "
                  f"— data absent from the event itself")

    # 5. no event later than the collection
    inv = load(folder, "investigation.json")
    # The timestamps are under "Collection", not at the root.
    coll = (inv or {}).get("Collection") if isinstance(inv, dict) else None
    end = (coll or {}).get("EndUtc") or (coll or {}).get("StartUtc") if isinstance(coll, dict) else None
    future = [e.get("EvtSystemTimeCreated") for e in d
              if end and str(e.get("EvtSystemTimeCreated") or "") > str(end)]
    if not end:
        print("  ⏭️  collection timestamp absent: future-dates check skipped")
    elif future:
        print(f"  ❌ events.json: {len(future)} event(s) later than the collection "
              f"({end}) — e.g. {future[:2]}")
        found += 1
    else:
        print("  ✅ events.json: no event later than the collection")
    return found


# The labels of the operations recorded in investigation.json. Both languages are
# recognised, so that archived results (French labels, before 2026-09-24) stay
# checkable.
# The hives' replays: an ESE database's replay (ese_recovery.h) keeps no undo
# journal — its raw copy stays in the exhibit store, untouched.
REPLAY_OP = ("Replay of the transaction logs of a copied hive", "Rejeu des journaux")
NOT_APPLIED = ("(not applied)", "non applique")
UNDO_MARK = ("undo:", "annulation :")
PATCH_OP = ("Repair of a copied hive (patch applied)",
            "Remise en etat d'une ruche copiee (patch applique)")


def check_hive_replay(folder):
    """The replay of the logs must leave the hive clean — hence without a patch.

    A cross-check in the strong sense, on two independent operations recorded in
    `investigation.json`: if the replay succeeded, the check that follows must
    find the hive "already clean". A hive both replayed AND patched means the
    replay did not align the sequence numbers, so the state written is not the
    one it claims to be.

    Also checks that an undo journal is named for every replay: without it the
    raw copy can no longer be rebuilt, and the report's promise would be false.
    """
    inv = load(folder, "investigation.json")
    ops = (inv or {}).get("Operations") if isinstance(inv, dict) else None
    if not isinstance(ops, list) or not ops:
        print("  ⏭️  investigation.json absent: replay check skipped")
        return 0
    found = 0

    def hive_of(target):
        # The target starts with the hive's path, followed by " | ".
        return str(target or "").split(" | ")[0].strip().lower()

    replayed, patched, noUndo, replayKo = set(), set(), [], []
    for o in ops:
        op = str(o.get("Operation") or "")
        target = o.get("Target")
        if op.startswith(REPLAY_OP):
            if any(n in op for n in NOT_APPLIED) or o.get("Result") != "OK":
                replayKo.append(hive_of(target))
                continue
            replayed.add(hive_of(target))
            if not any(u in str(target or "") for u in UNDO_MARK):
                noUndo.append(hive_of(target))
        elif op.startswith(PATCH_OP):
            patched.add(hive_of(target))

    if not replayed and not patched:
        print("  ⏭️  no hive repair recorded: check skipped")
        return 0

    both = sorted(replayed & patched)
    if both:
        print(f"  ❌ {len(both)} hive(s) both replayed AND patched "
              f"{[os.path.basename(x) for x in both[:3]]} — the replay did not "
              f"align the sequence numbers")
        found += 1
    else:
        print(f"  ✅ hive replay: {len(replayed)} replayed, "
              f"{len(patched)} patched, none of them both")

    if noUndo:
        print(f"  ❌ {len(noUndo)} replay(s) without an undo journal "
              f"{[os.path.basename(x) for x in noUndo[:3]]} — raw copy "
              f"cannot be rebuilt")
        found += 1
    elif replayed:
        print(f"  ✅ hive replay: undo journal named for the "
              f"{len(replayed)} replay(s)")
    if replayKo:
        print(f"  ⚠️  {len(replayKo)} hive(s) without an applicable replay "
              f"{[os.path.basename(x) for x in replayKo[:3]]} — fallback on the patch")
    return found


def instant(text):
    """ISO 8601 timestamp (fraction of 0 to 7 digits, Z or offset) -> datetime."""
    import datetime
    t = str(text).replace("Z", "+00:00")
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(.*)$", t)
    if not m:
        return datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)
    frac = (m.group(2) or "0")[:6].ljust(6, "0")
    return datetime.datetime.fromisoformat(f"{m.group(1)}.{frac}{m.group(3) or '+00:00'}")


def check_boot_kernel_general(folder, boot):
    """The boot time confronted with the Kernel-General 12 event.

    At every boot, the kernel writes into System event 12 of
    Microsoft-Windows-Kernel-General, whose StartTime data is the boot time: a
    source independent of the one WAC reads (a live kernel query). Tolerated
    gap: 1 s.
    """
    if not boot:
        return 0
    ev = load(folder, "events.json")
    if not isinstance(ev, list):
        print("  ⏭️  events.json absent: boot time not confronted with Kernel-General 12")
        return 0
    starts = []
    for e in ev:
        if "Kernel-General" not in str(e.get("EvtSystemProviderName", "")) \
           or str(e.get("EvtSystemEventID")) != "12":
            continue
        for d in e.get("EvtEventData") or []:
            if isinstance(d, dict) and d.get("Name") == "StartTime" and d.get("Value"):
                starts.append(d["Value"])
    if not starts:
        print("  ⏭️  no Kernel-General 12 event: boot time not confronted")
        return 0
    last = max(starts, key=instant)
    gap = abs((instant(boot) - instant(last)).total_seconds())
    if gap > 1:
        print(f"  ❌ boot time {boot} ≠ Kernel-General 12 {last} "
              f"(gap {gap:.1f} s)")
        return 1
    print(f"  ✅ boot time matches Kernel-General 12 ({last}, gap {gap:.2f} s)")
    return 0


def store_folder(folder):
    """The exhibit store's folder in fetched results: `exhibits`, or `consigne`
    for results archived before the rename of 2026-09-24."""
    for name in ("exhibits", "consigne"):
        if os.path.isdir(os.path.join(folder, name)):
            return name
    return "exhibits"


def check_exhibit_store(folder):
    """The exhibit manifest, and its seal.

    An exhibit store without a valid manifest is worth no more than a directory
    of files: nothing identifies the exhibits. Four checks, all feasible without
    the exhibits themselves — which is what a third party would do:

      - the seal `MANIFEST.sha256` must carry the manifest's real digest. It is
        the only check that detects a retouched manifest, which is precisely
        what attests the exhibits;
      - every collected exhibit must carry its THREE fingerprints. An exhibit
        without a fingerprint is an unidentified exhibit, hence unusable;
      - the declared counts must match the content;
      - the volumes read must include the system drive read in
        `OperatingSystem.json` — two independent sources.
    """
    import hashlib
    store = store_folder(folder)
    manifest = os.path.join(folder, store, "MANIFEST.json")
    if not os.path.exists(manifest):
        manifest = os.path.join(folder, store, "MANIFESTE.json")
    seal = manifest[:-5] + ".sha256"
    if not os.path.exists(manifest):
        print("  ⏭️  exhibit manifest absent: check skipped")
        return 0
    found = 0
    try:
        with open(manifest, encoding="utf-8-sig") as f:
            m = json.load(f)
    except Exception as e:
        print(f"  ❌ {os.path.basename(manifest)} invalid: {str(e)[:70]}")
        return 1

    # 1. seal
    if not os.path.exists(seal):
        print(f"  ❌ {os.path.basename(seal)} absent: the manifest is not sealed")
        found += 1
    else:
        with open(manifest, "rb") as f:
            actual = hashlib.sha256(f.read()).hexdigest().upper()
        with open(seal, encoding="utf-8-sig") as f:
            content = f.read().strip()
        declared = content.split()[0].upper() if content else ""
        if declared != actual:
            print(f"  ❌ exhibits: seal does not match — declared {declared[:16]}…, "
                  f"computed {actual[:16]}… — the manifest was modified after sealing")
            found += 1
        else:
            print(f"  ✅ exhibits: seal matches the manifest ({actual[:16]}…)")

    # 2. fingerprints of every exhibit
    items = m.get("Items") or []
    if not isinstance(items, list) or not items:
        print("  ❌ exhibits: no exhibit in the manifest")
        return found + 1
    # Copied exhibits carry the three fingerprints; a binary authenticated as
    # Microsoft and NOT copied (ContentStored false) carries its Authenticode
    # digest (a script: its SHA-256) and the verdict, and nothing else.
    collected = [i for i in items if i.get("Result") == "OK" and i.get("ContentStored") is not False]
    fingerprintOnly = [i for i in items if i.get("Result") == "OK" and i.get("ContentStored") is False]
    noFingerprint = [i.get("SourcePath") for i in collected
                     if not (i.get("MD5") and i.get("SHA1") and i.get("SHA256"))]
    if noFingerprint:
        print(f"  ❌ exhibits: {len(noFingerprint)} exhibit(s) without the three fingerprints "
              f"{[os.path.basename(str(x)) for x in noFingerprint[:3]]}")
        found += 1
    else:
        print(f"  ✅ exhibits: {len(collected)} exhibit(s) carry MD5, SHA-1 and SHA-256")
    if fingerprintOnly:
        incomplete = [i.get("SourcePath") for i in fingerprintOnly
                      if not ((i.get("AuthenticodeSHA256") or i.get("SHA256")) and i.get("Signature"))
                      and "medium full" not in str(i.get("Method", ""))
                      and not ("differential file" in str(i.get("Method", "")) and i.get("SHA256"))]
        if incomplete:
            print(f"  ❌ exhibits: {len(incomplete)} binarie(s) fingerprinted without a copy lack their "
                  f"digest or verdict {[ntpath.basename(str(x)) for x in incomplete[:3]]}")
            found += 1
        else:
            print(f"  ✅ exhibits: {len(fingerprintOnly)} binarie(s) authenticated without a copy carry "
                  f"their digest and verdict")

    # 3. counts
    custody = m.get("Custody") or {}
    failures = [i for i in items if i.get("Result") != "OK"]
    if custody.get("ItemCount") != len(items) or custody.get("FailedCount") != len(failures):
        print(f"  ❌ exhibits: inconsistent counts — declared "
              f"{custody.get('ItemCount')}/{custody.get('FailedCount')}, "
              f"found {len(items)}/{len(failures)}")
        found += 1
    else:
        print(f"  ✅ exhibits: consistent counts ({len(items)} exhibit(s), "
              f"{len(failures)} failure(s))")

    # 4. volumes read, confronted with an independent source
    osj = load(folder, "OperatingSystem.json")
    # SystemRoot ("C:\\Windows"): WAC writes no SystemDrive of its own.
    system = str((osj or {}).get("SystemRoot") or "")[:1].upper() if isinstance(osj, dict) else ""
    letters = {str(v.get("Letter") or "").upper() for v in (custody.get("VolumesRead") or [])}
    if not system:
        print("  ⏭️  SystemRoot absent from OperatingSystem.json: volumes check skipped")
    elif system not in letters:
        print(f"  ❌ exhibits: the system drive {system}: is not among the volumes "
              f"read {sorted(letters)}")
        found += 1
    else:
        print(f"  ✅ exhibits: volumes read {sorted(letters)}, the system drive among them")

    # 5. match between the manifest and the real content of the exhibit store
    found += check_exhibit_store_content(folder, store, collected)
    return found


def check_exhibit_store_content(folder, store, collected):
    """Every file present in the exhibit store must appear in the manifest, and
    the reverse.

    The previous checks bear on the manifest alone: they do not see an exhibit
    put into the store AFTER the sealing. That is what happened to the resource
    binaries of the event providers, extracted during the event-log phase while
    the manifest was already written — 121 binaries present and identified by
    nothing. The list is read in the VM by `dir /s /b` (see run-wac-test.sh).
    """
    listing = os.path.join(folder, store, "LIST.txt")
    if not os.path.exists(listing):
        listing = os.path.join(folder, store, "LISTE.txt")
    if not os.path.exists(listing):
        print("  ⏭️  listing of the exhibit store absent: match not checked")
        return 0
    with open(listing, encoding="utf-8", errors="replace") as f:
        lines = [l.strip() for l in f if l.strip()]
    def relative(path):
        low = path.replace("/", "\\").lower()
        i = low.find("\\" + store + "\\")
        if i >= 0:
            return low[i + 1:]
        return low if low.startswith(store + "\\") else None
    present = {r for r in map(relative, lines) if r}
    present -= {f"{store}\\{n}" for n in ("manifest.json", "manifest.sha256",
                                          "manifeste.json", "manifeste.sha256")}
    # A lone surrogate of a name (User Access Logging's databases on Server 2016) has no UTF-8
    # form: the listing, written in UTF-8 by .NET, holds U+FFFD in its place, which the
    # manifest's name, escaped \\uXXXX, is brought to before the comparison.
    declared = {re.sub("[\ud800-\udfff]", "\ufffd", str(i.get("ExhibitPath") or "")).lower() for i in collected}
    declared.discard("")
    outsideManifest = sorted(present - declared)
    missing = sorted(declared - present)
    found = 0
    if outsideManifest:
        print(f"  ❌ exhibits: {len(outsideManifest)} file(s) present but absent from the "
              f"manifest — unidentified exhibits, added after the sealing? "
              f"{[ntpath.basename(x) for x in outsideManifest[:3]]}")
        found += 1
    if missing:
        print(f"  ❌ exhibits: {len(missing)} exhibit(s) in the manifest not found in the "
              f"store {[ntpath.basename(x) for x in missing[:3]]}")
        found += 1
    if not found:
        print(f"  ✅ exhibits: the {len(present)} file(s) present are exactly "
              f"those of the manifest")
    return found


def check_mft_references(folder):
    """Plausibility of the $MFT references read in the beef0004 blocks.

    A cross-check in the broad sense: those numbers come from the decoding of an
    extension block, and their plausibility is judged on known properties of
    NTFS. The first 27 entries of the MFT are reserved for the metafiles
    (`$MFT`, `$MFTMirr`, `$LogFile`…): an ordinary file cannot be there. A null
    sequence number with a non-null entry number names a FAT volume, not an
    error.
    """
    total = 0
    suspects = []
    for file in sorted(glob.glob(os.path.join(folder, "*.json"))):
        d = load(folder, os.path.basename(file))
        if d is None:
            continue
        stack = [d]
        while stack:
            o = stack.pop()
            if isinstance(o, dict):
                if o.get("MftNote") == "NTFS":
                    total += 1
                    entry = o.get("MftEntryNumber") or 0
                    seq = o.get("MftSequenceNumber") or 0
                    if entry < 27 or seq == 0:
                        suspects.append((os.path.basename(file), entry, seq))
                # References of a Prefetch's metrics array: the same plausibility
                # rule, an independent source (Prefetch metrics versus a shell
                # item's extension blocks).
                ref = o.get("MftReference")
                if isinstance(ref, dict) and "EntryIndex" in ref:
                    total += 1
                    entry = ref.get("EntryIndex") or 0
                    seq = ref.get("SequenceNumber") or 0
                    if entry < 27 or seq == 0:
                        suspects.append((os.path.basename(file), entry, seq))
                stack.extend(o.values())
            elif isinstance(o, list):
                stack.extend(o)
    if total == 0:
        print("  ⏭️  no $MFT reference read: check skipped")
        return 0
    if suspects:
        print(f"  ❌ {len(suspects)}/{total} implausible $MFT reference(s) "
              f"(entry < 27 or null sequence marked NTFS)")
        for f, e, sq in suspects[:3]:
            print(f"        {f}: entry {e}, sequence {sq}")
        return 1
    print(f"  ✅ {total} plausible $MFT reference(s)")
    return 0


def check_mft_entries(folder):
    """MftEntry in the manifest: present for what was read on the volume, absent
    for a live observation.

    A live observation (running-machine.json…) has no $MFT record; it used to
    carry "MftEntry": 0, which reads as the record of the $MFT itself — a
    value the source never had. The $MFT exhibit, whose record IS 0, must
    keep it.
    """
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    if not isinstance(manifest, dict):
        return 0
    items = [i for i in manifest.get("Items", []) if i.get("Result") == "OK"]
    live = [i for i in items if str(i.get("Method", "")).startswith("Live observation")]
    wrong = [i.get("ExhibitPath") for i in live if "MftEntry" in i]
    mft = [i for i in items if str(i.get("SourcePath", "")).lower().endswith("\\$mft")]
    ok = not wrong and all(i.get("MftEntry") == 0 for i in mft)
    if ok:
        print(f"  ✅ MANIFEST.json: {len(live)} live observation(s) without MftEntry, the $MFT's own entry 0 kept")
    else:
        print(f"  ❌ MANIFEST.json: MftEntry on live observations {wrong[:3]}, or the $MFT's entry lost")
    return 0 if ok else 1


def check_small_file_artefacts(folder):
    """The small file artefacts against the witnesses the harness placed.

    place-file-artefacts.ps1 writes, before the collection, a PowerShell
    history, a file sent to the recycle bin, a hosts entry and a startup
    script, and counts the setupapi sections and the Defender logs: each JSON
    must hold what was placed, as it was placed — a decoder that misses a case
    gives valid JSON all the same. A JSON absent is skipped, not failed: a
    collection made before these artefacts existed has none.
    """
    reference = {}
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        print("  ⏭️  no reference/file-artefacts.txt: small file artefacts not confronted")
        return 0
    fwcounts = []   # the firewall's rule count, read more than once (record_firewall_count)
    failed = []     # the sections of place-file-artefacts.ps1 that failed (WitnessFailure)
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            key, _, value = line.strip().partition("=")
            if value:
                reference[key] = value
                if key == "fwcount":
                    fwcounts.append(value)
                if key == "witness_failed":
                    failed.append(value)
    found = 0
    # A witness not placed empties the checks that look for it: said first, with
    # its reason, so that their failures below are read for what they are.
    for failure in failed:
        section, _, reason = failure.partition("|")
        print(f"  ⚠️  witnesses of {section} not placed ({reason[:150]})")

    def report(ok, success, failure):
        nonlocal found
        print(f"  {'✅' if ok else '❌'} {success if ok else failure}")
        found += 0 if ok else 1

    history = load(folder, "powershell_history.json")
    if isinstance(history, list) and "powershell" in reference:
        host, count, first = reference["powershell"].split("|", 2)
        mine = [h for h in history if h.get("Host") == host]
        commands = mine[0].get("Commands", []) if mine else []
        report(len(commands) == int(count) and commands[0].get("Command") == first
               and "\n" in commands[1].get("Command", ""),
               f"powershell_history.json: history {host} read, {count} commands, the one on two lines joined",
               f"powershell_history.json: history {host} not as placed: {commands[:3]}")

    recycled = load(folder, "recycle_bin.json")
    if isinstance(recycled, list) and "recycled" in reference:
        match = [r for r in recycled if (r.get("OriginalPath") or "").lower() == reference["recycled"].lower()]
        report(bool(match) and match[0].get("DeletedUtc") and match[0].get("SID"),
               f"recycle_bin.json: {reference['recycled']} found, deleted {match[0].get('DeletedUtc') if match else ''}",
               f"recycle_bin.json: {reference['recycled']} missing among {len(recycled)} $I")

    hosts = load(folder, "hosts.json")
    if isinstance(hosts, dict) and "hosts" in reference:
        address, name = reference["hosts"].split("|", 1)
        report(any(e.get("Address") == address and name in (e.get("Names") or []) for e in hosts.get("Entries", [])),
               f"hosts.json: {address} {name} found",
               f"hosts.json: {address} {name} missing")

    # A format WAC has no decoder for (B-039): declared, with the version met,
    # and nothing decoded — the witness written by hand, of a version nobody
    # has seen (every known one is decoded since XP's), and no real Prefetch.
    prefetchs = load(folder, "prefetchs.json")
    if isinstance(prefetchs, list) and "pfnew" in reference:
        undecoded = {(p.get("Path") or "").lower(): p for p in prefetchs if p.get("DecodingStatus")}
        faults = []
        for key, named in (("pfnew", False),):
            where, version, name, digest = reference[key].split("|")
            p = undecoded.pop(where.lower(), None)
            if p is None:
                faults.append(f"{where} not declared")
                continue
            if (p.get("DecodingStatus"), p.get("FormatVersion"), p.get("Filename"), p.get("Hash")) \
                    != ("UnsupportedFormat", int(version), name, digest):
                faults.append(f"{name}: {p.get('DecodingStatus')}, version {p.get('FormatVersion')}, {p.get('Filename')}, {p.get('Hash')}")
            if p.get("FormatSignature") != f"0x{int(version):08X}" or not p.get("Note") or not p.get("CreatedUtc"):
                faults.append(f"{name}: signature {p.get('FormatSignature')}, note or dates absent")
            if (p.get("FormatName") != f"SCCA version {version}") if named else ("FormatName" in p):
                faults.append(f"{name}: FormatName {p.get('FormatName')!r} — a known form is named, an unknown one is not")
            decoded = [k for k in ("RunCount", "RunsUtc", "FileNames", "Volumes", "FullPath") if k in p]
            if decoded:
                faults.append(f"{name}: decoded all the same: {decoded}")
        # The machine's own Prefetch: those of a version WAC decodes (23 of
        # Windows 7, 26 of Windows 8.1, 30 and 31) all decoded; the others
        # all declared, of one version.
        versions = {p.get("FormatVersion") for p in undecoded.values()}
        wrongly = [where for where, p in undecoded.items() if p.get("FormatVersion") in DECODED_PREFETCH_VERSIONS]
        if wrongly:
            faults.append(f"{len(wrongly)} real Prefetch of a decoded version declared unsupported: {wrongly[:2]}")
        if len(versions) > 1:
            faults.append(f"real Prefetch declared unsupported in versions {sorted(versions, key=str)}")
        decoded = len(prefetchs) - 1 - len(undecoded)
        report(not faults,
               "prefetchs.json: Prefetch version 32 declared unsupported (its form not named), name and hash "
               "read, nothing else decoded; "
               + (f"the {len(undecoded)} real Prefetch of this Windows all declared version {next(iter(versions))}"
                  if undecoded else f"the {decoded} real Prefetch decoded"),
               "prefetchs.json: unsupported formats not as placed: " + " ; ".join(faults))
    for name in ("recycle_bin.json", "thumbcache.json", "jumplistAutomaticDestinations.json"):
        pieces = load(folder, name)
        undecoded = [p for p in pieces if p.get("DecodingStatus")] if isinstance(pieces, list) else []
        if undecoded:
            report(False, "", f"{name}: {len(undecoded)} piece(s) declared in an unsupported format on this Windows: {str(undecoded[0])[:160]}")

    startup = load(folder, "startup_folders.json")
    if isinstance(startup, list) and "startup" in reference:
        where, digest = reference["startup"].split("|", 1)
        match = [i for i in startup if (i.get("Path") or "").lower() == where.lower()]
        report(bool(match) and match[0].get("SHA256") == digest and match[0].get("Scope") == "AllUsers",
               "startup_folders.json: the startup witness found, its SHA-256 identical",
               f"startup_folders.json: the startup witness missing or altered: {match[:1]}")

    # Shortcuts outside Recent (B-032): the two witnesses with their target,
    # arguments and location; then the files themselves, the same set as the
    # .lnk and .url Windows lists in those folders, Startup aside.
    shortcuts = load(folder, "shortcuts.json")
    if isinstance(shortcuts, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        mine = {(s.get("Path") or "").lower(): s for s in shortcuts}
        for line in (l for l in lines if l.startswith("shortcut=")):
            where, target, arguments, location = line[len("shortcut="):].split("|", 3)
            s = mine.get(where.lower(), {})
            report((s.get("Target") or "").lower() == target.lower() and (s.get("Arguments") or "") == arguments
                   and s.get("Location") == location,
                   f"shortcuts.json: {location} witness found, target and arguments identical",
                   f"shortcuts.json: {location} witness missing or altered: {where} -> {s or 'absent'}")
        live = {l[len("shortcutfile="):].lower() for l in lines if l.startswith("shortcutfile=")}
        report(live and live == set(mine),
               f"shortcuts.json: the {len(live)} shortcut(s) Windows lists in the Start menus, desktops and Quick Launch, no more, no less",
               f"shortcuts.json: missing {sorted(live - set(mine))[:3]}, extra {sorted(set(mine) - live)[:3]}")

    # NTFS security descriptors (B-032): every hash NTFS stored matches its
    # descriptor; the witness file and the files Get-Acl read lead, through
    # mft.json's SecurityId, to the owner Windows gives.
    descriptors = load(folder, "security_descriptors.json")
    if isinstance(descriptors, list) and os.path.exists(path):
        mismatched = [d.get("SecurityId") for d in descriptors if d.get("HashMismatch")]
        report(descriptors and not mismatched,
               f"security_descriptors.json: {len(descriptors)} descriptor(s), every NTFS hash recomputed identical",
               f"security_descriptors.json: {len(mismatched)} hash mismatch(es) among {len(descriptors)}: {mismatched[:5]}")
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        owners = {l[len("sdsowner="):].rsplit("|", 1)[0].lower(): l.rsplit("|", 1)[1]
                  for l in lines if l.startswith("sdsowner=")}
        witness = next((l[len("sdswitness="):].split("|") for l in lines if l.startswith("sdswitness=")), None)
        if witness:
            owners[witness[0].lower()] = witness[1]
        mft_files = load(folder, "mft.json")
        if owners and isinstance(mft_files, list):
            by_id = {(d.get("Volume"), d.get("SecurityId")): d for d in descriptors}
            ids = {(r.get("Path") or "").lower(): (r.get("Volume"), r.get("SecurityId"))
                   for r in mft_files if not r.get("Deleted") and (r.get("Path") or "").lower() in owners}
            wrong = [f"{p}: Windows {o}, WAC {by_id.get(ids.get(p), {}).get('Owner')}"
                     for p, o in owners.items() if by_id.get(ids.get(p), {}).get("Owner") != o]
            report(not wrong,
                   f"security_descriptors.json: the owner of {len(owners)} file(s) as Get-Acl gives it, through mft.json's SecurityId",
                   f"security_descriptors.json: {len(wrong)} owner difference(s), {wrong[:3]}")
            if witness:
                d = by_id.get(ids.get(witness[0].lower()), {})
                report(any(a.get("Type") == "Allow" and a.get("Sid") == "S-1-1-0" for a in d.get("Dacl") or []),
                       "security_descriptors.json: the witness's DACL grants Everyone, as icacls set it",
                       f"security_descriptors.json: the witness's Everyone ACE missing: {d}")

    # NTFS volumes (B-032): $Boot and $Max read raw, against what Windows says
    # of each volume through DeviceIoControl (FSCTL_GET_NTFS_VOLUME_DATA,
    # FSCTL_QUERY_USN_JOURNAL).
    volumes = load(folder, "ntfs_volumes.json")
    if isinstance(volumes, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        mine = {v.get("Volume"): v for v in volumes}
        wrong, seen = [], 0
        for l in (l for l in lines if l.startswith("ntfsvolume=")):
            letter, serial, sector, cluster, record, mft_lcn, mirror_lcn = l[len("ntfsvolume="):].split("|")
            v, seen = mine.get(letter, {}), seen + 1
            got = (v.get("VolumeSerial64"), v.get("BytesPerSector"), v.get("BytesPerCluster"), v.get("BytesPerRecord"),
                   v.get("MftCluster"), v.get("MftMirrorCluster"))
            if got != (serial, int(sector), int(cluster), int(record), int(mft_lcn), int(mirror_lcn)):
                wrong.append(f"{letter}: Windows {serial} {sector} {cluster} {record} {mft_lcn} {mirror_lcn}, WAC {got}")
        for l in (l for l in lines if l.startswith("usnjournal=")):
            letter, journal_id, maximum, delta, lowest = l[len("usnjournal="):].split("|")
            j, seen = mine.get(letter, {}).get("UsnJournal", {}), seen + 1
            got = (j.get("UsnJournalId"), j.get("MaximumSize"), j.get("AllocationDelta"), j.get("LowestValidUsn"))
            if got != (journal_id, int(maximum), int(delta), int(lowest)):
                wrong.append(f"{letter} journal: Windows {journal_id} {maximum} {delta} {lowest}, WAC {got}")
        if not skipped_unplaced(folder, "ntfs_volumes", seen):
            report(seen and not wrong,
                   f"ntfs_volumes.json: serial, geometry and journal header of {len(mine)} volume(s), as DeviceIoControl gives them ({seen} reading(s))",
                   f"ntfs_volumes.json: {wrong[:3]}")

    # Defender's WPP traces (B-032): copied raw, every one Windows lists.
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            traces = {l.strip()[len("defenderwpp="):].lower() for l in f if l.startswith("defenderwpp=")}
        manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
        if traces and isinstance(manifest, dict):
            copied = {(i.get("SourcePath") or "").lower() for i in manifest.get("Items", []) if i.get("Result") == "OK"}
            # Defender rotates its traces, deleting the older ones: one listed by the
            # harness then deleted before the collection is recovered among the
            # deleted files ($DeletedFiles\<entry>-<sequence>_<name>), not lost.
            recovered = {re.sub(r"^(\d+-\d+_)+", "", p.rsplit("\\", 1)[-1]) for p in copied if "\\$deletedfiles\\" in p}
            # Or its deletion recorded by the USN journal before the collection
            # started: Defender's rotation, measured 2026-11-14 (deleted 2 min 33
            # before the collection, its clusters reused, not recovered).
            inv = load(folder, "investigation.json")
            inv = inv[0] if isinstance(inv, list) and inv else inv
            start = ((inv or {}).get("Collection") or {}).get("StartUtc") if isinstance(inv, dict) else None
            usn = load(folder, "usn_journal.json")
            deleted_before = {(u.get("FileName") or u.get("Path") or "").rsplit("\\", 1)[-1].lower()
                              for u in (usn if isinstance(usn, list) else [])
                              if isinstance(u, dict) and "FILE_DELETE" in (u.get("Reasons") or "")
                              and start and (u.get("TimestampUtc") or "") < start}
            missing = {t for t in traces - copied if t.rsplit("\\", 1)[-1] not in recovered
                       and t.rsplit("\\", 1)[-1] not in deleted_before}
            report(not missing,
                   f"exhibits: the {len(traces)} Defender WPP trace(s) Windows lists, copied raw"
                   f" ({len(traces - copied)} deleted by Defender since, recovered or their deletion in the USN journal)",
                   f"exhibits: Defender WPP traces not copied: {sorted(missing)[:3]}")

    # DPAPI master keys (B-032): the key files Windows lists, each with its
    # header's GUID = its name; the key each Preferred names, and its expiry.
    keys = load(folder, "dpapi_master_keys.json")
    if isinstance(keys, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        live = {l[len("dpapikey="):].lower() for l in lines if l.startswith("dpapikey=")}
        mine = {(k.get("Path") or "").lower(): k for k in keys}
        unnamed = [p for p, k in mine.items() if k.get("Guid") != ntpath.basename(p)]
        # A key created after Windows' list was read (a service account's
        # first, during the cycle) is not among Windows' keys, rightly.
        listed_at = next((l[len("dpapilisted="):][:19] for l in lines if l.startswith("dpapilisted=")), "")
        later = {p for p, k in mine.items() if p not in live and listed_at and str(k.get("SourceCreatedUtc", ""))[:19] > listed_at}
        mine = {p: k for p, k in mine.items() if p not in later}
        report(live and live == set(mine) and not unnamed,
               f"dpapi_master_keys.json: the {len(live)} master key file(s) Windows lists, each header naming its file"
               + (f" ({len(later)} created after the list, not confronted)" if later else ""),
               f"dpapi_master_keys.json: missing {sorted(live - set(mine))[:2]}, extra {sorted(set(mine) - live)[:2]}, header not its name {unnamed[:2]}")
        wrong, count = [], 0
        for l in (l for l in lines if l.startswith("dpapipreferred=")):
            where, guid, ticks = l[len("dpapipreferred="):].split("|")
            count += 1
            expires = (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=int(ticks) // 10)).strftime("%Y-%m-%dT%H:%M:%S")
            k = mine.get(ntpath.join(where, guid).lower(), {})
            if not k.get("Preferred") or not (k.get("PreferredExpiresUtc") or "").startswith(expires):
                wrong.append(f"{where}: {guid} expiring {expires}, WAC {k.get('Preferred')} {k.get('PreferredExpiresUtc')}")
        report(count and not wrong,
               f"dpapi_master_keys.json: the preferred key of {count} folder(s) and its expiry, as Windows reads Preferred",
               f"dpapi_master_keys.json: {wrong[:2]}")

    # User Shell Folders (B-032): every value of the hive of "wac", unexpanded,
    # as Windows reads it; its Desktop, redirected to OneDrive, resolved.
    shell = load(folder, "user_shell_folders.json")
    if isinstance(shell, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            live = [l.strip()[len("usf="):].split("|", 2) for l in f if l.startswith("usf=")]
        mine = {(s.get("SID"), s.get("Name")): s for s in shell}
        wrong = [f"{name}: Windows {value}, WAC {mine.get((sid, name), {}).get('Value')}"
                 for sid, name, value in live if mine.get((sid, name), {}).get("Value") != value]
        desktop = next((mine.get((sid, "Desktop"), {}) for sid, _, _ in live), {})
        report(live and not wrong and desktop.get("Path", "").lower().endswith("\\onedrive\\desktop"),
               f"user_shell_folders.json: the {len(live)} value(s) of User Shell Folders of wac, the redirected Desktop resolved",
               f"user_shell_folders.json: {wrong[:3]}, Desktop {desktop}")

    # Real browsing (B-016): what Chrome, Firefox and mshta.exe did as "wac".
    web = load(folder, "web_client.json")
    if isinstance(web, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        for l in (l for l in lines if l.startswith("webvisit=")):
            browser, url = l[len("webvisit="):].split("|", 1)
            report(any(r.get("Type") == "Visit" and r.get("Browser") == browser and r.get("Url") == url for r in web),
                   f"web_client.json: {browser} visit of the witness page found", f"web_client.json: {browser} visit {url} missing")
        for l in (l for l in lines if l.startswith("websearch=")):
            browser, term = l[len("websearch="):].split("|", 1)
            if browser == "Chrome" and not chrome_wrote_search(folder, term):
                print(f"  ⚠️  web_client.json: Chrome search witness not placed — the History collected has no term {term} "
                      "(the search goes out to Google): not confronted in this cycle")
                continue
            report(any(r.get("Type") == "SearchTerm" and r.get("Browser") == browser and r.get("Term") == term for r in web),
                   f"web_client.json: {browser} search term {term} found", f"web_client.json: {browser} search term {term} missing")
        for l in (l for l in lines if l.startswith("webdownload=")):
            browser, url, target = l[len("webdownload="):].split("|", 2)
            match = [r for r in web if r.get("Type") == "Download" and r.get("Browser") == browser and r.get("Url") == url]
            report(match and (match[0].get("TargetPath") or "").lower() == target.lower(),
                   f"web_client.json: {browser} download found, its URL and destination as the browser wrote them",
                   f"web_client.json: {browser} download {url} -> {target} missing or different: {match[:1]}")
        for l in (l for l in lines if l.startswith("webiedownload=")):
            url, target = l[len("webiedownload="):].split("|", 1)
            match = [r.get("Download", {}) for r in web if r.get("Type") == "CacheEntry" and r.get("Container") == "iedownload"
                     and r.get("Download", {}).get("Url") == url]
            # Not on disk yet (Windows 8, measured: the WebCache holds it in
            # memory past the collection): an earlier cycle's witness, written
            # since, shows WAC reads such records — confronted instead.
            earlier = [r.get("Download", {}) for r in web if r.get("Type") == "CacheEntry" and r.get("Container") == "iedownload"
                       and "/ie/wac-dl-ie-" in str(r.get("Download", {}).get("Url"))
                       and str(r.get("Download", {}).get("TargetPath", "")).lower().startswith("c:\\users\\wac\\downloads\\wac-dl-ie-")]
            if not match and earlier:
                print(f"  ⏭️  web_client.json: this cycle's Internet Explorer download not written to the WebCache yet; "
                      f"{len(earlier)} earlier one(s) read: {earlier[0].get('Url')}")
                match, url = earlier[:1], earlier[0].get("Url")
                target = earlier[0].get("TargetPath", "")
            saved = (match[0].get("TargetPath") or "").lower() if match else ""
            # The record as IE wrote it while saving (Windows 8, measured: the
            # final path reached the WebCache on disk only after the
            # collection): the saved path and the ".partial" IE gave it.
            partial = saved.startswith(target.lower() + ".") and saved.endswith(".partial")
            report(match and (saved == target.lower() or partial) and match[0].get("FileSize") == 20
                   and match[0].get("ServerAddress") == "127.0.0.1",
                   "web_client.json: Internet Explorer's download found in iedownload — URL, saved path"
                   + (" (as recorded while saving)" if partial else "") + ", size, server",
                   f"web_client.json: Internet Explorer's download {url} -> {target} missing or different: {match[:1]}")
        manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
        exhibits = {(i.get("SourcePath") or "").lower(): i for i in (manifest or {}).get("Items", [])} if isinstance(manifest, dict) else {}
        for l in (l for l in lines if l.startswith("webhta_unplaced=")):
            print(f"  ⚠️  web_client.json: HTA witness not placed — mshta.exe cached nothing for {l.split('=', 1)[1]}: "
                  "the WebCache entry of an HTA is not confronted in this cycle")
        for l in (l for l in lines if l.startswith("webhta=")):
            url, digest = (l[len("webhta="):].split("|", 1) + [""])[:2]
            entry = next((r for r in web if r.get("Type") == "CacheEntry" and r.get("Url") == url), {})
            cached = exhibits.get((entry.get("CachedFile") or "").lower(), {})
            # WinINet may scavenge its cache between two collections of one cycle
            # (Windows 11, 2026-10-28: deleted 26 min before the second): the
            # entry stays in the WebCache, the file is gone and its deletion is in
            # the volume's journal — nothing left for WAC to collect.
            name = ntpath.basename(entry.get("CachedFile") or "")
            usn = load(folder, "usn_journal.json") if entry and not cached else None
            mft = load(folder, "mft.json") if isinstance(usn, list) else None
            if isinstance(mft, list) \
                    and not any(not r.get("Deleted") and (r.get("Path") or "").lower() == entry["CachedFile"].lower()
                                for r in mft) \
                    and any(r.get("Name") == name and "FILE_DELETE" in (r.get("Reasons") or "") for r in usn):
                print(f"  ⚠️  web_client.json: HTA {url}: Windows deleted its cached copy {name} before this collection "
                      "(FILE_DELETE in the USN journal) — the WebCache entry is found, the copy cannot be confronted")
                continue
            # Or Windows scavenged its cache, entry and file, before the
            # collection (2026-11-14: the HTA deleted at 18:09:07, Defender's
            # traces a second later, the collection at 18:11): its deletion is
            # in the USN journal, nothing was left for WAC to find.
            if not entry:
                token = ntpath.basename(url).rsplit(".", 1)[0].lower()
                inv = load(folder, "investigation.json")
                inv = inv[0] if isinstance(inv, list) and inv else inv
                start = ((inv or {}).get("Collection") or {}).get("StartUtc") if isinstance(inv, dict) else None
                journal = load(folder, "usn_journal.json")
                if start and isinstance(journal, list) and any(
                        (r.get("Name") or "").lower().startswith(token) and "FILE_DELETE" in (r.get("Reasons") or "")
                        and (r.get("TimestampUtc") or "") < start for r in journal if isinstance(r, dict)):
                    print(f"  ⚠️  web_client.json: HTA {url}: Windows scavenged its cache before this collection "
                          "(entry gone, FILE_DELETE of the copy in the USN journal) — nothing left to confront")
                    continue
            report(entry and cached.get("SHA256") == digest,
                   f"web_client.json: the HTA run by mshta.exe found in the WebCache, its cached copy {ntpath.basename(entry.get('CachedFile', ''))} collected, same SHA-256",
                   f"web_client.json: HTA {url}: entry {entry.get('CachedFile') if entry else 'missing'}, exhibit {cached.get('SHA256')}")

    # TypedURLs (B-016): the two addresses typed, their position and instant.
    web = load(folder, "web_client.json")
    if isinstance(web, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            typed = [l.strip()[len("typedurl="):].split("|") for l in f if l.startswith("typedurl=")]
        mine = {(r.get("Url"), r.get("SIDName")): r for r in web if r.get("Type") == "TypedUrl"}
        wrong = [f"{name} {url}: WAC {mine.get((url, 'wac'))}" for name, url, when in typed
                 if mine.get((url, "wac"), {}).get("MruPosition") != int(name[3:]) - 1
                 or not (mine.get((url, "wac"), {}).get("TypedUtc") or "").startswith(when)]
        report(typed and not wrong,
               f"web_client.json: the {len(typed)} TypedURLs of wac, position and instant of TypedURLsTime",
               f"web_client.json: {wrong[:2]}")

    if "datavolume" in reference:
        letter, present, deleted = reference["datavolume"].split("|")
        mft = load(folder, "mft.json")
        usn = load(folder, "usn_journal.json")
        if isinstance(mft, list):
            report(any(r.get("Volume") == letter and (r.get("Path") or "").lower() == present.lower() and not r.get("Deleted")
                       for r in mft if isinstance(r, dict)),
                   f"mft.json: {present} found on the data volume {letter}",
                   f"mft.json: {present} missing from the data volume {letter}")
        if isinstance(usn, list):
            # Deleted, or — Windows 10 and later, the file still open (Defender
            # scanning it) — renamed into $Extend\$Deleted until its last close:
            # the journal then holds that rename, its FILE_DELETE later.
            name = deleted.split("\\")[-1].lower()
            files = {r.get("FileEntry") for r in usn if isinstance(r, dict) and r.get("Volume") == letter
                     and (r.get("Name") or "").lower() == name}
            report(any(r.get("Volume") == letter and r.get("FileEntry") in files
                       and ("FILE_DELETE" in (r.get("Reasons") or "")
                            or ("RENAME_NEW_NAME" in (r.get("Reasons") or "") and "\\$Extend\\$Deleted\\" in (r.get("Path") or "")))
                       for r in usn if isinstance(r, dict)),
                   f"usn_journal.json: the deletion of {deleted} found in {letter}'s journal",
                   f"usn_journal.json: the deletion of {deleted} missing from {letter}'s journal")

    zones = load(folder, "zone_identifiers.json")
    if isinstance(zones, list) and "zone" in reference:
        where, zone_id, host_url = reference["zone"].split("|", 2)
        match = [z for z in zones if (z.get("Path") or "").lower() == where.lower()]
        report(bool(match) and match[0].get("ZoneId") == zone_id and match[0].get("ZoneName") == "Internet"
               and match[0].get("HostUrl") == host_url,
               f"zone_identifiers.json: {where} from {host_url}, zone {zone_id} (Internet), read in the $MFT",
               f"zone_identifiers.json: {where} missing or different among {len(zones)} stream(s): {match[:1]}")

    runs = load(folder, "run.json")
    if isinstance(runs, list) and "run_default" in reference:
        name, value = reference["run_default"].split("|", 1)
        match = [r for r in runs if r.get("Hive") == "DEFAULT" and r.get("Name") == name]
        report(bool(match) and match[0].get("Type") == "REG_EXPAND_SZ" and match[0].get("Value") == value,
               f"run.json: {name} of the DEFAULT hive, REG_EXPAND_SZ, as written ({value})",
               f"run.json: {name} of the DEFAULT hive missing or different: {match[:1]}")
    # The Default profile (B-032): its NTUSER.DAT read as a profile's, under the
    # SID S-0-0-0 that cannot be one, told by Profile and without SIDName. A
    # profile made from Default since has the value too (NT SERVICE\\MariaDB,
    # whose profile was made after the witness): the Default's own row is read.
    if isinstance(runs, list) and "rundefault" in reference:
        name, value = reference["rundefault"].split("|", 1)
        match = [r for r in runs if r.get("Name") == name and r.get("Profile") == "Default"]
        report(bool(match) and match[0].get("SID") == "S-0-0-0" and match[0].get("Profile") == "Default"
               and "SIDName" not in match[0] and match[0].get("Value") == value,
               f"run.json: {name} of the Default profile, SID S-0-0-0, Profile Default ({value})",
               f"run.json: {name} of the Default profile missing or different: {match[:1]}")

    persistence = load(folder, "persistence.json")
    if isinstance(persistence, list) and "ifeo" in reference:
        def find(mechanism, key_part, value):
            return [p for p in persistence if p.get("Mechanism") == mechanism
                    and key_part.lower() in (p.get("Key") or "").lower() and p.get("Value") == value]
        exe, debugger = reference["ifeo"].split("|", 1)
        report(bool(find("IFEO Debugger", exe, debugger)) and bool(find("IFEO GlobalFlag", exe, "0x00000200")),
               f"persistence.json: IFEO Debugger and GlobalFlag of {exe} found",
               f"persistence.json: IFEO witness of {exe} missing")
        exe, monitor = reference["silent"].split("|", 1)
        report(bool(find("SilentProcessExit MonitorProcess", exe, monitor)),
               f"persistence.json: SilentProcessExit MonitorProcess of {exe} found",
               "persistence.json: SilentProcessExit witness missing")
        guid, stub = reference["activesetup"].split("|", 1)
        report(bool(find("Active Setup StubPath", guid, stub)), "persistence.json: Active Setup StubPath witness found",
               "persistence.json: Active Setup witness missing")
        # Written in the user's hive, after the machine's witnesses: absent when
        # that hive was not loaded, a failure the witness line already reports.
        if "comhijack" in reference:
            sid, clsid, dll = reference["comhijack"].split("|", 2)
            com = [p for p in find("COM InprocServer32 (user)", clsid, dll) if p.get("SID") == sid]
            report(bool(com), f"persistence.json: COM hijack of {clsid} in the user's classes found",
                   "persistence.json: COM hijack witness missing")
        exefile = [p.get("Value") for p in persistence if p.get("Mechanism") == "File type open command"
                   and "exefile" in (p.get("Key") or "").lower()]
        report(exefile == [reference.get("exefile")], f"persistence.json: the open command of exefile as Windows reads it ({reference.get('exefile')})",
               f"persistence.json: exefile open command {exefile} / Windows {reference.get('exefile')}")
        userinit = [p.get("Value") for p in persistence if p.get("Mechanism") == "Winlogon Userinit"]
        report(userinit == [reference.get("userinit")], f"persistence.json: Winlogon Userinit as Windows reads it ({reference.get('userinit')})",
               f"persistence.json: Winlogon Userinit {userinit} / Windows {reference.get('userinit')}")
        lsa = [p.get("Values") or [p.get("Value")] for p in persistence if p.get("Mechanism") == "LSA Security Packages"]
        # An empty list (Windows 11's default) leaves the reference line empty, hence absent.
        report(bool(lsa) and "|".join(v for v in lsa[0] if v) == reference.get("lsa_security", ""),
               "persistence.json: LSA Security Packages as Windows reads them",
               f"persistence.json: LSA Security Packages {lsa} / Windows {reference.get('lsa_security')}")
        monitors = sorted(p["Key"].split("\\")[-1] + "=" + (p.get("Value") or "") for p in persistence if p.get("Mechanism") == "Print monitor")
        expected = [m for m in reference.get("monitors", "").split("|") if m]
        # An empty line (no monitor: Server Core) is not kept in reference: a
        # witness that did not reach it says so by its failure.
        report(not witness_not_placed(folder, "persistence") and sorted(monitors, key=str.lower) == sorted(expected, key=str.lower),
               f"persistence.json: the {len(monitors)} print monitors and their DLL as Windows reads them",
               f"persistence.json: print monitors {monitors} / Windows {expected}")
        # B-095: each value WAC read in the hive against Windows' own reading.
        # names: the values Windows was read for (a SIP provider's Dll, not its
        # FuncName, which WAC writes too).
        def same(mechanisms, key, label, names=None):
            mine = sorted((p["Key"].split("\\")[-1] + "=" + (p.get("Value") or "")).lower() for p in persistence
                          if p.get("Mechanism") in mechanisms and (names is None or p.get("Name") in names))
            theirs = sorted(x.lower() for x in reference.get(key, "").split("|") if x)
            report(mine == theirs, f"persistence.json: the {len(mine)} {label} as Windows reads them",
                   f"persistence.json: {label} {mine} / Windows {theirs}")
        same(("Print processor",), "processors", "print processors")
        same(("Time provider",), "timeproviders", "time providers")
        same(("SIP provider (GetSignedDataMsg)",), "sip", "SIP providers (GetSignedDataMsg)", ("Dll",))
        same(("Trust provider final policy",), "finalpolicy", "trust providers' final policies", ("$DLL",))
        lsa_ext = sorted((p["Name"] + "=" + (p.get("Value") or "")).lower() for p in persistence
                         if p.get("Mechanism") in ("LSA extension (directory service)", "LSA extension (LSA database)"))
        report(lsa_ext == sorted(x.lower() for x in reference.get("lsaext", "").split("|") if x),
               f"persistence.json: the {len(lsa_ext)} extension points of NTDS as Windows reads them",
               f"persistence.json: NTDS extension points {lsa_ext} / Windows {reference.get('lsaext')}")
        machine_path = [p.get("Value") for p in persistence if p.get("Mechanism") == "PATH"]
        report(machine_path == [reference.get("pathmachine")], "persistence.json: the machine's PATH as the hive holds it",
               f"persistence.json: PATH {machine_path} / Windows {reference.get('pathmachine')}")
        if "pathuser" in reference:
            sid, value = reference["pathuser"].split("|", 1)
            user_path = [p.get("Value") for p in persistence if p.get("Mechanism") == "PATH (user)" and p.get("SID") == sid]
            report(user_path == [value] and "C:\\wactest\\wac-path-witness" in value,
                   "persistence.json: the user's PATH with the witness folder, as written",
                   f"persistence.json: the user's PATH {user_path} / written {value}")

    def lot2(file, key, find, success, failure):
        data = load(folder, file)
        if data is not None and key in reference:
            report(bool(find(data, reference[key].split("|"))), success, failure)
    lot2("office_trust_records.json", "trust",
         lambda d, r: [t for t in d if t.get("SID") == r[0] and t.get("Document") == r[1] and t.get("MacrosEnabled") is True and t.get("TrustedUtc")],
         "office_trust_records.json: the document trusted with macros enabled found, dated",
         "office_trust_records.json: the trusted document witness missing")
    lot2("typed_paths.json", "typedpath",
         lambda d, r: [t for t in d if t.get("SID") == r[0] and t.get("MruPosition") == int(r[1]) - 1 and t.get("Text") == r[2]],
         "typed_paths.json: the typed path witness found at its position (url25: 24)", "typed_paths.json: the typed path witness missing")
    lot2("word_wheel_query.json", "search",
         lambda d, r: [t for t in d if t.get("SID") == r[0] and t.get("MruPosition") == 0 and t.get("Text") == r[1]],
         "word_wheel_query.json: the searched term found first (MRUListEx)", "word_wheel_query.json: the searched term missing or not first")
    lot2("run_mru.json", "runmru",
         lambda d, r: [t for t in d if t.get("SID") == r[0] and t.get("MruPosition") == 0 and t.get("Text") == r[1]
                       and (t.get("Context") or {}).get("Kind") == "Execution"
                       and ((t.get("Context") or {}).get("How") or {}).get("CommandLine") == r[1]],
         "run_mru.json: the Run box's command found first (MRUList), without Explorer's \\1, an execution",
         "run_mru.json: the Run box's command missing, not first, or not an execution")
    lot2("internet_settings.json", "proxy",
         lambda d, r: [t for t in d if t.get("SID") == r[0] and t.get("ProxyServer") == r[1]],
         "internet_settings.json: the user's proxy found", "internet_settings.json: the user's proxy missing")
    firewall = load(folder, "firewall.json")
    if isinstance(firewall, dict) and "fwrule" in reference:
        name, action, direction, port = reference["fwrule"].split("|")
        rules = firewall.get("Rules", [])
        # Every count Windows gave: at the witnesses, then after each collection.
        counts = set(fwcounts)
        report(any(r.get("Name") == name and r.get("Action") == action and r.get("Direction") == direction
                   and r.get("LocalPort") == port for r in rules) and str(len(rules)) in counts,
               f"firewall.json: {len(rules)} rules as Windows counts them, the witness rule found",
               f"firewall.json: {len(rules)} rules (Windows {'/'.join(sorted(counts))}), witness found: "
               f"{any(r.get('Name') == name for r in rules)}")
    roots = load(folder, "root_certificates.json")
    if isinstance(roots, list) and "roots" in reference:
        mine = sorted(c.get("Thumbprint", "").upper() for c in roots if c.get("Store") == "LocalMachine\\Root")
        expected = sorted(t.upper() for t in reference["roots"].split(",") if t)
        mismatched = [c.get("Thumbprint") for c in roots if c.get("ThumbprintMismatch") or c.get("CertificateUnreadable")]
        subject_ok = True
        if "rootsubject" in reference:
            thumb, subject = reference["rootsubject"].split("|", 1)
            subject_ok = any(c.get("Thumbprint", "").upper() == thumb.upper() and c.get("Subject") == subject for c in roots)
        report(mine == expected and not mismatched and subject_ok,
               f"root_certificates.json: the {len(mine)} roots of LocalMachine\\Root as Windows lists them, every SHA-1 = its thumbprint",
               f"root_certificates.json: roots {len(mine)} / Windows {len(expected)}, mismatched {mismatched[:3]}, subject {subject_ok}")

    logging = load(folder, "event_log_configuration.json")
    if isinstance(logging, list) and "pspolicy" in reference:
        # B-096: every value Windows holds under the PowerShell policy keys, in
        # the record of its key, and the witness (transcription named, off).
        windows = {tuple(v.split("|", 3)) for v in reference["pspolicy"].split(";") if v.count("|") == 3}
        mine = {(r.get("Source"), r.get("Name"), name, str(value)) for r in logging
                if str(r.get("Source", "")).startswith("Policies\\") for name, value in r.items()
                if name not in ("Source", "Name", "KeyLastWrite", "KeyLastWriteUtc", "Context")}
        witness = ("Policies\\PowerShell", "Transcription", "EnableTranscripting", "0") in mine and \
                  ("Policies\\PowerShell", "Transcription", "OutputDirectory", "C:\\wactest\\wac-transcripts") in mine
        report(mine == windows and witness,
               f"event_log_configuration.json: the {len(windows)} value(s) of the PowerShell policy keys as Windows reads them, witness found",
               f"event_log_configuration.json: PowerShell policy {sorted(mine)[:3]} / Windows {sorted(windows)[:3]}, witness {witness}")

    security = load(folder, "security.json")
    if isinstance(security, dict) and "secrets" in reference:
        # Compared as sets: PowerShell sorts without case, Python with it.
        names = ",".join(sorted((s.get("Name", "") for s in security.get("LsaSecrets", [])), key=str.lower))
        report(sorted(names.lower().split(",")) == sorted(reference["secrets"].lower().split(",")),
               f"security.json: the {len(security.get('LsaSecrets', []))} LSA secret names read by Windows, no value",
               f"security.json: secret names {names} / Windows {reference['secrets']}")
        # Its Context (B-091) names the secret, nothing of its value.
        leaked = [s for s in security.get("LsaSecrets", []) if set(s) - {"Name", "KeyLastWrite", "KeyLastWriteUtc",
                  "CurrentValueSet", "CurrentValueSetUtc", "PreviousValueSet", "PreviousValueSetUtc", "Context"}
                  or set((s.get("Context") or {}).get("Subject") or {}) - {"Name"}
                  or set(s.get("Context") or {}) - {"Kind", "Subject", "Evidence"}]
        report(not leaked, "security.json: no field beyond names and dates", f"security.json: unexpected fields {leaked[:1]}")
        report((security.get("AuditPolicy") or {}).get("PolAdtEv") == reference.get("audit"),
               "security.json: PolAdtEv identical to Windows' byte for byte",
               "security.json: PolAdtEv differs from Windows'")
        if "auditpol" in reference:
            report(*audit_subcategories_as_auditpol(security, reference["auditpol"]))
        slots = (security.get("CachedLogons") or {}).get("Slots", 0)
        report(str(slots) == reference.get("nl_slots"),
               f"security.json: {slots} cached logon slot(s), as Windows counts them",
               f"security.json: {slots} cached logon slot(s), Windows {reference.get('nl_slots')}")

    setupapi = load(folder, "setupapi.json")
    if isinstance(setupapi, list) and "setupapi" in reference:
        dated = sum(1 for s in setupapi if s.get("StartUtc"))
        report(len(setupapi) >= int(reference["setupapi"]) and dated >= len(setupapi) * 0.9,
               f"setupapi.json: {len(setupapi)} section(s), at least the {reference['setupapi']} counted before, {dated} dated",
               f"setupapi.json: {len(setupapi)} section(s) ({dated} dated), {reference['setupapi']} counted before")

    # Lines are expected when an MPLog held more than its byte-order mark when
    # collected: Defender of Windows 8.1 can leave its log at those 2 bytes
    # for hours, and writes it after the collection (the count of the
    # reference is read later, the size in the manifest is the collected one).
    defender = load(folder, "defender_log.json")
    if isinstance(defender, list) and "mplog" in reference:
        lines = sum(len(d.get("Lines", [])) for d in defender)
        manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
        items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
        written = [i for i in items if re.search(r"\\windows defender\\support\\mplog-[^\\]*$", str(i.get("SourcePath", "")), re.I)
                   and int(i.get("Bytes") or 0) > 2]
        report(len(defender) >= int(reference["mplog"]) and (lines > 0 or not written),
               f"defender_log.json: {len(defender)} log(s), {lines} line(s)"
               + ("" if lines else " — every MPLog held only its byte-order mark when collected"),
               f"defender_log.json: {len(defender)} log(s) for {reference['mplog']} present, {lines} line(s), "
               f"{len(written)} collected with content")

    # WMI subscriptions: the harness's, and every one of every namespace as
    # Get-CimInstance counts them.
    wmi = load(folder, "wmi_persistence.json")
    if isinstance(wmi, list) and "wmi" in reference:
        def props(o):
            return {p.get("Name"): p.get("Value") for p in o.get("Properties") or []}
        def named(kind, cls, name, space="root\\subscription"):
            return next((props(o) for o in wmi if o.get("Kind") == kind and o.get("Class") == cls
                         and o.get("Namespace", "").lower() == space and props(o).get("Name") == name), None)
        f = named("Filter", "__EventFilter", "WacTestFilter")
        c = named("Consumer", "CommandLineEventConsumer", "WacTestConsumer")
        a = named("Consumer", "ActiveScriptEventConsumer", "WacTestScript")
        other = named("Filter", "__EventFilter", "WacTestFilterDefault", "root\\default")
        bound = {str(props(o).get("Consumer")) for o in wmi if o.get("Kind") == "Binding" and "WacTestFilter" in str(props(o).get("Filter"))}
        wrong = []
        if not f or f.get("Query") != reference["wmi"] or f.get("CreatorSID") != "S-1-5-18":
            wrong.append(f"filter {f}")
        if not c or c.get("CommandLineTemplate") != "cmd.exe /c echo wac-test-consumer" or c.get("Priority") != 32:
            wrong.append(f"command line consumer {c}")
        if not a or a.get("ScriptingEngine") != "VBScript" or a.get("ScriptText") != "' WAC test: never run":
            wrong.append(f"script consumer {a}")
        if not other:
            wrong.append("filter of root\\default")
        if not any("WacTestConsumer" in b for b in bound) or not any("WacTestScript" in b for b in bound):
            wrong.append(f"bindings {sorted(bound)}")
        report(not wrong, "wmi_persistence.json: the harness's filters, consumers (command line, VBScript) and bindings, as created",
               f"wmi_persistence.json: {wrong[0] if wrong else ''}")
        if "wmicount" in reference:
            expected = dict(zip(("Filter", "Consumer", "Binding", "Timer"), map(int, reference["wmicount"].split("|")[:4])))
            got = collections.Counter(o.get("Kind") for o in wmi)
            spaces = int(reference["wmicount"].split("|")[4])
            report(all(got.get(k, 0) == v for k, v in expected.items()),
                   f"wmi_persistence.json: {dict(got)} across the {spaces} namespaces, as Get-CimInstance counts them",
                   f"wmi_persistence.json: {dict(got)} for {expected} counted by Get-CimInstance")

    # FAT and exFAT: the two keys as Windows lists them, and what the harness deleted.
    fats = load(folder, "fat_volumes.json")
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if isinstance(fats, list) and "fat" in reference and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = [l.strip() for l in f if l.strip()]
        volumes = [l[4:].split("|") for l in lines if l.startswith("fat=")]
        # The path percent-encoded by the harness (UTF-8), whatever the code page of its PowerShell.
        files = [[urllib.parse.unquote(f[0])] + f[1:] for f in (l[8:].split("|") for l in lines if l.startswith("fatfile="))]
        present = {(e.get("Path") or "").lower(): e for e in fats if not e.get("Deleted")}
        wrong = []
        for letter, label, system in volumes:
            if not any(e.get("Volume") == letter and e.get("FileSystem") == system and e.get("Label") == label for e in fats):
                wrong.append(f"volume {letter} {system} {label} absent")
            # On FAT, a deleted long name may be overwritten by a later entry (the witnesses are
            # recreated at each cycle): its 8.3 name remains, first letter lost.
            deleted = [(e.get("Path") or "") + "|" + (e.get("ShortName") or "") for e in fats
                       if e.get("Volume") == letter and e.get("Deleted")]
            if not any(p.split("|")[0].endswith("eleted-file.txt") or p.endswith("ELETE~1.TXT") for p in deleted) \
                    or not any(p.split("|")[0].endswith("nner.txt") for p in deleted):
                wrong.append(f"{letter}: the deleted file or folder not found among {len(deleted)} deleted entries")
        systems = {letter.lower(): system for letter, label, system in volumes}
        for file, size, modified, *local in files:
            e = present.get(file.lower())
            # FAT stores local time, which Windows turns into UTC with the offset of
            # the day it reads it, WAC with the offset of the date: across a change
            # of time, compared as stored. exFAT records its offset: compared in UTC.
            if local and systems.get(file[:2].lower(), "").startswith("FAT"):
                got, expected = ((e or {}).get("ModifiedAsStored") or (e or {}).get("Modified", ""))[:19], local[0]
            else:
                got, expected = (e or {}).get("ModifiedUtc", "")[:19], modified
            # A local time lived twice (the zone set back): WAC dates its first
            # occurrence and says the others — each read here as the local time
            # it shows, the chosen one's moved by the gap between the instants.
            gots = [got] if got else []
            if got and e and e.get("ModifiedAlsoPossibleUtc") and e.get("ModifiedUtc"):
                chosen = instant(e["ModifiedUtc"])
                gots += [(instant(got + "Z") + (instant(a) - chosen)).strftime("%Y-%m-%dT%H:%M:%S")
                         for a in e["ModifiedAlsoPossibleUtc"]]
            # FAT keeps two seconds: a write at an odd second is rounded up.
            close = any(abs((instant(g + "Z") - instant(expected + "Z")).total_seconds()) <= 2 for g in gots)
            if e is None or e.get("Size") != int(size) or not close:
                wrong.append(f"{file}: {None if e is None else (e.get('Size'), got)} for ({size}, {expected})")
        # The winter file copied in summer: its UTC date exact, the copy said (FAT).
        for letter, label, system in volumes:
            copy = present.get((letter + "\\copied-winter.txt").lower())
            if copy is None:
                continue
            # Copied today: if today's local time was lived twice (the zone set
            # back), the offset of its first occurrence applied, the true instant said beside.
            if not any(u[:19] == "2022-01-10T12:00:00" for u in instants_of(copy, "Modified")):
                wrong.append(f"{letter}\\copied-winter.txt: ModifiedUtc {copy.get('ModifiedUtc')} "
                             f"(also possible {copy.get('ModifiedAlsoPossibleUtc')}) for 2022-01-10T12:00:00")
            if system == "FAT32" and copy.get("ModifiedWrittenAt") != "Copy":
                wrong.append(f"{letter}\\copied-winter.txt: the copy not said")
            # Modified is ModifiedUtc in the current zone, at the offset of that
            # winter date: whole hours from UTC, the same instant.
            local = str(copy.get("Modified", ""))
            if instant(local) != instant(copy.get("ModifiedUtc", "")) or not re.search(r"[+-]\d\d:00$", local):
                wrong.append(f"{letter}\\copied-winter.txt: local date {local} not ModifiedUtc {copy.get('ModifiedUtc')}")
        # The program run from the key, fingerprinted there through the FAT reader (--binary).
        tool = next((l[8:].split("|") for l in lines if l.startswith("fattool=")), None)
        prefetch = load(folder, "prefetchs.json")
        # Prefetch files of a format WAC declares undecoded (version 26 of
        # Windows 8.1) cite nothing: the citation is then not confronted.
        decoded = [p for p in prefetch or [] if isinstance(p, dict) and p.get("DecodingStatus") != "UnsupportedFormat"]
        if tool and isinstance(prefetch, list) and decoded:
            cited = [o for p in prefetch for o in [p] + (p.get("FileNames") or []) if isinstance(o, dict)
                     and (o.get("FullPath") or "").lower() == tool[0].lower()]
            # Windows 8.1 does not cite a program run from a removable FAT
            # volume in its Prefetch: only its name, in the header (measured —
            # the strings block names files of C: only, no other volume).
            if not cited and not older_version(folder):
                wrong.append(f"{tool[0]} not cited by prefetchs.json")
            # A --collect run records only the Authenticode digest of a binary
            # authenticated as Microsoft (the collection rule): the copy of
            # whoami.exe then carries its signature, not its file hashes.
            elif cited and not any(o.get("SHA256") == tool[1]
                         or (str(o.get("Signature", "")).startswith("Microsoft") and o.get("AuthenticodeSHA256"))
                         for o in cited):
                wrong.append(f"{tool[0]}: SHA256 {[o.get('SHA256') for o in cited]} for {tool[1]}")
        report(not wrong, f"fat_volumes.json: {len(volumes)} volume(s) (FAT32, exFAT), {len(files)} file(s) as Windows lists them, deleted entries found",
               f"fat_volumes.json: {wrong[0] if wrong else ''}")

    # The folder inside a ZIP: its shellbag item gives the entry's date as written, without zone.
    bags = load(folder, "shellbags.json")
    if isinstance(bags, list) and "zipentry" in reference:
        name, written = reference["zipentry"].split("|")
        items = []
        def archive(o):
            if isinstance(o, dict):
                if o.get("Type") == "ARCHIVE_FILE_CONTENT" and o.get("Name") == name:
                    items.append(o)
                for v in o.values():
                    archive(v)
            elif isinstance(o, list):
                for v in o:
                    archive(v)
        archive(bags)
        ok = items and all(str(i.get("ModifiedAsWritten", "")).startswith(written) and "ModifiedUtc" not in i
                           and "Modified" not in i for i in items)
        report(ok, f"shellbags.json: the ZIP entry {name} dated {written} as written, without time zone",
               f"shellbags.json: the ZIP entry {name}: {items[:1]}")

    # A script with many hard links, its resident $DATA in an extension
    # record (B-045): read raw, with the SHA-256 Windows gives.
    # The collection reads every executable of the volume and takes the
    # unsigned ones: the script is among them.
    manifest = load(folder, os.path.join("exhibits", "MANIFEST.json"))
    if isinstance(manifest, dict) and "links" in reference:
        path, sha256, listed = reference["links"].split("|")
        items = [o for o in manifest.get("Items", []) if str(o.get("SourcePath", "")).lower() == path.lower()]
        # "unknown": no fsutil file layout to tell (before Windows 10); the
        # file is still read raw, its SHA-256 confronted.
        ok = listed in ("list", "unknown") and items and all(o.get("Result") == "OK" and str(o.get("SHA256", "")).upper() == sha256.upper()
                                                           for o in items)
        layout = "$DATA moved by $ATTRIBUTE_LIST" if listed == "list" else "layout not given by this Windows (no fsutil file layout)"
        report(ok, f"manifest: {path}, {layout}, read with the SHA-256 of Get-FileHash",
               f"manifest: {path} ({listed}): {[(o.get('Result'), o.get('SHA256')) for o in items] or 'not collected'}")

    # A script whose path passes MAX_PATH (B-049): stored, with the SHA-256
    # Windows gives, and present in the store's listing — its exhibit path,
    # longer still, is where WAC used to fail (0x8007001d).
    if isinstance(manifest, dict) and "longpath" in reference:
        path, sha256 = reference["longpath"].split("|")
        items = [o for o in manifest.get("Items", []) if str(o.get("SourcePath", "")).lower() == path.lower()]
        listing = os.path.join(folder, "exhibits", "LIST.txt")
        listed = set()
        if os.path.exists(listing):
            with open(listing, encoding="utf-8-sig") as f:
                listed = {line.strip().lower() for line in f if line.strip()}
        stored = [o for o in items if o.get("ExhibitPath") and any(l.endswith("\\" + str(o["ExhibitPath"]).lower()) for l in listed)]
        ok = items and stored and all(o.get("Result") == "OK" and str(o.get("SHA256", "")).upper() == sha256.upper() for o in items)
        report(ok, f"manifest: {path} ({len(path)} characters) stored with the SHA-256 of Get-FileHash",
               f"manifest: {path}: {[(o.get('Result'), o.get('SHA256'), o.get('ExhibitPath')) for o in items] or 'not collected'}")

    # A folder of a 7z and of a tar.gz (Windows 11 reads them through
    # libarchive): another layout, whose date is a UTC instant (B-029).
    if isinstance(bags, list) and "readerentry" in reference:
        name, utc = reference["readerentry"].split("|")
        entries = []
        def reader(o):
            if isinstance(o, dict):
                if o.get("Type") == "ARCHIVE_FILE_CONTENT" and o.get("Name") == name:
                    entries.append(o)
                for v in o.values():
                    reader(v)
            elif isinstance(o, list):
                for v in o:
                    reader(v)
        reader(bags)
        ok = len(entries) >= 2 and all(str(i.get("ModifiedUtc", "")).startswith(utc) and "ModifiedAsWritten" not in i
                                     for i in entries)
        report(ok, f"shellbags.json: {len(entries)} folder(s) {name} of a 7z and a tar.gz, dated {utc} UTC",
               f"shellbags.json: the libarchive folder {name}: {entries[:2]}")

    # Event values as Windows renders them (hexadecimal integers, GUIDs, booleans, dates).
    events = load(folder, "events.json")
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if isinstance(events, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            wanted = [l.strip()[7:].split("|", 3) for l in f if l.startswith("evtval=")]
        if wanted:
            index = {(str(e.get("EvtSourceLog", "")).lower(), e.get("EvtSystemEventRecordId")): e for e in events if isinstance(e, dict)}
            wrong, compared = [], 0
            for channel, record, name, value in wanted:
                e = index.get((channel.replace("/", "%4").lower() + ".evtx", int(record)))
                if e is None:
                    continue
                mine = next((d.get("Value") for d in e.get("EvtEventData") or [] if isinstance(d, dict) and d.get("Name") == name), None)
                compared += 1
                rendered = " ".join(str(mine or "").split())
                # A GUID's case carries nothing, and Windows changed its own: upper case on Server 2016.
                if rendered != value and not (value.startswith("{") and rendered.lower() == value.lower()):
                    wrong.append(f"{channel} {record} {name}: WAC {mine!r}, Windows {value!r}")
            report(compared and not wrong, f"events.json: {compared} event value(s) rendered as Windows renders them",
                   f"events.json: {wrong[0] if wrong else 'no reference event found'}")

    # Shortcut tracker block: the target's DROID against its NTFS object
    # identifier, as fsutil gives it (raw bytes: a GUID in on-disk order).
    docs = load(folder, "recentdocs.json")
    if isinstance(docs, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            objids = [l.strip()[len("lnkobjid="):].split("|") for l in f if l.startswith("lnkobjid=")]
        for link, obj, birth_volume, birth_obj in objids:
            # A null identifier (the birth volume of a Server Core's object
            # identifiers) is a field WAC does not write.
            as_guid = lambda raw: ("{" + str(uuid.UUID(bytes_le=bytes.fromhex(raw))).upper() + "}"
                                   if raw.strip("0") else None)
            doc = next((d for d in docs if isinstance(d, dict) and str(d.get("Path", "")).lower() == link.lower()), None)
            t = (doc or {}).get("Tracker") or {}
            mine = (t.get("GuidDroidFile"), t.get("GuidBirthDroidVolume"), t.get("GuidBirthDroidFile"))
            theirs = (as_guid(obj), as_guid(birth_volume), as_guid(birth_obj))
            report(mine == theirs and bool(t.get("DroidFileCreatedUtc")),
                   f"recentdocs.json: tracker block of {link.rsplit(chr(92), 1)[-1]} = the target's NTFS object identifier (fsutil), dated {t.get('DroidFileCreatedUtc')}",
                   f"recentdocs.json: tracker {mine}, fsutil {theirs}")

    # Installed programs: the witness program with its values, and as many
    # programs per Uninstall key as Windows lists (B-031).
    programs = load(folder, "installed_programs.json")
    if isinstance(programs, list) and "program" in reference and "programs" in reference:
        key, name, publisher, version, date = reference["program"].split("|")
        witness = next((p for p in programs if p.get("KeyName") == key and p.get("Scope") == "Machine"), {})
        machine, machine32, sid, user = reference["programs"].split("|")
        counts = collections.Counter((p.get("Scope"), p.get("SID", "")) for p in programs)
        mine = (counts[("Machine", "")], counts[("Machine (32-bit)", "")], counts[("User", sid)])
        theirs = (int(machine), int(machine32), int(user))
        msi_theirs = {p.split(":")[0]: int(p.split(":")[1]) for p in reference.get("msiproducts", "").split("|") if ":" in p}
        msi_mine = {sid_: counts[("MSI product", sid_)] for sid_ in msi_theirs}
        report((witness.get("DisplayName"), witness.get("Publisher"), witness.get("DisplayVersion"), witness.get("InstallDate")) == (name, publisher, version, date)
               and witness.get("KeyLastWriteUtc") and mine == theirs and msi_mine == msi_theirs,
               f"installed_programs.json: the witness program with its values; programs per key {mine} and MSI products {msi_mine} as Windows lists them",
               f"installed_programs.json: witness {witness or 'absent'}; programs per key {mine}, Windows {theirs}; MSI {msi_mine}, Windows {msi_theirs}")

    # Defender exclusions: every exclusion Get-MpPreference lists, of its kind,
    # the harness's three witnesses among them (B-031).
    defender = load(folder, "defender_configuration.json")
    if isinstance(defender, dict) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            listed = [l.strip()[len("exclusions="):].split("|") for l in f if l.startswith("exclusions=")]
        mine = {(e.get("Kind"), str(e.get("Value", "")).lower()) for e in defender.get("Exclusions") or [] if e.get("Source") == "Settings"}
        theirs = {(kind, v.lower()) for kind, *values in listed for v in values if v}
        witnesses = {("Paths", "c:\\wactest\\wac-excluded"), ("Extensions", "wactestext"), ("Processes", "wac-excluded.exe")}
        if not skipped_unplaced(folder, "defender_configuration", listed):
            report(listed and mine == theirs and witnesses <= mine,
                   f"defender_configuration.json: the {len(theirs)} exclusion(s) Defender lists, of their kind, the 3 witnesses among them",
                   f"defender_configuration.json: WAC only {sorted(mine - theirs)[:3]}, Defender only {sorted(theirs - mine)[:3]}")

    # Explorer's RecentDocs: the witness file, added by the shell, first of its
    # extension's list and of the list of every extension (B-031).
    recent = load(folder, "explorer_recent_docs.json")
    if isinstance(recent, list) and "recentdoc" in reference:
        sid, extension, name = reference["recentdoc"].split("|")
        mine = {(e.get("Extension", ""), e.get("MruPosition")) for e in recent
                if e.get("SID") == sid and e.get("Name") == name}
        shortcut = next((e.get("Shortcut") for e in recent if e.get("SID") == sid and e.get("Name") == name), {})
        report({(extension, 0), ("", 0)} <= mine and bool(shortcut),
               f"explorer_recent_docs.json: {name} first of the {extension} list and of the list of every extension, with its shortcut's shell item",
               f"explorer_recent_docs.json: {name} at {sorted(mine)} (expected first of {extension} and of the whole list)")
    else:
        skipped_unplaced(folder, "explorer_recent_docs", None)

    # MountPoints2: the same entries as the live registry lists, the
    # harness's share among them, decoded as a share (B-031).
    mounts = load(folder, "mount_points.json")
    if isinstance(mounts, list) and "mountpoints" in reference:
        sid, *names = reference["mountpoints"].split("|")
        mine = {m.get("Name") for m in mounts if m.get("SID") == sid}
        share = next((m for m in mounts if m.get("SID") == sid and m.get("Name") == "##127.0.0.1#WacShare"), {})
        report(mine == set(names) and share.get("Kind") == "NetworkShare" and share.get("Share") == "\\\\127.0.0.1\\WacShare",
               f"mount_points.json: the {len(mine)} entries the live registry lists, the share witness decoded as \\\\127.0.0.1\\WacShare",
               f"mount_points.json: WAC only {sorted(mine - set(names))[:3]}, registry only {sorted(set(names) - mine)[:3]}, share {share}")
    else:
        skipped_unplaced(folder, "mount_points", None)

    # Known networks: the profiles and gateways the live registry lists, and
    # DateLastConnected — stored in local time — equal, in UTC, to the last
    # connection the NetworkProfile log records for that name (B-031).
    networks = load(folder, "known_networks.json")
    if isinstance(networks, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        listed = {l[len("network="):].split("|")[0].upper(): l[len("network="):].split("|") for l in lines if l.startswith("network=")}
        connected = dict(l[len("netconnected="):].rsplit("|", 1) for l in lines if l.startswith("netconnected="))
        wrong, dated = [], 0
        mine = {str(n.get("ProfileGuid", "")).upper(): n for n in networks}
        if set(mine) != set(listed):
            wrong.append(f"profiles WAC {sorted(mine)}, registry {sorted(listed)}")
        for guid, (_, name, macs) in listed.items():
            n = mine.get(guid, {})
            if n.get("ProfileName") != name:
                wrong.append(f"{guid}: name {n.get('ProfileName')!r}, registry {name!r}")
            # A signature without a gateway (a tunnel's adapter) has no MAC: not emitted, not counted.
            ours = sorted(sig["DefaultGatewayMac"] for sig in n.get("Signatures") or [] if sig.get("DefaultGatewayMac"))
            if ours != sorted(m for m in macs.split(",") if m):
                wrong.append(f"{guid}: gateways {ours}, registry {macs}")
            if name in connected and n.get("DateLastConnectedUtc"):
                dated += 1
                if n["DateLastConnectedUtc"][:19] != connected[name]:
                    wrong.append(f"{name}: DateLastConnected {n['DateLastConnectedUtc']}, event 10000 {connected[name]}Z")
        # Vista has no NetworkProfile log (it came with Windows 7): without
        # any event 10000, the dates have no reference — said, not failed.
        report(listed and not wrong and (dated or not connected),
               f"known_networks.json: the {len(listed)} profile(s) and gateways of the registry; DateLastConnected of {dated} equal to its event 10000 (UTC)",
               f"known_networks.json: {wrong[:2] if wrong else 'no network dated by an event'}")
        if listed and not connected:
            print("  ⏭️  known_networks.json: no NetworkProfile event 10000 on this Windows: DateLastConnected not confronted")

    # System settings (OperatingSystem.json): the values of the live registry,
    # and ShutdownTime within a minute of the System log's last shutdown (B-031).
    osj = load(folder, "OperatingSystem.json")
    lines = []
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    live = dict(l[len("setting="):].split("|", 1) for l in lines if l.startswith("setting="))
    # The reference is written by the registry witnesses: without them, nothing to confront.
    if isinstance(osj, dict) and live:
        mine = {st.get("Name"): str(st.get("Value")) for st in osj.get("Settings") or []}
        wrong = [f"{n}: WAC {mine.get(n)!r}, registry {v!r}" for n, v in live.items() if mine.get(n) != v]
        down = next((l[len("shutdown="):] for l in lines if l.startswith("shutdown=")), None)
        gap = abs(instant(osj["ShutdownTimeUtc"]).timestamp() - instant(down + "Z").timestamp()) if down and osj.get("ShutdownTimeUtc") else None
        if gap is None or gap > 60:
            wrong.append(f"ShutdownTime {osj.get('ShutdownTimeUtc')}, System log {down}Z")
        report(live and not wrong,
               f"OperatingSystem.json: {len(live)} setting(s) as the live registry holds them; ShutdownTime {gap:.0f} s from the System log's shutdown" if gap is not None else "",
               f"OperatingSystem.json: {wrong[:2]}")

    # Startup state (run.json): every StartupApproved and RunNotification value
    # of the live registry, with its status code or value (B-031).
    runs = load(folder, "run.json")
    if isinstance(runs, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            states = [l.strip()[len("startupstate="):].split("|") for l in f if l.startswith("startupstate=")]
        mine = {}
        for e in runs:
            owner = "HKLM" if e.get("SIDName") == "HKLM" else e.get("SID")
            value = e.get("Status") if "Status" in e else str(e.get("Notification", ""))
            mine[(owner, e.get("Key"), e.get("Name"))] = value
        wrong = [f"{owner} {key} {name}: WAC {mine.get((owner, key, name))!r}, registry {value!r}"
                 for owner, key, name, value in states if mine.get((owner, key, name)) != value]
        # A machine where nothing was ever switched off holds no such value
        # (Windows 8.1 of the test VM): WAC must then list none either.
        listed = [e for e in runs if "Status" in e or "Notification" in e]
        if not states and not listed:
            print("  ⏭️  run.json: no StartupApproved or RunNotification value in the live registry, none listed: codes not confronted")
        else:
            report(states and not wrong, f"run.json: the {len(states)} StartupApproved and RunNotification value(s) of the live registry, codes identical",
                   f"run.json: {wrong[:2] if wrong else f'{len(listed)} startup state(s) listed, none in the live registry'}")

    # Program usage: per source, the names the live registry holds for the user
    # "wac", the witness layer among them; as many pinned items as
    # FavoritesResolve chains; each OpenWithList program at its MRUList
    # position, the witness extension's among them; every date in the past (B-031).
    usage = load(folder, "program_usage.json")
    if isinstance(usage, list) and "pinned" in reference:
        sid, pinned = reference["pinned"].split("|")
        with open(path, encoding="utf-8", errors="replace") as f:
            sources = {l.strip()[len("usage="):].split("|")[0]: set(l.strip()[len("usage="):].split("|")[1:]) - {""}
                       for l in f if l.startswith("usage=")}
        wrong = []
        for source, names in sources.items():
            mine = {u.get("Name") for u in usage if u.get("Source") == source and u.get("SID") == sid}
            if mine != names:
                wrong.append(f"{source}: WAC only {sorted(mine - names)[:2]}, registry only {sorted(names - mine)[:2]}")
        layer = next((u for u in usage if u.get("Name") == "C:\\wactest\\wac-layer.exe"), {})
        if layer.get("Layers") != "~ WIN7RTM":
            wrong.append(f"witness layer {layer}")
        with open(path, encoding="utf-8", errors="replace") as f:
            openwith = {tuple(l.strip()[len("openwith="):].split("|")) for l in f if l.startswith("openwith=")}
        mine_openwith = {(u.get("Extension"), u.get("Name"), str(u.get("MruPosition")))
                         for u in usage if u.get("Source") == "FileExts\\OpenWithList" and u.get("SID") == sid}
        if mine_openwith != openwith or (".wacwitness", "wordpad.exe", "0") not in openwith:
            wrong.append(f"OpenWithList: WAC only {sorted(mine_openwith - openwith)[:2]}, registry only {sorted(openwith - mine_openwith)[:2]}")
        mine_pinned = sum(1 for u in usage if u.get("Source") == "Taskband" and u.get("SID") == sid)
        if mine_pinned != int(pinned):
            wrong.append(f"pinned items {mine_pinned}, FavoritesResolve {pinned}")
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        future = [u for u in usage for k, v in u.items() if k.endswith("Utc") and isinstance(v, str) and v[:19] > now]
        if future:
            wrong.append(f"date after the collection: {future[0]}")
        report(sources and not wrong,
               f"program_usage.json: {len(sources)} source(s) as the live registry holds them, the witness layer, {mine_pinned} pinned item(s) decoded, {len(openwith)} OpenWithList program(s) in MRU order",
               f"program_usage.json: {wrong[:2]}")

    # Devices: every USB and SCSI device Windows lists, with its first install,
    # last arrival and last removal dates as Get-PnpDeviceProperty gives them (B-031).
    devices = load(folder, "devices.json")
    if isinstance(devices, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            listed = [l.strip()[len("device="):].split("|") for l in f if l.startswith("device=")]
        mine = {(d.get("Source", "")[len("Enum\\"):] + "\\" + str(d.get("Name"))).upper(): d
                for d in devices if str(d.get("Source", "")).startswith("Enum\\")}
        wrong = []
        for instance, first, arrival, removal in listed:
            d = mine.get(instance.upper())
            if d is None:
                wrong.append(f"{instance} absent")
                continue
            for field, theirs in (("FirstInstallUtc", first), ("LastArrivalUtc", arrival), ("LastRemovalUtc", removal)):
                if str(d.get(field, ""))[:19] != theirs:
                    wrong.append(f"{instance} {field}: WAC {d.get(field)}, Windows {theirs or 'none'}")
        if not listed and witness_not_placed(folder, "devices"):
            print("  ⏭️  devices.json: no reference (witnesses of devices not placed): dates not confronted")
        else:
            report(listed and not wrong,
                   f"devices.json: the {len(listed)} USB and SCSI device(s) Windows lists, their three dates identical (UTC)",
                   f"devices.json: {wrong[:2]}")

    # Network shares: the non-administrative shares Get-SmbShare lists, with
    # their path, the witness among them (B-031).
    shares = load(folder, "network_shares.json")
    if isinstance(shares, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            theirs = {tuple(l.strip()[len("share="):].split("|", 1)) for l in f if l.startswith("share=")}
        mine = {(sh.get("Name"), sh.get("Path")) for sh in shares}
        with open(path, encoding="utf-8", errors="replace") as f:
            access = {tuple(l.strip()[len("shareaccess="):].split("|")[1:]) for l in f if l.startswith("shareaccess=")}
        witness = next((sh for sh in shares if sh.get("Name") == "WacShare"), {})
        aces = {(a.get("Sid"), a.get("Type")) for a in (witness.get("SecurityDescriptor") or {}).get("Dacl") or []}
        if not skipped_unplaced(folder, "network_shares", theirs):
            report(theirs and mine == theirs and ("WacShare", "C:\\wactest") in mine and access and aces == access,
                   f"network_shares.json: the {len(theirs)} share(s) Get-SmbShare lists, with their path; the witness's DACL as Get-SmbShareAccess reads it",
                   f"network_shares.json: WAC only {sorted(mine - theirs)}, Windows only {sorted(theirs - mine)}; DACL {sorted(aces)}, Windows {sorted(access)}")

    # Network configuration: each adapter Windows lists, with its description,
    # its hardware address and its DHCP address, from the offline hives (B-031).
    # The hardware address is in Control\NetworkSetup2, a key of Windows 10
    # and later: before, no documented key of the hives holds it (8.1
    # measured: only an NSI record and the DHCPv6 identifier carry its bytes),
    # and WAC must then give no Kernel section rather than a guess.
    netconf = load(folder, "network_configuration.json")
    if isinstance(netconf, dict) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            live = [l.strip()[len("adapter="):].split("|") for l in f if l.startswith("adapter=")]
        mine = {str(a.get("InterfaceGuid", "")).upper(): a for a in netconf.get("Adapters") or []}
        address_in_hives = (examined_build(folder) or WINDOWS_10) >= WINDOWS_10
        wrong = []
        for guid, description, mac, ip, origin in live:
            a = mine.get(guid.upper(), {})
            adapter, ipv4, kernel = a.get("Adapter") or {}, a.get("Ipv4") or {}, a.get("Kernel") or {}
            # Windows numbers a second card of the same model in its own list (" #2");
            # the registry's DriverDesc, which WMI's Description gives too, does not.
            if adapter.get("DriverDesc") != re.sub(r" #\d+$", "", description):
                wrong.append(f"{guid}: description {adapter.get('DriverDesc')!r}, Windows {description!r}")
            if address_in_hives and kernel.get("CurrentAddress") != mac:
                wrong.append(f"{guid}: hardware address {kernel.get('CurrentAddress')}, Windows {mac}")
            if not address_in_hives and kernel:
                wrong.append(f"{guid}: Kernel section {sorted(kernel)[:3]} on a version without NetworkSetup2")
            if origin == "Dhcp" and ipv4.get("DhcpIPAddress") != ip:
                wrong.append(f"{guid}: DHCP address {ipv4.get('DhcpIPAddress')}, Windows {ip}")
        address = ("hardware address" if address_in_hives
                   else "no hardware address (none in the hives before Windows 10)")
        if not skipped_unplaced(folder, "network_configuration", live):
            report(live and not wrong,
                   f"network_configuration.json: the {len(live)} adapter(s) Windows lists, description and DHCP address identical, {address}",
                   f"network_configuration.json: {wrong[:2]}")

    # Event log configuration: each log Windows lists, with the same state
    # (enabled or not), read from WINEVT\Channels in the offline hive; a
    # classic log (Services\EventLog) has no such switch and is always on (B-031).
    logconf = load(folder, "event_log_configuration.json")
    if isinstance(logconf, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            live = [l.strip()[len("eventlog="):].rsplit("|", 1) for l in f if l.startswith("eventlog=")]
        mine = {str(c.get("Name", "")).lower(): c for c in logconf if c.get("Source") == "WINEVT\\Channels"}
        classic = {str(c.get("Name", "")).lower() for c in logconf if c.get("Source") == "Services\\EventLog"}
        wrong = []
        for name, enabled in live:
            c = mine.get(name.lower())
            if c is None and name.lower() in classic:
                if enabled != "True":
                    wrong.append(f"{name}: classic log, Windows {enabled}")
            elif c is None:
                wrong.append(f"{name}: absent")
            elif bool(c.get("Enabled")) != (enabled == "True"):
                wrong.append(f"{name}: Enabled {c.get('Enabled')}, Windows {enabled}")
        report(live and not wrong,
               f"event_log_configuration.json: the {len(live)} log(s) Get-WinEvent lists, each with the same enabled state",
               f"event_log_configuration.json: {len(wrong)} difference(s), {wrong[:3]}")
        with open(path, encoding="utf-8", errors="replace") as f:
            sessions = [l.strip()[len("autologger="):].rsplit("|", 1) for l in f if l.startswith("autologger=")]
        boot = {str(c.get("Name", "")).lower(): c for c in logconf if c.get("Source") == "WMI\\Autologger"}
        wrong = [f"{name}: Start {boot.get(name.lower(), {}).get('Start')}, Windows {start}"
                 for name, start in sessions
                 if name.lower() not in boot or str(boot[name.lower()].get("Start", "")) != start]  # no Start value: both empty
        if not sessions and witness_not_placed(folder, "event_log_configuration"):
            print("  ⏭️  event_log_configuration.json: no reference of the boot ETW sessions (witnesses not placed): not confronted")
        else:
            report(sessions and not wrong,
                   f"event_log_configuration.json: the {len(sessions)} boot ETW session(s) Get-AutologgerConfig lists, same Start",
                   f"event_log_configuration.json: {len(wrong)} session difference(s), {wrong[:3]}")

    # Cleared log: none live, as Windows sees it; the cleared events recovered.
    if isinstance(events, list) and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            cleared = [l.strip()[11:].split("|") for l in f if l.startswith("evtcleared=")]
        for log_name, windows_live, ids in cleared:
            mine = [e for e in events if isinstance(e, dict) and str(e.get("EvtSourceLog", "")).lower() == log_name.lower()]
            live = [e for e in mine if not e.get("EvtRecovered")]
            recovered = {e.get("EvtSystemEventID") for e in mine if e.get("EvtRecovered") is True}
            expected = {int(i) for i in ids.split(",")}
            report(len(live) == int(windows_live) and expected <= recovered,
                   f"events.json: {log_name} cleared — {len(live)} live event(s) as Windows, the {len(expected)} cleared ones recovered",
                   f"events.json: {log_name} cleared — {len(live)} live (Windows {windows_live}), recovered IDs {sorted(recovered)}")

    # BITS: the harness's job, as Get-BitsTransfer gives it.
    bits = load(folder, "bits_jobs.json")
    if isinstance(bits, list) and "bits" in reference:
        job_id, description, state, created = reference["bits"].split("|")
        # Before Windows 10, BITS writes its queue in turn to qmgr0.dat and
        # qmgr1.dat, and WAC gives the job of each (QueueFile): the older copy
        # may predate the file added last — measured on Server 2008 R2 (BITS
        # 3.0), qmgr0.dat held the witness without its file, qmgr1.dat with it.
        # The copy that holds a file is confronted, the first one otherwise.
        copies = [x for x in bits if (x.get("JobId") or "").upper() == job_id.upper()]
        j = next((x for x in copies if x.get("Files")), copies[0] if copies else None)
        files = (j or {}).get("Files") or []
        wrong = []
        if j is None:
            wrong.append(f"job {job_id} absent among {len(bits)}")
        else:
            if j.get("Name") != "WacTestJob" or j.get("Description") != description or j.get("State") != state:
                wrong.append(f"name/description/state {j.get('Name')!r}/{j.get('Description')!r}/{j.get('State')!r}")
            if j.get("NotifyProgram") != "C:\\Windows\\System32\\cmd.exe" or j.get("NotifyArguments") != "/c echo wac-bits-test":
                wrong.append(f"notification {j.get('NotifyProgram')!r} {j.get('NotifyArguments')!r}")
            if j.get("OwnerSID") != "S-1-5-18" or (j.get("CreatedUtc") or "")[:19] != created:
                wrong.append(f"owner/creation {j.get('OwnerSID')}/{j.get('CreatedUtc')} for {created}")
            if not files or files[0].get("Source") != "https://wac-test.invalid/wac-bits.bin" \
                    or files[0].get("Destination") != "C:\\wactest\\wac-bits.bin":
                wrong.append(f"files {files}")
        report(not wrong, f"bits_jobs.json: job {job_id} with its URL, destination and notification command, as BITS gives it",
               f"bits_jobs.json: {wrong[0] if wrong else ''}")

    # SRUM: every application and user resolved, every hour in the past.
    srum = load(folder, "srum.json")
    if isinstance(srum, list):
        inv = load(folder, "investigation.json")
        # The bound is the extraction of the SRUM database, not the start of the
        # collection: the service flushes its rows at any time, and one flush
        # fell between the two once (rows at 06:48:00, collection begun at
        # 06:47:41, database read at 06:48:40). Its end serves otherwise.
        operations = (inv or {}).get("Operations") or [] if isinstance(inv, dict) else []
        extracted = [o.get("TimestampUtc") for o in operations if "\\sru" in str(o.get("Target", "")).lower()]
        start = extracted[0] if extracted else (((inv or {}).get("Collection") or {}).get("EndUtc") if isinstance(inv, dict) else None)
        network = [r for r in srum if r.get("Provider") == "NetworkUsage"]
        # An identifier whose SruDbIdMapTable entry has no IdBlob has nothing to
        # resolve (entries 1 and 2 on the test VM, as dissect.esedb reads them too).
        with_blob = {r.get("IdIndex") for r in srum if r.get("Table") == "SruDbIdMapTable" and r.get("IdBlob")}
        unresolved = sum(1 for r in srum if r.get("AppId") in with_blob and "App" not in r)
        users = sum(1 for r in srum if r.get("UserId") in with_blob and "UserSID" not in r)
        future = sum(1 for r in srum if start and r.get("TimeStamp") and r["TimeStamp"][:19] > start[:19])
        # A server registers no network usage provider (measured on Server 2022):
        # no network row is expected there.
        report((network or server_edition(folder)) and not unresolved and not users and not future,
               f"srum.json: {len(srum)} row(s), {len(network)} of network usage"
               + (" (a server edition registers no network usage provider)" if server_edition(folder) and not network else "")
               + ", every AppId and UserId resolved, none after the database's extraction",
               f"srum.json: {len(network)} network row(s), {unresolved} AppId and {users} UserId unresolved, {future} after the database's extraction ({start})")

    # The EICAR detection of the cycle, against MSFT_MpThreatDetection, and
    # its quarantine against the dates and content the harness gave the file.
    detections = load(folder, "defender_detections.json")
    quarantine = load(folder, "defender_quarantine.json")
    if isinstance(detections, list) and "defender" in reference:
        detection_id, path, initial, user, process, threat, status = reference["defender"].split("|")
        d = next((x for x in detections if (x.get("DetectionId") or "").upper() == detection_id.upper()), None)
        wrong = []
        if d is None:
            wrong.append(f"detection {detection_id} absent among {len(detections)}")
        else:
            resources = [(r.get("Type"), (r.get("Path") or "").lower()) for r in d.get("Resources") or []]
            if ("file", path.lower()) not in resources:
                wrong.append(f"resource {resources}")
            if (d.get("InitialDetectionUtc") or "")[:23] != initial:
                wrong.append(f"InitialDetectionUtc {d.get('InitialDetectionUtc')} for {initial}")
            if str(d.get("ThreatId")) != threat or str(d.get("CurrentThreatExecutionStatusId")) != status:
                wrong.append(f"ThreatId/CurrentThreatExecutionStatusId {d.get('ThreatId')}/{d.get('CurrentThreatExecutionStatusId')}")
            if d.get("ProcessName") != process or (user.isascii() and d.get("DomainUser") != user):
                wrong.append(f"account/process {d.get('DomainUser')!r}/{d.get('ProcessName')!r}")
        report(not wrong, f"defender_detections.json: detection {detection_id} as MSFT_MpThreatDetection gives it",
               f"defender_detections.json: {wrong[0] if wrong else ''}")
        if d is not None and isinstance(quarantine, list):
            # Defender of Windows 8.1 writes no quarantine GUID in the detection
            # (zero), and keeps neither the file's dates nor its size nor the
            # ThreatTracking bag: its entry is found by the resource's path,
            # and only the content is confronted.
            linked = bool(d.get("QuarantineEntryId"))
            entry = next((q for q in quarantine if (q.get("EntryId") or "").upper() == (d.get("QuarantineEntryId") or "").upper()), None) \
                if linked else next((q for q in quarantine if any((r.get("Path") or "").lower() == path.lower()
                                                                  for r in q.get("Resources") or [])), None)
            r = next((r for r in (entry or {}).get("Resources") or [] if (r.get("Path") or "").lower() == path.lower()), None)
            eicar_sha1 = hashlib.sha1(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").hexdigest().upper()
            tracking = {t.get("Name"): t.get("Value") for t in d.get("ThreatTracking") or []}
            wrong, size_kept = [], True
            if r is None:
                wrong.append(f"entry {d.get('QuarantineEntryId') or 'of ' + path} or its resource absent")
            else:
                if r.get("ContentSize") != 68 or r.get("ContentSha1") != eicar_sha1:
                    wrong.append(f"content {r.get('ContentSize')}/{r.get('ContentSha1')}")
                if linked and ((r.get("CreatedUtc") or "")[:19] != "2021-01-02T03:04:05"
                               or (r.get("ModifiedUtc") or "")[:19] != "2022-03-04T05:06:07"):
                    wrong.append(f"dates {r.get('CreatedUtc')} / {r.get('ModifiedUtc')}")
                # Defender 4.18.1807, as Server 2019 installs it, keeps the
                # file's dates but not its size (no tag 0x012 in the entry,
                # measured on 2026-10-31); later platforms keep it.
                size_kept = "Size" in r or (examined_build(folder) or 0) > 17763
                if linked and size_kept and r.get("Size") != 68:
                    wrong.append(f"size {r.get('Size')}")
                if linked and (tracking.get("ThreatTrackingSha1") or "").upper() != r.get("ContentSha1"):
                    wrong.append("ThreatTrackingSha1 of the detection differs from the quarantined content")
            report(not wrong, f"defender_quarantine.json: {path} " + (("with its dates, size and SHA-1" if size_kept else
                   "with its dates and SHA-1 (no size kept by this Defender)") if linked else
                   "found by its path (no quarantine GUID in the detection, no dates kept: Windows 8.1), its content's size and SHA-1")
                   + ", decrypted in memory only",
                   f"defender_quarantine.json: {wrong[0] if wrong else ''}")
    return found


def check_hive_recovery(folder):
    """WAC's replay of the transaction logs against Windows' own recovery.

    The harness loads, with `reg load`, a copy of each hive as collected with
    its .LOG1/.LOG2 — Windows replays the logs itself — and a copy of the hive
    WAC replayed; both are walked whole (hive-recovery-reference.ps1). Same
    files, so the same keys, the same values, the same digest of them all.
    This is what shows a replay that drops or adds an entry: the hive still
    loads and still reads, with a few keys fewer — WAC skipped the entry
    numbered as the hive's sequence, and a collection taken minutes after a
    boot lost 16 keys and 46 values of SOFTWARE, then 125 event channels.
    """
    path = os.path.join(folder, "reference", "hive-recovery.txt")
    if not os.path.exists(path):
        print("  ⏭️  reference/hive-recovery.txt absent: replay not confronted with Windows' recovery")
        return 0
    found, compared = 0, 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            match = re.match(r"hive=([^|]+)\|windows=([^|]*)\|wac=(.*)$", line.strip())
            if not match:
                continue
            compared += 1
            hive, windows, wac = match.groups()
            keys, _, rest = windows.partition(",")
            same = windows == wac and rest.count(",") == 1
            print(f"  {'✅' if same else '❌'} hive replay, {hive}: "
                  + (f"{keys} keys and {rest.split(',')[0]} values, identical to Windows' own recovery of the "
                     f"collected hive and logs (digest of every key and value)" if same
                     else f"differs from Windows' own recovery — Windows {windows[:60]}, WAC {wac[:60]}"))
            found += 0 if same else 1
    if not compared:
        print("  ❌ hive replay: the reference names no hive")
        return 1
    return found


def check_examined_version(folder):
    """The version of Windows WAC read in the copied SOFTWARE hive (B-039)
    against the one Windows gives of itself.

    That version decides which artefacts are not collected at all (table of
    the artefacts by version): a build read wrong would silently drop some.
    The journal must state the build Windows reports and a release that fits
    it; on Windows 10 and 11 no artefact may be declared absent from the
    version — neither in the journal nor in any JSON file —, and on an older
    test VM exactly those measured on it (OLDER_VERSION_STATUSES).
    """
    path = os.path.join(folder, "reference", "windows-version.txt")
    if not os.path.exists(path):
        print("  ⏭️  reference/windows-version.txt absent: examined version not confronted")
        return 0
    with open(path, encoding="utf-8", errors="replace") as f:
        match = re.search(r"windows=(\d+)\|(\d+)", f.read())
    if not match:
        print("  ⏭️  Windows version reference unreadable: examined version not confronted")
        return 0
    build, workstation = int(match.group(1)), match.group(2) == "1"
    stated = []
    for name in ("investigation.json", "conversion.json"):
        log = load(folder, name)
        for o in (log or {}).get("Operations", []) if isinstance(log, dict) else []:
            operation = str(o.get("Operation", ""))
            if operation.startswith("Version of the examined Windows"):
                stated.append(operation)
    if not stated:
        print("  ❌ examined version: no record in the journals")
        return 1
    older = OLDER_VERSION_STATUSES.get(build)
    if older:
        expected_release, expected_absent, expected_undecoded = older
        if not workstation:
            expected_release = SERVER_RELEASES[build]
    elif build < VALIDATED_SINCE_BUILD:
        print(f"  ⏭️  examined version: build {build}, a Windows this check has no measured list for")
        return 0
    else:
        expected_release = ("Windows 11" if build >= 22000 else "Windows 10") if workstation else "Windows Server"
        expected_absent, expected_undecoded = set(), set()
    wrong = [s for s in stated if f", build {build}" not in s or expected_release not in s]
    statuses = {n: raw_json(os.path.join(folder, n)) for n in sorted(os.listdir(folder)) if n.endswith(".json")}
    statuses = {n: d.get("CollectionStatus") for n, d in statuses.items() if isinstance(d, dict)}
    absent = {n for n, status in statuses.items() if status == "AbsentFromThisVersion"}
    undecoded = {n for n, status in statuses.items() if status == "UnsupportedFormat"}
    # A short cycle does not ask for every artefact: what it left out says nothing of the version.
    not_asked = {n for n, status in statuses.items() if status == "NotRequested"}
    expected_absent, expected_undecoded = set(expected_absent) - not_asked, set(expected_undecoded) - not_asked
    # The journal names the artefacts held back; on Windows 10 and 11 it names none.
    held_back = [s for s in stated if "absent from this version" in s]
    ok = (not wrong and absent == expected_absent and undecoded == expected_undecoded
          and bool(held_back) == bool(expected_absent))
    expectation = (f"{len(expected_absent)} artefact(s) declared absent from this version and "
                   f"{len(expected_undecoded)} in a format not decoded, as measured on it"
                   if older else "no artefact declared absent from this version")
    print(f"  {'✅' if ok else '❌'} examined version: {expected_release}, build {build} as Windows reports it, "
          f"in {len(stated)} journal record(s); {expectation}"
          + ("" if ok else f": {wrong[:1]} absent {sorted(absent ^ expected_absent)[:4]} "
                           f"undecoded {sorted(undecoded ^ expected_undecoded)[:4]} {held_back[:1]}"))
    return 0 if ok else 1


def check_expected_missing(folder):
    """The hosts file moved aside before a collection of hosts alone: the
    conversion must say "expected but missing", and nothing else.

    Independent of WAC's decision: the manifest of the exhibit store shows the
    collection read the folder (its other files — services, networks — are
    there) and took no hosts; the build is the one Windows itself reported
    (reference/windows-version.txt). Against that, hosts.json must carry the
    status, the build, the place where the file should have been and a "not
    found" error; the conversion's journal must record the finding; and no
    other artefact may claim the status.
    """
    faults = []
    build = examined_build(folder)
    if server_edition(folder) and (build or 0) < SERVER_EXPECTED_SINCE_BUILD:
        return check_missing_not_expected(folder, build)
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    paths = [str(i.get("SourcePath", "")).lower() for i in (manifest or {}).get("Items") or []] \
        if isinstance(manifest, dict) else []
    folder_files = [p for p in paths if "\\windows\\system32\\drivers\\etc\\" in p]
    if not folder_files:
        faults.append("the store holds no file of drivers\\etc: the folder was not read, the test proves nothing")
    if any(p.endswith("\\drivers\\etc\\hosts") for p in folder_files):
        faults.append("the store holds a hosts file: it was not moved aside")
    hosts = raw_json(os.path.join(folder, "hosts.json"))
    if not isinstance(hosts, dict) or hosts.get("CollectionStatus") != "ExpectedButMissing":
        faults.append(f"hosts.json does not say ExpectedButMissing: {str(hosts)[:90]}")
    else:
        if build is None:
            faults.append("reference/windows-version.txt unreadable: build not confronted")
        elif hosts.get("WindowsBuild") != build:
            faults.append(f"WindowsBuild {hosts.get('WindowsBuild')}, Windows reports {build}")
        if not str(hosts.get("ExpectedLocation", "")).lower().endswith("drivers\\etc\\hosts"):
            faults.append(f"ExpectedLocation is not the hosts file: {hosts.get('ExpectedLocation')!r}")
        if "80070002" not in str(hosts.get("Error", "")) and "80070003" not in str(hosts.get("Error", "")):
            faults.append(f"Error is not a 'not found': {hosts.get('Error')!r}")
        if not hosts.get("Note") or not hosts.get("WindowsRelease"):
            faults.append("Note or WindowsRelease absent")
    conversion = load(folder, "conversion.json")
    recorded = [o for o in (conversion or {}).get("Operations", []) if isinstance(conversion, dict)
                and str(o.get("Operation", "")).startswith("Expected but missing") and "artefacts.hosts" in str(o.get("Operation"))]
    if len(recorded) != 1:
        faults.append(f"{len(recorded)} 'Expected but missing' record(s) for hosts in conversion.json, 1 expected")
    others = [n for n in sorted(os.listdir(folder)) if n.endswith(".json") and n != "hosts.json"
              and isinstance(raw_json(os.path.join(folder, n)), dict)
              and raw_json(os.path.join(folder, n)).get("CollectionStatus") == "ExpectedButMissing"]
    if others:
        faults.append(f"the status is also claimed by {others[:3]}")
    if faults:
        print("  ❌ expected but missing: " + " ; ".join(faults))
        return 1
    print(f"  ✅ expected but missing: hosts.json says so (build {hosts.get('WindowsBuild')}, "
          f"{hosts.get('ExpectedLocation')}), the journal records it, the store holds {len(folder_files)} other "
          f"file(s) of the folder and no hosts, no other artefact claims it")
    return 0


def check_missing_not_expected(folder, build):
    """The hosts file moved aside on a server older than those measured: WAC
    does not call it expected there, so hosts.json says NotCollected with a
    "not found" error, and no journal record nor artefact claims the finding."""
    hosts = raw_json(os.path.join(folder, "hosts.json"))
    faults = []
    if not isinstance(hosts, dict) or hosts.get("CollectionStatus") != "NotCollected":
        faults.append(f"hosts.json does not say NotCollected: {str(hosts)[:90]}")
    elif "80070002" not in str(hosts.get("Error", "")) and "80070003" not in str(hosts.get("Error", "")):
        faults.append(f"Error is not a 'not found': {hosts.get('Error')!r}")
    conversion = load(folder, "conversion.json")
    if any(str(o.get("Operation", "")).startswith("Expected but missing")
           for o in (conversion or {}).get("Operations", []) if isinstance(conversion, dict)):
        faults.append("conversion.json records an 'Expected but missing'")
    others = [n for n in sorted(os.listdir(folder)) if n.endswith(".json")
              and isinstance(raw_json(os.path.join(folder, n)), dict)
              and raw_json(os.path.join(folder, n)).get("CollectionStatus") == "ExpectedButMissing"]
    if others:
        faults.append(f"the status is claimed by {others[:3]}")
    if faults:
        print("  ❌ expected but missing (server build {}): ".format(build) + " ; ".join(faults))
        return 1
    print(f"  ✅ expected but missing: on a server of build {build}, older than those measured, the hosts file "
          f"moved aside is not collected and no artefact says it expected")
    return 0


def raw_json(path):
    """A JSON file as it is, statuses included (load hides the artefacts not collected); None if unreadable."""
    try:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return None


def check_web_client(folder):
    """web_client.json against Python's own SQLite reading the same History.

    The harness fetches each browser profile's History from the exhibit store
    (with its -journal or -wal); it is copied aside and read here by Python's
    sqlite3 — the journal replayed by that engine, the Chromium times
    converted here. Every URL, visit (instant and transition), download and
    search term must be in web_client.json, no more, no less: a column read
    at the wrong index, a time scaled wrongly, a join that drops rows would
    all give valid JSON.
    """
    import shutil, sqlite3, tempfile
    records = load(folder, "web_client.json")
    store = os.path.join(folder, store_folder(folder))
    databases = [p for p in glob.glob(os.path.join(store, "**", "History"), recursive=True)
                 if os.sep + "User Data" + os.sep in p]
    found_firefox = check_firefox_places(folder, store, records if isinstance(records, list) else [])
    if not isinstance(records, list) or not databases:
        print("  ⏭️  no web_client.json or no History fetched: browsers not confronted")
        return found_firefox
    found = 0
    def chromium(us):
        if not us or us <= 0:
            return None
        t = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=us)
        return t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
    cores = ["link", "typed", "auto_bookmark", "auto_subframe", "manual_subframe", "generated",
             "auto_toplevel", "form_submit", "reload", "keyword", "keyword_generated"]
    for database in databases:
        source = "C:\\" + os.path.relpath(database, store).replace(os.sep, "\\")
        mine = [r for r in records if (r.get("Source") or "").lower() == source.lower()]
        with tempfile.TemporaryDirectory() as aside:
            for suffix in ("", "-journal", "-wal"):
                if os.path.exists(database + suffix):
                    shutil.copy(database + suffix, os.path.join(aside, "History" + suffix))
            db = sqlite3.connect(os.path.join(aside, "History"))
            urls = db.execute("SELECT url FROM urls").fetchall()
            visits = db.execute("SELECT v.id, u.url, v.visit_time, v.transition FROM visits v JOIN urls u ON u.id = v.url").fetchall()
            downloads = db.execute("SELECT guid, target_path, start_time, received_bytes FROM downloads").fetchall()
            terms = db.execute("SELECT term FROM keyword_search_terms").fetchall()
            db.close()
        by_type = collections.Counter(r.get("Type") for r in mine)
        counts = {"Url": len(urls), "Visit": len(visits), "Download": len(downloads), "SearchTerm": len(terms)}
        ok = all(by_type.get(t, 0) == n for t, n in counts.items())
        parts = source.split(chr(92))   # …\<browser>\User Data\<profile>\History
        print(f"  {'✅' if ok else '❌'} web_client.json: {parts[-4]}/{parts[-2]} — "
              f"{counts} as Python's SQLite reads them, WAC {dict(by_type)}")
        found += 0 if ok else 1
        wac_visits = {r.get("Id"): r for r in mine if r.get("Type") == "Visit"}
        wrong = []
        for vid, url, when, transition in visits:
            r = wac_visits.get(vid, {})
            core = transition & 0xFF
            if (r.get("Url") != url or r.get("VisitUtc") != chromium(when)
                    or r.get("Transition") != (cores[core] if core < len(cores) else str(core))):
                wrong.append(f"visit {vid}: {url} {chromium(when)}, WAC {r.get('Url')} {r.get('VisitUtc')} {r.get('Transition')}")
        wac_downloads = {r.get("Guid"): r for r in mine if r.get("Type") == "Download"}
        for guid, target, start, received in downloads:
            r = wac_downloads.get(guid, {})
            if r.get("TargetPath") != target or r.get("StartUtc") != chromium(start) or r.get("ReceivedBytes") != received:
                wrong.append(f"download {guid}: {target} {chromium(start)} {received}, WAC {r}")
        ok = not wrong
        print(f"  {'✅' if ok else '❌'} web_client.json: every visit (URL, instant, transition) and download (path, start, bytes) identical"
              + ("" if ok else f": {wrong[:3]}"))
        found += 0 if ok else 1
        # Saved logins and cookies of the same profile, when fetched: as many
        # as Python's SQLite reads, and the same sites.
        profile = os.path.dirname(database)
        for name, table, column, kind in (("Login Data", "logins", "origin_url", "SavedLogin"),
                                          (os.path.join("Network", "Cookies"), "cookies", "host_key", "Cookie")):
            path_db = os.path.join(profile, name)
            if not os.path.exists(path_db):
                continue
            source_db = "C:\\" + os.path.relpath(path_db, store).replace(os.sep, "\\")
            with tempfile.TemporaryDirectory() as aside:
                for suffix in ("", "-journal", "-wal"):
                    if os.path.exists(path_db + suffix):
                        shutil.copy(path_db + suffix, os.path.join(aside, "db" + suffix))
                db = sqlite3.connect(os.path.join(aside, "db"))
                theirs = sorted(r[0] for r in db.execute(f"SELECT {column} FROM {table}"))
                db.close()
            key = "Origin" if kind == "SavedLogin" else "Host"
            ours = sorted(r.get(key) for r in records if r.get("Type") == kind and (r.get("Source") or "").lower() == source_db.lower())
            ok = theirs == ours
            print(f"  {'✅' if ok else '❌'} web_client.json: {parts[-4]}/{parts[-2]} — {len(theirs)} {table} row(s) as Python's SQLite reads them, "
                  f"same sites in WAC ({len(ours)})" + ("" if ok else f": {sorted(set(theirs) ^ set(ours))[:3]}"))
            found += 0 if ok else 1
    return found + found_firefox + check_webcache(folder, records) + check_browser_sessions(folder, store, records)


def check_browser_sessions(folder, store, records):
    """What was open in the browsers (B-048) against independent readings.

    Favicons and the address bar's predictor: every row as Python's SQLite
    reads the fetched database. Chromium's session files: no other decoder
    is at hand, so each page they hold is confronted with History — a page
    History knows carries the very instant of one of its visits (both come
    from the same navigation, to the microsecond), or an instant at most 60 s
    later: a navigation within the same document (Edge's welcome page, 2.5 s
    after its visit) updates the session's entry and adds no visit. A field
    read one place off would give no such instant. And the witness page the
    harness opened must be among them. Firefox's session files: each
    decompressed by Python's lz4 module and walked here, every page with its
    state and closing instant identical.
    """
    import shutil, sqlite3, tempfile, json as jsonlib
    found = 0
    def sqlite_rows(path, query):
        with tempfile.TemporaryDirectory() as aside:
            for suffix in ("", "-journal", "-wal"):
                if os.path.exists(path + suffix):
                    shutil.copy(path + suffix, os.path.join(aside, "db" + suffix))
            db = sqlite3.connect(os.path.join(aside, "db"))
            rows = db.execute(query).fetchall()
            db.close()
        return rows
    def source_of(path):
        return "C:\\" + os.path.relpath(path, store).replace(os.sep, "\\")
    def mine(path, kind):
        source = source_of(path).lower()
        return [r for r in records if r.get("Type") == kind and (r.get("Source") or "").lower() == source]
    def chromium(us):
        if not us or us <= 0:
            return None
        return (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=us)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
    reference = {}
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                key, _, value = line.strip().partition("=")
                if value:
                    reference.setdefault(key, []).append(value)
    checked = 0
    for db_path in glob.glob(os.path.join(store, "**", "Favicons"), recursive=True):
        theirs = sorted(sqlite_rows(db_path, "SELECT m.page_url, f.url FROM icon_mapping m JOIN favicons f ON f.id = m.icon_id"))
        ours = sorted((r.get("PageUrl"), r.get("IconUrl")) for r in mine(db_path, "Favicon"))
        ok = theirs == ours
        checked += 1
        print(f"  {'✅' if ok else '❌'} web_client.json: {source_of(db_path)} — {len(theirs)} page/icon pair(s) as Python's SQLite reads them, "
              f"WAC {len(ours)}" + ("" if ok else f": {sorted(set(theirs) ^ set(ours))[:3]}"))
        found += 0 if ok else 1
    for db_path in glob.glob(os.path.join(store, "**", "Network Action Predictor"), recursive=True):
        theirs = sorted(sqlite_rows(db_path, "SELECT user_text, url, number_of_hits, number_of_misses FROM network_action_predictor"))
        ours = sorted((r.get("TypedText", ""), r.get("Url", ""), r.get("Hits"), r.get("Misses")) for r in mine(db_path, "AddressBarPrediction"))
        ok = theirs == ours
        checked += 1
        print(f"  {'✅' if ok else '❌'} web_client.json: {source_of(db_path)} — {len(theirs)} prediction(s) as Python's SQLite reads them, WAC {len(ours)}")
        found += 0 if ok else 1
    for db_path in glob.glob(os.path.join(store, "**", "Profiles", "*", "favicons.sqlite"), recursive=True):
        theirs = sorted(sqlite_rows(db_path, "SELECT p.page_url, i.icon_url FROM moz_icons_to_pages t JOIN moz_pages_w_icons p ON p.id = t.page_id "
                                             "JOIN moz_icons i ON i.id = t.icon_id"))
        ours = sorted((r.get("PageUrl"), r.get("IconUrl")) for r in mine(db_path, "Favicon"))
        ok = theirs == ours
        checked += 1
        print(f"  {'✅' if ok else '❌'} web_client.json: {source_of(db_path)} — {len(theirs)} page/icon pair(s) as Python's SQLite reads them, WAC {len(ours)}")
        found += 0 if ok else 1
    # Chromium's sessions against History.
    for history in [p for p in glob.glob(os.path.join(store, "**", "History"), recursive=True) if os.sep + "User Data" + os.sep in p]:
        sessions = glob.glob(os.path.join(os.path.dirname(history), "Sessions", "*"))
        if not sessions:
            continue
        visits = collections.defaultdict(set)
        for url, when in sqlite_rows(history, "SELECT u.url, v.visit_time FROM visits v JOIN urls u ON u.id = v.url"):
            visits[url].add(when)
        def micro(text):   # "…T…Z" -> microseconds since 1601
            t = datetime.datetime.strptime(text[:26], "%Y-%m-%dT%H:%M:%S.%f")
            return (t - datetime.datetime(1601, 1, 1)) // datetime.timedelta(microseconds=1)
        entries = [r for s in sessions for r in mine(s, "SessionEntry")]
        known = [r for r in entries if r.get("Url") in visits and r.get("NavigatedUtc")]
        exact = [r for r in known if micro(r["NavigatedUtc"]) in visits[r["Url"]]]
        wrong = [f"{r.get('Url')} {r.get('NavigatedUtc')}" for r in known
                 if not any(0 <= micro(r["NavigatedUtc"]) - v <= 60_000_000 for v in visits[r["Url"]])]
        witness = [v.split("|")[1] for v in reference.get("webvisit", []) if v.startswith("Chrome|")] if "Chrome" in history else []
        missing = [w for w in witness if not any(r.get("Url") == w for r in entries)]
        ok = known and not wrong and not missing
        checked += 1
        print(f"  {'✅' if ok else '❌'} web_client.json: {source_of(os.path.dirname(history))}\\Sessions — {len(entries)} page(s) of "
              f"{len(sessions)} file(s); of the {len(known)} History knows, {len(exact)} carry the instant of one of its visits, "
              f"{len(known) - len(exact) - len(wrong)} one at most 60 s later (same document)"
              + (f", the witness {witness[0]} among them" if witness and not missing else "")
              + ("" if ok else f": {wrong[:3]} {('witness missing ' + str(missing)) if missing else ''}"))
        found += 0 if ok else 1
    # Firefox's sessions, decompressed by Python's lz4.
    try:
        import lz4.block
    except ImportError:
        lz4 = None
    files = [p for p in glob.glob(os.path.join(store, "**", "Profiles", "*", "sessionstore.jsonlz4"), recursive=True)
             + glob.glob(os.path.join(store, "**", "Profiles", "*", "sessionstore-backups", "*"), recursive=True)]
    for session in files:
        if lz4 is None:
            print("  ⏭️  Python's lz4 module absent: Firefox's sessions not confronted")
            break
        with open(session, "rb") as f:
            raw = f.read()
        if raw[:8] != b"mozLz40\0":
            continue
        data = jsonlib.loads(lz4.block.decompress(raw[12:], uncompressed_size=int.from_bytes(raw[8:12], "little")))
        def ms(value):
            if not value:
                return None
            return (datetime.datetime(1970, 1, 1) + datetime.timedelta(milliseconds=value)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
        theirs = []
        def tabs_of(window, closed_window):
            out = [(t, "ClosedWindow" if closed_window else "Open", window.get("closedAt") if closed_window else None)
                   for t in window.get("tabs", [])]
            out += [(c.get("state", {}), "ClosedTab", c.get("closedAt")) for c in window.get("_closedTabs", [])]
            return out
        for windows, closed in ((data.get("windows", []), False), (data.get("_closedWindows", []), True)):
            for w in windows:
                for tab, state, closed_at in tabs_of(w, closed):
                    for e in tab.get("entries", []):
                        theirs.append((e.get("url"), state, ms(closed_at)))
        ours = [(r.get("Url"), r.get("State"), r.get("ClosedUtc")) for r in mine(session, "SessionEntry")]
        ok = sorted(theirs, key=str) == sorted(ours, key=str) and theirs
        checked += 1
        print(f"  {'✅' if ok else '❌'} web_client.json: {source_of(session)} — {len(theirs)} page(s) as Python's lz4 and json read them, "
              f"same URL, state and closing instant in WAC ({len(ours)})"
              + ("" if ok else f": {sorted(set(map(str, theirs)) ^ set(map(str, ours)))[:3]}"))
        found += 0 if ok else 1
    if not checked:
        print("  ⏭️  no session, favicon or predictor file fetched: what was open not confronted")
    return found


def is_domain_controller(folder):
    """True when the examined Windows is a domain controller (ProductType 2,
    reference/windows-version.txt). Its SAM holds only the restore mode's
    accounts: the domain's are in the directory, what Windows' tools list while
    it runs, and what WAC reads of the SAM cannot be confronted with them."""
    try:
        with open(os.path.join(folder, "reference", "windows-version.txt"), encoding="utf-8", errors="replace") as f:
            return f.read().strip().endswith("|2")
    except OSError:
        return False


def reference_history(folder):
    """The offsets in force the System log gives through Windows' API
    (reference/time-zone-history.txt, Get-WinEvent), by WAC's rule: in the
    order Windows wrote them, an instant before an earlier one left out (a
    clock set back), an offset past 24 h left out, two alike in a row merged,
    nothing past `end` when given. [(record, instant, bias)], or None."""
    path = os.path.join(folder, "reference", "time-zone-history.txt")
    if not os.path.exists(path):
        return None
    logged = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split("|")
            if len(parts) == 3 and parts[0].isdigit() and re.match(r"-?\d+$", parts[2]):
                logged.append((int(parts[0]), parts[1], int(parts[2])))
    conversion = load(folder, "conversion.json")
    zone = ((conversion or {}).get("Host") or {}).get("SuspectTimeZone") if isinstance(conversion, dict) else None
    end = (zone or {}).get("HistoryEndUtc") if isinstance(zone, dict) else None
    expected, latest = [], None
    for record, instant, bias in sorted(logged):
        # The ISO forms are of the same layout (7 digits, Z): compared as text.
        if abs(bias) > 1440 or (latest and instant < latest) or (end and instant > end):
            continue
        latest = instant
        if expected and expected[-1][2] == bias:
            continue
        expected.append((record, instant, bias))
    return expected


TICKS_PER_MINUTE = 600000000


def ticks_of(text):
    """An ISO 8601 time, "Z" or none, to hundreds of nanoseconds since 1601: exact, unlike datetime."""
    import datetime
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?Z?$", str(text))
    if not m:
        return None
    whole = datetime.datetime.fromisoformat(m.group(1)) - datetime.datetime(1601, 1, 1)
    return (whole.days * 86400 + whole.seconds) * 10000000 + int((m.group(2) or "0").ljust(7, "0"))


def text_of(ticks, zone="Z"):
    """Hundreds of nanoseconds since 1601 to ISO 8601, 7 digits of fraction, the suffix given."""
    import datetime
    t = datetime.datetime(1601, 1, 1) + datetime.timedelta(seconds=ticks // 10000000)
    return t.strftime("%Y-%m-%dT%H:%M:%S") + f".{ticks % 10000000:07d}" + zone


def reference_local_instants(history, end, local):
    """The UTC instants (ticks) a local time (ticks) was lived at, by the
    reference history: each offset whose stretch holds local + offset,
    ascending — several when the zone was set back. None outside the history."""
    if not history or not end:
        return None
    starts = [ticks_of(i) for _, i, _ in history] + [ticks_of(end)]
    found = sorted({local + b * TICKS_PER_MINUTE for k, (_, _, b) in enumerate(history)
                    if starts[k] <= local + b * TICKS_PER_MINUTE < starts[k + 1]})
    return found or None


def reference_lived_twice(history, end):
    """The local times the reference history shows lived twice: for each two
    stretches of different offsets, the overlap of their local times —
    [(localFrom, localTo, firstBias, againBias)], as WAC's LocalTimesLivedTwice."""
    starts = [ticks_of(i) for _, i, _ in history] + [ticks_of(end)]
    out = []
    for i in range(len(history)):
        for j in range(i + 1, len(history)):
            bi, bj = history[i][2], history[j][2]
            if bi == bj:
                continue
            lo = max(starts[i] - bi * TICKS_PER_MINUTE, starts[j] - bj * TICKS_PER_MINUTE)
            hi = min(starts[i + 1] - bi * TICKS_PER_MINUTE, starts[j + 1] - bj * TICKS_PER_MINUTE)
            if lo < hi:
                out.append((text_of(lo, ""), text_of(hi, ""), bi, bj))
    return sorted(out, key=lambda t: ticks_of(t[0]) + t[2] * TICKS_PER_MINUTE)


def check_time_zone_history(folder):
    """The offsets in force over time WAC read in the System log
    (conversion.json, Host.SuspectTimeZone.History) against the same events read
    through Windows' API (reference/time-zone-history.txt, Get-WinEvent):
    rebuilt here by the same rule — in the order Windows wrote them, an
    instant before an earlier one left out (a clock set back), an offset past
    24 h left out, two alike in a row merged, nothing past the end of the
    collected log. Every local time of the collection takes this history: an
    offset wrong or missing shifts every line written then (backlog B-077)."""
    path = os.path.join(folder, "reference", "time-zone-history.txt")
    audit = load(folder, "conversion.json")
    zone = ((audit or {}).get("Host") or {}).get("SuspectTimeZone") if isinstance(audit, dict) else None
    if not os.path.exists(path) or not isinstance(zone, dict):
        print("  ⏭️  time zones' history: no reference or no conversion.json, skipped")
        return 0
    wac = zone.get("History") or []
    end = zone.get("HistoryEndUtc")
    expected = reference_history(folder)
    if not expected:
        print("  ⏭️  time zones' history: no offset in the reference, skipped")
        return 0
    if not end:
        print(f"  ❌ time zones' history: {len(expected)} offset(s) in the System log, none in conversion.json")
        return 1
    got = [(e.get("RecordId"), e.get("FromUtc"), e.get("Bias")) for e in wac]
    if got == expected:
        changes = [f"{i} {-b:+d} min" for _, i, b in expected]
        print(f"  ✅ time zones' history: {len(got)} offset(s) in force, as Windows' API reads the System log — {changes[:6]}")
        # The local times lived twice, rebuilt here from the reference: every
        # date converted from one is ambiguous, WAC must say them all.
        twice = reference_lived_twice(expected, end)
        said = [(t.get("LocalFrom"), t.get("LocalTo"), t.get("FirstBias"), t.get("AgainBias"))
                for t in zone.get("LocalTimesLivedTwice") or []]
        ok = said == twice
        print(f"  {'✅' if ok else '❌'} time zones' history: {len(twice)} interval(s) of local times lived twice, "
              f"as the reference's offsets overlap" + (f" — {twice[:2]}" if ok else f": WAC {said[:2]}, expected {twice[:2]}"))
        return 0 if ok else 1
    first = next((k for k in range(max(len(got), len(expected))) if k >= len(got) or k >= len(expected) or got[k] != expected[k]), 0)
    print(f"  ❌ time zones' history: WAC {got[first:first + 2]} where the System log gives {expected[first:first + 2]} "
          f"({len(got)} against {len(expected)})")
    return 1


def check_zone_in_force(folder):
    """The zone a Windows before Vista says in force (XP, Server 2003: EventLog
    6005 at each boot, 6006 at each shutdown, 6013), read in the System log
    WAC collected by an independent decoder (lib/evt-zone.py,
    reference/zone-in-force.txt), against the history WAC built
    (conversion.json, Host.SuspectTimeZone.History): at each event's instant,
    WAC's stretch must be that zone, at its standard offset or its daylight
    one (the standard one less 60 min). Left out as WAC leaves them: an event
    without a zone (written during the installation, "0 "), an instant before
    an earlier one (a clock set back), one past the end of the log, one where
    WAC says the change has no instant (ChangesAtUnknownInstant). The zone is
    compared by name: the key name of an English Windows of that era is its
    standard name (backlog B-077)."""
    path = os.path.join(folder, "reference", "zone-in-force.txt")
    audit = load(folder, "conversion.json")
    zone = ((audit or {}).get("Host") or {}).get("SuspectTimeZone") if isinstance(audit, dict) else None
    if not os.path.exists(path) or not isinstance(zone, dict):
        return 0
    observed, latest = [], None
    with open(path, encoding="utf-8", errors="replace") as f:
        rows = [line.rstrip("\n").split("|", 3) for line in f]
    for record, instant, event, last in sorted((r for r in rows if len(r) == 4 and r[0].isdigit()), key=lambda r: int(r[0])):
        m = re.match(r"(-?\d+) (.+)$", last)
        if not m:
            continue
        if latest and instant < latest:
            continue
        latest = instant
        observed.append((int(record), instant, event, int(m.group(1)), m.group(2)))
    if not observed:
        print("  ⏭️  zone in force (EventLog 6005, 6006, 6013): none in the System log, skipped")
        return 0
    history, end = zone.get("History") or [], zone.get("HistoryEndUtc") or ""
    unknown = [(u.get("FromUtc", ""), u.get("ToUtc", "")) for u in zone.get("ChangesAtUnknownInstant") or []]
    wrong, compared = [], 0
    for record, instant, event, standard, name in observed:
        if instant > end or any(a <= instant <= b for a, b in unknown):
            continue
        stretch = None
        for entry in history:
            if str(entry.get("FromUtc", "")) <= instant:
                stretch = entry
        compared += 1
        if (not stretch or str(stretch.get("Zone", "")).lower() != name.lower()
                or stretch.get("Bias") not in (standard, standard - 60)):
            wrong.append((record, event, instant, f"{standard} {name}",
                          (stretch or {}).get("Zone"), (stretch or {}).get("Bias")))
    if not compared:
        print(f"  ❌ zone in force: {len(observed)} event(s) of EventLog give a zone, WAC's history covers none")
        return 1
    if wrong:
        print(f"  ❌ zone in force: {len(wrong)} of {compared} event(s) of EventLog against WAC's history — {wrong[:3]}")
        return 1
    print(f"  ✅ zone in force: the {compared} event(s) of EventLog (6005, 6006, 6013) that give one, as WAC's history "
          f"— {sorted(set(n for *_, n in observed))}")
    return 0

def check_assumed_time_zones(folder):
    """Every converted log whose time zone was assumed (TimeZoneAssumed): its
    last record's instant against the moment its file was last written
    (SourceModifiedUtc of the manifest, from $STANDARD_INFORMATION). A product
    rightly read as local time ends within minutes of its write; one that
    writes UTC, read as local, ends the machine's offset away — its products
    are named, to be declared writesUtc (backlog B-077). Other gaps (a file
    touched after its last line) say nothing either way."""
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    written = {str(i.get("SourcePath", "")).lower(): i.get("SourceModifiedUtc") for i in items if i.get("SourceModifiedUtc")}
    if not written:
        return 0
    def instant(text):
        m = re.match(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$", str(text or ""))
        if not m:
            return None
        moment = datetime.datetime(*map(int, m.groups()[:6]), tzinfo=datetime.timezone.utc)
        moment += datetime.timedelta(microseconds=int((m.group(7) or "0")[:6].ljust(6, "0")))
        if m.group(8) != "Z":
            sign = 1 if m.group(8)[0] == "+" else -1
            moment -= sign * datetime.timedelta(hours=int(m.group(8)[1:3]), minutes=int(m.group(8)[4:6]))
        return moment
    def offset_of(text):
        m = re.search(r"([+-])(\d\d):(\d\d)$", str(text or ""))
        return (1 if m.group(1) == "+" else -1) * (int(m.group(2)) * 3600 + int(m.group(3)) * 60) if m else None
    groups = ("antivirus", "cloud_storage", "file_transfer", "messaging", "remote_administration", "server_applications",
              "server_logs", "ssh", "system_traces", "virtualisation", "vpn")
    local, utc, unclear = {}, {}, {}
    for group in groups:
        data = load(folder, group + ".json")
        last = {}
        for row in data if isinstance(data, list) else []:
            if row.get("TimeZoneAssumed") and row.get("TimeUtc"):
                key = str(row.get("File", "")).lower()
                if key not in last or row.get("Line", 0) > last[key].get("Line", 0):
                    last[key] = row
        for key, row in last.items():
            modified, end, offset = instant(written.get(key)), instant(row["TimeUtc"]), offset_of(row.get("Time"))
            if not modified or not end:
                continue
            gap = (modified - end).total_seconds()
            product = f"{row.get('Product')} ({row.get('TimeZoneAssumed')})"
            if -120 <= gap <= 1800:
                local.setdefault(product, []).append(gap)
            elif offset and abs(abs(gap) - abs(offset)) <= 300:
                utc.setdefault(product, []).append((key, gap))
            else:
                unclear.setdefault(product, []).append((key, gap))
    found = 0
    if local:
        print(f"  ✅ assumed time zones: the last record of {sum(len(v) for v in local.values())} log(s) within minutes "
              f"of its file's last write — {sorted(local)}")
    for product, files in sorted(utc.items()):
        print(f"  ❌ assumed time zones: {product} ends the machine's offset away from its last write: it writes the other "
              f"zone (B-077) — {[(f, round(g)) for f, g in files[:3]]}")
        found += 1
    for product, files in sorted(unclear.items()):
        print(f"  ℹ️  assumed time zones: {product}, last record {[round(g / 60) for _, g in files[:3]]} min before the last write: not conclusive")
    return found


def check_zone_change_witness(folder, reference, lines):
    """The TeamViewer log whose lines straddle a change of time zone
    (application-traces-witness.ps1): the line written while India's zone was in
    force must come out at the UTC Windows gave it then, with TimeZoneInForce
    +05:30 — the zone the System log says was in force, not the machine's
    current one —; the line written after the zone came back, at its UTC with
    no TimeZoneInForce. Skipped, said, where tzutil is missing (before Windows 7
    and Server 2008 R2). Where Windows did not log the change (no offset of
    -330 in reference/time-zone-history.txt, nor India's zone set in
    reference/tzutil-changes.txt, both read by Get-WinEvent), WAC can only
    apply the current zone's rules: said as the limit of that Windows, not
    counted as a failure of WAC."""
    if "ZoneLog" not in reference:
        print("  ℹ️ change of time zone witness not placed (no tzutil on this Windows)")
        return 0
    history = os.path.join(folder, "reference", "time-zone-history.txt")
    logged = False
    if os.path.exists(history):
        with open(history, encoding="utf-8") as f:
            logged = any(line.strip().split("|")[-1] == "-330" for line in f if line.count("|") == 2)
    # Before Windows 10: the zone tzutil set, in TZUtil's log (20001), read by Get-WinEvent.
    tzutil = os.path.join(folder, "reference", "tzutil-changes.txt")
    if not logged and os.path.exists(tzutil):
        with open(tzutil, encoding="utf-8") as f:
            logged = any(line.strip().split("|")[-1] == "India Standard Time" for line in f if line.count("|") == 2)
    if not logged:
        print("  ℹ️ the change to +05:30 is not in the System log (Kernel-General): this Windows does not log it, "
              "the witness line can only be read in the current zone")
        return 0
    found = 0
    def report(ok, success, failure):
        nonlocal found
        print(f"  {'✅' if ok else '❌'} {success if ok else failure}")
        found += 0 if ok else 1
    def line_of(marker):
        return [r for r in lines if marker in str(r.get("Text", ""))]
    conversion = load(folder, "conversion.json") or {}
    end = str(((conversion.get("Host") or {}).get("SuspectTimeZone") or {}).get("HistoryEndUtc", ""))
    if end and end < reference["ZoneDuringUtc"]:
        print(f"  ❌ the System log WAC copied ends at {end}, before the change of time zone: the service had not "
              f"written it to the disk yet when WAC read it raw — wait longer before the collection")
        return 1
    during = line_of("written under +05:30")
    report(len(during) == 1 and during[0].get("TimeAsWritten") == reference["ZoneDuringWritten"]
           and during[0].get("TimeUtc") == reference["ZoneDuringUtc"] and during[0].get("TimeZoneInForce") == "+05:30"
           and during[0].get("TimeZoneAssumed") == "Local",
           f"remote_administration.json: line written under +05:30 ({reference['ZoneDuringWritten']}) dated "
           f"{reference['ZoneDuringUtc']} as Windows computed it then, TimeZoneInForce +05:30",
           f"remote_administration.json: line written under +05:30 not at {reference['ZoneDuringUtc']} with TimeZoneInForce +05:30: {during[:1]}")
    after = line_of("after the zone came back")
    # Its time chosen, no TimeZoneInForce; or, lived twice, the instant said among the others.
    report(len(after) == 1 and after[0].get("TimeAsWritten") == reference["ZoneAfterWritten"]
           and ((after[0].get("TimeUtc") == reference["ZoneAfterUtc"] and "TimeZoneInForce" not in after[0])
                or reference["ZoneAfterUtc"] in instants_of(after[0])[1:]),
           f"remote_administration.json: line written after the zone came back dated {reference['ZoneAfterUtc']}, "
           f"no TimeZoneInForce{lived_twice_note(after[0]) if after else ''}",
           f"remote_administration.json: line written after the zone came back not at {reference['ZoneAfterUtc']}: {after[:1]}")
    return found


def instants_of(row, key="Time"):
    """The UTC instants a date of WAC may denote: <key>Utc, then those a local
    time lived twice also gives (<key>AlsoPossibleUtc) — the zone set back."""
    return [str(row.get(key + "Utc", ""))] + [str(x) for x in row.get(key + "AlsoPossibleUtc") or []]


def lived_twice_note(row, key="Time"):
    """How a check says a date WAC gave as lived twice: its first occurrence
    chosen, the instant expected among the others said."""
    return f" (lived twice: {row.get(key + 'AlsoPossibleUtc')} said beside {row.get(key + 'Utc')})" \
        if row.get(key + "AlsoPossibleUtc") else ""


def check_dst_witness(folder, reference, lines):
    """The changes of daylight saving time (application-traces-witness.ps1): a
    line in the local hour repeated in autumn, one in the hour skipped in
    spring, of the machine's zone. Both readings of each local time, rebuilt
    here without WAC by the tz database (zoneinfo, both folds): the repeated
    one, its first occurrence in TimeUtc, the second in TimeAlsoPossibleUtc;
    the skipped one, never lived, by the offset before the change in TimeUtc
    (TzSpecificLocalTimeToSystemTimeEx), by the one after in
    TimeAlsoPossibleUtc (TzSpecificLocalTimeToSystemTime, the witness's own
    answer, measured to differ). Windows' answer must be among them. Where the
    reference history (Get-WinEvent) covers the change, it must show the
    zone's offsets either side of it: else the zone then was another, not
    confronted. Returns the number of failures."""
    import datetime
    try:
        from zoneinfo import ZoneInfo
    except ImportError:
        print("  ⏭️  zoneinfo missing: daylight saving witnesses not confronted")
        return 0
    osj = load(folder, "OperatingSystem.json")
    key = osj.get("CurrentTimeZoneId") if isinstance(osj, dict) else None
    if key not in WINDOWS_TO_IANA:
        print(f"  ⏭️  daylight saving witnesses: time zone {key} without an IANA name here, not confronted")
        return 0
    zone = ZoneInfo(WINDOWS_TO_IANA[key])
    history = reference_history(folder)
    conversion = load(folder, "conversion.json")
    end = (((conversion or {}).get("Host") or {}).get("SuspectTimeZone") or {}).get("HistoryEndUtc") \
        if isinstance(conversion, dict) else None

    def logged_bias(ticks):
        """The offset the reference history shows at an instant (ticks), None outside it."""
        if not history or not end or ticks >= ticks_of(end) or ticks < ticks_of(history[0][1]):
            return None
        return [b for _, i, b in history if ticks_of(i) <= ticks][-1]

    def readings(written):
        """The UTC instants, as WAC writes them (milliseconds): the one chosen
        first, then the other; and whether the history contradicts the zone."""
        local = datetime.datetime.strptime(written, "%Y/%m/%d %H:%M:%S.%f")
        f0, f1 = (local.replace(tzinfo=zone, fold=f) for f in (0, 1))
        u0, u1 = (f.astimezone(datetime.timezone.utc).replace(tzinfo=None) for f in (f0, f1))
        text = lambda u: u.strftime("%Y-%m-%dT%H:%M:%S.%f")[:23] + "Z"
        # Python's fold 0 is the offset before the change, both for the hour repeated and the hour skipped.
        before, after = -int(f0.utcoffset().total_seconds()) // 60, -int(f1.utcoffset().total_seconds()) // 60
        second = 10_000_000
        lo = ticks_of(text(min(u0, u1))) - second
        hi = ticks_of(text(max(u0, u1))) + second
        shown = (logged_bias(lo), logged_bias(hi))
        contradicted = any(b is not None for b in shown) and shown != (before, after)
        if u0 == u1:
            return [text(u0)], contradicted
        if f0.utcoffset() < f1.utcoffset():
            return [text(u0), text(u1)], contradicted       # skipped: before, then after
        return sorted([text(u0), text(u1)]), contradicted   # repeated: first occurrence first
    found = 0
    for kind, marker in (("Repeated", "repeated hour"), ("Skipped", "skipped hour")):
        written = reference[f"Dst{kind}Written"]
        windows = reference[f"Dst{kind}WindowsUtc"]
        row = next((r for r in lines if marker in str(r.get("Text", ""))), {})
        expected, contradicted = readings(written)
        if contradicted:
            print(f"  ⏭️  remote_administration.json: line written {written} local, the history shows another zone "
                  f"around the change of daylight saving time: not confronted")
            continue
        ok = (row.get("TimeAsWritten") == written and instants_of(row) == expected
              and windows in expected and len(expected) == 2)
        print(f"  {'✅' if ok else '❌'} remote_administration.json: line written {written} local, in the hour "
              f"{kind.lower()} by daylight saving time, " + (f"dated {expected[0]}, also possible {expected[1:]}, "
              f"Windows giving {windows}" if ok else
              f"expected {expected} (Windows {windows}), WAC {instants_of(row) if row else 'no line'}"))
        found += 0 if ok else 1
    return found


def check_xp_layout_traces(folder):
    """The applications' traces in the profile layout of Windows XP and Server
    2003 (run-wac-test-xp.sh): a Zoom log in the user's "Application Data" and
    an Emsisoft report in All Users' "Application Data", the folders the table
    writes as Vista lays them out (AppData\\Roaming, ProgramData). Each line
    found once, under "Documents and Settings", its time as written, local."""
    path = os.path.join(folder, "reference", "xp-traces.txt")
    if not os.path.exists(path):
        return 0
    found = 0
    for line in open(path, encoding="utf-8").read().splitlines():
        group, suffix, marker, product = line.split("|")
        data = load(folder, group + ".json")
        rows = [r for r in (data if isinstance(data, list) else [])
                if str(r.get("File", "")).lower().endswith(suffix.lower()) and marker in str(r.get("Text", ""))]
        ok = (len(rows) == 1 and rows[0].get("Product") == product
              and "\\documents and settings\\" in str(rows[0].get("File", "")).lower()
              and rows[0].get("TimeAsWritten") == "2026-11-08 14:03:21" and rows[0].get("TimeZoneAssumed") == "Local")
        print(f"  {'✅' if ok else '❌'} {group}.json: {product}'s witness in the XP layout"
              + (f" ({rows[0].get('File')}), its time as written, local" if ok else f" not as expected: {rows[:2]}"))
        found += 0 if ok else 1
    return found

def check_registry_large_values(folder):
    """The large registry values (B-095 lot 7), on the witnesses
    place-file-artefacts.ps1 wrote with their size and SHA-256 computed in
    the VM: each found once in its hive and key, with that size and digest,
    its type, its key's last write, an entropy within 0 to 8, its first
    bytes in hexadecimal those of the data (a PE's MZ, a string's text); the
    value named like a password found without a byte of it; the one a byte
    below the bound not written."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    lines = open(path, encoding="utf-8-sig", errors="replace").read().splitlines()
    def ref(key):
        return [l[len(key) + 1:].split("|") for l in lines if l.startswith(key + "=")]
    if not ref("largevalue"):
        print("  ⏭️  registry_large_values.json: no witness placed: not confronted")
        return 0
    if switched_off(folder, "registry_large_values.json"):
        print("  ⏭️  registry_large_values.json switched off by wac.yml: its witnesses not looked for")
        return 0
    values = load(folder, "registry_large_values.json")
    values = values if isinstance(values, list) else []
    def mine(hive, sid, key, name):
        return [v for v in values if v.get("Hive") == hive and (v.get("SID") or "") == sid
                and v.get("Key") == key and (v.get("Value") or "") == name]
    wrong, seen = [], []
    for hive, sid, key, name, size, sha in ref("largevalue"):
        found = mine(hive, sid, key, name)
        v = found[0] if len(found) == 1 else {}
        head = str(v.get("Head", ""))
        ok = (v.get("Size") == int(size) and str(v.get("Sha256", "")).upper() == sha.upper()
              and v.get("KeyLastWrite") and isinstance(v.get("Entropy"), (int, float)) and 0 <= v["Entropy"] <= 8
              and len(head) == 128 and "HasPassword" not in v)
        if name == "payload":
            ok = ok and v.get("Type") == "REG_BINARY" and head.startswith("4D5A")
        if name == "encoded":
            ok = ok and v.get("Type") == "REG_SZ" and len(v.get("TextHead", "")) == 128 and re.fullmatch(r"[A-Za-z0-9+/]+", v.get("TextHead", ""))
        (seen if ok else wrong).append(f"{hive}\\{key}\\{name}" + ("" if ok else f" {found[:1]}"))
    for hive, sid, key, name, size, sha in ref("largesecret"):
        found = mine(hive, sid, key, name)
        ok = (len(found) == 1 and found[0].get("HasPassword") is True and "Head" not in found[0]
              and "TextHead" not in found[0] and found[0].get("Size") == int(size)
              and str(found[0].get("Sha256", "")).upper() == sha.upper())
        (seen if ok else wrong).append(f"{name} without its bytes" + ("" if ok else f" {found[:1]}"))
    for hive, sid, key, name, *_ in ref("largesmall"):
        if mine(hive, sid, key, name):
            wrong.append(f"{name}: below min_bytes, written")
    hives = collections.Counter(v.get("Hive") for v in values)
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} registry_large_values.json: {len(seen)} witness(es) with their size and SHA-256 "
          f"({', '.join(seen)}), the one below the bound left out; {len(values)} value(s) in all {dict(hives)}"
          + ("" if ok else f": {wrong[:3]}"))
    return 0 if ok else 1


def check_wmi_large_values(folder):
    """The large WMI properties (B-095 lot 7), on the witnesses
    place-file-artefacts.ps1 wrote in root\\cimv2 with their size and SHA-256
    computed in the VM: a class's own default (no instance), an instance's
    string and byte array, each once with that size, digest and type, its
    first bytes those of the data; the string below the bound not written."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    lines = open(path, encoding="utf-8-sig", errors="replace").read().splitlines()
    witnesses = [l[len("wmilarge="):].split("|") for l in lines if l.startswith("wmilarge=")]
    if not witnesses:
        print("  ⏭️  wmi_large_values.json: no witness placed: not confronted")
        return 0
    if switched_off(folder, "wmi_large_values.json"):
        print("  ⏭️  wmi_large_values.json switched off by wac.yml: its witnesses not looked for")
        return 0
    values = load(folder, "wmi_large_values.json")
    values = values if isinstance(values, list) else []
    mine = [v for v in values if v.get("Namespace", "").lower() == "root\\cimv2" and v.get("Class") == "WacLargeValueWitness"]
    wrong, seen = [], []
    for source, instance, prop, cim_type, size, sha in witnesses:
        found = [v for v in mine if v.get("Source") == source and v.get("Property") == prop and (v.get("Instance") or "") == instance]
        v = found[0] if len(found) == 1 else {}
        ok = (v.get("CimType") == cim_type and v.get("Size") == int(size) and str(v.get("Sha256", "")).upper() == sha.upper()
              and len(str(v.get("Head", ""))) == 128 and isinstance(v.get("Entropy"), (int, float)))
        if prop == "Blob":
            ok = ok and str(v.get("Head", "")).startswith("4D5A")
        (seen if ok else wrong).append(f"{source} {prop}" + ("" if ok else f" {found[:1]}"))
    if any(v.get("Property") == "Below" for v in mine):
        wrong.append("Below: under min_bytes, written")
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} wmi_large_values.json: {len(seen)} witness(es) with their size and SHA-256 "
          f"({', '.join(seen)}), the one below the bound left out; {len(values)} propert(ies) in all"
          + ("" if ok else f": {wrong[:3]}"))
    return 0 if ok else 1


def check_file_headers(folder):
    """The files' first bytes (B-095 lot 8), on the witnesses
    place-file-artefacts.ps1 wrote with their bytes known: an executable's
    start in a .pdf (non-resident) and an archive's in a small .jpg
    (resident), each once, read, with its size and exactly its first 64
    bytes; a file outside the folders read not listed."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    lines = open(path, encoding="utf-8-sig", errors="replace").read().splitlines()
    witnesses = [l[len("headerfile="):].split("|") for l in lines if l.startswith("headerfile=")]
    outside = [l[len("headeroutside="):].split("|")[0] for l in lines if l.startswith("headeroutside=")]
    if not witnesses:
        print("  ⏭️  file_headers.json: no witness placed: not confronted")
        return 0
    if switched_off(folder, "file_headers.json"):
        print("  ⏭️  file_headers.json switched off by wac.yml: its witnesses not looked for")
        return 0
    files = load(folder, "file_headers.json")
    files = files if isinstance(files, list) else []
    by_path = collections.defaultdict(list)
    for f in files:
        by_path[str(f.get("Path", "")).lower()].append(f)
    wrong, seen = [], []
    for file, size, head in witnesses:
        found = by_path.get(file.lower(), [])
        f = found[0] if len(found) == 1 else {}
        ok = f.get("State") == "Read" and f.get("Size") == int(size) and f.get("Head") == head \
            and (f.get("Context") or {}).get("Subject", {}).get("Ntfs")
        (seen if ok else wrong).append(os.path.basename(file.replace("\\", "/")) + ("" if ok else f" {found[:1]}"))
    for file in outside:
        if by_path.get(file.lower()):
            wrong.append(f"{file}: outside the folders, listed")
    states = collections.Counter(f.get("State") for f in files)
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} file_headers.json: {len(seen)} witness(es) with their size and first 64 bytes "
          f"({', '.join(seen)}), the file outside the folders left out; {len(files)} file(s) in all {dict(states)}"
          + ("" if ok else f": {wrong[:3]}"))
    return 0 if ok else 1


def check_application_traces(folder):
    """The applications' traces (application-traces-witness.ps1), found again in
    their group's JSON as the generic conversion writes them: TeamViewer's
    witness line with its time as written, no UTC since it gives no offset, and
    its continuation; the decoy beside it not taken; OpenSSH's line with its
    instant in UTC; the connection sshd refused, provoked (Server 2025), dated
    within the instants the system clock gave before and after it; WinSCP.ini and FileZilla's sitemanager.xml as their
    structure, their passwords nowhere in the file; a pCloud database listed,
    not converted; a crash dump, off by default, absent from the manifest; an
    Emsisoft and a Zoom line, a VirtualBox machine as XML, an OpenVPN profile
    whose inline private key is left out, the transcript
    Start-Transcript wrote, PuTTY's and WinSCP's sessions in wac's hive
    without WinSCP's password, and a domain controller's real netlogon.log."""
    path = os.path.join(folder, "reference", "application-traces.json")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8-sig") as f:
        reference = json.load(f)
    found = 0
    def report(ok, success, failure):
        nonlocal found
        print(f"  {'✅' if ok else '❌'} {success if ok else failure}")
        found += 0 if ok else 1
    def rows(group):
        data = load(folder, group + ".json")
        return data if isinstance(data, list) else []
    def of(entries, file):
        return [r for r in entries if str(r.get("File", "")).lower() == file.lower()]

    # A group switched off by wac.yml (run-wac-test.sh --only): its witnesses not looked for.
    def wanted(group):
        if switched_off(folder, group + ".json"):
            print(f"  ⏭️  {group}.json switched off by wac.yml: its witnesses not looked for")
            return False
        return True
    if wanted("remote_administration"):
        remote = rows("remote_administration")
        teamviewer = of(remote, reference["TeamViewerLog"])
        dated = [r for r in teamviewer if "incoming connection" in str(r.get("Text", ""))]
        report(len(dated) == 1 and dated[0].get("Product") == "TeamViewer" and dated[0].get("Line") == 2
               and dated[0].get("TimeAsWritten") == reference["TeamViewerWritten"] and reference["TeamViewerUtc"] in instants_of(dated[0])
               and dated[0].get("TimeZoneAssumed") == "Local"
               # Time is TimeUtc in the current zone: its date the one written, unless lived twice.
               and instant(dated[0].get("Time", "")) == instant(dated[0].get("TimeUtc", ""))
               and (dated[0].get("TimeAlsoPossibleUtc")
                    or str(dated[0].get("Time", "")).startswith(reference["TeamViewerWritten"][:10].replace("/", "-")))
               and "wac-trace-witness continuation" in str(dated[0].get("Text", "")),
               f"remote_administration.json: TeamViewer's witness line, written {reference['TeamViewerWritten']} local, "
               f"{reference['TeamViewerUtc']} as Windows computes it, to the millisecond; its continuation"
               f"{lived_twice_note(dated[0]) if dated else ''}",
               f"remote_administration.json: TeamViewer's witness line not as expected (UTC {reference['TeamViewerUtc']}): {teamviewer[:3]}")
        report(not of(remote, reference["Decoy"]), "remote_administration.json: the decoy TeamViewer's filter does not take, absent",
               "remote_administration.json: the decoy was taken")
        found += check_zone_change_witness(folder, reference, of(remote, reference["ZoneLog"]) if "ZoneLog" in reference else [])
        if "DstLog" in reference:
            found += check_dst_witness(folder, reference, of(remote, reference["DstLog"]))
        else:
            print("  ℹ️ daylight saving witnesses not placed (a zone without daylight saving time)")
    if wanted("ssh") and "SshKeys" in reference:
        # The private keys beside their public halves: only the public taken.
        manifest = json.dumps(load(folder, os.path.join("exhibits", "MANIFEST.json")) or {}).lower()
        ssh_text = json.dumps(rows("ssh"))
        publics = [k for k in reference["SshKeys"] if any(str(r.get("File", "")).lower() == (k + ".pub").lower() for r in rows("ssh"))]
        privates = [k for k in reference["SshKeys"] if json.dumps(k.lower())[1:-1] + '"' in manifest]
        report(len(publics) == 2 and not privates and "never taken" not in ssh_text and "public key" in ssh_text,
               "ssh.json: the 2 public halves of the witness keys converted; their private keys neither in the manifest nor in the JSON",
               f"ssh.json: witness keys not as expected — public halves found {publics}, private keys in the manifest {privates}")
    if wanted("ssh"):
        ssh = of(rows("ssh"), reference["SshLog"])
        report(len(ssh) == 1 and ssh[0].get("TimeUtc") == "2026-11-08T13:03:21.123Z" and "TimeZoneAssumed" not in ssh[0],
               "ssh.json: OpenSSH's witness line, its offset applied (13:03:21.123Z)",
               f"ssh.json: OpenSSH's witness line not as expected: {ssh[:2]}")
        # sshd's own log, provoked: a refused connection, its instant bracketed by
        # the system clock; sshd writes "<pid> yyyy-MM-dd HH:mm:ss.fff", local time.
        if "SshdLog" not in reference:
            print("  ℹ️ sshd's provoked witness not placed (no sshd.exe on this Windows)")
        else:
            refused = [r for r in of(rows("ssh"), reference["SshdLog"]) if "Invalid user wacnobody" in str(r.get("Text", ""))]
            last = refused[-1] if refused else {}
            # The instant WAC gives, or, lived twice, one of those it says beside it.
            within = [u for u in instants_of(last) if reference["SshdBeforeUtc"] <= u <= reference["SshdAfterUtc"]]
            utc = within[0] if within else str(last.get("TimeUtc", ""))
            report(bool(refused) and last.get("Product") == "OpenSSH server" and last.get("TimeZoneAssumed") == "Local"
                   and re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}", str(last.get("TimeAsWritten", "")))
                   and all(re.fullmatch(r"[0-9T:.-]+\.\d{3}Z", u) for u in instants_of(last)) and bool(within),
                   f"ssh.json: the connection sshd refused, written {last.get('TimeAsWritten')} local after its process's "
                   f"identifier, dated {utc}, between {reference['SshdBeforeUtc']} and {reference['SshdAfterUtc']} "
                   f"as the system clock bracketed it, to the millisecond{lived_twice_note(last)}",
                   f"ssh.json: the connection sshd refused not between {reference['SshdBeforeUtc']} and "
                   f"{reference['SshdAfterUtc']}, or not to the millisecond: {refused[-1:] or 'no line'}")
    if wanted("file_transfer"):
        transfer = rows("file_transfer")
        transfer_text = json.dumps(transfer)
        for name, key, secret, kept, form in (("WinSCP.ini", "WinScp", "wac-trace-secret-1", "witness.example", "INI"),
                                              ("sitemanager.xml", "FileZilla", "wac-trace-secret-2", "wac-trace-witness.example", "XML")):
            entry = of(transfer, reference[key])
            report(len(entry) == 1 and entry[0].get("Format") == form and entry[0].get("HasPassword") is True
                   and kept in json.dumps(entry) and secret not in transfer_text,
                   f"file_transfer.json: {name} as {form}, its host kept, its password left out and said",
                   f"file_transfer.json: {name} not as expected, or its password written: {entry[:1]}")
    if wanted("cloud_storage"):
        cloud = of(rows("cloud_storage"), reference["PCloud"])
        report(len(cloud) == 1 and cloud[0].get("Converted") is False and "database" in str(cloud[0].get("Reason", "")),
               "cloud_storage.json: pCloud's witness database listed, not converted",
               f"cloud_storage.json: pCloud's witness database not as expected: {cloud[:1]}")
        if "DriveDecoy" in reference:
            report(not of(rows("cloud_storage"), reference["DriveDecoy"]),
                   "cloud_storage.json: the user's file in Google Drive's cache, a decoy, not taken",
                   "cloud_storage.json: the user's file in Google Drive's cache was taken")
    # One product of each group left, a line or a structure of known content.
    for group, key, product, marker, written in (
            ("antivirus", "Antivirus", "Emsisoft", "detected Trojan.Witness", "2026-11-08 14:03:21"),
            ("messaging", "Messaging", "Zoom", "joined meeting 4242", "2026-11-08 14:03:21")):
        if key not in reference or not wanted(group):
            continue
        entry = [r for r in of(rows(group), reference[key]) if marker in str(r.get("Text", ""))]
        report(len(entry) == 1 and entry[0].get("Product") == product and entry[0].get("TimeAsWritten") == written
               and entry[0].get("TimeZoneAssumed") == "Local",
               f"{group}.json: {product}'s witness line, its time as written, local",
               f"{group}.json: {product}'s witness line not as expected: {of(rows(group), reference[key])[:2]}")
    if "VirtualBox" in reference and wanted("virtualisation"):
        entry = of(rows("virtualisation"), reference["VirtualBox"])
        report(len(entry) == 1 and entry[0].get("Product") == "VirtualBox" and entry[0].get("Format") == "XML"
               and "wac-trace-witness-machine" in json.dumps(entry[0].get("Content")),
               "virtualisation.json: VirtualBox's witness machine as XML, its name kept",
               f"virtualisation.json: VirtualBox's witness machine not as expected: {entry[:1]}")
    if "Vpn" in reference and wanted("vpn"):
        entry = of(rows("vpn"), reference["Vpn"])
        opening = [r for r in entry if "BEGIN PRIVATE KEY" in str(r.get("Text", ""))]
        report(len(opening) == 1 and opening[0].get("HasPassword") is True
               and "wac-trace-secret-4" not in json.dumps(rows("vpn"))
               and any(r.get("Text") == "verb 3" and r.get("Line") == 7 for r in entry),
               "vpn.json: the OpenVPN profile's lines kept, its inline private key left out and said, the lines after it numbered",
               f"vpn.json: the OpenVPN profile not as expected, or its private key written: {entry[:6]}")
    if "Transcript" in reference and wanted("system_traces"):
        entry = of(rows("system_traces"), reference["Transcript"])
        report(any("wac-trace-witness transcript line" in str(r.get("Text", "")) for r in entry)
               and all(r.get("Product") == "PowerShell transcripts" for r in entry),
               f"system_traces.json: the transcript Start-Transcript wrote, its {len(entry)} lines, the witness's among them",
               f"system_traces.json: the witness's transcript not as expected: {entry[:3]}")
    elif wanted("system_traces"):
        print("  ℹ️ PowerShell transcript witness not placed (Start-Transcript failed)")
    if "WacSid" in reference and wanted("application_registry"):
        keys = [k for k in (load(folder, "application_registry.json") or []) if isinstance(k, dict)
                and k.get("SID") == reference["WacSid"] and str(k.get("SIDName", "")).lower() == "wac" and str(k.get("Key", "")).endswith("\\wac-trace-witness")]
        text = json.dumps(load(folder, "application_registry.json") or [])
        def session(product, host):
            return [k for k in keys if k.get("Product") == product and host in json.dumps(k.get("Values"))]
        putty, winscp = session("PuTTY", "putty-witness.example"), session("WinSCP", "winscp-witness.example")
        report(len(putty) == 1 and "HasPassword" not in putty[0] and len(winscp) == 1 and winscp[0].get("HasPassword") is True
               and "wac-trace-secret-3" not in text and bool(winscp[0].get("KeyLastWrite")),
               "application_registry.json: PuTTY's and WinSCP's witness sessions in wac's hive, WinSCP's password left out and said",
               f"application_registry.json: the witness sessions not as expected, or the password written: {keys[:2]}")
    if "Netlogon" not in reference and wanted("server_logs") and is_domain_controller(folder):
        print("  ℹ️ netlogon.log not on this controller, nor written by its debug flags: not confronted")
    if "Netlogon" in reference and wanted("server_logs"):
        entry = of(rows("server_logs"), reference["Netlogon"])
        report(bool(entry) and all(r.get("Product") == "Netlogon" for r in entry)
               # Its text, the time the line begins with taken off or not.
               and any(len(t) >= 10 and (t in reference["NetlogonLastLine"] or reference["NetlogonLastLine"] in t)
                       for t in (str(r.get("Text", "")).strip() for r in entry))
               # Its lines carry no year: dated, an instant would be invented.
               and not any(r.get("TimeUtc") for r in entry),
               f"server_logs.json: the real netlogon.log, {len(entry)} lines, the last one the witness read among them, "
               "none dated (no year written)",
               f"server_logs.json: netlogon.log's line {reference['NetlogonLastLine']!r} not found: {entry[-2:]}")
    if "FormsTable" in reference and wanted("system_traces"):
        table, form = of(rows("system_traces"), reference["FormsTable"]), of(rows("system_traces"), reference["FormFile"])
        report(len(table) == 1 and table[0].get("Product") == "Outlook's forms cache" and table[0].get("Converted") is False
               and "binary" in str(table[0].get("Reason", ""))
               and any("wac-form-witness" in str(r.get("Text", "")) and r.get("Product") == "Outlook's forms cache" for r in form),
               "system_traces.json: Outlook's forms cache, FRMCACHE.DAT listed raw and the form's subfolder read",
               f"system_traces.json: Outlook's forms cache not as expected: {table[:1]} {form[:1]}")
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    if items:
        taken = [i for i in items if str(i.get("SourcePath", "")).lower() == reference["CrashDump"].lower()]
        report(not taken and not of(rows("system_traces"), reference["CrashDump"]),
               "system_traces: the crash dump, off by default, neither collected nor converted",
               "system_traces: the crash dump, off by default, was collected")
    return found


# The tools measured on win11-test (backlog B-077, 2026-11-11), installed,
# their action bracketed by the system clock, then uninstalled: their logs
# stay, and keep the line measured. (group, product, file, time as written,
# instant expected, bracket from, bracket to): the instant within the
# bracket, at the precision written.
THIRD_PARTY_MEASURED = (
    ("remote_administration", "AnyDesk", "ad.trace", "2026-11-11 19:23:27.390",
     "2026-11-11T19:23:27.390Z", "2026-11-11T19:23:25.039Z", "2026-11-11T19:23:46.613Z"),
    ("remote_administration", "RustDesk", "rustdesk_rCURRENT.log", "2026-11-11 20:23:49.070579 +01:00",
     "2026-11-11T19:23:49.070579Z", "2026-11-11T19:23:47.536Z", "2026-11-11T19:24:08.032Z"),
    ("remote_administration", "mRemoteNG", "mRemoteNG.log", "2026-11-11 20:24:14,845",
     "2026-11-11T19:24:14.845Z", "2026-11-11T19:24:13.478Z", "2026-11-11T19:24:38.975Z"),
    # To the second: the instant written, 19:24:46, is the truncated one of 19:24:46.114Z or later.
    ("vpn", "OpenVPN", "wac-measure.log", "2026-11-11 20:24:46",
     "2026-11-11T19:24:46Z", "2026-11-11T19:24:46.000Z", "2026-11-11T19:25:01.577Z"),
    ("vpn", "Tailscale", "tailscale-service-20261111T202502-1794425102.txt", "2026-11-11T20:25:02.820+01:00",
     "2026-11-11T19:25:02.820Z", "2026-11-11T19:25:01.719Z", "2026-11-11T19:25:25.768Z"),
)


def check_third_party_measured(folder):
    """The lines of third-party tools whose time zone was measured (B-077):
    each found again in its group's JSON, dated the instant measured — AnyDesk
    in UTC, RustDesk and Tailscale by the offset written, mRemoteNG and
    OpenVPN local —, within the bracket the system clock gave. A tool whose log
    is not on this machine is said, not failed. Returns the number of failures."""
    found, absent = 0, []
    for group, product, name, written, expected, low, high in THIRD_PARTY_MEASURED:
        if switched_off(folder, group + ".json"):
            continue
        data = load(folder, group + ".json")
        rows = [r for r in (data if isinstance(data, list) else []) if r.get("Product") == product
                and str(r.get("File", "")).lower().endswith("\\" + name.lower())]
        if not rows:
            absent.append(product)
            continue
        line = next((r for r in rows if r.get("TimeAsWritten") == written), {})
        utc = str(line.get("TimeUtc", ""))
        ok = utc == expected and ticks_of(low) <= ticks_of(utc) <= ticks_of(high)
        print(f"  {'✅' if ok else '❌'} {group}.json: {product}'s line written {written!r} "
              + (f"dated {utc}, within {low} - {high} as the system clock bracketed it" if ok
                 else f"expected {expected}, WAC {utc or 'no such line'}"))
        found += 0 if ok else 1
    if absent:
        print(f"  ℹ️  measured third-party logs not on this machine: {absent}")
    return found


def check_server_roles(folder):
    """The roles' files, read by WAC, against what each role says of itself
    through its own tools while it runs (server-roles-witness.ps1): DNS zones,
    records of the witness zone, forwarder and the plug-in value; DHCP scopes,
    leases and callout value, and dhcp.mdb's rows read by dissect.esedb, written
    independently of WAC's ESE reader; Hyper-V machines, their names and disks;
    a certification authority's database, where CertSvc's configuration puts it.
    A role the machine does not hold is skipped, without a failure."""
    path = os.path.join(folder, "reference", "server-roles.json")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8-sig") as f:
        reference = json.load(f)
    found = 0
    def report(ok, success, failure):
        nonlocal found
        print(f"  {'✅' if ok else '❌'} {success if ok else failure}")
        found += 0 if ok else 1
    def as_list(value):
        return value if isinstance(value, list) else [] if value is None else [value]

    # Each role confronted only when its artefact was collected (run-wac-test.sh --only):
    # the witness runs for server_logs too, the certification authority's.
    zones_reference = as_list(reference.get("DnsZones"))
    if zones_reference and not switched_off(folder, "dns_server_zones.json"):
        zones = load(folder, "dns_server_zones.json") or []
        names = {str(z.get("Name")).lower() for z in zones}
        # The server makes 0, 127 and 255.in-addr.arpa itself, in memory: in neither registry nor file.
        kept = [z for z in zones_reference if z.get("ZoneFile")]
        missing = [z["ZoneName"] for z in kept if z["ZoneName"].lower() not in names]
        report(kept and not missing, f"dns_server_zones.json: the {len(kept)} zone(s) with a file the server names",
               f"dns_server_zones.json: zones missing {missing}")
        records = load(folder, "dns_server_records.json") or []
        read = {(str(r.get("Name")).lower(), r.get("Type"), r.get("Ttl")) for r in records
                if str(r.get("Zone")).lower() == "wac-witness.test"}
        # The server's tool names a record relative to its zone; WAC gives the absolute name.
        expected = {("wac-witness.test" if r["Name"] == "@" else str(r["Name"]).lower() + ".wac-witness.test", r["Type"], r["Ttl"])
                    for r in as_list(reference.get("DnsRecords"))}
        report(expected and expected == read,
               f"dns_server_records.json: the {len(expected)} record(s) of the witness zone, type and TTL as the server says",
               f"dns_server_records.json: expected only {sorted(expected - read, key=str)}, read only {sorted(read - expected, key=str)}")
        configuration = json.dumps(load(folder, "dns_server_configuration.json") or [])
        forwarders = as_list(reference.get("DnsForwarders"))
        report(forwarders and all(a in configuration for a in forwarders) and "wac-plugin-witness.dll" in configuration,
               f"dns_server_configuration.json: forwarder(s) {forwarders} and ServerLevelPluginDll",
               f"dns_server_configuration.json: forwarders {forwarders} or ServerLevelPluginDll absent")
        check_dns_debug_log(folder, report)
    else:
        print("  ⏭️  no DNS server on this machine, or dns_server not collected: role not confronted")

    leases_reference = as_list(reference.get("DhcpLeases"))
    if leases_reference and not switched_off(folder, "dhcp_server_leases.json"):
        leases = [l for l in (load(folder, "dhcp_server_leases.json") or []) if l.get("Table") == "ClientTable"]
        by_address = {l.get("Address"): l for l in leases}
        wrong = [l["Address"] for l in leases_reference
                 if str(by_address.get(l["Address"], {}).get("ClientId")).lower() != l["ClientId"].lower()
                 or str(by_address.get(l["Address"], {}).get("HostName")).lower() != l["HostName"].lower()]
        wrong += [l["Address"] for l in leases_reference if l.get("ExpiresUtc")
                  and not str(by_address.get(l["Address"], {}).get("LeaseTerminatesUtc")).startswith(l["ExpiresUtc"])]
        report(not wrong, f"dhcp_server_leases.json: the {len(leases_reference)} lease(s) the server names, client, host and expiry as it says",
               f"dhcp_server_leases.json: wrong or missing {wrong}")
        scopes = load(folder, "dhcp_server_scopes.json") or []
        scope_keys = {(s.get("Address"), s.get("Name")) for s in scopes}
        missing = [s["ScopeId"] for s in as_list(reference.get("DhcpScopes")) if (s["ScopeId"], s["Name"]) not in scope_keys]
        report(not missing, "dhcp_server_scopes.json: the server's scopes, address and name",
               f"dhcp_server_scopes.json: missing {missing}")
        report("wac-callout-witness.dll" in json.dumps(load(folder, "dhcp_server_configuration.json") or []),
               "dhcp_server_configuration.json: CalloutDlls", "dhcp_server_configuration.json: CalloutDlls absent")
        check_dhcp_database(folder, leases, report)
        check_dhcp_audit_logs(folder, report)
    else:
        print("  ⏭️  no DHCP server on this machine, or dhcp_server not collected: role not confronted")

    if reference.get("RdsLicensingDatabase") and not switched_off(folder, "rdp_server.json"):
        listing = os.path.join(folder, store_folder(folder), "LIST.txt")
        with open(listing, encoding="utf-8-sig", errors="replace") as f:
            taken = "\\lserver\\tlslic.edb" in f.read().lower()
        report(taken, "exhibits: TLSLic.edb of the licensing server", "exhibits: TLSLic.edb of the licensing server absent")

    # A certification authority (server_logs, certificate_authority): its database
    # taken and listed, not converted, where CertSvc's configuration puts it.
    if reference.get("CertificationAuthorityDatabase") and not switched_off(folder, "server_logs.json"):
        database = reference["CertificationAuthorityDatabase"].lower()
        rows = [r for r in (load(folder, "server_logs.json") or []) if str(r.get("File", "")).lower() == database]
        report(len(rows) == 1 and rows[0].get("Product") == "Certification authority" and rows[0].get("Converted") is False
               and "database" in str(rows[0].get("Reason", "")),
               f"server_logs.json: the certification authority's database ({reference['CertificationAuthorityDatabase']}) taken, listed, not converted",
               f"server_logs.json: the certification authority's database not as expected: {rows[:1]}")

    machines_reference = as_list(reference.get("HyperVMachines"))
    if machines_reference and not switched_off(folder, "hyperv_machines.json"):
        entries = load(folder, "hyperv_machines.json") or []
        machines = {str(m.get("Id")).lower(): m for m in entries}
        wrong = []
        for machine in machines_reference:
            read = machines.get(machine["Id"].lower())
            if (read is None or not any(s.get("Value") == machine["Name"] for s in read.get("Strings") or [])
                    or {d.lower() for d in as_list(machine.get("Disks")) if d} - {str(d).lower() for d in read.get("DiskFiles") or []}):
                wrong.append(machine["Name"])
        kept = [m for m in entries if m.get("Kind") != "Snapshot"]
        report(len(kept) == len(machines_reference), f"hyperv_machines.json: {len(kept)} machine(s), no other configuration taken for one",
               f"hyperv_machines.json: {len(kept)} machine(s) for {len(machines_reference)}: {[m.get('File') for m in kept]}")
        report(not wrong, f"hyperv_machines.json: the {len(machines_reference)} machine(s) Hyper-V names, one kept elsewhere among them, identifier, name and disks",
               f"hyperv_machines.json: wrong or missing {wrong}")
    else:
        print("  ⏭️  no Hyper-V on this machine: role not confronted")
    return found

def check_dns_debug_log(folder, report):
    """The witness's query in the debug log, and each dated line of the raw log with its record."""
    records = load(folder, "dns_server_log.json") or []
    report(any(r.get("QuestionName") == "host1.wac-witness.test" and r.get("RemoteAddress") == "127.0.0.1" for r in records),
           "dns_server_log.json: the witness's query, its name and client",
           "dns_server_log.json: the witness's query absent")
    logs = glob.glob(os.path.join(folder, store_folder(folder), "**", "dns", "dns.log"), recursive=True)
    if not logs:
        report(False, "", "dns.log: not in the store")
        return
    with open(logs[0], encoding="latin-1") as f:
        lines = sum(1 for line in f if line[:1].isdigit() and "/" in line[:10] and len(line.split()) >= 3)
    report(len(records) == lines, f"dns_server_log.json: the {lines} dated line(s) of the debug log, each with its record",
           f"dns_server_log.json: {len(records)} record(s) for {lines} dated line(s)")

def check_user_access_clients(clients, mine_clients, names, holding, filetime, address, report):
    """CLIENTS against WAC's rows: each row of the reference with its role, account, address, first date and
    days; the databases that hold rows, under their names; the witness's own connection."""
    # A row is matched by its role, account, address and first date, not by its database: on Server 2016 every
    # stop of the service moves Current.mdb's rows into a new database, the witness's own stop among them.
    # Current.mdb and a past period's database may hold the same row, each its own counts: the reference's rows,
    # largest count first, each take the smallest of WAC's rows that holds at least as many accesses.
    def key(role, user, where, inserted):
        return (role.strip("{}").lower(), (user or "").lower(), where, inserted)
    rows = {}
    for r in mine_clients:
        rows.setdefault(key(r.get("RoleGuid", ""), r.get("AuthenticatedUserName"), r.get("Address"), r.get("InsertDateUtc", "")[:19]), []).append(r)
    wrong = []
    for c in sorted(clients, key=lambda c: -(c.get("TotalAccesses") or 0)):
        k = key(str(c.get("RoleGuid")), c.get("AuthenticatedUserName"), address(c.get("Address")), filetime(c.get("InsertDate")))
        days = {int(name[3:]): count for name, count in c.as_dict().items() if re.fullmatch(r"Day\d+", name) and count}
        def holds(r):
            theirs = {d["DayOfYear"]: d["Accesses"] for d in r.get("Days", [])}
            return r.get("TotalAccesses", 0) >= c.get("TotalAccesses") and all(theirs.get(d, 0) >= n for d, n in days.items())
        candidates = sorted((r for r in rows.get(k, []) if holds(r)), key=lambda r: r.get("TotalAccesses", 0))
        if not candidates:
            wrong.append(f"{k}: absent or fewer accesses, WAC {[(r.get('Database'), r.get('TotalAccesses')) for r in rows.get(k, [])]}, dissect {c.get('TotalAccesses')} {days}")
            continue
        r = candidates[0]
        rows[k].remove(r)
        if r.get("RoleName") != names.get(k[0]):
            wrong.append(f"{k}: WAC {r.get('RoleName')!r}, dissect {names.get(k[0])!r}")
    report(clients and not wrong, f"user_access_log.json: the {len(clients)} row(s) of CLIENTS, role, account, address, first date and days, as dissect.esedb reads them",
           f"user_access_log.json: {len(wrong)} difference(s) for {len(clients)} row(s): {wrong[:3]}")
    # The databases that hold a row, under their names as the folder gives them, a name without extension among them.
    # Both collections read the files of the reference: the harness starts the service again only after the
    # separate one, whose restart moved Current.mdb's rows to another database on Server 2016 and lost them on
    # Server 2012 R2.
    theirs = {str(r.get("Database", "")).lower() for r in mine_clients}
    unread = holding - theirs
    report(holding and not unread, f"user_access_log.json: the {len(holding)} database(s) holding rows, under their names {sorted(ascii(n) for n in holding)[:4]}",
           f"user_access_log.json: database(s) holding rows not read: {sorted(ascii(n) for n in unread)[:4]}")
    witness = [r for r in mine_clients if r.get("Address") in ("127.0.0.1", "::1") and "wac" in r.get("AuthenticatedUserName", "").lower()]
    dated = [d for r in witness for d in r.get("Days", []) if d.get("Date") == r.get("LastAccessUtc", "")[:10]]
    report(witness and dated, "user_access_log.json: the witness's own connection, with the day of its last access",
           f"user_access_log.json: the witness's connection not found or undated: {witness[:1]}")


def check_user_access_log(folder):
    """user_access_log.json against the databases as the service left them when
    stopped, read by dissect.esedb: every row of ROLE_ACCESS; every row of CLIENTS
    with its role, account, address, first date and days, the witness's connection
    among them, the roles' names, every database holding rows under its name — or,
    where Windows recorded no client, none written; the machine's identity. On a
    machine without the service: skipped."""
    path = os.path.join(folder, "reference", "user-access-log.zip")
    if not os.path.exists(path):
        print("  ⏭️  user_access_log.json: no reference (no service on this machine): not confronted")
        return 0
    venv = glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "ese-venv",
                                  "lib", "python*", "site-packages"))
    sys.path.extend(p for p in venv if p not in sys.path)
    try:
        from dissect.esedb import EseDB
    except ImportError:
        print("  ⏭️  dissect.esedb not installed: user_access_log.json not confronted")
        return 0
    import io, zipfile
    mine = load(folder, "user_access_log.json") or []
    found = 0
    def report(ok, success, failure):
        nonlocal found
        print(f"  ✅ {success}" if ok else f"  ❌ {failure}")
        found += not ok
    def filetime(value):
        return (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=value // 10)).strftime("%Y-%m-%dT%H:%M:%S")
    def address(value):
        return ".".join(str(b) for b in value) if len(value) == 4 else ipaddress.ip_address(value).compressed
    def stored_name(entry):
        # The witness stores a name it cannot zip, three random UTF-16 units on Server 2016, as "u-" and their hex.
        return "".join(chr(int(u, 16)) for u in entry[2:].split("-")) if entry.startswith("u-") else entry
    clients, role_access, names, holding = [], [], {}, set()
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            try:
                database = EseDB(io.BytesIO(z.read(name)))
            except Exception:
                continue
            tables = {t.name for t in database.tables()}
            if "ROLE_IDS" in tables:
                names = {str(r.get("RoleGuid")).lower(): r.get("RoleName") for r in database.table("ROLE_IDS").records()}
                identity = next(iter(database.table("SYSTEM_IDENTITY").records()))
            if "ROLE_ACCESS" in tables:
                role_access.extend(database.table("ROLE_ACCESS").records())
            if "CLIENTS" in tables:
                rows_here = list(database.table("CLIENTS").records())
                clients.extend(rows_here)
                if rows_here:
                    holding.add(stored_name(name).lower())
    # ROLE_ACCESS, a role's first and last use: by role and first use, whichever database holds them, and a
    # last use at least the reference's. The reference is copied after the main collection, the service then
    # started again: a later collection (the separate one) finds the same row used since (Server 2022
    # controller, 2026-11-07: 14:53:29 in the reference, 15:41:42 at that collection). Each row of the
    # reference, latest first, takes the earliest of WAC's rows that is not older, as for CLIENTS.
    seen = {}
    for r in mine:
        if r.get("Table") == "ROLE_ACCESS":
            seen.setdefault((r.get("RoleGuid", "").strip("{}").lower(), r.get("FirstSeenUtc", "")[:19]), []).append(r.get("LastSeenUtc", "")[:19])
    uses = sorted(((str(r.get("RoleGuid")).lower(), filetime(r.get("FirstSeen")), filetime(r.get("LastSeen"))) for r in role_access),
                  key=lambda u: u[2], reverse=True)
    unread = []
    for role, first, last in uses:
        later = sorted(l for l in seen.get((role, first), []) if l >= last)
        if later:
            seen[(role, first)].remove(later[0])
        else:
            unread.append((role, first, last))
    report(not unread, f"user_access_log.json: the {len(uses)} row(s) of ROLE_ACCESS, role, first and last use",
           f"user_access_log.json: ROLE_ACCESS row(s) not read: {sorted(unread)[:3]}")
    mine_clients = [r for r in mine if r.get("Table") == "CLIENTS"]
    if not clients:
        # Measured on Server 2012 R2: CLIENTS stays empty, the witness's connection included. Nothing then to
        # confront, but WAC must not invent a row either.
        report(not mine_clients, "user_access_log.json: no CLIENTS row in the databases (Windows recorded none), none written",
               f"user_access_log.json: {len(mine_clients)} CLIENTS row(s) written, the databases hold none")
        print("  ℹ️  user_access_log.json: the witness's connection is not in CLIENTS on this machine: not confronted")
    else:
        check_user_access_clients(clients, mine_clients, names, holding, filetime, address, report)
    machine = [r for r in mine if r.get("Table") == "SYSTEM_IDENTITY"]
    report(machine and machine[0].get("SystemDNSHostName") == identity.get("SystemDNSHostName"), f"user_access_log.json: the machine's identity, {identity.get('SystemDNSHostName')}",
           f"user_access_log.json: identity {machine[:1]}")
    return found


def check_dhcp_database(folder, leases, report):
    """dhcp.mdb's ClientTable read by dissect.esedb against WAC's leases."""
    venv = glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "ese-venv",
                                  "lib", "python*", "site-packages"))
    sys.path.extend(p for p in venv if p not in sys.path)
    try:
        from dissect.esedb import EseDB
    except ImportError:
        print("  ⏭️  dissect.esedb not installed: dhcp.mdb not confronted")
        return
    store = os.path.join(folder, store_folder(folder))
    databases = glob.glob(os.path.join(store, "**", "dhcp.mdb"), recursive=True)
    if not databases:
        report(False, "", "dhcp.mdb: not in the store")
        return
    with open(databases[0], "rb") as f:
        rows = list(EseDB(f).table("ClientTable").records())
        def dotted(row):
            value = row.get("IpAddress") & 0xFFFFFFFF
            return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))
        independent = {dotted(row) for row in rows}
    read = {l.get("Address") for l in leases}
    if not independent:
        # A database whose rows are all still in its transaction logs (a new
        # server: measured on srv2025-test, 2026-11-17): dissect reads the file
        # without replaying them, WAC replays them. The server's own listing,
        # checked above, is then the independent reference.
        print(f"  ⏭️  dhcp.mdb: dissect reads no ClientTable row — its rows are still in the transaction logs, "
              f"which dissect does not replay; WAC's {len(read)} lease(s) confronted with the server's listing")
        return
    report(independent <= read,
           f"dhcp.mdb: the {len(independent)} ClientTable row(s) dissect reads are among WAC's {len(read)}",
           f"dhcp.mdb: dissect reads {sorted(independent)}, WAC {sorted(read, key=str)}")

def check_dhcp_audit_logs(folder, report):
    """Every event line of the raw audit logs in the store has its record."""
    store = os.path.join(folder, store_folder(folder))
    lines = 0
    for path in glob.glob(os.path.join(store, "**", "Dhcp*SrvLog-*.log"), recursive=True):
        with open(path, encoding="latin-1") as f:
            lines += sum(1 for line in f if line.split(",", 1)[0].isdigit() and "," in line)
    records = load(folder, "dhcp_server_log.json") or []
    report(lines > 0 and len(records) == lines, f"dhcp_server_log.json: {lines} event line(s) of the audit logs, each with its record",
           f"dhcp_server_log.json: {len(records)} record(s) for {lines} event line(s)")

def check_active_directory(folder):
    """ntds.dit, read by WAC in its copy, against what the directory says of
    itself through its own tools while it runs (active-directory-witness.ps1):
    every object of every naming context with its name, classes, SID, account
    and dates; the witness's privileged membership, delegations and SPN; a
    membership removed and an object deleted, with their dates; the changes
    of three objects' attributes, date and controller of origin; the
    replication right granted on the domain. And no attribute holding a
    secret among what is written. On a machine that is no controller: skipped."""
    path = os.path.join(folder, "reference", "active-directory.json")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8") as f:
        reference = json.load(f)
    found = 0
    def report(ok, success, failure):
        nonlocal found
        print(f"  {'✅' if ok else '❌'} {success if ok else failure}")
        found += 0 if ok else 1
    objects = load(folder, "active_directory_objects.json") or []
    links = load(folder, "active_directory_links.json") or []
    changes = load(folder, "active_directory_replication.json") or []
    descriptors = load(folder, "active_directory_security_descriptors.json") or []
    def guid(text):
        return (text or "").strip("{}").lower()
    # Every object of the directory, by its identity.
    mine = {guid(o.get("ObjectGUID")): o for o in objects}
    theirs = reference["objects"]
    absent = [t["dn"] for t in theirs if guid(t["guid"]) not in mine]
    report(not absent, f"active_directory_objects.json: the {len(theirs)} object(s) the directory lists, all there ({len(objects)} written)",
           f"active_directory_objects.json: {len(absent)} of {len(theirs)} absent: {absent[:3]}")
    wrong = []
    # A later collection may read a directory that has moved on since the references
    # (measured: SDProp set wacpw's adminCount 20 minutes into a cycle). Such a field
    # is left out only if the directory's own metadata dates its change after them.
    taken_at = reference.get("takenAt", "9999")
    moved_on = {(guid(c.get("ObjectGUID")), c.get("Attribute")) for c in changes if c.get("ChangedUtc", "")[:19] >= taken_at}
    attribute_of = {"account": "sAMAccountName", "control": "userAccountControl", "adminCount": "adminCount", "spn": "servicePrincipalName"}
    left_out = []
    for t in theirs:
        o = mine.get(guid(t["guid"]))
        if not o:
            continue
        def differs(name, ours, its):
            if ours == its:
                return
            if (guid(t["guid"]), attribute_of.get(name)) in moved_on:
                left_out.append(f"{t['dn']} {name}")
            else:
                wrong.append(f"{t['dn']} {name}: WAC {ours!r}, directory {its!r}")
        def as_list(v):
            return sorted(v if isinstance(v, list) else [v] if v not in (None, "") else [])
        differs("dn", o.get("DistinguishedName", "").lower(), t["dn"].lower())
        if t["class"] not in as_list(o.get("ObjectClass")):
            wrong.append(f"{t['dn']} class: WAC {o.get('ObjectClass')!r}, directory {t['class']!r}")
        differs("sid", o.get("ObjectSid"), t.get("sid") or None)
        differs("account", o.get("SAMAccountName"), t.get("account") or None)
        differs("control", o.get("UserAccountControl"), t.get("control"))
        differs("adminCount", o.get("AdminCount"), t.get("adminCount"))
        differs("spn", as_list(o.get("ServicePrincipalName")), as_list(t.get("spn")))
        differs("sidHistory", as_list(o.get("SIDHistory")), as_list(t.get("sidHistory")))
        differs("created", o.get("WhenCreatedUtc", "")[:19], t["created"])
    report(not wrong, f"active_directory_objects.json: name, classes, SID, account, control, adminCount, SPN and creation identical for the {len(theirs)} object(s)",
           f"active_directory_objects.json: {len(wrong)} difference(s): {wrong[:4]}")
    if left_out:
        print(f"  ℹ️  active_directory_objects.json: {len(left_out)} field(s) changed in the directory after the references, by its own metadata: {left_out[:4]}")
    histories = [t for t in reference["objects"] if t.get("sidHistory")]
    if histories:
        report(not [w for w in wrong if " sidHistory:" in w], f"active_directory_objects.json: the sIDHistory of {len(histories)} object(s), as the directory gives it",
               "active_directory_objects.json: sIDHistory differs")
    else:
        print("  ⏭️  active_directory_objects.json: no sIDHistory in this directory: not confronted")
    # The witnesses.
    witness = reference["witness"]
    user = mine.get(guid(witness["guid"]), {})
    delegated = user.get("MsDSAllowedToDelegateTo")
    report(delegated == witness["delegateTo"], f"witness: delegation to {witness['delegateTo']}", f"witness: delegation {delegated!r}")
    if witness["resourceBased"]:
        report("MsDSAllowedToActOnBehalfOfOtherIdentitySdId" in user, "witness: resource-based delegation, its descriptor named",
               "witness: resource-based delegation absent")
    else:
        print("  ⏭️  witness: resource-based delegation, not in this schema (before Server 2012): not confronted")
    member = [l for l in links if l.get("Attribute") == "member" and l.get("Target", "").lower() == user.get("DistinguishedName", "?").lower()]
    held = {l["Object"].lower(): l for l in member}
    privileged = held.get(witness["privilegedGroup"].lower())
    report(privileged is not None and "Removed" not in privileged, f"witness: member of {witness['privilegedGroup']}", f"witness: memberships {sorted(held)}")
    removed = held.get(witness["removedGroup"].lower())
    report(removed is not None and removed.get("RemovedUtc", "")[:19] == witness["removedAt"],
           f"witness: membership removed at {witness['removedAt']}", f"witness: removed membership {removed!r}, expected at {witness['removedAt']}")
    deleted = mine.get(guid(witness["deletedGuid"]), {})
    report(deleted.get("IsDeleted") is True and deleted.get("Name", "").startswith(witness["deletedName"] + "\n")
           and deleted.get("LastKnownParent", "").lower() == witness["deletedParent"].lower(),
           f"witness: {witness['deletedName']} deleted, its last name and parent kept",
           f"witness: deleted object {deleted.get('IsDeleted')!r} {deleted.get('Name')!r} {deleted.get('LastKnownParent')!r}")
    # Replication metadata, attribute by attribute.
    ours = {(c.get("DistinguishedName", "").lower(), c.get("Attribute")): c for c in changes}
    wrong = []
    for t in reference["replication"]:
        c = ours.get((t["object"].lower(), t["attribute"]))
        if not c:
            wrong.append(f"{t['object']} {t['attribute']}: absent")
        elif (c.get("ChangedUtc", "")[:19], c.get("Version"), guid(c.get("OriginatingInvocationId")), c.get("OriginatingUsn")) \
                != (t["changed"], t["version"], guid(t["invocation"]), t["usn"]):
            wrong.append(f"{t['object']} {t['attribute']}: WAC {c}, directory {t}")
    report(not wrong, f"active_directory_replication.json: date, version, controller and USN of the {len(reference['replication'])} change(s) read from the directory",
           f"active_directory_replication.json: {len(wrong)} difference(s): {wrong[:3]}")
    named = [c for c in changes if c.get("OriginatingServer")]
    report(len(named) == len(changes), f"active_directory_replication.json: the controller of origin named on all {len(changes)} row(s)",
           f"active_directory_replication.json: {len(changes) - len(named)} row(s) of {len(changes)} without a server")
    # Each controller of origin, by the directory's own list of them.
    names = {guid(c["invocation"]): c["name"].lower() for c in reference["controllers"]}
    misnamed = [c for c in changes if guid(c.get("OriginatingInvocationId")) in names
                and names[guid(c.get("OriginatingInvocationId"))] not in c.get("OriginatingServer", "").lower()]
    report(not misnamed, f"active_directory_replication.json: the server of each of the {len(names)} controller(s) as the directory lists them",
           f"active_directory_replication.json: {len(misnamed)} row(s) with the wrong server: {misnamed[:2]}")
    if len(names) > 1:
        origins = {guid(t["invocation"]) for t in reference["replication"]}
        report(len(origins) > 1, f"active_directory_replication.json: changes of {len(origins)} controllers among the objects compared",
               "active_directory_replication.json: the reference has one controller of origin although the domain has several")
    # The right a DCSync needs, granted on the domain.
    root = mine.get(guid(witness["domainGuid"]), {})
    descriptor = next((d for d in descriptors if d.get("SdId") == root.get("NTSecurityDescriptorSdId")), {})
    granted = [a for a in descriptor.get("Dacl", []) if a.get("Type") == "AllowObject" and a.get("Sid") == witness["sid"]
               and guid(a.get("ObjectType")) == guid(witness["replicationRight"])]
    report(bool(granted), "witness: replication right on the domain's root, in its descriptor", f"witness: right absent from descriptor {root.get('NTSecurityDescriptorSdId')!r}")
    # Nothing of the secrets.
    SECRETS = ("UnicodePwd", "DBCSPwd", "NtPwdHistory", "LmPwdHistory", "SupplementalCredentials", "PekList",
               "CurrentValue", "PriorValue", "TrustAuthIncoming", "TrustAuthOutgoing", "MsDSManagedPassword",
               "MsFVERecoveryPassword", "MsMcsAdmPwd", "MsLAPSPassword", "MsLAPSEncryptedPassword")
    keys = {k for o in objects for k in o}
    leaked = sorted(keys.intersection(SECRETS))
    report(not leaked, f"active_directory_objects.json: none of the {len(SECRETS)} attributes holding a secret among its {len(keys)} field(s)",
           f"active_directory_objects.json: secrets written: {leaked}")
    return found


def check_controller_events(folder):
    """The events a controller adds, read by WAC in its raw copies of the logs,
    against what Get-WinEvent reads of them on the running system: each trace of
    the directory's witnesses (4720, 4726, 4728, 4729), by record, with its date;
    the witness's entry into Domain Admins by its SIDs; the latest Kerberos and
    directory-access event, and of the Directory Service and DFS Replication
    channels; the 4662 of a replication requested by DirSync. It uses
    DS-Replication-Get-Changes, not Get-Changes-All: a real DCSync has no witness."""
    if not is_domain_controller(folder):
        return 0
    path = os.path.join(folder, "reference", "active-directory.json")
    events = load(folder, "events.json")
    if not os.path.exists(path) or not events:
        print("  ⏭️  events.json: on a controller, without the directory reference or the events: its events not confronted")
        return 0
    with open(path, encoding="utf-8") as f:
        reference = json.load(f)
    by_record = {(e.get("EvtSystemChannel"), e.get("EvtSystemEventRecordId")): e for e in events}
    # WAC reads the disk and never makes Windows flush: a record past the last one
    # of its log was not written yet when a collection followed within seconds
    # (measured: 4 s). It is said, and found by the later collection; a record
    # missing inside the range stays a failure.
    last_record = {}
    for channel, record in by_record:
        if record is not None and record > last_record.get(channel, -1):
            last_record[channel] = record
    unwritten = set()
    def mismatches(expected):
        wrong = []
        for r in expected:
            mine = by_record.get((r["log"], r["recordId"]))
            if not mine and r["recordId"] > last_record.get(r["log"], -1):
                unwritten.add(r["recordId"])
            elif not mine:
                wrong.append(f"{r['log']} record {r['recordId']} (event {r['id']}): absent")
            elif mine.get("EvtSystemEventID") != r["id"] or mine.get("EvtSystemTimeCreated") != r["time"]:
                wrong.append(f"{r['log']} record {r['recordId']}: event {mine.get('EvtSystemEventID')} at {mine.get('EvtSystemTimeCreated')}, Get-WinEvent {r['id']} at {r['time']}")
        return wrong
    found = 0
    witness_events = reference.get("witnessEvents") or []
    kept = {e["id"] for e in witness_events}
    if {4720, 4726, 4728, 4729} - kept:
        print(f"  ⏭️  events.json: the witnesses' events {sorted({4720, 4726, 4728, 4729} - kept)} no longer in the Security log (rolled over): not confronted")
    wrong = mismatches(witness_events)
    print(f"  {'❌' if wrong else '✅'} events.json: " + (str(wrong[:3]) if wrong else f"the {len(witness_events)} event(s) of the directory's witnesses, by record and date, as Get-WinEvent reads them"))
    found += bool(wrong)
    wrong = mismatches(reference.get("controllerEvents") or [])
    print(f"  {'❌' if wrong else '✅'} events.json: " + (str(wrong[:3]) if wrong else f"the latest of {sorted({(e['log'], e['id']) for e in reference.get('controllerEvents') or [] if e['recordId'] not in unwritten})}, as Get-WinEvent reads it"))
    found += bool(wrong)
    if 4728 in kept:
        def fields(event):
            return {d.get("Name"): d.get("Value") for d in event.get("EvtEventData") or [] if isinstance(d, dict)}
        entered = [e for e in events if e.get("EvtSystemEventID") == 4728 and fields(e).get("MemberSid") == reference["witness"]["sid"]
                   and (fields(e).get("TargetSid") or "").endswith("-512")]
        print(f"  {'✅' if entered else '❌'} events.json: the witness's entry into Domain Admins (4728), " + ("member's and group's SIDs in the event" if entered else "not found with its SIDs"))
        found += not entered
    # What shows a replication asked for: the right, on the domain's root. Get-Changes
    # by the witness's own search; Get-Changes-All, a DCSync's, by a second controller.
    for key, right, label, absent in (("replicationEvent", "1131f6aa", "the replication requested", "left no 4662 (audit off?)"),
                                      ("fullReplicationEvent", "1131f6ad", "a real replication, by a second controller", "none in the log (a lone controller?)")):
        requested = reference.get(key)
        if not requested:
            print(f"  ⏭️  events.json: {label}: {absent}: not confronted")
            continue
        wrong = mismatches([requested])
        if requested["recordId"] in unwritten:
            print(f"  ⏭️  events.json: record {requested['recordId']} of {requested['log']} not on the disk yet at this collection (last one {last_record.get(requested['log'])}): {label} not confronted here")
            continue
        mine = json.dumps(by_record.get((requested["log"], requested["recordId"]), {})).lower()
        if not wrong and not (right in mine and reference["witness"]["domainGuid"].lower() in mine):
            wrong = [f"record {requested['recordId']}: the right or the domain's GUID missing"]
        print(f"  {'❌' if wrong else '✅'} events.json: " + (str(wrong[:3]) if wrong else f"{label} (4662), its right on the domain's root, as Get-WinEvent reads it"))
        found += bool(wrong)
    return found


def check_group_policies(folder):
    """SYSVOL, read by WAC in its copy, against the directory's own tools
    (active-directory-witness.ps1): every policy Get-GPO lists with its versions,
    its name in the directory, its registry values as Get-GPRegistryValue gives
    them; the witness policy's startup script, immediate task and link; a
    preference's password reported, its value nowhere in the output."""
    path = os.path.join(folder, "reference", "active-directory.json")
    if not os.path.exists(path):
        # The witnesses run with active_directory: --only=group_policies alone
        # would otherwise look like a pass with nothing confronted. An empty file is
        # a machine with no policy to read, a workstation: nothing to say.
        if load(folder, "group_policies.json"):
            print("  ⏭️  group_policies.json: no directory reference (--only without active_directory): not confronted")
        return 0
    with open(path, encoding="utf-8") as f:
        reference = json.load(f)
    found = 0
    def report(ok, success, failure):
        nonlocal found
        print(f"  {'✅' if ok else '❌'} {success if ok else failure}")
        found += 0 if ok else 1
    rows = load(folder, "group_policies.json") or []
    mine = {(r.get("Id") or "").strip("{}").lower(): r for r in rows if r.get("Id")}
    theirs = reference["policies"]
    absent = [t["id"] for t in theirs if t["id"].lower() not in mine]
    report(not absent and len(mine) == len(theirs), f"group_policies.json: the {len(theirs)} policies Get-GPO lists, no more",
           f"group_policies.json: {len(mine)} policies, Get-GPO {len(theirs)}, absent {absent[:3]}")
    wrong = []
    for t in theirs:
        r = mine.get(t["id"].lower(), {})
        version = (t["userVersion"] << 16) + t["computerVersion"]
        if r.get("Version") != str(version):
            wrong.append(f"{t['name']}: version {r.get('Version')!r}, Get-GPO {version}")
    report(not wrong, f"group_policies.json: the version of each policy, as Get-GPO gives it from SYSVOL", f"group_policies.json: {wrong[:3]}")
    objects = load(folder, "active_directory_objects.json") or []
    named = {(o.get("Name") or "").strip("{}").lower(): o.get("DisplayName") for o in objects}
    wrong = [f"{t['id']}: {named.get(t['id'].lower())!r}, Get-GPO {t['name']!r}" for t in theirs if named.get(t["id"].lower()) != t["name"]]
    report(not wrong, "active_directory_objects.json: the name of each policy, as Get-GPO gives it", f"active_directory_objects.json: {wrong[:3]}")
    witness = reference["policyWitness"]
    policy = mine.get(witness["id"].lower(), {})
    value = next((v for v in policy.get("RegistryValues", []) if v.get("Value") == witness["valueName"]), {})
    report(value.get("Data") == witness["valueData"] and value.get("Scope") == "Machine" and value.get("Key", "").lower() == witness["key"].lower(),
           f"witness policy: {witness['valueName']} = {witness['valueData']}, as Get-GPRegistryValue gives it",
           f"witness policy: registry value {value!r}, expected {witness}")
    script = next((s for s in policy.get("Scripts", []) if s.get("Event") == "Startup"), {})
    report(script.get("CommandLine") == witness["script"] and script.get("Parameters") == witness["scriptParameters"],
           f"witness policy: startup script {witness['script']}", f"witness policy: script {script!r}")
    task = next((t for t in policy.get("ScheduledTasks", []) if t.get("Name") == witness["task"]), {})
    report(task.get("Kind") == "ImmediateTaskV2" and task.get("Command") == witness["taskCommand"],
           f"witness policy: immediate task {witness['task']}, {witness['taskCommand']}", f"witness policy: task {task!r}")
    stored = policy.get("StoredPasswords", [])
    report([s.get("Element") for s in stored] == [witness["storedAccount"]],
           f"witness policy: the password stored for {witness['storedAccount']} reported", f"witness policy: stored passwords {stored!r}")
    with open(os.path.join(folder, "group_policies.json"), encoding="utf-8", errors="replace") as f:
        text = f.read()
    report(witness["storedValue"] not in text, "group_policies.json: the stored password's value written nowhere", "group_policies.json: the stored password's value is written")
    domain = next((o for o in objects if o.get("DistinguishedName", "").lower() == witness["domain"].lower()), {})
    report(witness["id"].lower() in (domain.get("GPLink") or "").lower(), "active_directory_objects.json: the witness policy's link on the domain, in gPLink",
           f"active_directory_objects.json: gPLink {domain.get('GPLink')!r}")
    return found


def check_web_server(folder):
    """IIS against what appcmd — IIS's own tool, not the file WAC reads —
    lists (place-file-artefacts.ps1, on a server): the sites with their
    root's physical path as written, the pools and their identity, the global
    modules, the witness module among them; the request of the witness page
    in web_server_logs.json with its token, status 200 and its instant in UTC
    within two minutes of the harness's; the page in the exhibit store with
    its SHA-256; the site's web.config connection strings, the database it
    names outside the site taken, and the accounts of both witness
    databases, written on the host (reference/web-accounts.txt). On a
    workstation, IIS is not installed: skipped."""
    found = 0
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = [l.rstrip("\r\n") for l in f]
    def values(key):
        return [l[len(key) + 1:].split("|") for l in lines if l.startswith(key + "=")]
    sites, pools, modules = values("iissite"), values("iispool"), values("iismodule")
    if skipped_unplaced(folder, "web_server", sites):
        return 0
    if not sites:
        return 0
    def report(ok, success, failure):
        nonlocal found
        print(f"  {'✅' if ok else '❌'} {success if ok else failure}")
        found += 0 if ok else 1
    mine = load(folder, "web_server_sites.json") or []
    def root_path(site):
        for a in site.get("Applications") or []:
            if a.get("Path") == "/":
                for d in a.get("VirtualDirectories") or []:
                    if d.get("Path") == "/":
                        # appcmd gives the path with its variables expanded
                        # (%SystemDrive%): WAC's resolved one, else as written.
                        return d.get("PhysicalPathResolved") or d.get("PhysicalPath", "")
        return ""
    theirs = {(i, n, p) for i, n, p in sites}
    ours = {(s.get("Id", ""), s.get("Name", ""), root_path(s)) for s in mine if isinstance(s, dict)}
    report(ours == theirs, f"web_server_sites.json: the {len(theirs)} site(s) appcmd lists, id, name and root's physical path resolved",
           f"web_server_sites.json: WAC only {sorted(ours - theirs)[:2]}, appcmd only {sorted(theirs - ours)[:2]}")
    mine = load(folder, "web_server_application_pools.json") or []
    ours = {p.get("Name") for p in mine if isinstance(p, dict)}
    identities = {p.get("Name"): (p.get("ProcessModel") or {}).get("IdentityType") for p in mine if isinstance(p, dict)}
    # appcmd gives the identity even when IIS keeps its default unwritten: compared where WAC read one.
    wrong = [(n, t, identities.get(n)) for n, t in pools if identities.get(n) and identities.get(n) != t]
    report(ours == {n for n, _ in pools} and not wrong,
           f"web_server_application_pools.json: the {len(pools)} pool(s) appcmd lists, identities as written",
           f"web_server_application_pools.json: WAC {sorted(ours)[:3]}, appcmd {sorted(n for n, _ in pools)[:3]}, identities {wrong[:2]}")
    mine = load(folder, "web_server_modules.json") or []
    ours = {(m.get("Name"), m.get("Image")) for m in mine if isinstance(m, dict)}
    theirs = {(n, i) for n, i in modules}
    report(ours == theirs and ("WacWitnessModule", "C:\\wactest\\wac-iis-module.dll") in ours,
           f"web_server_modules.json: the {len(theirs)} global module(s) appcmd lists, the witness module among them",
           f"web_server_modules.json: WAC only {sorted(ours - theirs)[:2]}, appcmd only {sorted(theirs - ours)[:2]}")
    logs = load(folder, "web_server_logs.json") or []
    for stem, query, status, asked in values("iisrequest"):
        hits = [l for l in logs if isinstance(l, dict) and l.get("UriStem") == stem and l.get("UriQuery") == query]
        gaps = [abs((instant(l["TimeUtc"]) - instant(asked + "Z")).total_seconds()) for l in hits if l.get("TimeUtc")]
        gap = f"{gaps[0]:.0f}" if gaps else "?"
        report(len(hits) == 1 and str(hits[0].get("Status")) == status and gaps and gaps[0] <= 120,
               f"web_server_logs.json: the witness request {stem}?{query}, status {status}, {gap} s from the harness's instant (UTC)",
               f"web_server_logs.json: witness request {stem}?{query}: {[(h.get('Status'), h.get('TimeUtc')) for h in hits][:2]} (asked at {asked}Z)")
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    for page, sha256 in values("iispage"):
        stored = [o for o in items if str(o.get("SourcePath", "")).lower() == page.lower()]
        report(stored and all(str(o.get("SHA256", "")).upper() == sha256.upper() for o in stored),
               f"manifest: the site's witness page {page} stored with the SHA-256 of Get-FileHash",
               f"manifest: witness page {page}: {[(o.get('Result'), o.get('SHA256')) for o in stored] or 'not collected'}")
    # Lot 2: the connection strings as PowerShell reads the web.config, the
    # database each names resolved, the one outside the site taken, and the
    # accounts the host wrote in both databases.
    # A connection string holds "|" itself (|DataDirectory|): split at the first only.
    connections = [l[len("iisconnection="):].split("|", 1) for l in lines if l.startswith("iisconnection=")]
    if not skipped_unplaced(folder, "web_server_accounts", connections) and connections:
        mine = load(folder, "web_server_connection_strings.json") or []
        ours = {(c.get("Name"), c.get("ConnectionString")) for c in mine if isinstance(c, dict)}
        files = {c.get("Name"): c.get("DatabaseFile") for c in mine if isinstance(c, dict)}
        expected = {"WacApp": "C:\\inetpub\\wwwroot\\App_Data\\wac-app.db", "WacOutside": "C:\\wacdata\\wac-outside.db", "WacServer": None}
        report({(n, c) for n, c in connections} <= ours and all(files.get(n) == f for n, f in expected.items()),
               f"web_server_connection_strings.json: the {len(connections)} connection string(s) of the web.config, each database file resolved (|DataDirectory|), none for a server",
               f"web_server_connection_strings.json: missing {sorted({(n, c) for n, c in connections} - ours)[:2]}, files {files}")
        outside = [o for o in items if str(o.get("SourcePath", "")).lower() == "c:\\wacdata\\wac-outside.db"]
        report(bool(outside) and all(o.get("Result") == "OK" or o.get("SHA256") for o in outside),
               "manifest: the database the web.config names outside the site taken (C:\\wacdata\\wac-outside.db)",
               "manifest: C:\\wacdata\\wac-outside.db, named by the web.config, not collected")
        accounts = load(folder, "web_server_accounts.json") or []
        def login(account):
            return next((f.get("Value") for f in account.get("Fields") or []
                         if isinstance(f, dict) and f.get("Column") in ("user_login", "UserName")), None)
        ours = {(a.get("Database"), login(a), a.get("PasswordHash")) for a in accounts if isinstance(a, dict) and login(a)}
        reference = os.path.join(folder, "reference", "web-accounts.txt")
        theirs = set()
        if os.path.exists(reference):
            with open(reference, encoding="utf-8") as f:
                for l in f:
                    if l.startswith("account="):
                        database, _, login, hashed = l.rstrip("\r\n")[len("account="):].split("|", 3)
                        theirs.add((database, login, hashed))
        formats = {a.get("PasswordHash"): a.get("HashFormat") for a in accounts if isinstance(a, dict)}
        report(theirs and theirs <= ours and all(formats.get(h) for _, _, h in theirs),
               f"web_server_accounts.json: the {len(theirs)} account(s) the host wrote in both databases, login and hash, each scheme named",
               f"web_server_accounts.json: missing {sorted(theirs - ours)[:2]}, formats {[formats.get(h) for _, _, h in theirs]}")
    return found


def check_web_installations(folder):
    """Apache, nginx and the database engines against what the harness did and
    PowerShell read (place-file-artefacts.ps1, 25c): each server found with its
    modules, the witness request in web_server_logs.json with its status and
    instant in UTC, the error provoked in web_server_error_logs.json with its
    instant — Apache 2.4 and 2.2's layouts and nginx's —, the pages and engines'
    files in the store with their SHA-256, a file the running engine holds
    collected, and each of those servers' files once in the manifest."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = [l.rstrip("\r\n") for l in f]
    def values(key):
        return [l[len(key) + 1:].split("|") for l in lines if l.startswith(key + "=")]
    pages = values("webpage")
    if skipped_unplaced(folder, "web_installations", pages) or not pages:
        return 0
    found = 0
    def report(ok, success, failure):
        nonlocal found
        print(f"  {'✅' if ok else '❌'} {success if ok else failure}")
        found += 0 if ok else 1
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
    def stored(source):
        return [o for o in items if str(o.get("SourcePath", "")).lower() == source.lower()]
    installations = load(folder, "web_server_installations.json") or []
    wanted = {"Apache 2.4 vhost": "c:\\apache24", "Apache 2.2": "apache2.2", "nginx": "c:\\nginx-1.28.0"}
    def installation(name):
        return next((i for i in installations if isinstance(i, dict) and str(i.get("Root", "")).lower().endswith(wanted[name])), None)
    logs = load(folder, "web_server_logs.json") or []
    errors = load(folder, "web_server_error_logs.json") or []
    for name, page, sha256 in pages:
        i = installation(name)
        modules = {m.get("Name") for m in (i or {}).get("Modules") or []}
        theirs = {m for n, m in values("webmodule") if n == name}
        report(i is not None and theirs <= modules,
               f"web_server_installations.json: {name} at {(i or {}).get('Root')}, from its {(i or {}).get('Source')}, its {len(theirs)} module(s) as its configuration loads them",
               f"web_server_installations.json: {name}: {i and i.get('Root')}, modules missing {sorted(theirs - modules)[:3]}")
        report(any(str(o.get("SHA256", "")).upper() == sha256.upper() for o in stored(page)),
               f"manifest: {name}'s witness page stored with the SHA-256 of Get-FileHash",
               f"manifest: {name}'s witness page {page}: {[o.get('SHA256') for o in stored(page)] or 'not collected'}")
    for name, stem, query, status, asked in values("webhit"):
        hits = [l for l in logs if isinstance(l, dict) and l.get("UriStem") == stem and l.get("UriQuery") == query]
        gaps = [abs((instant(l["TimeUtc"]) - instant(asked + "Z")).total_seconds()) for l in hits if l.get("TimeUtc")]
        report(len(hits) == 1 and str(hits[0].get("Status")) == status and gaps and gaps[0] <= 120,
               f"web_server_logs.json: {name}'s witness request {stem}?{query}, status {status}, {gaps[0] if gaps else '?':.0f} s from the harness's instant (UTC)" if gaps else "",
               f"web_server_logs.json: {name}'s witness request {stem}?{query}: {[(h.get('Status'), h.get('TimeUtc'), h.get('File')) for h in hits][:2]} (asked at {asked}Z)")
    for name, needle, asked in values("weberror"):
        hits = [e for e in errors if isinstance(e, dict) and needle in str(e.get("Message", ""))]
        gaps = [abs((instant(e["TimeUtc"]) - instant(asked + "Z")).total_seconds()) for e in hits if e.get("TimeUtc")]
        report(hits and gaps and min(gaps) <= 120 and all(e.get("Level") for e in hits),
               f"web_server_error_logs.json: {name}'s provoked error, level {hits[0].get('Level') if hits else ''}, its local date to UTC within {min(gaps) if gaps else 0:.0f} s",
               f"web_server_error_logs.json: {name}'s error {needle}: {[(e.get('Level'), e.get('TimeUtc')) for e in hits][:2]} (asked at {asked}Z), {len(errors)} line(s) in all")
    engines = load(folder, "web_server_database_engines.json") or []
    for product, source, sha256 in values("webengine"):
        named = [e for e in engines if isinstance(e, dict) and str(source).lower().startswith(str(e.get("DataFolder", "?")).lower())]
        report(named and named[0].get("DataFolderCopied") is True and any(str(o.get("SHA256", "")).upper() == sha256.upper() for o in stored(source)),
               f"web_server_database_engines.json: {product}, service {named[0].get('Service') if named else ''}, its data folder taken ({source} with the SHA-256 of Get-FileHash)",
               f"web_server_database_engines.json: {product}: {named or engines}; {source}: {[o.get('SHA256') for o in stored(source)] or 'not collected'}")
    for product, source in values("webheld"):
        report(any(o.get("SHA256") for o in stored(source)),
               f"manifest: {source}, held by the running {product}, collected by the raw reading",
               f"manifest: {source}, held by the running {product}, not collected")
    roots = ("c:\\apache24\\", "c:\\nginx-1.28.0\\", "c:\\mariadb\\", "c:\\pgsql\\", "c:\\inetpub\\")
    twice = [s for s, n in collections.Counter(str(o.get("SourcePath", "")).lower() for o in items
                                               if str(o.get("SourcePath", "")).lower().startswith(roots)).items() if n > 1]
    report(not twice, "manifest: each file of the web servers and engines once",
           f"manifest: {len(twice)} file(s) of the web servers taken twice, e.g. {twice[:2]}")
    return found


def check_activities_cache(folder):
    """activities_cache.json against Python's own SQLite on each fetched
    ActivitiesCache.db, its write-ahead log replayed by that engine: every row
    of Activity and ActivityOperation, no more, no less, with its identifier
    (GUID in .NET byte order), type, application activity and Unix times
    converted here — a time read in another unit or a GUID in the wrong order
    would be valid JSON."""
    import shutil, sqlite3, tempfile, uuid
    records = load(folder, "activities_cache.json")
    store = os.path.join(folder, store_folder(folder))
    databases = glob.glob(os.path.join(store, "**", "ConnectedDevicesPlatform", "*", "ActivitiesCache.db"), recursive=True)
    if not isinstance(records, list) or not databases:
        print("  ⏭️  no activities_cache.json or no ActivitiesCache.db fetched: Timeline not confronted")
        return 0
    def utc(seconds):
        if not seconds or seconds <= 0:
            return None
        return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")
    found = 0
    for database in databases:
        source = "C:\\" + os.path.relpath(database, store).replace(os.sep, "\\")
        mine = {(r.get("Table"), r.get("Id")): r for r in records if (r.get("Path") or "").lower() == source.lower()}
        theirs = []
        with tempfile.TemporaryDirectory() as aside:
            for suffix in ("", "-wal", "-journal"):
                if os.path.exists(database + suffix):
                    shutil.copy(database + suffix, os.path.join(aside, "ActivitiesCache.db" + suffix))
            db = sqlite3.connect(os.path.join(aside, "ActivitiesCache.db"))
            for table in ("Activity", "ActivityOperation"):
                theirs += [(table,) + row for row in db.execute(
                    f"SELECT Id, ActivityType, AppActivityId, StartTime, LastModifiedTime FROM {table}")]
            db.close()
        wrong = []
        for table, guid, kind, app_activity, start, modified in theirs:
            key = (table, "{" + str(uuid.UUID(bytes_le=guid)).upper() + "}")
            r = mine.get(key, {})
            if (r.get("ActivityType") != kind or (r.get("AppActivityId") or "") != (app_activity or "")
                    or r.get("StartTimeUtc") != utc(start) or r.get("LastModifiedTimeUtc") != utc(modified)):
                wrong.append(f"{key}: {kind} {app_activity} {utc(start)}, WAC {r.get('ActivityType')} {r.get('AppActivityId')} {r.get('StartTimeUtc')}")
        ok = len(theirs) == len(mine) and not wrong
        print(f"  {'✅' if ok else '❌'} activities_cache.json: {source.split(chr(92))[-2]} — {len(theirs)} row(s) as Python's SQLite reads them "
              f"(WAL replayed), WAC {len(mine)}, identifier, type and times identical" + ("" if ok else f": {wrong[:3]}"))
        found += 0 if ok else 1
    return found


def check_search_index(folder):
    """search_index.json against what Windows' own query of its index
    (OLE DB, Search.CollatorDSO) returned just before the collection.

    The witness document (unique name and text) must be in the property
    store with its size and its summary, and in the crawler's table. Every
    item both list must have the same modification (UTC, to the second, as
    OLE DB gives it) and size: a FILETIME or a 64-bit integer read wrongly
    would be valid JSON. Items indexed after the query, or not visible to
    it, are counted, not failed: the index lives on between the two."""
    records = load(folder, "search_index.json")
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not isinstance(records, list) or not os.path.exists(path):
        print("  ⏭️  no search_index.json or no reference: search index not confronted")
        return 0
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = [l.rstrip("\r\n") for l in f]
    witness = [l[len("searchwitness="):].split("|", 2) for l in lines if l.startswith("searchwitness=")]
    queried = next((l[len("searchquery="):] for l in lines if l.startswith("searchquery=")), "")
    items = [l[len("searchitem="):].split("|") for l in lines if l.startswith("searchitem=")]
    if not items:
        print("  ⏭️  Windows' query of its index returned nothing: search index not confronted")
        return 0
    store = {(r.get("ItemUrl") or "").lower(): r for r in records if r.get("Table") == "PropertyStore"}
    found = 0
    if witness:
        url, size, summary = witness[0]
        r = store.get(url.lower(), {})
        name = url.rsplit("/", 1)[-1].lower()
        # Vista's crawler gives a path (ItemPath), the later versions a URL.
        gathered = any((g.get("Url") or "").lower().endswith("/users/wac/documents/" + name)
                       or (g.get("ItemPath") or "").lower().endswith("\\users\\wac\\documents\\" + name)
                       for g in records if g.get("Table") == "Gather")
        ok = str(r.get("Size")) == size and r.get("SearchAutoSummary") == summary and gathered
        print(f"  {'✅' if ok else '❌'} search_index.json: the witness document found with its size and summary, and in the crawler's table"
              + ("" if ok else f": {url} {size} {summary!r}, WAC {r.get('Size')} {r.get('SearchAutoSummary')!r}, gathered {gathered}"))
        found += 0 if ok else 1
    else:
        print("  ❌ search index: the witness document was not indexed in time (reference without searchwitness=)")
        found += 1
    both = wrong = later = 0
    mismatches = []
    for url, modified, size in items:
        r = store.get(url.lower())
        if r is None:
            continue
        # Indexed again after Windows was asked (a witness rewritten by this
        # cycle): Windows' answer is older than WAC's, not comparable.
        if queried and (r.get("SearchGatherTimeUtc") or "")[:19] >= queried:
            later += 1
            continue
        # Modified after the record on disk was gathered: the indexer had
        # the new state in memory, not yet written (Windows 7, measured: four
        # minutes after the change). The record is an older state, not a
        # wrong one.
        gathered = (r.get("SearchGatherTimeUtc") or "")[:19]
        if modified and gathered and modified[:19] > gathered:
            later += 1
            continue
        both += 1
        if (modified and not (r.get("DateModifiedUtc") or "").startswith(modified)) or (size and str(r.get("Size")) != size):
            wrong += 1
            mismatches.append(f"{url}: {modified} {size}, WAC {r.get('DateModifiedUtc')} {r.get('Size')}")
    ok = both > 0 and not wrong
    print(f"  {'✅' if ok else '❌'} search_index.json: {both} item(s) listed by Windows and by WAC, modification and size identical "
          f"(indexed again after Windows was asked {later}, Windows only {len(items) - both - later}, "
          f"WAC only {len(store) - both - later})" + ("" if ok else f": {mismatches[:3]}"))
    return found + (0 if ok else 1)


def check_event_messages(folder):
    """events.json's messages against the one Windows renders itself
    (EvtFormatMessage, through Get-WinEvent) for each kind of event of the
    machine — provider, identifier, version, qualifiers — on the same record.

    A value holding "%N" (a URL's "%3d", a file's "%4") is formatted again
    by Windows as a mark of the message: WAC keeps the value, and the two
    are taken as the same when they agree around it.

    The dates inserted in a message are compared without Windows' direction
    marks (U+200E) and to the 100 ns (Windows writes 9 decimals, WAC 7), the
    GUIDs and hexadecimal numbers without their case (Windows 7 writes GUIDs
    in upper case and "0x3e7" in lower case, 8 and later the other way round,
    as WAC): a difference of presentation, not of value. The rest must be
    identical, whitespace runs aside. A residue is explained (documented in the
    validation file: Windows' own deviations from a manifest, a satellite on
    disk older than its binary); the check fails below 90 % of identical
    kinds among those Windows gives a message — the wrong step of the
    WEVT_TEMPLATE once left 28 %."""
    import re
    path = os.path.join(folder, "reference", "event-messages.txt")
    if not os.path.exists(path):
        print("  ⏭️  reference/event-messages.txt absent: event messages not confronted")
        return 0
    def unescape(text):   # "\\" "\r" "\n", as event-messages-reference.ps1 writes them
        return re.sub(r"\\(.)", lambda m: {"r": "\r", "n": "\n"}.get(m.group(1), m.group(1)), text)
    reference = {}
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\r\n").split("|", 6)
            if len(parts) == 7:
                reference[(parts[4].lower(), parts[5])] = (parts[0], parts[1], unescape(parts[6]))
    events = load(folder, "events.json")
    if not isinstance(events, list):
        print("  ⏭️  no events.json: event messages not confronted")
        return 0
    dates = re.compile(r"\u200e?(\d{4})\u200e?-\u200e?(\d\d)\u200e?-\u200e?(\d\dT\d\d:\d\d:\d\d)\.(\d{7})\d*Z")
    hexadecimal = re.compile(r"\b0[xX][0-9A-Fa-f]+\b")
    guids = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
    def norm(text):
        text = dates.sub(lambda m: f"{m.group(1)}-{m.group(2)}-{m.group(3)}.{m.group(4)}Z", text or "")
        text = guids.sub(lambda m: m.group(0).lower(), text)
        text = hexadecimal.sub(lambda m: m.group(0).lower(), text)
        return re.sub(r"\s+", " ", text.replace("\u200e", "")).strip()
    # Vista renders a date to the millisecond (".467Z"), truncated: such a
    # reference is compared at that precision, WAC's seven digits cut to three.
    milliseconds = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3})\d*Z")
    def windows_expanded(mine, theirs):
        """Windows formats a value that holds "%N" again, as a mark of the
        message: a URL's "%3d" took the third value (a GUID), a log file's
        "%4" the fourth (Windows 11, BITS 59 and Security 4663, measured).
        WAC keeps the value as it is; the two agree around it."""
        # Only a "%N" inside a value — after a letter or digit —, never a mark
        # WAC left unfilled, which stands apart.
        if re.search(r"(?<![0-9A-Za-z])%\d", norm(mine)):
            return False
        parts = re.split(r"%\d+", norm(mine))
        return len(parts) > 1 and re.fullmatch(".*?".join(re.escape(p) for p in parts), norm(theirs), re.S) is not None
    def same(mine, theirs):
        if norm(mine) == norm(theirs) or windows_expanded(mine, theirs):
            return True
        return bool(re.search(r"T\d\d:\d\d:\d\d\.\d{3}Z", theirs)) and \
            milliseconds.sub(r"\1Z", norm(mine)) == milliseconds.sub(r"\1Z", norm(theirs))
    counts = collections.Counter()
    differing = []
    for e in events:
        r = reference.get(((e.get("EvtSystemChannel") or "").lower(), str(e.get("EvtSystemEventRecordId"))))
        if not r or not r[2]:
            continue
        mine = e.get("EvtEventMessage") or ""
        if not mine:
            counts["missing"] += 1
        elif same(mine, r[2]):
            counts["identical"] += 1
        else:
            counts["different"] += 1
            differing.append(f"{r[0]} {r[1]}")
    rendered = sum(counts.values())
    share = counts["identical"] / rendered if rendered else 0
    ok = rendered > 0 and share >= 0.90
    print(f"  {'✅' if ok else '❌'} events.json: {counts['identical']} kind(s) of event out of {rendered} with the message Windows renders "
          f"({share:.1%}; {counts['different']} different, {counts['missing']} without a message)"
          + ("" if ok else f": {differing[:5]}"))
    return 0 if ok else 1


def check_exhibit_reads_after_copy(folder):
    """The exhibit store is not read once copied to the working directory
    (B-040): every collected file is read in its working copy.

    The reference is Windows' own object-access audit: before the conversion
    of the separate collection, the harness puts a read audit (SACL) on its
    exhibit store and lists afterwards each read by WAC.exe (Security event
    4663, reference/exhibit-reads.txt: instant UTC|file). The conversion
    reads the store to check it and to copy it — those reads must all come
    before the last "Copy of the exhibit store into the working directory"
    of conversion.json, and none after. No read at all would mean the audit
    did not work: the check then fails rather than pass by default."""
    path = os.path.join(folder, "reference", "exhibit-reads.txt")
    log = load(folder, "conversion.json")
    if not os.path.exists(path) or not isinstance(log, dict):
        print("  ⏭️  reference/exhibit-reads.txt or conversion.json absent: reads of the exhibit store not checked")
        return 0
    copies = [o.get("TimestampUtc") for o in log.get("Operations", [])
              if str(o.get("Operation", "")).startswith("Copy of the exhibit store into the working directory")]
    if not copies:
        print("  ❌ conversion.json: no copy of the exhibit store into the working directory recorded")
        return 1
    copied = max(copies)[:27]   # to the 100 ns, as both logs write it
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        reads = [l.rstrip("\r\n").split("|", 1) for l in f if "|" in l]
    # Before Windows 8, the system time advances by ticks of 15.625 ms, the
    # copy's instant and the audit's alike (Windows 7, measured: the last
    # files copied read one tick after the copy's instant): a read in the
    # same tick is not after it. From Windows 8 on, the rule is strict.
    def ticks(text):
        moment = datetime.datetime.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")
        return (moment - datetime.datetime(1601, 1, 1)) // datetime.timedelta(microseconds=1) * 10 + int((text[20:27] or "0").ljust(7, "0"))
    tick = 156250 if (examined_build(folder) or WINDOWS_10) < 9200 else 0
    after = [r for r in reads if ticks(r[0]) > ticks(copied) + tick]
    within = sum(1 for r in reads if ticks(copied) < ticks(r[0]) <= ticks(copied) + tick)
    ok = bool(reads) and not after
    print(f"  {'✅' if ok else '❌'} exhibit store: {len(reads)} read(s) by WAC.exe before its working copy ({copied}Z), "
          f"{len(after)} after" + (f" ({within} in the same 15.625 ms tick of this Windows' clock)" if within else "")
          + ("" if ok else (": the audit recorded no read at all" if not reads else f": {after[:3]}")))
    return 0 if ok else 1


def check_thunderbird(folder):
    """emails.json against Python's own mailbox and email modules, on the
    Inbox Thunderbird wrote in the test VM (place-file-artefacts.ps1, section
    42): every message of the working copy's mbox — subject, attachments by
    name and SHA-256 — must be in emails.json, the witness among them with
    the attachment it was sent."""
    import email, email.header, email.policy, glob, hashlib, mailbox, urllib.parse
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    records = load(folder, "emails.json")
    if not os.path.exists(path) or not isinstance(records, list):
        return 0
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        witness = next((l.strip()[len("thunderbird="):].split("|") for l in f if l.startswith("thunderbird=")), None)
    if not witness:
        print("  ⏭️  no Thunderbird witness (Thunderbird not installed in the VM?): mbox not confronted")
        return 0
    token, encoded_name, sha, vm_inbox = witness
    copies = glob.glob(os.path.join(folder, "working", "**", "Thunderbird", "**", "Inbox"), recursive=True)
    mine = [r for r in records if r.get("Type") == "Message" and str(r.get("Source", "")).lower() == vm_inbox.lower()]
    if not copies:
        print("  ❌ emails.json: the Inbox's working copy was not fetched: Thunderbird not confronted")
        return 1
    expected = []
    for message in mailbox.mbox(copies[0], factory=lambda f: email.message_from_binary_file(f, policy=email.policy.default)):
        attachments = [(part.get_filename() or "", hashlib.sha256(part.get_payload(decode=True) or b"").hexdigest())
                       for part in message.walk() if part.get_filename()]
        expected.append((str(message["subject"] or ""), attachments))
    got = [(r.get("Subject", ""), [(a.get("FileName", ""), str(a.get("Sha256", "")).lower()) for a in r.get("Attachments", [])])
           for r in mine]
    name = urllib.parse.unquote(encoded_name)
    found = any(token in subject and (name, sha) in attachments for subject, attachments in got)
    if sorted(got) != sorted(expected) or not found:
        print(f"  ❌ emails.json: {len(mine)} message(s) of the Inbox, Python's mailbox reads {len(expected)}; "
              f"witness {token} {'found' if found else 'missing'}")
        for e in [e for e in expected if e not in got][:2]:
            print(f"        mailbox: {e!r}")
        for g in [g for g in got if g not in expected][:2]:
            print(f"        WAC:     {g!r}")
        return 1
    print(f"  ✅ emails.json: the {len(expected)} message(s) of the Inbox Thunderbird wrote, as Python's mailbox reads them "
          f"(subject, attachments by name and SHA-256); the witness {token} with {name}")
    return 0


def check_prefetch_libscca(folder):
    """prefetchs.json against libscca (pyscca, written independently of WAC),
    which read the same working copies (prefetch-libscca.txt, written by
    run-wac-test.sh through lib/prefetch-reference.py): for every Prefetch of
    a version WAC decodes, the version, the hash, the run count, the run
    times to the 100 ns, the serial of each volume and the number of file
    names must be libscca's. A file libscca cannot read is said, not counted."""
    path = os.path.join(folder, "prefetch-libscca.txt")
    prefetchs = load(folder, "prefetchs.json")
    if not os.path.exists(path) or not isinstance(prefetchs, list):
        print("  ⏭️  prefetch-libscca.txt or prefetchs.json absent: Prefetch not confronted with libscca")
        return 0
    mine = {ntpath.basename(str(p.get("Path", ""))).lower(): p for p in prefetchs}
    epoch = datetime.datetime(1601, 1, 1)
    def utc(filetime):   # FILETIME to WAC's ISO form, to the 100 ns
        moment = epoch + datetime.timedelta(microseconds=int(filetime) // 10)
        return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(filetime) % 10_000_000:07d}Z"
    compared, unread, wrong = 0, [], []
    with open(path, encoding="utf-8") as f:
        for line in f:
            parts = line.rstrip("\n").split("|")
            if len(parts) == 3 and parts[1] == "error":
                unread.append(parts[0])
                continue
            name, version, digest, runs, times, serials, files = parts
            if int(version) not in DECODED_PREFETCH_VERSIONS:
                continue
            p = mine.get(name.lower())
            if p is None:
                wrong.append(f"{name}: absent from prefetchs.json")
                continue
            compared += 1
            theirs = (int(version), digest, int(runs), [utc(t) for t in times.split(",") if t],
                      [v for v in serials.split(",") if v], int(files))
            got = (p.get("FormatVersion"), p.get("Hash"), p.get("RunCount"), p.get("RunsUtc") or [],
                   [v.get("SerialNumber") for v in p.get("Volumes") or []], p.get("FileCount"))
            if got != theirs:
                wrong.append(f"{name}: WAC {got}, libscca {theirs}")
    if compared == 0 and not wrong and server_edition(folder):
        print("  ⏭️  prefetchs.json: no application Prefetch on a server edition (EnablePrefetcher absent, "
              "measured on Server 2022): only the harness's own witness, not compared")
        return 0
    ok = compared > 0 and not wrong
    print(f"  {'✅' if ok else '❌'} prefetchs.json: {compared} Prefetch as libscca reads them (version, hash, run count, "
          f"run times, volume serials, number of files)" + (f", {len(unread)} unread by libscca" if unread else "")
          + ("" if ok else f": {wrong[:3]}"))
    return 0 if ok else 1


def check_sysmon(folder):
    """sysmon.json and events.json against Windows, on the Sysmon witness
    (sysmon-witness.ps1): Sysmon installed with a known configuration, a file
    deleted under its FileDelete rule, its log moved to the data volume.

    Windows read live what WAC reads offline: the Rules value (its SHA-256),
    the ConfigHash value and the configuration file's SHA-256, each archived
    file's size and SHA-256 (Get-FileHash); Get-WinEvent read the moved log,
    whose records of the witness's ProcessCreate must be in events.json, read
    from that file — a log WAC looked for in winevt\\Logs only was missed."""
    path = os.path.join(folder, "reference", "sysmon.txt")
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        print("  ⏭️  no Sysmon witness (Windows 10 or later, vmtest/tools/sysmon/bin): Sysmon not confronted")
        return 0
    ref = {}
    archives = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            key, _, value = line.strip().partition("=")
            if key == "sysmon_archive":
                archives.append(value.split("|"))
            elif key:
                ref[key] = value
    entries = load(folder, "sysmon.json")
    if not isinstance(entries, list):
        # --only=events installs the witness too, for the events of Sysmon's channel.
        if switched_off(folder, "sysmon.json"):
            print("  ⏭️  sysmon.json not requested: its configuration and archives not confronted")
            return 0
        print("  ❌ sysmon.json absent or unreadable, the witness installed")
        return 1
    service, driver = ref.get("sysmon_service", "|").split("|", 1)
    mine = next((e for e in entries if e.get("Service") == service and e.get("Driver") == driver), None)
    if mine is None:
        print(f"  ❌ sysmon.json: no installation {service} / {driver} ({len(entries)} entry(ies))")
        return 1
    wrong = []
    if str(mine.get("RulesSha256", "")).upper() != ref.get("sysmon_rules", "").upper():
        wrong.append(f"RulesSha256 {mine.get('RulesSha256')}, Windows {ref.get('sysmon_rules')}")
    config, config_sha, config_hash = (ref.get("sysmon_config", "") + "||").split("|")[:3]
    if str(mine.get("ConfigFileSha256", "")).upper() != config_sha.upper():
        wrong.append(f"ConfigFileSha256 {mine.get('ConfigFileSha256')}, Get-FileHash {config_sha}")
    if (mine.get("Parameters") or {}).get("ConfigHash") != config_hash:
        wrong.append(f"ConfigHash {(mine.get('Parameters') or {}).get('ConfigHash')}, Windows {config_hash}")
    archived = {str(a.get("Path", "")).lower(): a for a in mine.get("ArchivedFiles", [])}
    for name, size, sha in archives:
        a = archived.get(name.lower())
        if a is None:
            wrong.append(f"archive {name} absent")
        elif str(a.get("Size")) != size or str(a.get("Sha256", "")).upper() != sha.upper():
            wrong.append(f"archive {name}: {a.get('Size')} B {a.get('Sha256')}, Windows {size} B {sha}")
    if not archives:
        wrong.append("no archived file in the reference: the FileDelete rule did not archive")
    log = ref.get("sysmon_log", "")
    ids = [int(i) for i in ref.get("sysmon_event", "").split(",") if i.strip().isdigit()]
    events = load(folder, "events.json")
    base = log.rsplit("\\", 1)[-1].lower()
    found = {e.get("EvtSystemEventRecordId") for e in (events if isinstance(events, list) else [])
             if isinstance(e, dict) and str(e.get("EvtSourceLog", "")).lower() == base
             and str(e.get("EvtSystemEventID")) == "1"}
    missing = [i for i in ids if i not in found]
    if not ids:
        wrong.append(f"no ProcessCreate of the witness in the moved log {log} (Get-WinEvent)")
    elif missing:
        wrong.append(f"events.json: {len(missing)} of the {len(ids)} ProcessCreate of {log} absent ({missing[:3]})")
    if wrong:
        print(f"  ❌ sysmon.json / events.json: {len(wrong)} difference(s) with Windows on the Sysmon witness")
        for why in wrong[:5]:
            print(f"        {why}")
        return 1
    print(f"  ✅ sysmon.json: {service} / {driver}, Rules, ConfigHash and configuration file as Windows reads them, "
          f"{len(archives)} archived file(s) by size and SHA-256; events.json: the {len(ids)} ProcessCreate of the log "
          f"moved to {log}")
    return 0


def check_emails(folder):
    """emails.json against pypff, on the mail witness: a PST of the public
    corpus pst_fixtures.sh pins, placed in the Outlook Files of "wac".

    pypff (libpff, written independently of WAC) read the same file when
    pst_fixtures.sh made pst-reference.txt: for every message it reads, the
    subject, the sender, the delivery time, each attachment's name, size and
    SHA-256 and the body's SHA-256 must be WAC's. The items pypff cannot read
    must not stop WAC."""
    import datetime
    path = os.path.join(folder, "reference", "emails.txt")
    records = load(folder, "emails.json")
    if not os.path.exists(path) or not isinstance(records, list):
        print("  ⏭️  no mail witness or no emails.json: mail not confronted")
        return 0
    with open(path, encoding="utf-8") as f:
        vm_path, local = f.read().strip()[len("pst="):].split("|", 1)
    reference_file = os.path.join(os.path.dirname(local), "pst-reference.txt")
    if not os.path.exists(reference_file):
        print("  ⏭️  pst-reference.txt absent (sources/pst_fixtures.sh): mail not confronted")
        return 0
    name = os.path.basename(local)
    expected = {}
    with open(reference_file, encoding="utf-8") as f:
        for line in f:
            parts = line.rstrip("\n").split("|")
            if parts[0] == name and parts[1] != "-" and len(parts) == 8:
                expected[int(parts[1])] = parts[2:]
    def iso(ticks):
        if not ticks or ticks == "0":
            return None
        moment = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=int(ticks) // 10)
        return moment.strftime("%Y-%m-%dT%H:%M:%S")
    mine = {r.get("NodeId"): r for r in records
            if r.get("Type") == "Message" and str(r.get("Source", "")).lower() == vm_path.lower()}
    store = next((r for r in records if r.get("Type") == "Mailbox" and str(r.get("Source", "")).lower() == vm_path.lower()), {})
    wrong = []
    for nid, (subject, sender, delivered, submitted, attachments, body) in expected.items():
        r = mine.get(nid)
        if r is None:
            wrong.append((nid, "not read"))
            continue
        clean = lambda t: (t or "").replace("|", " ").replace("\n", " ").replace("\r", " ")
        got = ";".join(f"{clean(a.get('FileName'))}:{a.get('Size', 0)}:{str(a.get('Sha256', '')).lower()}"
                       for a in r.get("Attachments", []))
        when = str(r.get("DeliveredUtc", ""))[:19] or None
        if clean(r.get("Subject")) != subject: wrong.append((nid, f"subject {r.get('Subject')!r}, pypff {subject!r}"))
        if clean(r.get("SenderName")) != sender: wrong.append((nid, f"sender {r.get('SenderName')!r}, pypff {sender!r}"))
        if when != iso(delivered): wrong.append((nid, f"delivered {when}, pypff {iso(delivered)}"))
        if got != attachments: wrong.append((nid, f"attachments {got[:80]!r}, pypff {attachments[:80]!r}"))
        if str((r.get("Body") or {}).get("Sha256", "")).lower() != body: wrong.append((nid, "body differs"))
    attachments = sum(len(r.get("Attachments", [])) for r in mine.values())
    if wrong or not expected:
        print(f"  ❌ emails.json: {len(wrong)} difference(s) with pypff on {vm_path} ({len(expected)} message(s) expected)")
        for nid, why in wrong[:3]:
            print(f"        {nid}: {why}")
        return 1
    print(f"  ✅ emails.json: the {len(expected)} message(s) pypff reads in {name} identical (subject, sender, delivery, "
          f"{attachments} attachment(s) by name, size and SHA-256, body); {store.get('MessageCount')} read by WAC")
    return 0


def check_thumbcache(folder):
    """thumbcache.json: the format's own checksums, and the picture witness.

    Every entry carries two CRC-64 Windows computed when it wrote it, over
    its header and over its image: WAC recomputes them, and an entry it reads
    wrong — or reads from another file — fails them. An identifier of sixteen
    hexadecimal digits is the hash written out: the two must agree. The
    witness (place-file-artefacts.ps1, section 41) is a picture "wac" saw in
    Explorer: Windows gives its System.ThumbnailCacheId, which must be the
    ThumbnailCacheId of an entry holding an image (its hash from Windows 7
    on, its identifier on Vista), exported with the SHA-256 the JSON gives.

    A data checksum may fail on its own, under a valid header: Windows 8.1
    wrote one entry of iconcache_32.db (its last) with 0x5AEBB0AC00000000,
    which its header checksum covers — Windows' value, not WAC's misreading,
    and WAC says so (DataChecksumValid false). Such failures are shown, not
    failed, while they are few (under 1 in 20 of the images): a wrong offset
    of the data fails them all."""
    import hashlib, re
    entries = load(folder, "thumbcache.json")
    if not isinstance(entries, list):
        print("  ⏭️  thumbcache.json absent or not collected: thumbnail caches not confronted")
        return 0
    # XP's Thumbs.db (one per folder) carries no checksum: the caches of Vista and later only.
    entries = [e for e in entries if not str(e.get("Cache", "")).lower().endswith("thumbs.db")]
    if not entries:
        print("  ⏭️  thumbcache.json: Thumbs.db only (Windows XP), no checksum to confront")
        return 0
    found = 0
    bad_header = [e for e in entries if e.get("HeaderChecksumValid") is not True]
    bad_data = [e for e in entries if e.get("DataSize") and e.get("DataChecksumValid") is not True]
    # An identifier of 16 hexadecimal digits is the file's ThumbnailCacheId: the
    # entry's hash from Windows 7 on, not on Vista (its hash is another key).
    bad_id = [e for e in entries if re.fullmatch(r"[0-9a-f]{16}", str(e.get("Identifier", ""))) and e.get("Identifier") != e.get("ThumbnailCacheId")]
    with_data = sum(1 for e in entries if e.get("DataSize"))
    isolated = bool(bad_data) and not bad_header and len(bad_data) * 20 < with_data
    shown = len(bad_data) if isolated else 0
    if isolated:
        print(f"  ⚠️  thumbcache.json: {len(bad_data)} data checksum(s) out of {with_data} not the image's, under a valid "
              f"header — as Windows wrote them:")
        for e in bad_data[:3]:
            print(f"        {e.get('Cache')} @ {e.get('Offset')}: {e.get('Hash')}")
        bad_data = []
    if bad_header or bad_data or bad_id or not entries:
        print(f"  ❌ thumbcache.json: {len(entries)} entry(ies), {len(bad_header)} header and {len(bad_data)} data "
              f"checksum(s) failed, {len(bad_id)} identifier(s) not their ThumbnailCacheId")
        for e in (bad_header + bad_data + bad_id)[:3]:
            print(f"        {e.get('Cache')} @ {e.get('Offset')}: {e.get('Hash')}")
        found += 1
    else:
        print(f"  ✅ thumbcache.json: {len(entries)} entry(ies) of {len({e.get('Cache') for e in entries})} cache(s), "
              f"every header checksum and {with_data - shown} data checksum(s) of {with_data} as Windows wrote them")
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    witness = None
    if os.path.exists(path):
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            witness = next((l.strip()[len("thumbcache="):].split("|") for l in f if l.startswith("thumbcache=")), None)
    if not witness:
        print("  ⏭️  no thumbnail witness: its entry not looked for")
        return found
    cache_id, picture = witness[0], witness[1] if len(witness) > 1 else ""
    entry = next((e for e in entries if e.get("ThumbnailCacheId") == cache_id and e.get("DataSize")), None)
    image = os.path.join(folder, str(entry.get("Image", "")).replace("\\", os.sep)) if entry and entry.get("Image") else None
    same = False
    if image and os.path.exists(image):
        with open(image, "rb") as f:
            same = hashlib.sha256(f.read()).hexdigest().upper() == str(entry.get("Sha256", "")).upper()
    if entry and same and entry.get("Format") in ("png", "jpg", "bmp"):
        print(f"  ✅ thumbcache.json: the thumbnail of {picture} (ThumbnailCacheId {cache_id}) in {entry.get('Cache')}, "
              f"{entry.get('Width')}×{entry.get('Height')} {entry.get('Format')}, exported with its SHA-256")
    elif not entry and server_edition(folder):
        print(f"  ⏭️  thumbcache.json: no entry for {picture} on a server edition, which wrote none for it "
              f"(measured on Server 2022): the other entries are checked above")
    else:
        print(f"  ❌ thumbcache.json: the thumbnail of {picture} (ThumbnailCacheId {cache_id}) "
              f"{'exported image missing or different' if entry else 'not found'}")
        found += 1
    return found


def check_rdp(folder):
    """rdp_client.json and rdp_server.json against the RDP witness: a real
    session of "wac" to 127.0.0.2 (place-file-artefacts.ps1, section 40).

    Outgoing: the server of known values (UsernameHint, CertHash), the MRU
    the session wrote, and the bitmap cache — bmc-tools (ANSSI, written
    independently of WAC) reads the cache's working copy, and every tile WAC
    exported must have the same pixels. Incoming: every authentication (1149),
    connection (131) and Security logon of type 10 Windows lists for the
    session is in rdp_server.json, same record, user and source."""
    import glob, subprocess, tempfile
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    client, server = load(folder, "rdp_client.json"), load(folder, "rdp_server.json")
    if not os.path.exists(path) or (not isinstance(client, list) and not isinstance(server, list)):
        print("  ⏭️  no RDP witness or no rdp_*.json: RDP not confronted")
        return 0
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        lines = [l.rstrip("\r\n") for l in f]
    def report(ok, success, failure):
        print(f"  ✅ {success}" if ok else f"  ❌ {failure}")
    found = 0
    if isinstance(client, list):
        for l in (l for l in lines if l.startswith("rdpserver=")):
            host, hint, cert = l[len("rdpserver="):].split("|")
            r = next((c for c in client if c.get("Type") == "Server" and c.get("Host") == host), {})
            ok = r.get("UsernameHint") == hint and (r.get("CertHash") or "").upper() == cert
            report(ok, f"rdp_client.json: server {host}, its user name and certificate hash",
                   f"rdp_client.json: server {host} missing or different: {r}")
            found += 0 if ok else 1
        for l in (l for l in lines if l.startswith("rdpmru=")):
            target = l[len("rdpmru="):]
            ok = any(c.get("Type") == "RecentConnection" and c.get("Target") == target and c.get("MruPosition") == 0 for c in client)
            report(ok, f"rdp_client.json: the recent connection to {target}, first of the MRU",
                   f"rdp_client.json: recent connection {target} missing")
            found += 0 if ok else 1
        bmc = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "bmc-tools", "bmc-tools.py")
        caches = glob.glob(os.path.join(folder, "working", "**", "Cache*.bin"), recursive=True)
        if not os.path.exists(bmc) or not caches:
            print("  ⏭️  bmc-tools (vmtest/tools/bmc-tools) or the cache's working copy absent: tiles not confronted")
        else:
            from PIL import Image
            for cache in caches:
                name = os.path.basename(cache)
                record = next((c for c in client if c.get("Type") == "BitmapCache" and c.get("Source", "").endswith("\\" + name)), {})
                with tempfile.TemporaryDirectory() as out:
                    subprocess.run(["python3", bmc, "-s", cache, "-d", out], capture_output=True)
                    theirs = sorted(glob.glob(os.path.join(out, name + "_*.bmp")))
                    wrong = []
                    for i, image in enumerate(theirs):
                        mine = next((t.get("Image") for t in record.get("Tiles", []) if t.get("Index") == i), None)
                        mine = os.path.join(folder, mine.replace("\\", os.sep)) if mine else None
                        if not mine or not os.path.exists(mine) \
                                or Image.open(image).convert("RGB").tobytes() != Image.open(mine).convert("RGB").tobytes():
                            wrong.append(i)
                ok = bool(theirs) and record.get("TileCount") == len(theirs) and not wrong
                report(ok, f"rdp_client.json: {name}, {len(theirs)} tile(s) as bmc-tools reads them, same pixels",
                       f"rdp_client.json: {name}: bmc-tools {len(theirs)} tile(s), WAC {record.get('TileCount')}, different: {wrong[:5]}")
                found += 0 if ok else 1
    if isinstance(server, list):
        incoming = [l[len("rdpin="):].split("|") for l in lines if l.startswith("rdpin=")]
        wrong = []
        for log, record_id, user, source in incoming:
            r = next((e for e in server if (e.get("EvtSystemChannel") or "").lower() == log.lower()
                      and str(e.get("EvtSystemEventRecordId")) == record_id), None)
            if r is None or (user and r.get("User") != user) or (source and r.get("SourceAddress") != source):
                wrong.append(f"{log} {record_id}: {user} {source}, WAC {r and (r.get('User'), r.get('SourceAddress'))}")
        skipped = skipped_unplaced(folder, "rdp_server", incoming)
        ok = skipped or bool(incoming) and not wrong
        if not skipped:
            report(ok, f"rdp_server.json: the {len(incoming)} incoming trace(s) Windows lists for the session, same user and source",
                   f"rdp_server.json: {len(incoming)} expected, {wrong[:3]}")
        found += 0 if ok else 1
    return found


def check_firefox_places(folder, store, records):
    """web_client.json against Python's SQLite on each fetched places.sqlite,
    its write-ahead log replayed by that engine: every place and visit
    (URL, instant), no more, no less."""
    import shutil, sqlite3, tempfile
    found = 0
    for database in glob.glob(os.path.join(store, "**", "Profiles", "*", "places.sqlite"), recursive=True):
        source = "C:\\" + os.path.relpath(database, store).replace(os.sep, "\\")
        mine = [r for r in records if (r.get("Source") or "").lower() == source.lower()]
        with tempfile.TemporaryDirectory() as aside:
            for suffix in ("", "-wal", "-journal"):
                if os.path.exists(database + suffix):
                    shutil.copy(database + suffix, os.path.join(aside, "places.sqlite" + suffix))
            db = sqlite3.connect(os.path.join(aside, "places.sqlite"))
            places = db.execute("SELECT count(*) FROM moz_places").fetchone()[0]
            visits = db.execute("SELECT v.id, p.url, v.visit_date FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id").fetchall()
            db.close()
        by_type = collections.Counter(r.get("Type") for r in mine)
        def iso(us):
            t = datetime.datetime(1970, 1, 1) + datetime.timedelta(microseconds=us)
            return t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
        wac_visits = {r.get("Id"): r for r in mine if r.get("Type") == "Visit"}
        wrong = [f"visit {i}: {u} {iso(t)}, WAC {wac_visits.get(i, {}).get('Url')} {wac_visits.get(i, {}).get('VisitUtc')}"
                 for i, u, t in visits if wac_visits.get(i, {}).get("Url") != u or wac_visits.get(i, {}).get("VisitUtc") != iso(t)]
        ok = by_type.get("Url", 0) == places and by_type.get("Visit", 0) == len(visits) and not wrong
        print(f"  {'✅' if ok else '❌'} web_client.json: Firefox {source.split(chr(92))[-2]} — {places} place(s), {len(visits)} visit(s) "
              f"as Python's SQLite reads them (WAL replayed), WAC {by_type.get('Url', 0)}/{by_type.get('Visit', 0)}, URL and instant identical"
              + ("" if ok else f": {wrong[:3]}"))
        found += 0 if ok else 1
    return found


def check_webcache(folder, records):
    """The WebCache entries of web_client.json against dissect.esedb (Fox-IT,
    written independently of WAC's ESE reader) on the same WebCacheV01.dat.

    Every entry of every Container_<n>, its URL and its UTC times identical;
    the modification time of the MSHist containers, written in local time,
    converted here at the offset the reference history (Get-WinEvent) gives
    in force then — every instant it was lived at, the first in ModifiedUtc,
    the others in ModifiedAlsoPossibleUtc —, outside it with the tz database
    (zoneinfo) for the VM's time zone: not with WAC's rules. Skipped when dissect.esedb is in neither this Python
    nor vmtest/tools/ese-venv (pip install dissect.esedb).
    """
    # dissect.esedb (pure Python) lives in vmtest/tools/ese-venv, not in the
    # Python that runs this script: its packages are looked for there too.
    venv = glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "ese-venv",
                                  "lib", "python3*", "site-packages"))
    sys.path.extend(p for p in venv if p not in sys.path)
    try:
        from dissect.esedb import EseDB
        from zoneinfo import ZoneInfo
    except ImportError:
        print("  ⏭️  dissect.esedb not installed: WebCache not confronted")
        return 0
    store = os.path.join(folder, store_folder(folder))
    caches = glob.glob(os.path.join(store, "**", "WebCache", "WebCacheV01.dat"), recursive=True)
    osj = load(folder, "OperatingSystem.json")
    key = osj.get("CurrentTimeZoneId") if isinstance(osj, dict) else None
    zone = ZoneInfo(WINDOWS_TO_IANA[key]) if key in WINDOWS_TO_IANA else None
    def iso(ticks):
        if not ticks:
            return None
        try:
            t = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ticks // 10)
        except OverflowError:   # beyond 9999: no date ISO 8601 can say, WAC writes none (B-080)
            return None
        return t.strftime("%Y-%m-%dT%H:%M:%S.%f") + str(ticks % 10) + "Z"
    NEVER = 0x7FFFFFFFFFFFFFFF   # Windows' "never": WAC writes ExpiryNever, no date
    history = reference_history(folder)
    conversion = load(folder, "conversion.json")
    end = (((conversion or {}).get("Host") or {}).get("SuspectTimeZone") or {}).get("HistoryEndUtc") \
        if isinstance(conversion, dict) else None
    def local_to_utc(ticks):
        """[first instant, others…] a local time denotes, as text."""
        if not ticks:
            return None
        lived = reference_local_instants(history, end, ticks)
        if lived:
            return [text_of(t) for t in lived]
        if zone is None:
            return None
        local = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ticks // 10)
        utc = local.replace(tzinfo=zone).astimezone(datetime.timezone.utc).replace(tzinfo=None)
        return [utc.strftime("%Y-%m-%dT%H:%M:%S.%f") + str(ticks % 10) + "Z"]
    def entries_of(path):
        db = EseDB(open(path, "rb"))
        names = {t.name for t in db.tables()}
        return {(c.get("ContainerId"), e.get("EntryId")) for c in db.table("Containers").records()
                if f"Container_{c.get('ContainerId')}" in names
                for e in db.table(f"Container_{c.get('ContainerId')}").records() if e.get("EntryId") is not None}
    found = 0
    for cache in caches:
        source = "C:\\" + os.path.relpath(cache, store).replace(os.sep, "\\")
        # The copy is dirty, read by dissect as it is; WAC reads it after replaying its logs, which
        # may delete entries (measured on Windows 11: a finished download's iedownload and Content
        # entries). Such an entry is let through only if the later, independent copy of the second
        # collection (split/) no longer holds it either.
        later_path = os.path.join(folder, "split", os.path.relpath(cache, folder))
        later = entries_of(later_path) if os.path.basename(os.path.normpath(folder)) != "split" and os.path.exists(later_path) else None
        mine = {(r.get("ContainerId"), r.get("EntryId")): r for r in records
                if r.get("Type") == "CacheEntry" and (r.get("Source") or "").lower() == source.lower()}
        db = EseDB(open(cache, "rb"))
        names = {t.name for t in db.tables()}
        theirs, wrong, local_checked, empty, deleted = 0, [], 0, 0, 0
        for c in db.table("Containers").records():
            cid, name = c.get("ContainerId"), c.get("Name") or ""
            if f"Container_{cid}" not in names:
                continue
            for e in db.table(f"Container_{cid}").records():
                # A leaf entry without any column (one per empty Content
                # container of the VM): dissect lists it, but cannot even
                # read its header — no entry, WAC rightly gives none.
                if e.get("EntryId") is None:
                    empty += 1
                    continue
                if (cid, e.get("EntryId")) not in mine and later is not None and (cid, e.get("EntryId")) not in later:
                    deleted += 1
                    continue
                theirs += 1
                r = mine.get((cid, e.get("EntryId")), {})
                lived = local_to_utc(e.get("ModifiedTime")) if name.startswith("MSHist") else None
                modified = lived[0] if lived else (None if name.startswith("MSHist") else iso(e.get("ModifiedTime")))
                local_checked += 1 if name.startswith("MSHist") and e.get("ModifiedTime") else 0
                expected = {"Url": e.get("Url"), "AccessedUtc": iso(e.get("AccessedTime")),
                            "ExpiryUtc": iso(e.get("ExpiryTime")), "ModifiedUtc": modified,
                            "ModifiedAlsoPossibleUtc": lived[1:] if lived and len(lived) > 1 else None}
                for field, value in expected.items():
                    if value is not None and r.get(field) != value:
                        wrong.append(f"{name} {e.get('EntryId')} {field}: dissect {value}, WAC {r.get(field)}")
                expiry = e.get("ExpiryTime")
                if expiry and iso(expiry) is None and (r.get("ExpiryUtc") is not None
                                                       or r.get("ExpiryNever") is not (True if expiry == NEVER else None)):
                    wrong.append(f"{name} {e.get('EntryId')} ExpiryTime {expiry:#x}: WAC ExpiryUtc {r.get('ExpiryUtc')}, "
                                 f"ExpiryNever {r.get('ExpiryNever')}")
                if lived and len(lived) == 1 and r.get("ModifiedAlsoPossibleUtc"):
                    wrong.append(f"{name} {e.get('EntryId')}: lived once, WAC says {r.get('ModifiedAlsoPossibleUtc')} possible")
        ok = theirs == len(mine) and not wrong
        print(f"  {'✅' if ok else '❌'} web_client.json: {theirs} WebCache entr(ies) as dissect.esedb reads them "
              f"(WAC {len(mine)}, {empty} empty leaf entr(ies) left out), URL and times identical, "
              f"{local_checked} MSHist local time(s) converted at the offset the reference history gives in force then"
              + (f", {deleted} deleted by the replayed logs (absent from the later copy too)" if deleted else "")
              + ("" if ok else f": {wrong[:3]}"))
        found += 0 if ok else 1
    return found


def check_mft_timeline(folder):
    """mft.json and usn_journal.json against sources read otherwise.

    mft.json rebuilds each path from the parent references UP to the root; the
    raw extraction of the exhibits found each file by walking the directory
    indexes DOWN from the root, by name, and recorded its $MFT entry and dates
    in the manifest. Two readings of the same volume: for every exhibit of the
    system volume, the record of its entry in mft.json must carry its path and
    its creation date. Only what cannot change during the collection is
    compared: a hive in use is rewritten between its extraction and the copy
    of the $MFT, so its modification date and size may move.

    A file with hard links is one record under several names (System32 and
    WinSxS): the exhibit's path must be its Path or one of its HardLinkPaths —
    a name missing from both would be a file an analyst cannot find.

    usn_journal.json: a record's number is its offset in the journal's stream,
    so the numbers rise strictly in the order read; and no change is dated
    after the collection.
    """
    found = 0
    mft = load(folder, "mft.json")
    if not isinstance(mft, list) or not mft:
        print("  ⏭️  mft.json absent or empty: $MFT check skipped")
    else:
        # A record number only means something within its volume.
        def volume_of(r):
            return str(r.get("Volume") or str(r.get("Path", ""))[:2]).upper()
        by_entry = {(volume_of(r), r.get("Entry")): r for r in mft if isinstance(r, dict)}
        volumes = {volume_of(r) for r in mft if isinstance(r, dict)}
        manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
        items = (manifest or {}).get("Items") or [] if isinstance(manifest, dict) else []
        # The latest creation each volume's $MFT holds: the $MFT is read before
        # the files, and a file created after that (a Store package updated
        # mid-collection) cannot be in it — its record there is the one it
        # reused. Proven by the exhibit's own creation date, not assumed.
        latest = {}
        for r in mft:
            if isinstance(r, dict) and r.get("CreatedUtc"):
                v = volume_of(r)
                latest[v] = max(latest.get(v, ""), r["CreatedUtc"])
        compared, wrong, renamed, newer, reused = 0, [], 0, 0, 0
        first_extraction = min((str(i["ExtractedUtc"]) for i in items if i.get("ExtractedUtc")), default="~")
        exhibit_paths = {str(i["ExhibitPath"]).lower() for i in items if i.get("ExhibitPath")}
        def is_store_copy(record):
            """True when a record's path is an exhibit of this store."""
            name = str(record.get("Path", "")).lower()
            index = name.find("\\exhibits\\")
            return index >= 0 and name[index + 1:] in exhibit_paths
        for it in items:
            source = str(it.get("SourcePath") or "")
            entry = it.get("MftEntry")
            created = it.get("SourceCreatedUtc")
            # Files of a volume whose $MFT was converted, by name (not the metafiles, not a named stream).
            if source[:2].upper() not in volumes or ":" in source[2:] or not entry or not created:
                continue
            r = by_entry.get((source[:2].upper(), entry))
            if created > latest.get(source[:2].upper(), created):
                newer += 1
                continue
            compared += 1
            # The same file renamed since the exhibit was taken — same record,
            # same creation date, another name: ESE rotates its logs by renaming
            # them (SRU.log -> SRU00B2B.log) while the machine keeps running, and
            # the $MFT is read later. A record that names ANOTHER file is still a
            # failure: the exhibit's content may be that file's (B-043).
            if (r is not None and r.get("CreatedUtc") == created
                    and source.lower() not in {str(p).lower() for p in [r.get("Path", "")] + (r.get("HardLinkPaths") or [])}):
                renamed += 1
                continue
            # The file taken, then deleted, and its record reused before the
            # $MFT was read — which is read late in the collection: ESE drops
            # its old logs as it rotates them, and in the test VM WAC's own
            # working copy, on the same volume, takes the freed records. The
            # record's creation after the exhibit's extraction proves it.
            if r is not None and str(r.get("CreatedUtc") or "") > str(it.get("ExtractedUtc") or "~"):
                reused += 1
                continue
            # The same reuse, a few milliseconds sooner than the timestamp above
            # can tell: ExtractedUtc is taken once the copy is done, and the
            # record freed by the rotation went to the exhibit copied just before
            # (SRUtmp.log, record taken by the store's SRUres00002.jrs). A record
            # that is itself an exhibit of this store, created during this
            # collection, cannot be the source file.
            if (r is not None and str(r.get("CreatedUtc") or "") >= first_extraction
                    and is_store_copy(r)):
                reused += 1
                continue
            if r is None:
                wrong.append((source, "entry %s absent from mft.json" % entry))
            elif source.lower() not in {str(p).lower() for p in [r.get("Path", "")] + (r.get("HardLinkPaths") or [])}:
                wrong.append((source, "path %s, links %s" % (r.get("Path"), r.get("HardLinkPaths"))))
            elif r.get("CreatedUtc") != created:
                wrong.append((source, "created %s, manifest %s" % (r.get("CreatedUtc"), created)))
        deleted = sum(1 for r in mft if isinstance(r, dict) and r.get("Deleted"))
        linked = sum(1 for r in mft if isinstance(r, dict) and r.get("HardLinkPaths"))
        if compared == 0:
            print("  ⏭️  no exhibit of the system volume in the manifest: $MFT check skipped")
        elif wrong:
            print(f"  ❌ mft.json: {len(wrong)}/{compared} exhibit(s) disagree with the manifest")
            for src, why in wrong[:3]:
                print(f"        {src}: {why}")
            found += 1
        else:
            print(f"  ✅ mft.json: {compared - renamed - reused} exhibit(s) with the manifest's path and creation date "
                  f"({len(mft)} record(s), {deleted} deleted, {linked} with hard links"
                  f"{f'; {renamed} renamed since their exhibit was taken' if renamed else ''}"
                  f"{f'; {reused} whose record was reused after their exhibit was taken' if reused else ''}"
                  f"{f'; {newer} created after the $MFT was read' if newer else ''})")

    usn = load(folder, "usn_journal.json")
    if not isinstance(usn, list) or not usn:
        print("  ⏭️  usn_journal.json absent or empty: change journal check skipped")
        return found
    # Each volume has its own journal: the numbers rise within a volume.
    by_volume = {}
    for r in usn:
        if isinstance(r, dict):
            by_volume.setdefault(str(r.get("Volume") or str(r.get("Path", ""))[:2]).upper(), []).append(r.get("Usn"))
    falling = sum(1 for numbers in by_volume.values()
                  for a, b in zip(numbers, numbers[1:]) if not (isinstance(a, int) and isinstance(b, int) and b > a))
    inv = load(folder, "investigation.json")
    coll = (inv or {}).get("Collection") if isinstance(inv, dict) else None
    end = (coll or {}).get("EndUtc") or (coll or {}).get("StartUtc") if isinstance(coll, dict) else None
    future = [r.get("TimestampUtc") for r in usn
              if end and isinstance(r, dict) and instant(r.get("TimestampUtc") or "") > instant(end)]
    incomplete = sum(1 for r in usn if isinstance(r, dict) and r.get("PathIncomplete"))
    if falling:
        print(f"  ❌ usn_journal.json: {falling} record number(s) not above the previous one "
              "— a record read out of step, or a wrong LeadingSparseBytes")
        found += 1
    elif future:
        print(f"  ❌ usn_journal.json: {len(future)} change(s) dated after the collection ({end})")
        found += 1
    else:
        print(f"  ✅ usn_journal.json: {len(usn)} record(s) on {len(by_volume)} volume(s), numbers rising, "
              f"none after the collection ({incomplete} path(s) incomplete)")
    return found


def check_cited_fingerprints(folder):
    """The fingerprints of a file a Prefetch cites, against the manifest's
    for the same file: they are those of the exhibit as collected. They used
    to be read in the working copy, which the conversion changes — a hive
    whose logs are replayed, an ESE database —: the SHA-256 of a content that
    never was on the machine, and, for a database replayed during the
    conversion, one that changed from one conversion to the next."""
    prefetchs = load(folder, "prefetchs.json")
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    if not isinstance(prefetchs, list) or not isinstance(manifest, dict):
        print("  ⏭️  prefetchs.json or manifest absent: cited fingerprints not confronted")
        return 0
    stored = {str(i.get("SourcePath", "")).lower(): str(i.get("SHA256", "")).upper()
              for i in manifest.get("Items") or [] if i.get("SHA256") and i.get("Result") == "OK"}
    compared, wrong = 0, []
    for p in prefetchs:
        for f in p.get("FileNames") or []:
            theirs = stored.get(str(f.get("FullPath", "")).lower())
            if theirs and f.get("SHA256"):
                compared += 1
                if str(f["SHA256"]).upper() != theirs:
                    wrong.append(f"{f.get('FullPath')}: {f['SHA256']}, manifest {theirs}")
    if not compared:
        print("  ⏭️  no file cited by a Prefetch with a fingerprint in the manifest (without --binary): not confronted")
        return 0
    if wrong:
        print(f"  ❌ prefetchs.json: {len(wrong)}/{compared} cited file(s) whose SHA-256 is not the manifest's, e.g. {wrong[0]}")
        return 1
    print(f"  ✅ prefetchs.json: {compared} cited file(s) with the SHA-256 the manifest recorded when they were taken")
    return 0


def check_prefetch_mft_references(folder):
    """A Prefetch's $MFT references against the $MFT of the same collection.

    Two independent sources: the metrics array written by the prefetcher, and
    the volume's own records (mft.json, hard links included). Where the loaded
    file's path still names the record the reference gives, the sequence must
    be the record's. A reference to another record, or to a path gone, is a
    file replaced or deleted since the prefetcher wrote it: not a defect. Nor is
    the same record under a later sequence when the $MFT dates the file's
    creation — or, NTFS tunnelling having given the new file the old one's
    creation date, the change of its $FILE_NAME — after the program's last
    run: the file was deleted, or replaced by a rename, and created again at
    the same path, reusing the record (GoogleUpdater's prefs.json, replaced
    11 s into the run its Prefetch records); in version 23, whose file list
    carries references of earlier traces, any older sequence of the record.
    And a record the $MFT marks
    deleted still carries its name, but NTFS raised its sequence by one when
    it freed it: the reference must then be the record's sequence less one
    (a Chrome version removed by its update, the $UsnJrnl showing the deletion
    under the very sequence the Prefetch holds). A file in use at a path wins
    over a deleted record that still names it. It is
    this check that caught the split by hand — the sequence read on four bytes
    (770 703 362 for a sequence of 2): 14 940 references out of 14 975.
    """
    prefetchs, mft = load(folder, "prefetchs.json"), load(folder, "mft.json")
    if not isinstance(prefetchs, list) or not isinstance(mft, list):
        print("  ⏭️  prefetchs.json or mft.json absent: $MFT references not cross-checked")
        return 0
    records = {}
    for e in sorted(mft, key=lambda e: not e.get("Deleted")):   # deleted first: a file in use overwrites it
        in_use_sequence = e.get("Sequence") - 1 if e.get("Deleted") and e.get("Sequence") else e.get("Sequence")
        for path in [e.get("Path")] + (e.get("HardLinkPaths") or []):
            if path:
                records[path.lower()] = (e.get("Entry"), in_use_sequence,
                                         max(e.get("CreatedUtc") or "", e.get("FileNameMftModifiedUtc") or ""),
                                         bool(e.get("Deleted")))
    if older_version(folder) and not any(p.get("FileNames") for p in prefetchs):
        print("  ⏭️  prefetchs.json: no Prefetch decoded on this older Windows: $MFT references not cross-checked")
        return 0
    # Version 17 (XP) names its files without their $MFT reference.
    if not any(f.get("MftReference") for p in prefetchs for f in p.get("FileNames") or []):
        print("  ⏭️  prefetchs.json: no $MFT reference in these Prefetch files (version 17, Windows XP): not cross-checked")
        return 0
    same, deleted, moved, recreated, wrong = 0, 0, 0, 0, []
    for p in prefetchs:
        for f in p.get("FileNames") or []:
            ref, path = f.get("MftReference"), f.get("FullPath")
            record = records.get((path or "").lower()) if ref else None
            if record is None or record[0] != ref.get("EntryIndex"):
                moved += record is None and ref is not None and path is not None
                continue
            if record[1] == ref.get("SequenceNumber"):
                same += not record[3]
                deleted += record[3]
            elif record[2] > max(p.get("RunsUtc") or [""]):
                recreated += 1
            elif (ref.get("SequenceNumber") or 0) < (record[1] or 0) and (
                    p.get("FormatVersion") == 23 or record[2] > min(p.get("RunsUtc") or [""])):
                # The file list carries references of earlier runs: version 23
                # keeps one run time (Windows 7, measured: a log file created
                # again at 09:09, the run of 09:10 still giving its former
                # sequence), and version 26 keeps the reference its first run
                # read (Windows 8.1, measured: WAC.exe's trust files created
                # again by --update-trust at 15:32, between its runs of 15:31
                # and 15:37). An older sequence of the same record, created
                # again after one of the runs, is a file created again since:
                # sequences only rise.
                recreated += 1
            else:
                wrong.append((path, ref, record[:2]))
    if not wrong and not same and server_edition(folder):
        print("  ⏭️  prefetchs.json: no application Prefetch on a server edition: $MFT references not confronted")
        return 0
    if wrong or not same:
        print(f"  ❌ prefetchs.json: {len(wrong)} $MFT reference(s) whose sequence is not the record's, "
              f"{same} identical")
        for path, ref, record in wrong[:3]:
            print(f"        {path}: {ref} in the Prefetch, {record} in the $MFT")
        return 1
    print(f"  ✅ prefetchs.json: {same} $MFT reference(s) identical to the $MFT's record "
          f"(entry and sequence); {moved} to a path gone since"
          f"{f'; {deleted} to a file deleted since, its record freed under the next sequence' if deleted else ''}"
          f"{f'; {recreated} to a file created again since the last run' if recreated else ''}")
    return 0


def check_prefetchs(folder):
    """The path hash must match the suffix of the file name.

    A cross-check in the STRONG sense: the hash is decoded from the binary header,
    the file name is independent data. If they diverge, the decoding is wrong. It
    is this check that measured the formatting defect: 65 hashes out of 270 were
    truncated, "CMD.EXE-0BD30981.pf" giving "bd3981".
    """
    d = load(folder, "prefetchs.json")
    if not isinstance(d, list) or not d:
        print("  ⏭️  prefetchs.json absent or empty: check skipped")
        return 0

    bad = []
    badNames = []
    for p in d:
        name = (p.get("Path") or "").replace("/", "\\").split("\\")[-1]
        if "-" not in name or not name.lower().endswith(".pf"):
            continue          # name outside the convention: nothing to compare
        expected = name.rsplit("-", 1)[-1][:-3]
        if (p.get("Hash") or "").upper() != expected.upper():
            bad.append((name, p.get("Hash")))
        # The executable name, decoded from the header, is the prefix of the
        # file name: read at the wrong offset, it came out as "\x11" everywhere.
        if (p.get("Filename") or "").upper() != name.rsplit("-", 1)[0].upper():
            badNames.append((name, p.get("Filename")))
    if badNames:
        print(f"  ❌ prefetchs.json: {len(badNames)}/{len(d)} executable names differ "
              f"from the file name")
        for name, f in badNames[:3]:
            print(f"        {name} -> {f!r}")
        return 1 + (1 if bad else 0) + check_prefetch_paths(d)
    if bad:
        print(f"  ❌ prefetchs.json: {len(bad)}/{len(d)} hashes do not match "
              f"the file name")
        for name, h in bad[:3]:
            print(f"        {name} -> {h}")
        return 1 + check_prefetch_paths(d)
    print(f"  ✅ prefetchs.json: {len(d)} hashes match the file name")
    return check_prefetch_paths(d)


def check_prefetch_runs(folder):
    """The run times a Prefetch holds, against an instant known apart: the
    harness runs taskkill.exe a few minutes before each collection (step 2,
    to end a WAC left running), so TASKKILL.EXE's Prefetch must give a last
    run before the collection's start (investigation.json) and less than an
    hour before it, with a run count of at least the number of times given.
    It is the direct check of the run times of a newly decoded version (26,
    Windows 8.1): read at a wrong offset, they come out as another date, or
    none.
    """
    prefetchs = load(folder, "prefetchs.json")
    inv = load(folder, "investigation.json")
    inv = inv[0] if isinstance(inv, list) and inv else inv
    start = ((inv or {}).get("Collection") or {}).get("StartUtc") if isinstance(inv, dict) else None
    taskkill = [p for p in prefetchs or [] if isinstance(p, dict) and (p.get("Filename") or "").upper() == "TASKKILL.EXE"
                and not p.get("DecodingStatus")] if isinstance(prefetchs, list) else []
    if not start or not taskkill:
        print("  ⏭️  no decoded Prefetch of taskkill.exe, or no collection start: run times not confronted")
        return 0
    runs = [instant(r) for p in taskkill for r in p.get("RunsUtc") or []]
    count = max(p.get("RunCount") or 0 for p in taskkill)
    gap = (instant(start) - max(runs)).total_seconds() if runs else None
    if gap is None or not 0 <= gap <= 3600 or count < len(set(runs)):
        print(f"  ❌ prefetchs.json: TASKKILL.EXE last run {max(runs) if runs else None}, collection started {start}, "
              f"{count} run(s) for {len(set(runs))} time(s)")
        return 1
    print(f"  ✅ prefetchs.json: TASKKILL.EXE last run {gap:.0f} s before the collection, as the harness ran it; "
          f"{count} run(s), {len(set(runs))} time(s) kept")
    return 0


def contexts(folder, name):
    """The Context of each record of a JSON of WAC (B-079), {} when absent."""
    d = load(folder, name)
    if isinstance(d, list):
        rows = d
    else:
        lists = [v for v in d.values() if isinstance(v, list)] if isinstance(d, dict) else []
        rows = lists[0] if lists else []
    return [(r, r.get("Context") or {}) for r in rows if isinstance(r, dict)]


def check_context_files(folder):
    """The collected file a Context names (WAC 5.2.0): every File of a
    Context's file — subject, related, process, parent, evidence — is the
    relative path of a working copy the collection holds: relative, never
    climbing out, never in the exhibit store, with its Path beside it, and
    present among the files fetched from the key (fetch_collected). A
    Prefetch's Evidence names its .pf so: the family is not empty.
    """
    if not os.path.isdir(os.path.join(folder, "working")):
        print("  ⏭️  no working copy fetched: the Context's collected files not checked")
        return 0
    wrong, named, prefetch = [], 0, 0
    # Windows' file names ignore case: the JSON says System32 where the
    # folder WAC created is system32, the first spelling met.
    held = set()
    for root, _, names in os.walk(os.path.join(folder, "working")):
        for n in names:
            held.add(os.path.relpath(os.path.join(root, n), folder).replace(os.sep, "\\").lower())
    def objects(c):
        yield c.get("Subject")
        yield from (c.get("Related") or [])
        yield (c.get("Actor") or {}).get("Process")
        yield (c.get("How") or {}).get("Parent")
        yield c.get("Evidence")
    for name in sorted(n for n in os.listdir(folder) if n.endswith(".json")):
        try:
            rows = contexts(folder, name)
        except Exception:   # a file another check reports
            continue
        for _, c in rows:
            for o in objects(c):
                if not isinstance(o, dict) or "File" not in o:
                    continue
                named += 1
                f = o["File"]
                parts = f.split("\\") if isinstance(f, str) else []
                if (not isinstance(f, str) or not f or ":" in f or f.startswith("\\") or ".." in parts
                        or any(p.lower() == "exhibits" for p in parts) or parts[0] != "working"):
                    wrong.append(f"{name}: File {f!r} not a relative working copy")
                elif not o.get("Path"):
                    wrong.append(f"{name}: File {f} without its Path")
                elif f.lower() not in held:
                    wrong.append(f"{name}: File {f} not in the collection")
                if name == "prefetchs.json" and o is c.get("Evidence"):
                    prefetch += 1
    has_prefetch = os.path.exists(os.path.join(folder, "prefetchs.json")) and not switched_off(folder, "prefetchs.json")
    if has_prefetch and prefetch == 0:
        wrong.append("no Prefetch's Evidence names its collected .pf")
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} Context's collected files: {named} File(s), each a working copy the collection holds"
          f"{f', {prefetch} Prefetch evidence' if has_prefetch else ''}"
          + ("" if ok else f": {len(wrong)} wrong, {wrong[:3]}"))
    return 0 if ok else 1


def check_context_volumes(folder):
    """The volumes WAC observed (investigation.json, Host.Volumes, B-079)
    against Win32_Volume read in the VM (reference/volumes.txt): same letter,
    GUID and serial number. And the device names: every BAM path cited on its
    device (\\Device\\HarddiskVolumeN\\…) resolved by WAC to a letter must
    be a file the $MFT holds there — a wrong device-to-letter map would put
    the path on another volume.
    """
    reference = os.path.join(folder, "reference", "volumes.txt")
    inv = load(folder, "investigation.json")
    inv = inv[0] if isinstance(inv, list) and inv else inv
    volumes = ((inv or {}).get("Host") or {}).get("Volumes") if isinstance(inv, dict) else None
    if not os.path.exists(reference) or not volumes:
        print("  ⏭️  no volumes reference, or no Host.Volumes: volumes not checked")
        return 0
    wrong = []
    by_letter = {(v.get("MountPoint") or "").upper(): v for v in volumes}
    for line in open(reference, encoding="utf-8", errors="replace"):
        parts = line.strip().split("|")
        if len(parts) != 3:
            continue
        letter, device_id, serial = parts[0].upper(), parts[1], parts[2].upper()
        mine = by_letter.get(letter)
        guid = device_id[device_id.find("{"):device_id.find("}") + 1].upper()
        if not mine or (mine.get("Guid") or "").upper() != guid or (mine.get("Serial") or "").upper() != serial:
            wrong.append(f"{letter}: Windows {guid} {serial}, WAC {mine}")
    # BAM's device paths, on their letter, against the $MFT.
    mft = load(folder, "mft.json")
    mft = mft if isinstance(mft, list) else []
    # A file with hard links is one record: its other names are in HardLinkPaths
    # (System32\\winlogon.exe is a link to WinSxS).
    paths = {(p or "").lower() for m in mft if isinstance(m, dict) for p in [m.get("Path")] + (m.get("HardLinkPaths") or [])}
    # Per device, the map is right when its paths are found on the letter given
    # to it; a single path absent is a program deleted since (BAM keeps it:
    # measured, C:\\wae\\wae.exe), said, not a failure.
    found_by_device, absent, unresolved = collections.Counter(), [], []
    for bam, context in contexts(folder, "bams.json"):
        name = bam.get("Name") or ""
        if not name.lower().startswith("\\device\\"):
            continue
        device = "\\".join(name.split("\\")[:3]).lower()
        path = (context.get("Subject") or {}).get("Path")
        if not path or path.lower().startswith("\\device"):
            unresolved.append(f"{name}: not resolved")
        elif not paths or path.lower() in paths:
            found_by_device[device] += 1
        else:
            absent.append(path)
    devices = {"\\".join((b.get("Name") or "").split("\\")[:3]).lower() for b, _ in contexts(folder, "bams.json")
               if (b.get("Name") or "").lower().startswith("\\device\\")}
    unmapped = [d for d in devices if not found_by_device[d]]
    ok = not wrong and not unresolved and not unmapped
    print(f"  {'✅' if ok else '❌'} investigation.json: {len(by_letter)} volume(s) as Win32_Volume lists them (GUID, serial); "
          f"{sum(found_by_device.values())} BAM path(s) on their device resolved to a letter where the $MFT holds them"
          + (f", {len(absent)} absent from it (deleted since: {absent[:2]})" if absent else "")
          + ("" if ok else f": {(wrong + unresolved + [d + ': no path found on its letter' for d in unmapped])[:3]}"))
    return 0 if ok else 1


def check_context_executions(folder):
    """WAC as its own witness of an execution (B-085): the binary the harness
    ran, by its path in the VM and its SHA-256 computed on the host
    (reference/wac-binary.txt), must be the Context's subject of WAC's own
    process — path and SHA-256 — and of its Prefetch when Windows wrote one.
    And no Context of the family left a path in a form WAC resolves
    (\\Device\\…, a variable).
    """
    reference = os.path.join(folder, "reference", "wac-binary.txt")
    if not os.path.exists(reference):
        print("  ⏭️  no reference of WAC's binary: executions not checked")
        return 0
    if switched_off(folder, "processes.json"):
        print("  ⏭️  processes.json switched off by wac.yml: WAC's own execution not checked")
        return 0
    path, sha256 = open(reference, encoding="utf-8").read().strip().split("|")
    wrong = []
    process = [c for _, c in contexts(folder, "processes.json")
               if ((c.get("Subject") or {}).get("Path") or "").lower() == path.lower()]
    if not process:
        wrong.append(f"no process whose Context.Subject.Path is {path}")
    elif (process[0]["Subject"].get("Sha256") or "").lower() != sha256.lower():
        wrong.append(f"WAC's process: Sha256 {process[0]['Subject'].get('Sha256')}, binary {sha256}")
    prefetch = [c for r, c in contexts(folder, "prefetchs.json") if (r.get("Filename") or "").upper() == "WAC.EXE"]
    prefetch_ok = [c for c in prefetch if ((c.get("Subject") or {}).get("Path") or "").lower() == path.lower()]
    if prefetch and not prefetch_ok:
        wrong.append(f"WAC.EXE's Prefetch: Context.Subject.Path {[(c.get('Subject') or {}).get('Path') for c in prefetch]}")
    unresolved = []
    for name in ("prefetchs.json", "bams.json", "userassists.json", "muicache.json", "processes.json", "shimcache.json",
                 "amcache_application_files.json", "error_reports.json", "program_usage.json"):
        for _, c in contexts(folder, name):
            p = (c.get("Subject") or {}).get("Path") or ""
            if p.lower().startswith("\\device") or "%" in p:
                unresolved.append(f"{name}: {p}")
    ok = not wrong and not unresolved
    print(f"  {'✅' if ok else '❌'} Context of executions: WAC's own process ({path}, its SHA-256 computed on the host)"
          f"{' and its Prefetch' if prefetch_ok else ''} named so; no path left in a form WAC resolves"
          + ("" if ok else f": {(wrong + unresolved)[:3]}"))
    return 0 if ok else 1


def check_context_events(folder):
    """The Context of the events (B-086), two ways.
    - The roles, computed again here, in Python, from each event's data, for
      the identifiers whose roles a mistake would swap — 4688 (who started
      what, from which parent), 4624 (whose session, from where), 4732 (the
      group and its new member), 7045 (the service's program apart from its
      arguments) —: every such event of the collection, WAC's Context equal.
    - The Sysmon witness (sysmon-witness.ps1): its ProcessCreate events, by
      record number as Get-WinEvent read them, name wac-sysmon-witness.exe,
      with the SHA-256 Sysmon itself computed and the process's GUID.
    """
    events = load(folder, "events.json")
    if not isinstance(events, list) or not events:
        print("  ⏭️  no events.json: the events' Context not checked")
        return 0
    def data(e):
        return {d.get("Name"): d.get("Value") for d in e.get("EvtEventData") or [] if isinstance(d, dict) and d.get("Name")}
    def value(v):
        return None if v in (None, "", "-", "S-1-0-0", "NULL SID") else v
    def program(command):
        command = (command or "").strip()
        if command.startswith('"'):
            return command[1:].split('"', 1)[0]
        m = re.search(r"\.(exe|com|bat|cmd|dll|sys|ps1|vbs|js|scr)(?=$|[\s,])", command, re.I)
        return command[:m.end()] if m else command.split(" ")[0]
    def same_path(a, b):
        # A name that is no path (the kernel's "Registry", "MemCompression"
        # processes) gives none: WAC writes no path for it.
        b = b if b and ":\\" in b else None
        return (a or "").lower() == (b or "").lower() or (not a and not b)
    wrong, counted = [], collections.Counter()
    for e in events:
        if not isinstance(e, dict):
            continue
        provider, eid, c, d = e.get("EvtSystemProviderName"), e.get("EvtSystemEventID"), e.get("Context") or {}, data(e)
        subject, actor, how = c.get("Subject") or {}, c.get("Actor") or {}, c.get("How") or {}
        if provider == "Microsoft-Windows-Security-Auditing" and eid == 4688:
            sid = value(d.get("TargetUserSid")) or value(d.get("SubjectUserSid"))
            ok = (c.get("Kind") == "Execution" and same_path(subject.get("Path"), value(d.get("NewProcessName")))
                  and actor.get("Sid") == sid and same_path((how.get("Parent") or {}).get("Path"), value(d.get("ParentProcessName"))))
        elif provider == "Microsoft-Windows-Security-Auditing" and eid == 4624:
            ok = (c.get("Kind") == "Logon" and subject.get("Sid") == value(d.get("TargetUserSid"))
                  and actor.get("LogonId") == value(d.get("TargetLogonId")) and "Sid" not in actor
                  and str(how.get("LogonType", "")) == str(d.get("LogonType", "")))
        elif provider == "Microsoft-Windows-Security-Auditing" and eid == 4732:
            members = [r for r in c.get("Related") or [] if r.get("Role") == "Member"]
            ok = (c.get("Kind") == "Account" and subject.get("Sid") == value(d.get("TargetSid"))
                  and members and members[0].get("Sid") == value(d.get("MemberSid")))
        elif provider == "Service Control Manager" and eid == 7045:
            ok = (c.get("Kind") == "Installation" and subject.get("Name") == d.get("ServiceName")
                  and how.get("CommandLine") == d.get("ImagePath")
                  and (subject.get("Path") or "").lower().endswith(ntpath.basename(program(d.get("ImagePath"))).lower()))
        else:
            continue
        counted[eid] += 1
        if not ok:
            wrong.append(f"{eid} record {e.get('EvtSystemEventRecordId')}: Context {c}")
    # The Sysmon witness.
    ref = {}
    path = os.path.join(folder, "reference", "sysmon.txt")
    if os.path.exists(path):
        for line in open(path, encoding="utf-8", errors="replace"):
            if "=" in line:
                k, v = line.strip().split("=", 1)
                ref[k] = v
    ids = [int(i) for i in ref.get("sysmon_event", "").split(",") if i.strip().isdigit()]
    witnessed = [e for e in events if isinstance(e, dict) and e.get("EvtSystemEventID") == 1
                 and e.get("EvtSystemProviderName") == "Microsoft-Windows-Sysmon" and e.get("EvtSystemEventRecordId") in ids]
    for e in witnessed:
        c, d = e.get("Context") or {}, data(e)
        sha = dict(p.split("=", 1) for p in (d.get("Hashes") or "").split(",") if "=" in p).get("SHA256")
        if not ((c.get("Subject") or {}).get("Path") or "").lower().endswith("\\wac-sysmon-witness.exe") \
                or (c.get("Subject") or {}).get("Sha256") != sha or not ((c.get("Actor") or {}).get("Process") or {}).get("Guid"):
            wrong.append(f"Sysmon witness record {e.get('EvtSystemEventRecordId')}: Context {c}")
    ok = not wrong and sum(counted.values()) > 0
    print(f"  {'✅' if ok else '❌'} events.json Context: roles equal to Python's for "
          + ", ".join(f"{n} {k}" for k, n in sorted(counted.items()))
          + f"; the Sysmon witness's {len(witnessed)} ProcessCreate name wac-sysmon-witness.exe with Sysmon's SHA-256"
          + ("" if ok else f": {wrong[:2] if wrong else 'no event of the table found'}"))
    return 0 if ok else 1


def check_context_arrivals(folder):
    """The Context of the arrivals (B-087), on the harness's witnesses:
    - each download the harness made (webdownload=, webiedownload=: URL and
      saved path, known here) is, in web_client.json, an Arrival whose
      subject is the saved file and whose How.Url is the URL; and the
      Zone.Identifier of that file, when Windows wrote one, an Arrival of the
      same file;
    - the mail witness: each message of the PST pypff read
      (tools/pst-corpus/pst-reference.txt) carries, as Related Attachment,
      the SHA-256 of each of its attachments as pypff computed them.
    """
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines() if os.path.exists(path) else []
    downloads = []
    for l in lines:
        if l.startswith("webdownload="):
            parts = l[len("webdownload="):].split("|")
            if len(parts) == 3:
                downloads.append((parts[1], parts[2]))
        elif l.startswith("webiedownload="):
            parts = l[len("webiedownload="):].split("|")
            if len(parts) == 2:
                downloads.append((parts[0], parts[1]))
    web = [c for _, c in contexts(folder, "web_client.json")]
    zones = [c for _, c in contexts(folder, "zone_identifiers.json")]
    wrong, seen = [], 0
    for url, target in downloads:
        mine = [c for c in web if c.get("Kind") == "Arrival"
                and ((c.get("Subject") or {}).get("Path") or "").lower() == target.lower()]
        if not mine or not any((c.get("How") or {}).get("Url") == url for c in mine):
            wrong.append(f"download {url} -> {target}: Context {mine[:1]}")
            continue
        seen += 1
        zone = [c for c in zones if ((c.get("Subject") or {}).get("Path") or "").lower() == target.lower()]
        if zone and zone[0].get("Kind") != "Arrival":
            wrong.append(f"Zone.Identifier of {target}: Context {zone[0]}")
    # The mail witness.
    mails = 0
    witness = os.path.join(folder, "reference", "emails.txt")
    vm_path, local = (open(witness, encoding="utf-8").read().strip()[len("pst="):].split("|", 1) + [""])[:2] \
        if os.path.exists(witness) else ("", "")
    reference = os.path.join(os.path.dirname(local), "pst-reference.txt") if local else ""
    if vm_path and os.path.exists(reference):
        # pypff's reference names the corpus file (zl_south-s_000.pst), the VM
        # the copy it holds (wac-witness.pst): each looked up by its own.
        name = os.path.basename(local).lower()
        copy = ntpath.basename(vm_path).lower()
        expected = {}
        for line in open(reference, encoding="utf-8", errors="replace"):
            parts = line.rstrip("\n").split("|")
            if parts[0].lower() == name and parts[1] != "-" and len(parts) == 8 and parts[6]:
                expected[int(parts[1])] = {a.split(":")[-1].lower() for a in parts[6].split(";") if a}
        messages = {r.get("NodeId"): c for r, c in contexts(folder, "emails.json")
                    if r.get("Type") == "Message" and copy in (r.get("Source") or "").lower()}
        for nid, shas in expected.items():
            c = messages.get(nid)
            got = {(r.get("Sha256") or "").lower() for r in (c or {}).get("Related") or [] if r.get("Role") == "Attachment"}
            if c is None or got != shas:
                wrong.append(f"message {nid}: attachments {sorted(got)}, pypff {sorted(shas)}")
            else:
                mails += 1
    if not downloads and not mails:
        print("  ⏭️  no download nor mail witness: arrivals' Context not checked")
        return 0
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} Context of arrivals: {seen} download(s) of the harness an Arrival of the saved file from its URL"
          f" (Zone.Identifier alike), {mails} message(s) of the mail witness with pypff's attachment SHA-256"
          + ("" if ok else f": {wrong[:2]}"))
    return 0 if ok else 1


def check_context_persistence(folder):
    """The Context of persistence (B-088), on the harness's witnesses: the
    IFEO debugger and the SilentProcessExit monitor (persistence.json), the
    startup folder's script with its SHA-256 (startup_folders.json), the
    DEFAULT hive's Run values, one written with %SystemRoot% (run.json):
    each is the subject, by its path, of the right record. And no service or
    scheduled task left with a program in a form WAC resolves (\\Device\\…,
    a variable)."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        print("  ⏭️  no witness reference: persistence's Context not checked")
        return 0
    if switched_off(folder, "persistence.json", "run.json", "startup_folders.json"):
        print("  ⏭️  persistence, run_keys and startup_folders switched off by wac.yml: persistence's Context not checked")
        return 0
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    def ref(key):
        return [l[len(key) + 1:].split("|") for l in lines if l.startswith(key + "=")]
    def subjects(name):
        return [((c.get("Subject") or {}).get("Path") or "").lower() for _, c in contexts(folder, name)
                if c.get("Kind") == "Persistence"]
    windows = ((load(folder, "OperatingSystem.json") or {}).get("SystemRoot") or "C:\\Windows") \
        if isinstance(load(folder, "OperatingSystem.json"), dict) else "C:\\Windows"
    expected = []
    for image, debugger in ref("ifeo"):
        expected.append(("persistence.json", debugger))
    for image, monitor in ref("silent"):
        expected.append(("persistence.json", monitor))
    for name, value in ref("run_default") + ref("rundefault"):
        expected.append(("run.json", re.sub(r"(?i)^%SystemRoot%", lambda m: windows, value)))
    wrong, seen = [], 0
    for file, program in expected:
        if program.lower() in subjects(file):
            seen += 1
        else:
            wrong.append(f"{file}: no Persistence whose subject is {program}")
    for script, sha in ref("startup"):
        mine = [c for _, c in contexts(folder, "startup_folders.json")
                if ((c.get("Subject") or {}).get("Path") or "").lower() == script.lower()]
        if not mine or (mine[0]["Subject"].get("Sha256") or "").lower() != sha.lower():
            wrong.append(f"startup {script}: Context {mine[:1]}")
        else:
            seen += 1
    unresolved = [f"{n}: {p}" for n in ("services.json", "ScheduledTasks.json") for p in subjects(n)
                  if p.startswith("\\device") or "%" in p]
    ok = not wrong and not unresolved and seen > 0
    print(f"  {'✅' if ok else '❌'} Context of persistence: {seen} witness(es) of the harness the subject of their record "
          f"(IFEO, SilentProcessExit, Run of DEFAULT, startup script with its SHA-256); no service nor task left unresolved"
          + ("" if ok else f": {(wrong + unresolved)[:3]}"))
    return 0 if ok else 1


def subject_path(record, context):
    """The path a Context's subject names: Subject.Path, or — in mft.json and
    usn_journal.json, where it is not written twice (2026-11-15) — the
    record's own Path when that path is complete."""
    written = str((context.get("Subject") or {}).get("Path") or "")
    if written or record.get("PathIncomplete"):
        return written
    return str(record.get("Path") or "")


def check_context_filesystem(folder):
    """The Context of the file system (B-089). Every record of mft.json and
    usn_journal.json: its NTFS identity the record's own volume, entry and
    sequence — for a free record of mft.json, the sequence the file had, one
    before the record's: the change journal's deletion of that file names
    it, a second source —, its Kind the one its fields say (a free record a
    Deletion; a change by its Reasons). Then the harness's witnesses: each deleted file
    of C: whose content came back whole has, as its subject's SHA-256, the
    one Windows computed before the deletion, and the NTFS identity the
    change journal gave its deletion — two sources, one file; a content not
    whole (Partial, or read on a contiguity assumed on FAT) carries none.
    The file sent to the bin is the subject of its $I, its user the actor,
    and the $R copy beside it a file mft.json lists."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    lines = open(path, encoding="utf-8-sig", errors="replace").read().splitlines() if os.path.exists(path) else []
    def ref(key):
        return [l[len(key) + 1:].split("|") for l in lines if l.startswith(key + "=")]
    def subject(c, key):
        return str((c.get("Subject") or {}).get(key) or "")
    wrong, counted = [], {}
    deleted_ids = {}
    for r, c in contexts(folder, "usn_journal.json"):
        counted["usn"] = counted.get("usn", 0) + 1
        reasons = str(r.get("Reasons", ""))
        kind = "Deletion" if "FILE_DELETE" in reasons else "Creation" if "FILE_CREATE" in reasons else "Modification"
        ntfs = f"{str(r.get('Volume', '')).upper()}|{r.get('FileEntry')}|{r.get('FileSequence')}"
        if c.get("Kind") != kind or subject(c, "Ntfs") != ntfs:
            wrong.append(f"usn {r.get('Path')} {reasons}: Context {c}")
        if kind == "Deletion":
            deleted_ids[str(r.get("Path", "")).lower()] = ntfs
    mft = load(folder, "mft.json")
    for r, c in contexts(folder, "mft.json") if isinstance(mft, list) else []:
        counted["mft"] = counted.get("mft", 0) + 1
        kind = "Deletion" if r.get("Deleted") else "Presence"
        sequence = int(r.get("Sequence", 0))
        lived = sequence - 1 if r.get("Deleted") else sequence
        ntfs = f"{str(r.get('Volume', '')).upper()}|{r.get('Entry')}|{lived}" if lived > 0 else ""
        if c.get("Kind") != kind or subject(c, "Ntfs") != ntfs \
                or (not r.get("PathIncomplete") and subject_path(r, c).lower() != str(r.get("Path", "")).lower()) \
                or (subject(c, "Path") and subject(c, "Path") == r.get("Path")):
            wrong.append(f"mft {r.get('Path')}: Context {c} (a path equal to the record's is not written twice)")
        journal = deleted_ids.get(str(r.get("Path", "")).lower())
        if r.get("Deleted") and journal and journal.split("|")[1] == str(r.get("Entry")):
            counted["mft deleted, the journal's identity"] = counted.get("mft deleted, the journal's identity", 0) + 1
            if subject(c, "Ntfs") != journal:
                wrong.append(f"mft {r.get('Path')}: NTFS {subject(c, 'Ntfs')}, the journal deleted {journal}")
    files = load(folder, "deleted_files.json")
    by_path = {str(f.get("Path", "")).lower(): f for f in files or [] if isinstance(f, dict)} if isinstance(files, list) else {}
    for f in files if isinstance(files, list) else []:
        c, state = f.get("Context") or {}, f.get("State")
        whole = state in ("Recovered", "Carved")   # a carved file: cut where its structure ends
        if whole != bool(subject(c, "Sha256")) or (whole and subject(c, "Sha256").upper() != str(f.get("RecoveredSHA256", "")).upper()):
            wrong.append(f"deleted {f.get('Path')} {state}: subject's SHA-256 {subject(c, 'Sha256') or 'absent'}")
    for file, size, digest, *rest in ref("deleted") + ref("fatdeleted"):
        f = by_path.get(file.lower())
        if not f or f.get("State") != "Recovered":
            continue   # not recovered whole: check_deleted_files and check_deleted_fat say why
        c = f.get("Context") or {}
        counted["witness"] = counted.get("witness", 0) + 1
        if c.get("Kind") != "Deletion" or subject(c, "Path").lower() != file.lower() or subject(c, "Sha256").upper() != digest.upper():
            wrong.append(f"witness {file}: Context {c}")
        elif f.get("Source") == "MftRecord" and file.lower() in deleted_ids and subject(c, "Ntfs") != deleted_ids[file.lower()]:
            wrong.append(f"witness {file}: NTFS {subject(c, 'Ntfs')}, the journal deleted {deleted_ids[file.lower()]}")
    live = {str(e.get("Path", "")).lower() for e in mft or [] if isinstance(e, dict) and not e.get("Deleted")} \
        if isinstance(mft, list) else set()
    for (recycled,) in ref("recycled"):
        mine = [(r, c) for r, c in contexts(folder, "recycle_bin.json") if subject(c, "Path").lower() == recycled.lower()]
        copies = [str(o.get("Path", "")) for _, c in mine for o in c.get("Related") or [] if o.get("Role") == "RecycledCopy"]
        counted["recycled"] = len(mine)
        if not mine or mine[0][1].get("Kind") != "Deletion" or not (mine[0][1].get("Actor") or {}).get("Sid") \
                or (live and not any(p.lower() in live for p in copies)):
            wrong.append(f"recycled {recycled}: Context {mine[0][1] if mine else 'absent'}, copy {copies} in mft.json: "
                         f"{any(p.lower() in live for p in copies)}")
    if not counted:
        print("  ⏭️  no record of the file system: its Context not checked")
        return 0
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} Context of the file system: {counted} — kind and NTFS identity of every record of "
          f"mft.json and usn_journal.json; deleted witnesses by SHA-256 and the journal's identity; the bin's copy in mft.json"
          + ("" if ok else f": {len(wrong)} wrong, {wrong[:3]}"))
    return 0 if ok else 1


def check_context_accesses(folder):
    """The Context of accesses (B-090), on the harness's witnesses, each the
    subject of the right record: the document added to the recent documents
    by the shell (the shortcut Recent holds names its path; Explorer's list
    its name), the shortcut to the winter file (its target, the .lnk the
    evidence), Office's trusted document on its user's profile, the typed
    share by its host, the search by its text. The shellbags: the folder of
    the ZIP Explorer browsed, by the path the harness made it at — and by the
    NTFS identity mft.json gives that path, two sources for one folder."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        print("  ⏭️  no witness reference: the Context of accesses not checked")
        return 0
    lines = open(path, encoding="utf-8-sig", errors="replace").read().splitlines()
    def ref(key):
        return [l[len(key) + 1:].split("|") for l in lines if l.startswith(key + "=")]
    def subject(c, key):
        return str((c.get("Subject") or {}).get(key) or "")
    def access(name, test):
        return [c for _, c in contexts(folder, name) if c.get("Kind") == "Access" and test(c)]
    def walk(bags):
        for b in bags or []:
            if isinstance(b, dict):
                yield b
                yield from walk(b.get("Children"))
    wrong, seen = [], []
    for sid, extension, name in ref("recentdoc"):
        document = "c:\\users\\wac\\documents\\" + name.lower()
        if not access("recentdocs.json", lambda c: subject(c, "Path").lower() == document
                      and (c.get("Actor") or {}).get("Sid") == sid):
            wrong.append(f"recentdocs.json: no Access of {document} by {sid}")
        elif not access("explorer_recent_docs.json", lambda c: subject(c, "Name").lower() == name.lower()):
            wrong.append(f"explorer_recent_docs.json: no Access named {name}")
        else:
            seen.append("recent document")
    for link, target, *_ in ref("lnkwinter"):
        if access("recentdocs.json", lambda c: subject(c, "Path").lower() == target.lower()
                  and str((c.get("Evidence") or {}).get("Path", "")).lower() == link.lower()):
            seen.append("shortcut")
        else:
            wrong.append(f"recentdocs.json: no Access of {target} read in {link}")
    for sid, document in ref("trust"):
        expected = document.replace("%USERPROFILE%", "C:\\Users\\wac").replace("/", "\\").lower()
        if access("office_trust_records.json", lambda c: subject(c, "Path").lower() == expected):
            seen.append("office")
        else:
            wrong.append(f"office_trust_records.json: no Access of {expected}")
    for sid, position, share in ref("typedpath"):
        host = share.lstrip("\\").split("\\")[0].lower()
        if access("typed_paths.json", lambda c: (c.get("How") or {}).get("Host") == host):
            seen.append("typed path")
        else:
            wrong.append(f"typed_paths.json: no Access of host {host}")
    for sid, text in ref("search"):
        if access("word_wheel_query.json", lambda c: subject(c, "Name") == text):
            seen.append("search")
        else:
            wrong.append(f"word_wheel_query.json: no Access named {text}")
    if ref("zipentry"):
        archive = "c:\\users\\wac\\documents\\wac-archive.zip"
        bags = load(folder, "shellbags.json")
        mine = [b.get("Context") or {} for b in walk(bags if isinstance(bags, list) else [])
                if subject(b.get("Context") or {}, "Path").lower() == archive]
        mft = load(folder, "mft.json")
        record = next((e for e in mft or [] if isinstance(e, dict) and not e.get("Deleted")
                       and str(e.get("Path", "")).lower() == archive), None) if isinstance(mft, list) else None
        ntfs = f"{str(record.get('Volume', '')).upper()}|{record.get('Entry')}|{record.get('Sequence')}" if record else ""
        if not mine:
            wrong.append(f"shellbags.json: no folder whose subject is {archive}")
        elif ntfs and not any(subject(c, "Ntfs") == ntfs for c in mine):
            wrong.append(f"shellbags.json: {archive} by NTFS {[subject(c, 'Ntfs') for c in mine]}, mft.json {ntfs}")
        else:
            seen.append("shellbag" + (" with its NTFS identity" if ntfs else ""))
    if not seen and not wrong:
        print("  ⏭️  no access witness placed: the Context of accesses not checked")
        return 0
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} Context of accesses: {len(seen)} witness(es) the subject of their record ({', '.join(seen)})"
          + ("" if ok else f": {wrong[:3]}"))
    return 0 if ok else 1


def check_context_accounts(folder):
    """The Context of accounts and sessions (B-091). The witness account
    wacpw: users.json, and every local group the harness lists it in
    (Get-LocalGroupMember), name the same SID — the subject of the account,
    a Member of the group. Each group's members in its Context are those
    Windows gives. The interactive sessions LSA listed: their LUID is the
    LogonId a 4624 of the Security log gives the same account — two sources
    for one logon. The RDP server the harness wrote: the subject of its
    record, the account hint beside it."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        print("  ⏭️  no witness reference: the Context of accounts not checked")
        return 0
    lines = open(path, encoding="utf-8-sig", errors="replace").read().splitlines()
    def ref(key):
        return [l[len(key) + 1:].split("|") for l in lines if l.startswith(key + "=")]
    def subject(c, key):
        return str((c.get("Subject") or {}).get(key) or "")
    def related(c, role, key):
        return {str(o.get(key) or "") for o in c.get("Related") or [] if o.get("Role") == role}
    wrong, seen = [], []
    users = {str(r.get("Name", "")).lower(): c for r, c in contexts(folder, "users.json")}
    groups = {subject(c, "Sid"): c for _, c in contexts(folder, "local_groups.json") if c.get("Kind") == "Account"}
    witness = users.get("wacpw")
    if witness is not None:
        sid = subject(witness, "Sid")
        if witness.get("Kind") != "Account" or not sid.startswith("S-1-5-21-"):
            wrong.append(f"users.json wacpw: Context {witness}")
        for group, members in ref("localgroup"):
            expected = {m for m in members.split(",") if m}
            mine = related(groups.get(group, {}), "Member", "Sid")
            if group in groups and mine != expected:
                wrong.append(f"local_groups.json {group}: members {sorted(mine)}, Windows {sorted(expected)}")
            if sid in expected and sid not in mine:
                wrong.append(f"local_groups.json {group}: wacpw ({sid}) not a Member")
        seen.append("account wacpw in its groups")
    logons, security_times = {}, []
    for r, c in contexts(folder, "events.json"):
        if r.get("EvtSystemChannel") == "Security" and isinstance(r.get("EvtSystemTimeCreated"), str):
            security_times.append(r["EvtSystemTimeCreated"])
        if c.get("Kind") == "Logon" and (c.get("Actor") or {}).get("LogonId"):
            logons.setdefault(c["Actor"]["LogonId"], set()).add(subject(c, "Sid"))
    # A session opened before the Security log's first event has lost its 4624
    # (the log wrapped, on a VM up for days): nothing to confront it with.
    oldest = min(security_times) if security_times else ""
    sessions = [(r, c) for r, c in contexts(folder, "Sessions.json")
                if c.get("Kind") == "Logon" and (c.get("How") or {}).get("LogonType") in (2, 10, 11)]
    interactive = [c for r, c in sessions if str(r.get("StartTimeUtc") or "") >= oldest]
    if sessions and not interactive:
        seen.append(f"{len(sessions)} interactive session(s) older than the Security log ({oldest}): their 4624 not confronted")
    for c in interactive:
        logon = (c.get("Actor") or {}).get("LogonId", "")
        if not re.fullmatch(r"0x[0-9a-f]+", logon):
            wrong.append(f"Sessions.json: LogonId {logon!r} not in the events' form")
    matched = [c for c in interactive if subject(c, "Sid") in logons.get((c.get("Actor") or {}).get("LogonId"), set())]
    if interactive and logons:
        if matched:
            seen.append(f"{len(matched)}/{len(interactive)} interactive session(s) by the LogonId of their 4624")
        else:
            wrong.append(f"Sessions.json: no interactive session's LogonId among the {len(logons)} of the events' logons")
    for host, user, *_ in ref("rdpserver"):
        mine = [c for _, c in contexts(folder, "rdp_client.json") if subject(c, "Host") == host.lower()]
        if not mine or mine[0].get("Kind") != "Logon" or user not in related(mine[0], "Account", "User"):
            wrong.append(f"rdp_client.json {host}: Context {mine[:1]}")
        else:
            seen.append("RDP server")
    if not seen and not wrong:
        print("  ⏭️  no account witness: the Context of accounts not checked")
        return 0
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} Context of accounts and sessions: {'; '.join(seen)}" + ("" if ok else f": {wrong[:3]}"))
    return 0 if ok else 1


def check_context_devices(folder):
    """The Context of devices and volumes (B-092): the chain device ↔ volume
    ↔ letter ↔ serial number, on the keys the harness attaches (WACUSB0001
    formatted WACFAT, WACUSB0002 WACEXFAT) and against Win32_Volume
    (reference/volumes.txt), a source WAC does not read. USBSTOR names each
    key's device with its serial; MountedDevices ties the volume GUID and the
    letter Windows gives the key to that same device; ntfs_volumes.json
    gives each NTFS volume the serial Win32_Volume gives its letter. Every
    device of USBSTOR, devices.json and the PnP events in one form."""
    volumes_path = os.path.join(folder, "reference", "volumes.txt")
    refs_path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(volumes_path) or not os.path.exists(refs_path):
        print("  ⏭️  no volume or witness reference: the Context of devices not checked")
        return 0
    volumes = {}
    for line in open(volumes_path, encoding="utf-8-sig", errors="replace").read().splitlines():
        parts = line.split("|")
        if len(parts) == 3:
            letter, name, serial = parts
            match = re.search(r"\{[0-9a-fA-F-]{36}\}", name)
            volumes[letter.upper()] = (match.group(0).lower() if match else "", serial.upper())
    keys = {"WACFAT": "WACUSB0001", "WACEXFAT": "WACUSB0002"}
    fat = [l[len("fat="):].split("|") for l in open(refs_path, encoding="utf-8-sig", errors="replace").read().splitlines()
           if l.startswith("fat=")]
    def subject(c, key):
        return str((c.get("Subject") or {}).get(key) or "")
    wrong, seen = [], []
    usb = {subject(c, "Serial"): subject(c, "Device") for _, c in contexts(folder, "Usbstor.json") if c.get("Kind") == "Installation"}
    mounted = contexts(folder, "mounted_device.json")
    for letter, label, _ in fat:
        serial = keys.get(label)
        guid = volumes.get(letter.upper(), ("", ""))[0]
        device = usb.get(serial or "")
        if not device:
            wrong.append(f"Usbstor.json: no device of serial {serial}")
            continue
        ties = [c for _, c in mounted if subject(c, "Device") == device]
        by_guid = any(o.get("Volume") == guid for c in ties for o in c.get("Related") or [])
        by_letter = any(str(o.get("Path", "")).upper() == letter.upper() + "\\" for c in ties for o in c.get("Related") or [])
        if not guid or not by_guid:
            wrong.append(f"mounted_device.json: volume {guid or '?'} ({letter}) not tied to {device}")
        else:
            seen.append(f"{serial} ↔ {guid} ↔ {letter}" + ("" if by_letter else " (letter not in MountedDevices)"))
    for r, c in contexts(folder, "ntfs_volumes.json"):
        letter = str(r.get("Volume", "")).upper()
        if letter in volumes and subject(c, "Serial") != volumes[letter][1]:
            wrong.append(f"ntfs_volumes.json {letter}: serial {subject(c, 'Serial')}, Win32_Volume {volumes[letter][1]}")
        elif letter in volumes:
            seen.append(f"{letter} serial")
    forms = [(n, subject(c, "Device")) for n in ("Usbstor.json", "devices.json", "events.json", "mounted_device.json")
             for _, c in contexts(folder, n) if subject(c, "Device")]
    odd = [f"{n}: {d}" for n, d in forms if d != d.upper() or "#" in d or "/" in d or d.count("\\") < 2]
    if odd:
        wrong.append(f"devices not in their one form: {odd[:2]}")
    if not seen and not wrong:
        print("  ⏭️  no key attached: the Context of devices not checked")
        return 0
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} Context of devices and volumes: {'; '.join(seen)}; {len(forms)} device(s) in one form"
          + ("" if ok else f": {wrong[:3]}"))
    return 0 if ok else 1


def check_context_network(folder):
    """The Context of network and defence (B-093). The EICAR file the
    harness wrote: Defender's detection names it as its subject; the
    quarantine entry that detection cites names the same file, with the
    SHA-256 of the EICAR string computed here; the change journal records
    its deletion under the same path — three sources, one file. The hosts
    entry, the firewall rule and the proxy the harness wrote, each the
    subject of its record. Each connection whose process processes.json
    lists: that process by its image's path, not its name alone."""
    import hashlib
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        print("  ⏭️  no witness reference: the Context of network and defence not checked")
        return 0
    lines = open(path, encoding="utf-8-sig", errors="replace").read().splitlines()
    def ref(key):
        return [l[len(key) + 1:].split("|") for l in lines if l.startswith(key + "=")]
    def subject(c, key):
        return str((c.get("Subject") or {}).get(key) or "")
    def related(c, role, key):
        return {str(o.get(key) or "") for o in c.get("Related") or [] if o.get("Role") == role}
    eicar = hashlib.sha256(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").hexdigest().upper()
    wrong, seen = [], []
    for detection_id, file, *_ in ref("defender"):
        detections = [c for r, c in contexts(folder, "defender_detections.json")
                      if str(r.get("DetectionId", "")).lower() == detection_id.lower()]
        if not detections or detections[0].get("Kind") != "Detection" or subject(detections[0], "Path").lower() != file.lower():
            wrong.append(f"defender_detections.json {detection_id}: Context {detections[:1]}")
            continue
        entries = related(detections[0], "QuarantineEntry", "Name")
        quarantine = [c for r, c in contexts(folder, "defender_quarantine.json") if r.get("EntryId") in entries]
        if quarantine and (subject(quarantine[0], "Path").lower() != file.lower() or subject(quarantine[0], "Sha256") != eicar):
            wrong.append(f"defender_quarantine.json {sorted(entries)}: Context {quarantine[0]}, EICAR {eicar}")
        deleted = any(c.get("Kind") == "Deletion" and subject_path(r, c).lower() == file.lower()
                      for r, c in contexts(folder, "usn_journal.json"))
        seen.append("EICAR: detection" + (", quarantine with its SHA-256" if quarantine else "")
                    + (", the journal's deletion" if deleted else ""))
    for address, name in ref("hosts"):
        mine = [c for _, c in contexts(folder, "hosts.json") if subject(c, "Address") == address]   # its Entries
        if not mine or name.lower() not in related(mine[0], "HostName", "Host"):
            wrong.append(f"hosts.json {address}: Context {mine[:1]}")
        else:
            seen.append("hosts")
    for name, *_ in ref("fwrule"):
        firewall = load(folder, "firewall.json")
        rules = (firewall or {}).get("Rules") or [] if isinstance(firewall, dict) else []
        if any(subject(r.get("Context") or {}, "Name") == name for r in rules):
            seen.append("firewall rule")
        else:
            wrong.append(f"firewall.json: no rule whose subject is named {name}")
    for sid, server in ref("proxy"):
        address = server.rsplit(":", 1)[0]
        if any(subject(c, "Address") == address and (c.get("Actor") or {}).get("Sid") == sid
               for _, c in contexts(folder, "internet_settings.json")):
            seen.append("proxy")
        else:
            wrong.append(f"internet_settings.json: no proxy {address} for {sid}")
    for kind, value in ref("exclusions"):
        if not value or kind not in ("Paths", "Processes"):
            continue
        configuration = load(folder, "defender_configuration.json")
        exclusions = (configuration or {}).get("Exclusions") or [] if isinstance(configuration, dict) else []
        # A process excluded by its name alone names no file: its subject is that name.
        key = "Path" if "\\" in value else "Name"
        if any(subject(e.get("Context") or {}, key).lower() == value.lower() for e in exclusions):
            seen.append(f"exclusion {kind}")
        else:
            wrong.append(f"defender_configuration.json: no exclusion whose subject is {value}")
    for name, folder_shared in ref("share"):
        if any(subject(c, "Name") == name and subject(c, "Path").lower() == folder_shared.lower()
               for _, c in contexts(folder, "network_shares.json")):
            seen.append("share")
        else:
            wrong.append(f"network_shares.json: no share {name} of {folder_shared}")
    processes = load(folder, "processes.json")
    images = {str(p.get("ProcessId")): str(p.get("ImagePath") or "") for p in processes or [] if isinstance(p, dict)} \
        if isinstance(processes, list) else {}
    network = load(folder, "network.json")
    connections = (network or {}).get("Connections") or [] if isinstance(network, dict) else []
    resolved = unresolved = 0
    for c in connections:
        process = ((c.get("Context") or {}).get("Actor") or {}).get("Process") or {}
        image = images.get(str(c.get("ProcessId")), "")
        if not image:
            continue
        if str(process.get("Path", "")).lower() == image.lower():
            resolved += 1
        else:
            unresolved += 1
    if unresolved:
        wrong.append(f"network.json: {unresolved} connection(s) whose process is not named by its image's path")
    elif resolved:
        seen.append(f"{resolved} connection(s) by their process's path")
    if not seen and not wrong:
        print("  ⏭️  no network or defence witness: not checked")
        return 0
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} Context of network and defence: {'; '.join(seen)}" + ("" if ok else f": {wrong[:3]}"))
    return 0 if ok else 1


def check_context_traces(folder):
    """The Context of application traces (B-094), on every row of the eleven
    groups of traces and of Intune's logs: its Evidence the file the row
    was read in (File), never its subject; no Subject at all — a line of
    free text names no object WAC can tell, and none is made up; its actor
    the account whose profile holds that file, by investigation.json's
    Host.Profiles, and none outside the profiles."""
    investigation = load(folder, "investigation.json")
    host = (investigation or {}).get("Host") or {} if isinstance(investigation, dict) else {}
    profiles = [(str(p.get("Sid", "")), str(p.get("Path") or p.get("Folder") or "").lower())
                for p in host.get("Profiles") or [] if isinstance(p, dict)]
    def owner(path):
        best = ("", 0)
        for sid, root in profiles:
            if root and path.lower().startswith(root + "\\") and len(root) > best[1]:
                best = (sid, len(root))
        return best[0]
    wrong, rows = [], 0
    for name in [g + ".json" for g in sorted(TRACE_GROUPS)] + ["intune_logs.json"]:
        for r, c in contexts(folder, name):
            rows += 1
            file = str(r.get("File", ""))
            evidence = str((c.get("Evidence") or {}).get("Path", ""))
            sid = str((c.get("Actor") or {}).get("Sid", ""))
            if evidence.lower() != file.lower() or c.get("Subject") or sid != owner(file):
                wrong.append(f"{name} {file}: Context {c}, owner {owner(file) or 'none'}")
    if not rows:
        print("  ⏭️  no application trace converted: their Context not checked")
        return 0
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} Context of application traces: {rows} row(s), each read in its own file, no subject made up, "
          f"its profile's account the actor" + ("" if ok else f": {len(wrong)} wrong, {wrong[:2]}"))
    return 0 if ok else 1


def check_no_lone_surrogates(folder):
    """No half of a UTF-16 surrogate pair alone in any JSON (B-082, B-083):
    it is no Unicode, WAE refused a whole file for one, and json.load takes
    it. Allowed only in the names a file system or a database holds as
    written, which may be ill-formed UTF-16 and are then kept so (WAE E-022):
    the paths and names of mft.json, usn_journal.json, deleted_files.json,
    and the User Access Logging's rows."""
    raw = {"mft.json", "usn_journal.json", "deleted_files.json", "user_access_log.json"}
    def strings(value, path=""):
        if isinstance(value, dict):
            for k, v in value.items():
                yield from strings(v, path + "." + k)
        elif isinstance(value, list):
            for v in value:
                yield from strings(v, path + "[]")
        elif isinstance(value, str):
            yield path, value
    wrong, allowed, files = [], 0, 0
    for name in sorted(n for n in os.listdir(folder) if n.endswith(".json")):
        try:
            with open(os.path.join(folder, name), encoding="utf-8-sig") as f:
                data = json.load(f)
        except Exception:
            continue   # an unreadable JSON is the format check's failure
        files += 1
        for path, text in strings(data):
            if not any(0xD800 <= ord(c) <= 0xDFFF for c in text):
                continue
            if name in raw:
                allowed += 1
            else:
                wrong.append(f"{name} {path}: {text[:60]!r}")
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} no lone surrogate in the {files} JSON"
          + (f" ({allowed} in names kept as the file system wrote them)" if allowed else "")
          + ("" if ok else f": {len(wrong)}, {wrong[:3]}"))
    return 0 if ok else 1


def check_amcache_inventory_databases(folder):
    """The Amcache inventory databases of Windows 11 26300 on (B-081), read
    apart by Python's sqlite3 module from the working copies the harness
    fetched: every row of every Inventory*_N table must be an entry of WAC's
    JSON carrying that database's name (InventoryDatabase), by its ItemKey —
    none lost, none made up. An executable both the hive and a database
    hold is one object, its database's name and the hive's key time together
    (merged, decision of 2026-11-14), unless their values disagree.
    """
    import shutil, sqlite3, tempfile
    if switched_off(folder, "amcache_applications.json"):
        print("  ⏭️  amcache not requested: inventory databases not checked")
        return 0
    found_dbs = []
    for root, _, files in os.walk(os.path.join(folder, "working", "Windows")):
        if os.path.normcase(root).lower().endswith(os.path.join("appcompat", "programs")):
            found_dbs += [os.path.join(root, f) for f in files if f.lower().startswith("inventory") and f.lower().endswith(".db")]
    if not found_dbs:
        print("  ⏭️  no inventory database fetched (a Windows before 26300): not checked")
        return 0
    entries = []
    for name in ("amcache_applications.json", "amcache_application_files.json", "amcache_inventory.json"):
        d = load(folder, name)
        entries += [e for e in d or [] if isinstance(e, dict)] if isinstance(d, list) else []
    wrong, rows_total = [], 0
    for db in sorted(found_dbs):
        base = os.path.basename(db)
        mine = {e.get("KeyName") for e in entries if e.get("InventoryDatabase") == base}
        work = tempfile.mkdtemp(prefix="wac-inventory-")
        try:
            for suffix in ("", "-wal", "-journal"):   # the journals replayed, as WAC does on its copy
                if os.path.exists(db + suffix):
                    shutil.copyfile(db + suffix, os.path.join(work, base + suffix))
            connection = sqlite3.connect(os.path.join(work, base))
            theirs = set()
            for (table,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'Inventory%'"):
                theirs |= {k for (k,) in connection.execute(f'SELECT ItemKey FROM "{table}"') if k is not None}
            connection.close()
        finally:
            shutil.rmtree(work, ignore_errors=True)
        rows_total += len(theirs)
        if theirs != mine:
            wrong.append(f"{base}: {len(theirs - mine)} row(s) not in WAC, {len(mine - theirs)} not in the database")
    # An executable both sources hold is one object (merged, B-081), unless
    # their values disagree: then both are given.
    files = [e for e in load(folder, "amcache_application_files.json") or [] if isinstance(e, dict)]
    by_key = collections.defaultdict(list)
    for e in files:
        by_key[e.get("KeyName")].append(e)
    merged = sum(1 for e in files if e.get("InventoryDatabase") and e.get("KeyLastWriteTimeUtc"))
    for key, group in by_key.items():
        hive = [e for e in group if not e.get("InventoryDatabase")]
        base = [e for e in group if e.get("InventoryDatabase")]
        if key and hive and base and all(hive[0].get(f) == base[0].get(f) for f in hive[0] if f in base[0]
                                         and not f.startswith("KeyLastWriteTime")):
            wrong.append(f"{key}: in the hive and a database, the same values, written twice")
    ok = not wrong
    print(f"  {'✅' if ok else '❌'} amcache: {len(found_dbs)} inventory database(s), {rows_total} row(s) read by Python's "
          f"sqlite3, each an entry of WAC with its database's name; {merged} executable(s) of both the hive and a "
          f"database, one object each" + ("" if ok else f": {wrong[:3]}"))
    return 0 if ok else 1


def check_amcache_windows8(folder):
    """The Amcache of Windows 8 and 8.1 (Root\\File and Root\\Programs),
    whose values are numbered, not named: WAC names only those whose meaning
    was confirmed, and each is confronted here with a source of its own.
      - the file's $MFT reference, read in its key's name, against the record
        mft.json gives the same path (a file gone since is not counted);
      - AmcacheSha1 against the SHA-1 of the exhibit store's manifest, and
        against the one Windows computes for System32 (sha1-system32.txt);
      - ProgramId of a file names a key of the Programs table, when it is
        one of an installed program ("0000…", as every key of the table);
        Windows 8 gives "0003…" to executables of no installed program
        (WAC.exe, an installer run from a CD), which name none;
      - the harness's uninstall witness, inventoried by Windows, with its
        name, publisher and version.
    """
    files = load(folder, "amcache_application_files.json")
    programs = load(folder, "amcache_applications.json")
    files = [f for f in files if isinstance(f, dict) and "MftReference" in f] if isinstance(files, list) else []
    if not files:
        print("  ⏭️  no Amcache entry of Windows 8 or 8.1 (File table): not confronted")
        return 0
    mft = load(folder, "mft.json") or []
    records = {str(r.get("Path", "")).lower(): r for r in mft if isinstance(r, dict) and not r.get("Deleted") and r.get("Path")}
    manifest = load(os.path.join(folder, store_folder(folder)), "MANIFEST.json")
    stored = {str(i.get("SourcePath", "")).lower(): str(i.get("SHA1", "")).lower()
              for i in ((manifest or {}).get("Items") or []) if i.get("SHA1")} if isinstance(manifest, dict) else {}
    system32 = {}
    path = os.path.join(folder, "reference", "sha1-system32.txt")
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            system32 = {l.split("|")[0].lower(): l.split("|")[1].lower() for l in f if l.count("|") >= 2}
    wrong, references, digests = [], 0, 0
    for f in files:
        where = str(f.get("LongPath", "")).lower()
        r = records.get(where)
        ref = f["MftReference"]
        if r is not None and (r.get("Entry"), r.get("Sequence")) == (ref.get("EntryIndex"), ref.get("SequenceNumber")):
            references += 1
        elif r is not None and r.get("Sequence") == ref.get("SequenceNumber"):
            wrong.append(f"{where}: reference {ref}, record {r.get('Entry')}")
        digest = str(f.get("AmcacheSha1", "")).lower()
        theirs = stored.get(where) or system32.get(where)
        # A file changed after Windows last wrote its entry may hold another
        # content than the one inventoried: not confronted.
        changed = r is not None and str(r.get("ModifiedUtc") or "") > str(f.get("KeyLastWriteTimeUtc") or "~")
        if digest and theirs and not changed:
            digests += 1
            if digest != theirs:
                wrong.append(f"{where}: AmcacheSha1 {digest}, file {theirs}")
    # Windows 8 and 8.1 inventory the programs in Root\Programs, which the File
    # table's ProgramId names. From Windows 10 the File table may remain beside
    # InventoryApplication, and its ProgramId no longer names a program:
    # measured on Server 2016, the files of Windows itself carry
    # 0000f519…00000000, which neither Programs (empty) nor
    # InventoryApplication holds once the hive is loaded by Windows.
    keys = {p.get("KeyName") for p in programs or [] if isinstance(p, dict)}
    orphans = [f.get("LongPath") for f in files
               if str(f.get("ProgramId", "")).startswith("0000") and f["ProgramId"] not in keys] \
        if (examined_build(folder) or 0) < WINDOWS_10 else []
    if orphans:
        wrong.append(f"ProgramId naming no program: {orphans[:2]}")
    witness = None
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            witness = next((l.strip()[len("program="):].split("|") for l in f if l.startswith("program=")), None)
    if witness:
        _, name, publisher, version, _ = witness
        if not any((p.get("Name"), p.get("Publisher"), p.get("Version")) == (name, publisher, version) for p in programs or []):
            wrong.append(f"the uninstall witness {name!r} not inventoried with its publisher and version")
    if wrong or not references:
        print(f"  ❌ amcache (Windows 8): {wrong[:2] or 'no $MFT reference confronted'}")
        return 1
    print(f"  ✅ amcache (Windows 8): {references} $MFT reference(s) identical to the record, {digests} SHA-1 identical "
          f"to the file's, every ProgramId of an installed program a program" + (", the uninstall witness inventoried" if witness else ""))
    return 0


def check_shimcache_dates(folder):
    """The ShimCache modification date confronted with the file's NTFS date.

    The cache stores the file's last modification as a FILETIME, hence UTC. WAC
    formatted it as a local time, which shifted both keys by the time-zone
    offset — invisible in the JSON, where the dates stayed well formed. The
    manifest records, for every collected binary, the NTFS dates read in the
    $MFT: an independent source. For an unchanged file both dates are
    identical to the 100 ns; a gap of a whole number of hours on most entries
    betrays a time-zone shift. Windows XP and Server 2003 also keep the
    file's size: for an unchanged file, the manifest's byte count.
    """
    sh = load(folder, "shimcache.json")
    store = store_folder(folder)
    manifest = None
    for name in ("MANIFEST.json", "MANIFESTE.json"):
        manifest = load(os.path.join(folder, store), name) or manifest
    if not isinstance(sh, list) or not sh or not isinstance(manifest, dict):
        print("  ⏭️  shimcache.json or manifest absent: ShimCache dates not confronted")
        return 0
    source = {str(i.get("SourcePath", "")).upper(): i for i in manifest.get("Items") or []
              if i.get("SourceModifiedUtc")}
    same = shifted = other = sized = 0
    wrong_size = []
    for e in sh:
        # Windows 8 and 8.1 name the system volume "SYSVOL\", Windows 7 writes "\??\C:\".
        path = str(e.get("Path", "")).upper()
        if path.startswith("\\??\\"):
            path = path[4:]
        i = source.get("C:\\" + path[len("SYSVOL\\"):] if path.startswith("SYSVOL\\") else path)
        if not i or not e.get("LastModificationUtc"):
            continue
        gap = (instant(e["LastModificationUtc"]) - instant(i["SourceModifiedUtc"])).total_seconds()
        if abs(gap) < 1:
            same += 1
            if "FileSize" in e and i.get("Bytes") is not None:
                if e["FileSize"] == i["Bytes"]:
                    sized += 1
                else:
                    wrong_size.append((e.get("Path"), e["FileSize"], i["Bytes"]))
        elif abs(gap) <= 14 * 3600 and abs(gap) % 900 < 1:
            shifted += 1          # a whole quarter of an hour: a time-zone offset
        else:
            other += 1            # file replaced since the cache entry
    if same + shifted == 0:
        print("  ⏭️  no ShimCache entry matches a collected binary: dates not confronted")
        return 0
    if shifted > same:
        print(f"  ❌ shimcache.json: {shifted} date(s) shifted by a time-zone offset against "
              f"the NTFS date, {same} identical — UTC value treated as local?")
        return 1
    if wrong_size:
        print(f"  ❌ shimcache.json: {len(wrong_size)} size(s) different from the collected file's, e.g. {wrong_size[:2]}")
        return 1
    print(f"  ✅ shimcache.json: {same} date(s) identical to the NTFS date of the file "
          f"({other} file(s) replaced since)" + (f", {sized} size(s) identical to the collected file's" if sized else ""))
    return 0


def check_jumplist_entries(folder):
    """Every DestList entry of an automatic jump list must find its shortcut.

    An entry names, by its number, the stream holding its shortcut: "1" to
    "f", then "10"… The name was built with a two-digit padding ("01"): the
    streams of entries 1 to 15 were never found, and the first fifteen files
    opened with every application disappeared without an error — on a real
    machine, 573 shortcuts published out of 1,522. The DestList and the
    shortcut are two independent records of the same file: the DestList path
    is also confronted with the shortcut's target.
    """
    d = load(folder, "jumplistAutomaticDestinations.json")
    if not isinstance(d, list) or not d:
        print("  ⏭️  jumplistAutomaticDestinations.json absent: DestList not confronted")
        return 0
    entries = orphans = compared = same = 0
    for jl in d:
        for item in jl.get("LNKs") or []:
            dest = item.get("DestList")
            if not isinstance(dest, dict):
                continue
            entries += 1
            if len(item) <= 1:              # nothing but the DestList entry
                orphans += 1
                continue
            target = str(item.get("Target") or "").lower()
            path = str(dest.get("PathObject") or "").lower()
            if target and path and "\\" in path:
                compared += 1
                same += target == path or path.endswith(target.split("\\")[-1])
    if entries == 0:
        print("  ⏭️  no DestList entry: jump lists not confronted")
        return 0
    found = 0
    if orphans * 10 > entries:
        print(f"  ❌ jumplistAutomaticDestinations.json: {orphans} DestList entries out of "
              f"{entries} without their shortcut — stream name wrong?")
        found += 1
    if compared and same * 2 < compared:
        print(f"  ❌ jumplistAutomaticDestinations.json: shortcut target and DestList path agree "
              f"for {same} of {compared} entries only — stream read wrong?")
        found += 1
    if not found:
        print(f"  ✅ jumplistAutomaticDestinations.json: {entries - orphans} of {entries} DestList "
              f"entries with their shortcut, target = DestList path for {same} of {compared}")
    return found


def check_prefetch_paths(d):
    r"""The `\VOLUME{guid}\…` paths must be resolved into real paths.

    A Prefetch names the files loaded by the program in the form
    `\VOLUME{01dd…-8c10a5a9}\WINDOWS\SYSTEM32\NTDLL.DLL`, unusable as it is. WAC
    translates them with the volume's letter. A hard-coded length comparison
    made that translation fail for EVERY file: 20,052 paths stayed empty, and
    the MD5 fingerprints with them.
    """
    total = sum(len(p.get("FileNames") or []) for p in d)
    if total == 0:
        print("  ⏭️  prefetchs.json: no file listed, check skipped")
        return 0
    resolved = sum(1 for p in d for f in (p.get("FileNames") or [])
                   if f.get("FullPath"))
    # Nearly all of them must be resolved: only the volumes absent from the
    # system at collection time (an unplugged disk) legitimately escape.
    if resolved * 10 < total * 9:
        print(f"  ❌ prefetchs.json: {total - resolved}/{total} file paths "
              f"not resolved (\\VOLUME{{…}} not translated into a volume letter)")
        return 1
    print(f"  ✅ prefetchs.json: {resolved}/{total} file paths resolved")
    return 0


def decode_mounted_device(data):
    """Independent decoding of a MountedDevices value, from its bytes."""
    import uuid
    if len(data) == 24 and data[:8] == b"DMIO:ID:":
        return {"Type": "GPT partition",
                "PartitionGuid": "{" + str(uuid.UUID(bytes_le=data[8:24])).upper() + "}"}
    if len(data) == 12:
        return {"Type": "MBR partition",
                "DiskSignature": "0x%08x" % int.from_bytes(data[:4], "little"),
                "PartitionOffset": int.from_bytes(data[4:12], "little")}
    if len(data) >= 8 and len(data) % 2 == 0 and data[:8] in ("\\??\\".encode("utf-16-le"), "_??_".encode("utf-16-le")):
        return {"Type": "Device path", "Device": data.decode("utf-16-le").rstrip("\0")}
    return {"Type": "Unknown", "Data": " ".join("%02x" % b for b in data) + " "}


def check_mounted_devices(folder):
    """mounted_device.json against Windows' own reading of the same key, and
    against the partitions of the disks.

    WHY. WAC recognised only the old "_??_" prefix of device paths: every
    current one ("\\??\\SCSI#CdRom...") was decoded as ANSI text, stopped at
    its first zero byte and came out as "\\" — six mounts out of seven, in a
    valid JSON. Two independent references, fetched in the VM by
    run-wac-test.sh:
      - the values read by `reg query` (the live registry API; WAC reads the
        raw hive with its own reader), decoded here by a separate
        implementation: every field of every mount must match;
      - `Get-Partition`: the partition GUID of a GPT mount must be the one
        Windows gives for that letter or that volume — a check of the MEANING
        of the value, not only of its bytes.
    """
    d = load(folder, "mounted_device.json")
    ref = os.path.join(folder, "reference", "mounted-devices.txt")
    if not isinstance(d, list) or not d or not os.path.exists(ref):
        print("  ⏭️  mounted_device.json or its reference absent: mounts not confronted")
        return 0
    found = 0
    expected = {}
    with open(ref, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(r"^\s{4}(.+?)\s{4}REG_BINARY\s{4}([0-9A-Fa-f]*)\s*$", line)
            if m:
                expected[m.group(1)] = decode_mounted_device(bytes.fromhex(m.group(2)))
    wac = {e.get("Drive"): e for e in d if isinstance(e, dict)}
    differences = []
    for drive, fields in expected.items():
        mine = wac.get(drive)
        if mine is None:
            differences.append(f"{drive}: missing")
            continue
        for key, value in fields.items():
            if str(mine.get(key)).lower() != str(value).lower():
                differences.append(f"{drive}: {key}={mine.get(key)!r}, expected {value!r}")
    extra = set(wac) - set(expected)
    if differences or extra:
        for text in differences[:3]:
            print(f"  ❌ mounted_device.json: {text}")
        if extra:
            print(f"  ❌ mounted_device.json: {len(extra)} mount(s) Windows does not list")
        found += 1
    else:
        print(f"  ✅ mounted_device.json: {len(expected)} mount(s) identical to Windows' reading of the key")
    # The meaning: a GPT mount names the partition Windows gives for that letter or volume.
    parts = os.path.join(folder, "reference", "partitions.txt")
    if os.path.exists(parts):
        by_mount = {}
        with open(parts, encoding="utf-8", errors="replace") as f:
            for line in f:
                fields = line.strip().split("|")
                if len(fields) != 4:
                    continue
                letter, guid, _, paths = fields
                if letter.strip():
                    by_mount["\\DosDevices\\" + letter.strip() + ":"] = guid.lower()
                for p in paths.split(";"):
                    v = re.search(r"Volume\{[0-9a-fA-F-]+\}", p)
                    if v:
                        by_mount["\\??\\" + v.group(0)] = guid.lower()
        gpt = [e for e in wac.values() if e.get("Type") == "GPT partition"]
        wrong = [e["Drive"] for e in gpt if e["Drive"] in by_mount
                 and e.get("PartitionGuid", "").lower() != by_mount[e["Drive"]]]
        compared = [e for e in gpt if e["Drive"] in by_mount]
        if wrong:
            print(f"  ❌ mounted_device.json: partition GUID other than Windows' for {wrong[:3]}")
            found += 1
        elif compared:
            print(f"  ✅ mounted_device.json: {len(compared)} GPT mount(s) name the partition Windows gives")
        else:
            print("  ⏭️  no GPT mount to confront with the partitions")
    return found


def check_shell_item_dates(folder):
    """The dates of a shortcut's target, twice: in UTC in the shortcut's
    header, and in FAT format in the shell item of its ID list (the last file
    entry, and its 0xbeef0004 block). Both describe the same instant.

    WHY. Shell item dates were read as local time, as FAT's specification
    says, when Windows writes them in UTC: every date of every shortcut, jump
    list and shellbag was one or two hours off, in valid JSON (B-028). Every
    shortcut of the machine — its own and the harness's winter witness —
    confronts the two; FAT keeps two seconds, hence the margin.
    """
    compared, wrong = 0, []
    def seconds(a, b):
        return abs((instant(a) - instant(b)).total_seconds())
    def visit(o, name):
        nonlocal compared
        if isinstance(o, dict):
            items = [i for i in o.get("IdList") or [] if isinstance(i, dict) and i.get("Type") == "FILE_ENTRY_SHELL_ITEM"]
            if items and o.get("TargetModifiedUtc"):
                last = items[-1]
                pairs = [("TargetModifiedUtc", o.get("TargetModifiedUtc"), last.get("ModificationDateUtc"))]
                for block in last.get("ExtensionBlocks") or []:
                    if isinstance(block, dict) and block.get("Signature") == "0xbeef0004":
                        pairs.append(("TargetCreatedUtc", o.get("TargetCreatedUtc"), block.get("CreatedDateUtc")))
                for key, header, item in pairs:
                    if not header or not item or header.startswith("1601"):
                        continue
                    compared += 1
                    if seconds(header, item) > 2:
                        wrong.append(f"{name}: {o.get('Path') or o.get('Target')}: {key} {header}, shell item {item}")
            for v in o.values():
                visit(v, name)
        elif isinstance(o, list):
            for v in o:
                visit(v, name)
    for name in ("recentdocs.json", "jumplistAutomaticDestinations.json", "jumplistCustomDestinations.json"):
        d = load(folder, name)
        if d is not None:
            visit(d, name)
    # Shellbags have no header: their 0xbeef0004 blocks name the folder's $MFT
    # record, whose creation mft.json gives — a second, independent source.
    mft = load(folder, "mft.json")
    bags = load(folder, "shellbags.json")
    if isinstance(mft, list) and isinstance(bags, list):
        created = {(r.get("Entry"), r.get("Sequence")): r.get("CreatedUtc") for r in mft
                   if isinstance(r, dict) and str(r.get("Volume", "C:")).upper() == "C:"}
        def bag(o):
            nonlocal compared
            if isinstance(o, dict):
                if o.get("Signature") == "0xbeef0004" and o.get("MftNote") == "NTFS" and o.get("CreatedDateUtc"):
                    record = created.get((o.get("MftEntryNumber"), o.get("MftSequenceNumber")))
                    if record:
                        compared += 1
                        if seconds(record, o["CreatedDateUtc"]) > 2:
                            wrong.append(f"shellbags.json: {o.get('LongName')}: $MFT creation {record}, shell item {o['CreatedDateUtc']}")
                for v in o.values():
                    bag(v)
            elif isinstance(o, list):
                for v in o:
                    bag(v)
        bag(bags)
    if not compared:
        print("  ⏭️  no shortcut with its target's dates: shell item dates not confronted")
        return 0
    if wrong:
        for text in wrong[:3]:
            print(f"  ❌ shell item date other than the header's: {text}")
        print(f"  ❌ {len(wrong)} of {compared} shell item date(s) other than the shortcut header's UTC")
        return 1
    print(f"  ✅ {compared} shell item date(s) identical to their UTC source — shortcut header or $MFT record (to FAT's 2 s)")
    return 0


def check_date_precision(folder):
    """A date carries no more precision than its source.

    WHY. Every date came out with seven digits of fraction: a FAT date, precise
    to two seconds, read "…:30.0000000", which claims the ten-millionth of a
    second — digits an analyst could order events on, and that the source never
    held. Two properties of the FAT format itself are checked on the shell items
    (the beef0004 extension blocks and the file entries): no fraction, and an
    EVEN number of seconds, the format storing seconds halved — which also
    checks the decoding. The Amcache text dates (LinkDate, InstallDate) must
    carry no fraction either.
    """
    fat, wrong = 0, []
    def visit(o, name):
        nonlocal fat
        if isinstance(o, dict):
            keys = []
            if "ExtensionVersion" in o and "Signature" in o:
                keys = ["CreatedDate", "CreatedDateUtc", "AccessedDate", "AccessedDateUtc"]
            elif "Attributes" in o and "ModificationDate" in o:
                keys = ["ModificationDate", "ModificationDateUtc"]
            for k in keys:
                v = o.get(k)
                if isinstance(v, str) and ISO.match(v):
                    fat += 1
                    if "." in v[19:20] or int(v[17:19]) % 2:
                        wrong.append(f"{name}: {k}={v}")
            for k in ("LinkDate", "LinkDateUtc", "InstallDate", "InstallDateUtc"):
                v = o.get(k)
                if name.startswith("amcache") and isinstance(v, str) and v[19:20] == ".":
                    wrong.append(f"{name}: {k}={v}")
            for v in o.values():
                visit(v, name)
        elif isinstance(o, list):
            for v in o:
                visit(v, name)
    for file in sorted(glob.glob(os.path.join(folder, "*.json"))):
        name = os.path.basename(file)
        if name == "events.json":
            continue
        d = load(folder, name)
        if d is not None:
            visit(d, name)
    if wrong:
        for text in wrong[:3]:
            print(f"  ❌ date more precise than its source: {text}")
        print(f"  ❌ {len(wrong)} date(s) claiming a precision their source does not have")
        return 1
    print(f"  ✅ {fat} FAT date(s) to the second, even, and text dates without a fraction")
    return 0


def check_utc_sources(folder):
    """The artefacts that store UTC are published as UTC.

    WHY. BAM, UserAssist, USBSTOR and Amcache store their dates in UTC; WAC
    read all four as LOCAL times, which shifted both keys of every date by the
    time-zone offset — two hours on the test VM, in a valid JSON, and the
    pairs X/XUtc still named the same instant. Each is confronted with a
    source independent of WAC:
      - USBSTOR: the dates Windows itself gives (Get-PnpDeviceProperty), to
        the 100 ns, for the key run-wac-test.sh attaches on every cycle;
      - Amcache LinkDate: the TimeDateStamp of the PE header of the same file
        (System32), to the second;
      - BAM: taskkill.exe, which run-wac-test.sh runs just before WAC: its last
        execution must precede the start of the collection by a few seconds;
      - UserAssist: the Prefetch run times of the same executable; a gap of a
        whole number of half hours is a time-zone shift.
    An empty BAM or UserAssist file fails too: a regression of the value
    reading emptied both, which no other check saw.
    """
    import datetime
    found = 0
    ref = os.path.join(folder, "reference")

    # USBSTOR
    usb = load(folder, "Usbstor.json")
    path = os.path.join(ref, "usbstor.txt")
    if switched_off(folder, "Usbstor.json"):
        print("  ⏭️  Usbstor.json not requested: USBSTOR not confronted")
    elif os.path.exists(path):
        expected = {}
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.strip().split("|")
                if len(parts) == 3:
                    expected.setdefault(parts[0], {})[parts[1]] = instant(parts[2])
        # The device is identified as Windows names it: USBSTOR\\<DeviceId>\\<InstanceId>.
        mine = {("USBSTOR\\" + (u.get("DeviceId") or "") + "\\" + (u.get("InstanceId") or "")).upper(): u
                for u in (usb if isinstance(usb, list) else [])}
        wrong = []
        for i, k in expected.items():
            u = mine.get(i.upper())
            if u is None:
                wrong.append(f"{i}: absent")
                continue
            got = (instant(u["FirstInsertionUtc"]) if u.get("FirstInsertionUtc") else None,
                   instant(u["LastInsertionUtc"]) if u.get("LastInsertionUtc") else None)
            if got != (k.get("DEVPKEY_Device_InstallDate"), k.get("DEVPKEY_Device_LastArrivalDate")):
                wrong.append(f"{i}: dates other than Windows'")
            # The key the harness attaches declares the serial number WACUSB0001.
            if "WACUSB0001" in i.upper() and u.get("SerialNumber") != "WACUSB0001":
                wrong.append(f"{i}: SerialNumber {u.get('SerialNumber')!r}, expected 'WACUSB0001'")
        if not expected:
            print("  ⏭️  no USB device in the reference: USBSTOR not confronted")
        elif wrong:
            print(f"  ❌ Usbstor.json: {wrong[0]} ({len(wrong)} difference(s))")
            found += 1
        else:
            print(f"  ✅ Usbstor.json: {len(expected)} device(s) identified as Windows names them, "
                  "serial number and insertion dates (UTC) identical")

    # Amcache SHA-1 against the file's, for the executables of System32 of the
    # size and version the entry records: Windows Update rewrites some, and an
    # entry rewritten since can still describe the former version.
    path = os.path.join(ref, "sha1-system32.txt")
    files = load(folder, "amcache_application_files.json")
    if os.path.exists(path) and isinstance(files, list):
        hashes = {}
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.strip().split("|")
                if len(parts) == 4 and len(parts[1]) == 40 and parts[2].isdigit():
                    hashes[parts[0]] = (parts[1], int(parts[2]), parts[3])
        equal, wrong = 0, []
        for a in files:
            known = hashes.get(str(a.get("LongPath") or "").lower())
            if known and a.get("AmcacheSha1") and a.get("Size") == known[1] and a.get("BinFileVersion") == known[2]:
                if a["AmcacheSha1"] != known[0]:
                    wrong.append(f"{a['LongPath']}: {a['AmcacheSha1']}, file {known[0]}")
                elif a["Size"] > 31457280 and a.get("AmcacheSha1CoversBytes") != 31457280:
                    wrong.append(f"{a['LongPath']}: larger than 30 MiB, AmcacheSha1CoversBytes absent")
                else:
                    equal += 1
        if wrong:
            print(f"  ❌ amcache: {len(wrong)} AmcacheSha1 differ from the file's SHA-1, e.g. {wrong[0]}")
            found += 1
        elif equal:
            print(f"  ✅ amcache: AmcacheSha1 of {equal} unchanged executable(s) of System32 identical to their SHA-1 (first 30 MiB, as Amcache)")
        else:
            print("  ⏭️  no Amcache executable of System32 of the size and version recorded: Sha1 not confronted")

    # Amcache LinkDate against the PE header
    path = os.path.join(ref, "pe-timestamps.txt")
    files = load(folder, "amcache_application_files.json")
    if os.path.exists(path) and isinstance(files, list):
        stamps = {}
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.strip().rsplit("|", 1)
                if len(parts) == 2 and parts[1].isdigit():
                    stamps[parts[0].lower()] = int(parts[1])
        # Many files were updated since Amcache inventoried them, and recent
        # Windows binaries carry a hash instead of a date in TimeDateStamp: an
        # unequal pair proves nothing. What proves a defect is a gap of a whole
        # number of half hours — the signature of a time-zone shift.
        equal, shifted = 0, []
        for a in files:
            p = (a.get("LongPath") or "").lower()
            if p in stamps and a.get("LinkDateUtc"):
                gap = abs(instant(a["LinkDateUtc"]).timestamp() - stamps[p])
                if gap < 1:
                    equal += 1
                elif gap <= 14 * 3600 and abs(gap / 1800 - round(gap / 1800)) * 1800 < 1:
                    shifted.append(f"{p}: {a['LinkDateUtc']}, PE header {gap:.0f} s away")
        if shifted:
            print(f"  ❌ amcache: LinkDate shifted by a time-zone offset against the PE header, e.g. {shifted[0]}")
            found += 1
        elif equal:
            print(f"  ✅ amcache: LinkDate of {equal} unchanged file(s) identical to their PE header (UTC), none shifted")
        else:
            print("  ⏭️  no Amcache file of System32 still identical: LinkDate not confronted")

    # BAM: taskkill.exe, run by the harness just before WAC
    bams = load(folder, "bams.json")
    inv = load(folder, "investigation.json")
    inv = inv[0] if isinstance(inv, list) and inv else inv
    start = ((inv or {}).get("Collection") or {}).get("StartUtc") if isinstance(inv, dict) else None
    if switched_off(folder, "bams.json"):
        print("  ⏭️  bams.json not requested: BAM not checked")
    elif isinstance(bams, list) and not bams and live_key_count(folder, "bamusers") == 0:
        print("  ✅ bams.json empty, as the live registry: no BAM key for any user (Server Core)")
    elif not isinstance(bams, list) or not bams:
        print("  ❌ bams.json empty: the BAM keys hold at least the harness's own commands")
        found += 1
    elif server_edition(folder):
        # The harness runs taskkill.exe as SYSTEM; a server's BAM keeps no
        # SYSTEM entry (measured on Server 2022: none for S-1-5-18).
        print(f"  ⏭️  bams.json: {len(bams)} entry(ies); a server edition keeps none for SYSTEM: the harness's taskkill.exe not looked for")
    elif start:
        # "executionTimeUtc" until 2026-09-25: archived results stay checkable.
        runs = [instant(b.get("LastExecutionUtc") or b["executionTimeUtc"]) for b in bams
                if (b.get("LastExecutionUtc") or b.get("executionTimeUtc")) and (b.get("Name") or "").lower().endswith("\\taskkill.exe")]
        gaps = [(instant(start) - r).total_seconds() for r in runs]
        # Windows 11 26300 (measured 2026-11-14, live key read in the VM)
        # keeps no entry for a console program run as SYSTEM — neither
        # taskkill.exe nor cmd.exe —, only the console host, conhost.exe, at
        # the time of the LAST command: the harness's taskkill, or WAC's own
        # launch, which follows it and overwrites it (one time per program).
        # What is checked is then BAM's time against the collection's start.
        hosts = [(instant(start) - instant(b["LastExecutionUtc"])).total_seconds() for b in bams
                 if b.get("LastExecutionUtc") and b.get("SID") == "S-1-5-18"
                 and (b.get("Name") or "").lower().endswith("\\conhost.exe")]
        if any(0 <= g <= 300 for g in gaps):
            print(f"  ✅ bams.json: taskkill.exe executed {min(g for g in gaps if g >= 0):.0f} s before the collection, as the harness did")
        elif not runs and any(0 <= g <= 300 for g in hosts):
            print(f"  ✅ bams.json: no entry for console programs (Windows 11 26300 keeps the console host only): "
                  f"conhost.exe of SYSTEM executed {min(g for g in hosts if g >= 0):.0f} s before the collection, "
                  f"the last console command (the harness's taskkill.exe, or WAC's launch after it)")
        else:
            print(f"  ❌ bams.json: taskkill.exe, run just before the collection, found at gaps {[round(g) for g in gaps]} s")
            found += 1

    # UserAssist against the Prefetch run times
    ua = load(folder, "userassists.json")
    pf = load(folder, "prefetchs.json")
    if switched_off(folder, "userassists.json"):
        print("  ⏭️  userassists.json not requested: UserAssist not checked")
    elif isinstance(ua, list) and not ua and live_key_count(folder, "userassistkeys") == 0:
        print("  ✅ userassists.json empty, as the live registry: no UserAssist key for wac (no Explorer)")
    elif not isinstance(ua, list) or not ua:
        print("  ❌ userassists.json empty: the test profile holds UserAssist entries")
        found += 1
    elif isinstance(pf, list):
        # The Prefetch keeps the last eight runs: a program run more often has
        # lost the older ones, and a UserAssist date before the oldest kept
        # run has nothing to be confronted with (any gap to a later run is
        # chance, and one in eight falls near a multiple of 30 min). Per
        # Prefetch file: one program can have several (one per path hash).
        runs, horizon = {}, {}
        for p in pf:
            name = (p.get("Filename") or "").upper()
            kept = [instant(r) for r in p.get("RunsUtc") or []]
            runs.setdefault(name, []).extend(kept)
            if kept and (p.get("RunCount") or 0) > len(kept):
                horizon[name] = max(horizon.get(name, min(kept)), min(kept))
        agree, shifted = 0, []
        for u in ua:
            name = ntpath.basename(u.get("Name") or "").upper()
            last = u.get("LastRunUtc") or u.get("DateLocaleUtc")   # renamed on 2026-09-25
            if not name.endswith(".EXE") or name not in runs or not last:
                continue
            t = instant(last)
            if name in horizon and (horizon[name] - t).total_seconds() > 120:
                continue
            gap = min((abs((t - r).total_seconds()) for r in runs[name]))
            if gap <= 120:
                agree += 1
            elif any(abs(gap - k * 1800) <= 120 for k in range(1, 49)):
                shifted.append(f"{name}: {last}, nearest Prefetch run {gap:.0f} s away")
        if shifted:
            print(f"  ❌ userassists.json: last run shifted by a time-zone offset against Prefetch, e.g. {shifted[0]}")
            found += 1
        elif agree:
            print(f"  ✅ userassists.json: last run of {agree} program(s) within 2 min of a Prefetch run")
        else:
            print("  ⏭️  no UserAssist program also in the Prefetch: last runs not confronted")
    return found


# Registry value names WAC publishes as Windows writes them (registryNameToJsonKey
# only drops their separators), whose abbreviation is Windows' choice, not WAC's.
# A GUID value name (Defender's Scan key on Server 2019) becomes 32 hexadecimal
# digits, also accepted.
WINDOWS_VALUE_NAMES = {"NumRssQueues", "NumCoalesce"}   # NumCoalesce: the RTL8139 driver's parameter (Vista)


def check_key_names(folder):
    """Every key of the output is in PascalCase, English, without abbreviation.

    WHY. The output is read by other tools: a key is a contract. Keys such as
    "NbVolumes", "DateLocale" or "executionTime" had crept in — an abbreviation,
    a French word, a lower-case initial — each a name a consumer must special-case.
    Renamed on 2026-09-25; this check keeps new ones from appearing.
    """
    bad = {}
    def walk(o, name):
        if isinstance(o, dict):
            for k, v in o.items():
                # Names of Windows' own values, kept as Windows writes them.
                if k in WINDOWS_VALUE_NAMES or re.fullmatch(r"[0-9A-F]{32}", k):
                    continue
                # The structure of an application's own XML, JSON or INI file
                # (application_trace_files.h), its names as the file writes them.
                if k == "Content" and "Format" in o:
                    continue
                if not re.match(r"^[A-Z][A-Za-z0-9]*$", k) or re.match(r"^(Nb|Num|Tmp)[A-Z]", k) \
                        or re.search(r"(Locale|Nom|Chemin|Taille|Valeur|Fichier)", k):
                    bad.setdefault(k, name)
                walk(v, name)
        elif isinstance(o, list):
            for v in o[:500]:
                walk(v, name)
    for file in sorted(glob.glob(os.path.join(folder, "*.json"))):
        name = os.path.basename(file)
        d = load(folder, name)
        if d is not None:
            walk(d, name)
    if bad:
        print(f"  ❌ key names not in PascalCase English: {sorted(bad.items())[:5]}")
        return 1
    print("  ✅ every output key in PascalCase English, without abbreviation")
    return 0


def check_account_names(folder):
    """The SIDs are named from the evidence, as Windows names them.

    WHY. WAC named the SIDs with LookupAccountSidW, which queries the domain
    controller for a SID the machine does not know — a trace of the collection
    on another machine — and returns the names in the language of the machine
    asking ("Système" for S-1-5-18). They are now read offline: SAM, well-known
    SIDs, service SIDs, profiles (sources/account_names.cpp). Checked here:
      - every local account and group named in the output carries the name
        Windows gives it (Get-LocalUser, Get-LocalGroup, fetched in the VM);
      - S-1-5-18 is "SYSTEM", its canonical name, whatever the language;
      - no local account SID of the output goes unnamed.
    """
    path = os.path.join(folder, "reference", "accounts.txt")
    if not os.path.exists(path):
        print("  ⏭️  accounts reference absent: SID names not confronted")
        return 0
    expected = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split("|", 1)
            if len(parts) == 2 and parts[0].startswith("S-1-"):
                expected[parts[0].upper()] = parts[1]
    # On a controller, the accounts are the domain's: WAC names SIDs from the SAM
    # and the hives, not yet from the directory (backlog B-041); the name of each
    # is in active_directory_objects.json, confronted there.
    if is_domain_controller(folder):
        print(f"  ⏭️  SID names: on a controller, the domain's accounts are named in active_directory_objects.json, not by the table")
        expected = {s: n for s, n in expected.items() if not s.startswith("S-1-5-21-")}
    pairs = set()
    def walk(o):
        if isinstance(o, dict):
            # A name absent from its object means "not named" (an empty field
            # is not emitted): it counts as a difference for a local account.
            sid = o.get("SID") or o.get("Sid")
            if isinstance(sid, str) and sid.startswith("S-1-"):
                pairs.add((sid.upper(), o.get("SIDName") or o.get("SidName") or o.get("Owner")))
            if isinstance(o.get("RunAsSid"), str):
                pairs.add((o["RunAsSid"].upper(), o.get("RunAs")))
            # A Context (B-079) carries SIDs only, by design: the record names them.
            for k, v in o.items():
                if k != "Context":
                    walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    for file in sorted(glob.glob(os.path.join(folder, "*.json"))):
        # users.json names its accounts from the SAM itself, Sessions.json from
        # LSA at the time of the observation, investigation.json and
        # conversion.json the operator running WAC, as HIS machine names him
        # ("Système"): none goes through the table.
        # local_groups.json, like users.json, names its groups from the SAM
        # itself (the C value), not through the table; its members' SIDName uses
        # the shared table checked on the other files, and the membership is
        # confronted with Get-LocalGroupMember in check_local_groups.
        if os.path.basename(file) in ("events.json", "users.json", "local_groups.json", "Sessions.json",
                                      "investigation.json", "conversion.json"):
            continue
        d = load(folder, os.path.basename(file))
        # A shadow copy's entries of those same artefacts are named the same way.
        if os.path.basename(file) == "shadow_copy_registry.json" and isinstance(d, list):
            d = [e for e in d if e.get("Artefact") not in ("users.json", "local_groups.json")]
        if d is not None:
            walk(d)
    wrong = [f"{s}: {n!r}, Windows {expected[s]!r}" for s, n in pairs
             if s in expected and (n or "").lower() != expected[s].lower()]
    wrong += [f"S-1-5-18: {n!r}, expected 'SYSTEM'" for s, n in pairs if s == "S-1-5-18" and n != "SYSTEM"]
    if wrong:
        print(f"  ❌ SID names: {wrong[0]} ({len(wrong)} difference(s))")
        return 1
    named = sum(1 for s, _ in pairs if s in expected)
    print(f"  ✅ SID names: {named} local account(s)/group(s) as Windows names them, S-1-5-18 = SYSTEM, none unnamed")
    return 0


def check_guid_names(folder):
    """GUIDs the reference table does not know are named from the evidence.

    WHY. WAC named GUIDs from a table built on a reference Windows: a component
    or a folder installed on the examined machine came out as "Unmapped GUID" —
    a placeholder published as if it were the name; 18 COM handlers of the
    scheduled tasks of the test VM itself. They are now read in the examined
    machine's hives (sources/trans_id.cpp). run-wac-test.sh registers three GUIDs,
    one per source (machine classes, user classes, known folders), each the
    COM handler of a disabled task: WAC must give exactly their names. And no
    output may carry the placeholder any more.
    """
    found = 0
    placeholder = []
    for file in sorted(glob.glob(os.path.join(folder, "*.json"))):
        if os.path.basename(file) == "events.json":
            continue
        with open(file, encoding="utf-8", errors="replace") as f:
            if "Unmapped GUID\"" in f.read():
                placeholder.append(os.path.basename(file))
    if placeholder:
        print(f"  ❌ \"Unmapped GUID\" published as a name in {placeholder}")
        found += 1
    path = os.path.join(folder, "reference", "test-guids.txt")
    tasks = load(folder, "ScheduledTasks.json")
    if not os.path.exists(path) or not isinstance(tasks, list):
        print("  ⏭️  test GUIDs or scheduled tasks absent: names from the hives not confronted")
        return found
    expected = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split("|", 1)
            if len(parts) == 2 and parts[0].startswith("{"):
                expected[parts[0].upper()] = parts[1]
    handlers = {}
    def walk(o):
        if isinstance(o, dict):
            if o.get("Type") == "ComHandler" and o.get("ClassId"):
                handlers[o["ClassId"].upper()] = o.get("ClassIdName")
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(tasks)
    module = r" (C:\wactest\wac-test-handler.dll)"
    wrong = [f"{g}: {handlers.get(g)!r}, expected {n!r}" for g, n in expected.items()
             if handlers.get(g) not in (n, n + module)]
    if wrong:
        print(f"  ❌ GUID names from the hives: {wrong[0]} ({len(wrong)} difference(s))")
        found += 1
    else:
        print(f"  ✅ {len(expected)} test GUID(s) named from the examined machine's hives "
              "(machine classes, user classes, known folders); no placeholder name")
    return found


def process_name(p):
    """Name of a process, whatever the version of WAC that wrote it.

    The key was called "Nom" before the harmonisation of 2026-09-15. Reading both
    makes it possible to check archived results too — and prevents a check from
    silently returning None, which would neutralise the exclusion of WAC itself
    and produce a false positive.
    """
    return p.get("Name") or p.get("Nom") or ""


def check_processes(folder):
    """Checks that processes.json does not attribute WAC's modules to others."""
    d = load(folder, "processes.json")
    if not isinstance(d, list) or not d:
        print("  ⏭️  processes.json absent or empty: check skipped")
        return 0
    found = 0

    # CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0) names the CURRENT PROCESS:
    # the Idle process inherited WAC.exe's modules. WAC itself legitimately
    # carries its own binary as its first module — it is the ONLY process that
    # may.
    culprits = [process_name(p) for p in d
                if process_name(p).lower() != "wac.exe"
                and any("wac.exe" in (m or "").lower() for m in p.get("Modules") or [])]
    if culprits:
        print(f"  ❌ processes.json: {culprits[:5]} carry WAC.exe among their "
              f"modules — the collection tool is attributed to another process")
        found += 1
    else:
        print("  ✅ processes.json: no process carries WAC.exe as a module")

    # The owner must be known for nearly all processes: a high rate of empty
    # SIDs would signal the return of OpenProcess.
    noSid = [process_name(p) for p in d if not p.get("SID")]
    # Only the Idle process (PID 0) legitimately has no token.
    pid = lambda p: p.get("ProcessId") if p.get("ProcessId") is not None else p.get("PID")
    illegitimate = [process_name(p) for p in d if not p.get("SID") and pid(p)]
    if illegitimate:
        print(f"  ❌ processes.json: {len(illegitimate)} process(es) without an owner "
              f"{illegitimate[:5]} — SID reading to be checked")
        found += 1
    else:
        print(f"  ✅ processes.json: {len(d) - len(noSid)}/{len(d)} owners read")
    return found


def check_network(folder, boot):
    """The network state against three independent sources:
      - netstat, run by the test right after the collection (reference/
        netstat-tcp.txt): its TCP listeners, still open, must be in
        network.json with the same address, port and owner — netstat formats
        through Winsock, WAC by itself (ip_address.cpp), and the port is
        byte-swapped by WAC;
      - processes.json: the owner of nearly every connection is a process
        observed a moment earlier;
      - the boot time: no connection is created before it, and the default
        route's next hop is a gateway of an interface (two tables)."""
    d = load(folder, "network.json")
    if not isinstance(d, dict):
        print("  ⏭️  network.json absent: check skipped")
        return 0
    found = 0
    connections = d.get("Connections") or []
    if d.get("TablesNotRead"):
        print(f"  ❌ network.json: tables not read {d['TablesNotRead']}")
        found += 1
    # The functions of Windows XP and Server 2003, IPv4 only, serve where those
    # of Vista are missing: expected on XP (run-wac-test-xp.sh), never later.
    pre_vista = (examined_build(folder) or VISTA_BUILD) < VISTA_BUILD
    if d.get("TablesIpv4Only") and pre_vista:
        print(f"  ✅ network.json: tables read by the pre-Vista functions, IPv4 only, as on this Windows: {d['TablesIpv4Only']}")
    elif d.get("TablesIpv4Only"):
        print(f"  ❌ network.json: tables read by the pre-Vista functions, IPv4 only: {d['TablesIpv4Only']}")
        found += 1
    if not connections or not d.get("Interfaces") or not d.get("Routes"):
        print("  ❌ network.json: no connection, interface or route")
        return found + 1

    ref = os.path.join(folder, "reference", "netstat-tcp.txt")
    if os.path.exists(ref):
        import re
        listeners = set()
        with open(ref, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)", line)
                if m:
                    listeners.add((m.group(1).strip("[]").split("%")[0], int(m.group(2)), int(m.group(3))))
        mine = {(c.get("LocalAddress"), c.get("LocalPort"), c.get("ProcessId"))
                for c in connections if c.get("State") == "LISTEN"}
        missing = sorted(listeners - mine)
        # A listener opened after the collection is legitimate: a few, not most.
        if not listeners or len(missing) > max(2, len(listeners) // 10):
            print(f"  ❌ network.json: {len(missing)}/{len(listeners)} netstat listener(s) absent "
                  f"(address, port, PID) {missing[:4]}")
            found += 1
        else:
            print(f"  ✅ network.json: {len(listeners) - len(missing)}/{len(listeners)} netstat listeners "
                  f"found with the same address, port and owner")
    else:
        print("  ⏭️  netstat reference absent: listener cross-check skipped")

    # A half-closed connection (FIN_WAIT2, CLOSING, LAST_ACK, TIME_WAIT)
    # outlives its process, the kernel keeping its former PID: no observed
    # process owns it, rightly — seen with Chrome's push channel (port 5228),
    # in FIN_WAIT2 after the witness's Chrome had exited.
    closing = {"FIN_WAIT1", "FIN_WAIT2", "CLOSING", "LAST_ACK", "TIME_WAIT"}
    owned = [c for c in connections if c.get("ProcessId") and c.get("State") not in closing]
    unnamed = [c for c in owned if not c.get("Process")]
    if os.path.exists(os.path.join(folder, "processes.json")) and len(unnamed) > max(2, len(owned) // 20):
        print(f"  ❌ network.json: {len(unnamed)}/{len(owned)} connection(s) owned by no observed process")
        found += 1
    else:
        print(f"  ✅ network.json: {len(owned) - len(unnamed)}/{len(owned)} connection owners named")

    if boot:
        early = [c for c in connections if c.get("CreatedUtc") and instant(c["CreatedUtc"]) < instant(boot)]
        if early:
            print(f"  ❌ network.json: {len(early)} connection(s) created before the boot ({boot})")
            found += 1
        else:
            print(f"  ✅ network.json: no connection created before the boot")

    found += check_dns_cache(folder, d)

    gateways = {g for i in d.get("Interfaces") for g in i.get("Gateways") or []}
    hops = {r.get("NextHop") for r in d.get("Routes") if r.get("Destination") == "0.0.0.0/0"}
    if not hops & gateways:
        print(f"  ❌ network.json: default route next hop {sorted(hops)} is no interface gateway {sorted(gateways)}")
        found += 1
    else:
        print(f"  ✅ network.json: default route through {sorted(hops & gateways)}, an interface gateway")
    return found


# The record types of Get-DnsClientCache, a number, as WAC names them.
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
             28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}


def check_dns_cache(folder, network):
    """B-095, lot 5: the DNS client's cache against Get-DnsClientCache, run
    right after the collection (reference/dns-cache.txt). The hosts witness
    (10.11.12.13 wac-test.invalid) stays in the cache for as long as the file
    is there: it must be in both, with its types A and AAAA — a known value.
    The rest of the cache moves (entries expire, others come): at least half
    of the reference's entries must still be found. Read through WMI (a
    recent Windows 11 refuses dnsapi's enumeration to WAC), the witness's A
    record also carries its address, 10.11.12.13."""
    ref = os.path.join(folder, "reference", "dns-cache.txt")
    if not os.path.exists(ref):
        print("  ⏭️  DNS cache reference absent: check skipped")
        return 0
    def key(name, kind):
        return (name.rstrip(".").lower(), kind)
    expected = set()
    with open(ref, encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            name, _, kind = line.strip().rpartition("|")
            if name and kind.isdigit():
                expected.add(key(name, DNS_TYPES.get(int(kind), kind)))
    mine = {key(e.get("Name", ""), e.get("Type")) for e in network.get("DnsCache") or []}
    found = 0
    witness = {key("wac-test.invalid", "A"), key("wac-test.invalid", "AAAA")}
    if not witness <= expected:
        print(f"  ❌ DNS cache reference: hosts witness wac-test.invalid not listed by Get-DnsClientCache")
        found += 1
    elif not witness <= mine:
        print(f"  ❌ network.json: hosts witness wac-test.invalid absent from DnsCache {sorted(witness - mine)}")
        found += 1
    else:
        print("  ✅ network.json: hosts witness wac-test.invalid in DnsCache, types A and AAAA, as Get-DnsClientCache lists it")
    by = network.get("DnsCacheReadBy")
    if by not in ("DnsGetCacheDataTable", "MSFT_DNSClientCache"):
        print(f"  ❌ network.json: DnsCacheReadBy {by!r}, neither dnsapi nor WMI")
        found += 1
    elif by == "MSFT_DNSClientCache":
        data = {e.get("Data") for e in network.get("DnsCache") or []
                if (e.get("Name") or "").lower() == "wac-test.invalid" and e.get("Type") == "A"}
        if data != {"10.11.12.13"}:
            print(f"  ❌ network.json: DNS cache read through WMI, witness A record's data {sorted(d for d in data if d)}, 10.11.12.13 expected")
            found += 1
        else:
            print("  ✅ network.json: DNS cache read through WMI (dnsapi refused), witness A record 10.11.12.13 as the hosts file gives it")
    else:
        print("  ✅ network.json: DNS cache read through dnsapi (DnsGetCacheDataTable)")
    common = expected & mine
    if not expected or len(common) * 2 < len(expected):
        print(f"  ❌ network.json: {len(common)}/{len(expected)} Get-DnsClientCache entries in DnsCache "
              f"{sorted(expected - mine)[:4]}")
        found += 1
    else:
        print(f"  ✅ network.json: {len(common)}/{len(expected)} Get-DnsClientCache entries in DnsCache (name and type)")
    return found


# States returned by the old faulty converter: they are enumeration FILTERS, not
# service states. Their return would mean serviceState_to_wstring regressed.
GHOST_STATES = {"SERVICE_ACTIVE", "SERVICE_INACTIVE", "SERVICE_STATE_ALL"}


def check_services(folder):
    """Checks that services.json carries real states, and drivers."""
    d = load(folder, "services.json")
    if not isinstance(d, list) or not d:
        print("  ⏭️  services.json absent or empty: check skipped")
        return 0
    found = 0

    ghosts = sorted({s.get("Status") for s in d
                     if s.get("Status") in GHOST_STATES})
    if ghosts:
        print(f"  ❌ services.json: state(s) coming from the enumeration filters "
              f"{ghosts} — serviceState_to_wstring regressed")
        found += 1
    else:
        print("  ✅ services.json: no ghost state")

    # A massive "SERVICE_TYPE_UNKNOWN" type would signal the return of the
    # comparison by equality on a bit field.
    unknown = sum(1 for s in d if s.get("Type") == "SERVICE_TYPE_UNKNOWN")
    if unknown > len(d) // 10:
        print(f"  ❌ services.json: {unknown}/{len(d)} unknown types "
              f"— flag decomposition to be checked")
        found += 1
    else:
        print(f"  ✅ services.json: {len(d) - unknown}/{len(d)} types recognised")

    # The offline reading must see the drivers, which the SCM enumeration
    # filtered on SERVICE_WIN32 excluded entirely.
    drivers = sum(1 for s in d if "DRIVER" in (s.get("Type") or ""))
    if drivers == 0:
        print("  ❌ services.json: no driver — the hive always holds some")
        found += 1
    else:
        print(f"  ✅ services.json: {drivers} driver(s) present")
    return found + check_service_witnesses(folder, d)


def check_service_witnesses(folder, services):
    """B-095, lots 2 and 3: the service keys the harness wrote. Each names a
    copy of a System32 executable with an embedded signature, one byte
    changed: WAC must say its signature Altered, and Unsigned once its
    certificates are stripped, under the SHA-256 Get-FileHash computed. The
    second key lets BUILTIN\\Users set values: its KeySecurity must hold that
    ACE (KEY_SET_VALUE, 0x2). And the owner of Spooler's key, as Get-Acl
    reads it live."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        lines = [l.strip() for l in f]
    witnesses = [l[len("signature="):].split("|") for l in lines if l.startswith("signature=")]
    if not witnesses:
        if not skipped_unplaced(folder, "services", witnesses):
            print("  ⏭️  services.json: no service witness placed (B-095): signatures and key rights not confronted")
        return 0
    by_name = {s.get("Name"): s for s in services}
    found = 0
    for name, binary, state, sha256, source in witnesses:
        s = by_name.get(name)
        if s is None:
            print(f"  ❌ services.json: the witness service {name} missing")
            found += 1
        elif "SHA256" not in s:
            print(f"  ⏭️  services.json: {name} without fingerprints (no --binary): its signature not confronted")
        elif s.get("SHA256", "").upper() == sha256.upper() and s.get("SignatureState") == state and "Signature" not in s:
            print(f"  ✅ services.json: {name}, a copy of {source} {state.lower()}, its signature said {state} ({s.get('SignatureReason')})")
        else:
            print(f"  ❌ services.json: {name}: SignatureState {s.get('SignatureState')!r} / {state}, SHA-256 {s.get('SHA256')} / {sha256}")
            found += 1
    acl = next((l[len("keyacl="):].split("|") for l in lines if l.startswith("keyacl=")), None)
    if acl:
        dacl = ((by_name.get(acl[0]) or {}).get("KeySecurity") or {}).get("Dacl") or []
        granted = [a for a in dacl if a.get("Type") == "Allow" and a.get("Sid") == acl[1] and int(a.get("Mask", "0x0"), 16) & 0x2]
        if granted:
            print(f"  ✅ services.json: the key of {acl[0]} lets {acl[1]} set values (KeySecurity, mask {granted[0].get('Mask')})")
        else:
            print(f"  ❌ services.json: the key of {acl[0]}: no Allow ACE of {acl[1]} with KEY_SET_VALUE in {dacl}")
            found += 1
    owner = next((l[len("keyowner="):].split("|") for l in lines if l.startswith("keyowner=")), None)
    if owner:
        mine = ((by_name.get(owner[0]) or {}).get("KeySecurity") or {}).get("Owner")
        if mine == owner[1]:
            print(f"  ✅ services.json: the owner of {owner[0]}'s key as Get-Acl reads it ({mine})")
        else:
            print(f"  ❌ services.json: the owner of {owner[0]}'s key {mine!r} / Get-Acl {owner[1]}")
            found += 1
    return found


def check_browser_extensions(folder):
    """B-095, lot 4: browser_extensions.json against what the harness read
    and placed. Edge's extensions as Secure Preferences lists them, read live
    by JavaScriptSerializer: the same ids, each with its location named as
    Chromium's ManifestLocation. The VS Code list of known value: its id,
    version, source (a vsix), install instant and folder."""
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        lines = [l.strip() for l in f]
    edge = [l[len("extension="):].split("|") for l in lines if l.startswith("extension=")]
    ide = [l[len("ideextension="):].split("|") for l in lines if l.startswith("ideextension=")]
    if not edge and not ide:
        if not skipped_unplaced(folder, "browser_extensions", edge):
            print("  ⏭️  browser_extensions.json: no witness placed (B-095): not confronted")
        return 0
    records = load(folder, "browser_extensions.json")
    if not isinstance(records, list):
        print("  ❌ browser_extensions.json absent although its witnesses were placed")
        return 1
    found = 0
    locations = ["Invalid", "Internal", "ExternalPref", "ExternalRegistry", "Unpacked", "Component", "ExternalPrefDownload",
                 "ExternalPolicyDownload", "CommandLine", "ExternalPolicy", "ExternalComponent"]
    if edge:
        mine = {r.get("Id"): r for r in records if r.get("Application") == "Edge" and r.get("BrowserProfile") == "Default"
                and r.get("SIDName", "").lower().endswith("wac") and not r.get("UnregisteredFolder")}
        live = {i: loc for _, _, i, loc in edge}
        wrong = [i for i, loc in live.items() if i not in mine
                 or mine[i].get("Location") != (locations[int(loc)] if loc.isdigit() and int(loc) < len(locations) else loc)]
        extra = sorted(set(mine) - set(live))
        if not wrong and not extra:
            print(f"  ✅ browser_extensions.json: Edge's {len(live)} extension(s) of Secure Preferences, each with its location")
        else:
            print(f"  ❌ browser_extensions.json: Edge's extensions: missing or wrong location {wrong}, not listed live {extra}")
            found += 1
    for application, ident, version, source, milliseconds, where in ide:
        r = next((r for r in records if r.get("Application") == application and r.get("Id") == ident), None)
        expected = datetime.datetime.fromtimestamp(int(milliseconds) / 1000, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        if r and r.get("Version") == version and r.get("InstallSource") == source \
                and str(r.get("InstalledUtc", "")).startswith(expected) and str(r.get("Path", "")).lower() == where.lower() \
                and (r.get("Context") or {}).get("Kind") == "Installation":
            print(f"  ✅ browser_extensions.json: {application}'s witness {ident} {version}, installed from a {source} at {expected}Z, its folder")
        else:
            print(f"  ❌ browser_extensions.json: {application}'s witness {ident}: {r}")
            found += 1
    return found


def check_local_groups(folder):
    """Confronts local_groups.json with Get-LocalGroupMember: every group's direct
    members, by SID, must match, and the witness account wacpw must appear in the
    Administrators group (S-1-5-32-544)."""
    groups = load(folder, "local_groups.json")
    if not isinstance(groups, list) or not groups:
        print("  \u23ed\ufe0f  local_groups.json absent or empty: check skipped")
        return 0
    if is_domain_controller(folder):
        print("  \u23ed\ufe0f  local_groups.json: a controller's SAM is its restore mode's, Windows lists the domain's groups: not confronted")
        return 0
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        print("  \u23ed\ufe0f  no reference: local groups not confronted")
        return 0
    ref = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for l in f:
            if l.startswith("localgroup="):
                sid, members = l.strip()[len("localgroup="):].split("|", 1)
                ref[sid.lower()] = {m.lower() for m in members.split(",") if m}
    mine = {str(g.get("Sid", "")).lower():
            {str(m.get("Sid", "")).lower() for m in (g.get("Members") or [])}
            for g in groups}
    # Members Windows adds itself, written nowhere in the SAM (the alias's
    # member list is empty, measured on Server 2022): IUSR in IIS_IUSRS.
    implicit = {"s-1-5-32-568": {"s-1-5-17"}}
    for sid, members in implicit.items():
        if sid in ref:
            ref[sid] -= members - mine.get(sid, set())
    found = 0
    wrong = [f"{sid}: WAC only {sorted(mine.get(sid, set()) - want)[:3]}, "
             f"Windows only {sorted(want - mine.get(sid, set()))[:3]}"
             for sid, want in ref.items() if mine.get(sid, set()) != want]
    if wrong:
        print(f"  \u274c local_groups.json: {wrong[:3]}")
        found += 1
    else:
        print(f"  \u2705 local_groups.json: {len(ref)} group(s), members identical to Get-LocalGroupMember")
    users = load(folder, "users.json")
    wacpw = next((str(u.get("SID", "")) for u in (users or []) if u.get("Name") == "wacpw"), "")
    admins = mine.get("s-1-5-32-544", set())
    if wacpw and wacpw.lower() in admins:
        print("  \u2705 local_groups.json: witness wacpw present in Administrators")
    elif wacpw:
        print(f"  \u274c local_groups.json: witness wacpw ({wacpw}) absent from Administrators {sorted(admins)}")
        found += 1
    return found


def audit_subcategories_as_auditpol(security, said):
    """security.json's decoded audit policy (B-096) against auditpol /backup
    made at the same moment ("GUID|setting value;...", 0 to 3): every
    subcategory auditpol lists, decoded once, auditing what it says. A
    value that is not 0 to 3 fails, never passes silently.
    Returns (ok, success text, failure text) for report()."""
    audit = security.get("AuditPolicy") or {}
    windows, unknown = {}, []
    for item in filter(None, said.split(";")):
        guid, _, setting = item.partition("|")
        if setting not in ("0", "1", "2", "3"):
            unknown.append(setting)
            continue
        windows[guid.upper()] = (setting in ("1", "3"), setting in ("2", "3"))
    if not audit.get("Decoded"):
        return (False, "", f"security.json: audit policy not decoded ({audit.get('NotDecodedBecause')}), auditpol lists {len(windows)}")
    mine = {}
    for sub in audit.get("Subcategories", []):
        mine.setdefault(sub.get("Guid", "").upper(), []).append((sub.get("Success"), sub.get("Failure")))
    differ = [g for g, v in windows.items() if mine.get(g) != [v]] + [g for g in mine if g not in windows]
    audited = sum(1 for v in windows.values() if any(v))
    return (not differ and not unknown,
            f"security.json: the {len(windows)} audit subcategories decoded as auditpol shows them ({audited} audited)",
            f"security.json: audit subcategories differ from auditpol: {differ[:4]}, settings not read {unknown[:2]}")


def check_account_rights(folder):
    """Confronts security.json's AccountRights (Policy\\Accounts) with Windows'
    own user-rights export (secedit /export): every privilege and logon right
    must be held by the same SIDs on both sides."""
    sec = load(folder, "security.json")
    rights = (sec or {}).get("AccountRights") if isinstance(sec, dict) else None
    if not rights:
        print("  ⏭️  security.json AccountRights absent: check skipped")
        return 0
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if not os.path.exists(path):
        print("  ⏭️  no reference: account rights not confronted")
        return 0
    windows = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for l in f:
            if l.startswith("userright="):
                name, sids = l.strip()[len("userright="):].split("|", 1)
                windows[name] = {s.upper() for s in sids.split(",") if s.startswith("S-1-")}
    mine = {}
    for a in rights:
        sid = str(a.get("Sid", "")).upper()
        for name in (a.get("Privileges") or []) + (a.get("LogonRights") or []):
            mine.setdefault(name, set()).add(sid)
    # WAC reads Policy\Accounts, the authoritative store; secedit is a lossy
    # export (it resolves some holders to a name it cannot always translate back,
    # e.g. virtual service accounts). So every holder Windows lists must be in
    # WAC (WAC complete and correct), and WAC's extras are allowed only for the
    # virtual/service SID ranges secedit mangles (S-1-5-6/80/82/90/96/99).
    virtual = ("S-1-5-6", "S-1-5-80-", "S-1-5-82-", "S-1-5-90-", "S-1-5-96-", "S-1-5-99-")
    missing = {name: sorted(sids - mine.get(name, set()))
               for name, sids in windows.items() if not sids <= mine.get(name, set())}
    extra = {name: sorted(e) for name, sids in windows.items()
             for e in [mine.get(name, set()) - sids]
             if e and not all(x.startswith(virtual) for x in e)}
    if missing:
        print(f"  ❌ security.json AccountRights: holders missing {list(missing.items())[:3]}")
        return 1
    if extra:
        print(f"  ❌ security.json AccountRights: unexpected extra holders {list(extra.items())[:3]}")
        return 1
    print(f"  ✅ security.json AccountRights: {len(windows)} right(s), every holder Windows lists present (virtual service SIDs aside)")
    return 0


def check_users(folder):
    """Checks that the SIDs rebuilt from the SAM are well formed."""
    d = load(folder, "users.json")
    if not isinstance(d, list) or not d:
        print("  ⏭️  users.json absent or empty: check skipped")
        return 0
    found = 0

    # SID rebuilt from the machine SID + the RID: without the machine SID, the
    # field would be empty and the account impossible to correlate.
    bad = sorted({u.get("Name") for u in d
                  if not (u.get("SID") or "").startswith("S-1-5-21-")})
    if bad:
        print(f"  ❌ users.json: SID not rebuilt for {bad[:5]} "
              f"— machine SID unreadable in SAM\\Domains\\Account")
        found += 1
    else:
        print(f"  ✅ users.json: {len(d)} well-formed SIDs")

    # The RID must be found at the end of the SID: a guard on the matching.
    mismatched = [u.get("Name") for u in d
                  if u.get("RID") and (u.get("SID") or "").rsplit("-", 1)[-1]
                  != str(u["RID"])]
    if mismatched:
        print(f"  ❌ users.json: RID absent from the end of the SID for {mismatched[:5]}")
        found += 1
    else:
        print("  ✅ users.json: RIDs consistent with the SIDs")

    # SAM hashes (B-034): WAC decrypts the NT hash of each account from the SAM.
    # The witness accounts have a known password, so their NT hash must equal
    # MD4 of that password in UTF-16LE — the whole boot key / AES / DES chain
    # verified end to end, against an independent computation (empty password
    # gives the well-known constant 31d6cfe0...).
    path = os.path.join(folder, "reference", "file-artefacts.txt")
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            # samhash=<name>|<current password>[|<previous password>]
            witnesses = [l.strip()[len("samhash="):].split("|")
                         for l in f if l.startswith("samhash=")]
        # A controller makes its witnesses in the directory: its secrets are not read, its SAM does not hold them.
        if is_domain_controller(folder):
            print("  ⏭️  users.json: on a controller, the witness accounts are the domain's, not in the SAM: hashes not confronted")
            witnesses = []
        by_name = {str(u.get("Name", "")).lower(): u for u in d}
        wrong = []
        for parts in witnesses:
            name, current = parts[0], parts[1]
            account = by_name.get(name.lower(), {})
            expected = md4(current.encode("utf-16-le")).hex()
            got = str(account.get("NtHash", "")).lower()
            if got != expected:
                wrong.append(f"{name}: NtHash {got or '(absent)'}, expected {expected}")
            # A previous password: its hash must be somewhere in the NT history.
            if len(parts) > 2 and parts[2]:
                previous = md4(parts[2].encode("utf-16-le")).hex()
                history = {h.lower() for h in account.get("NtHashHistory") or []}
                if previous not in history:
                    wrong.append(f"{name}: previous hash {previous} not in NtHashHistory {sorted(history)}")
        if witnesses and not wrong:
            print(f"  ✅ users.json: NT hash and history of {len(witnesses)} witness account(s) match MD4 of their passwords")
        elif witnesses:
            print(f"  ❌ users.json: {wrong}")
            found += 1

        # Security questions (ResetData): the witness JSON written to wacpw must
        # come back, questions and answers, in its SecurityQuestions.
        expected_line = None
        with open(path, encoding="utf-8", errors="replace") as f:
            for l in f:
                if l.startswith("resetdata="):
                    expected_line = l.strip()[len("resetdata="):]
        if expected_line:
            try:
                want = {(q.get("question"), q.get("answer"))
                        for q in json.loads(expected_line).get("questions", [])}
            except ValueError:
                want = set()
            account = by_name.get("wacpw", {})
            got = {(q.get("Question"), q.get("Answer")) for q in account.get("SecurityQuestions") or []}
            if is_domain_controller(folder):
                print("  ⏭️  users.json: on a controller, wacpw is the domain's: its security questions not confronted")
            elif want and got == want:
                print(f"  ✅ users.json: {len(want)} security question(s) and answer(s) of wacpw read from ResetData")
            else:
                print(f"  ❌ users.json: security questions of wacpw {sorted(got)}, expected {sorted(want)}")
                found += 1
    return found


ISO = re.compile(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d')


def date_pairs(obj):
    """Yields (key, value, keyUtc, valueUtc) for every <X>/<X>Utc pair, and for
    every element of two lists <X>/<X>Utc of the same length (Prefetch Runs)."""
    if isinstance(obj, dict):
        for key, val in obj.items():
            keyUtc = key + "Utc"
            other = obj.get(keyUtc)
            if (isinstance(val, str) and isinstance(other, str)
                    and ISO.match(val) and ISO.match(other)):
                yield key, val, keyUtc, other
            elif (isinstance(val, list) and isinstance(other, list) and len(val) == len(other)):
                for i, (v, u) in enumerate(zip(val, other)):
                    if isinstance(v, str) and isinstance(u, str) and ISO.match(v) and ISO.match(u):
                        yield f"{key}[{i}]", v, f"{keyUtc}[{i}]", u
        for val in obj.values():
            yield from date_pairs(val)
    elif isinstance(obj, list):
        for val in obj:
            yield from date_pairs(val)


# Windows time zone -> IANA zone, for the offsets check: the tz database is a
# source independent of Windows and of WAC. Only zones whose rules are the same
# in both over the years checked.
WINDOWS_TO_IANA = {
    "Romance Standard Time": "Europe/Paris",
    "W. Europe Standard Time": "Europe/Berlin",
    "GMT Standard Time": "Europe/London",
    "Eastern Standard Time": "America/New_York",
    "Central Standard Time": "America/Chicago",
    "Pacific Standard Time": "America/Los_Angeles",
    "UTC": "Etc/UTC",
}
# Years over which Windows and the tz database agree for these zones (the
# European Union's rules date from 1996; Windows' dynamic rules stop in 2037).
IANA_YEARS = range(1996, 2038)


def check_date_pairs(folder, osj):
    """Every <X>/<X>Utc pair names the SAME instant, and the offset of the local
    value is the one in force AT THAT DATE in the suspect's time zone.

    WHY. WAC used to label every local date with the offset of the collection
    day: collected in summer, a winter date read "+02:00" with a local time one
    hour off — while the pair still looked consistent to a check comparing the
    wall-clock times only. And the Prefetch "RunsUtc" carried the UTC time
    labelled "+02:00", an instant two hours off. The offsets are confronted with
    the tz database (zoneinfo), not with WAC's own rules.
    """
    try:
        from zoneinfo import ZoneInfo
    except ImportError:
        ZoneInfo = None
    key = (osj or {}).get("CurrentTimeZoneId") if isinstance(osj, dict) else None
    zone = ZoneInfo(WINDOWS_TO_IANA[key]) if ZoneInfo and key in WINDOWS_TO_IANA else None
    different = wrong_offset = nonexistent = checked = 0
    found = 0
    for file in sorted(glob.glob(os.path.join(folder, "*.json"))):
        d = load(folder, os.path.basename(file))
        if d is None:
            continue
        name = os.path.basename(file)
        for k, val, kUtc, valUtc in date_pairs(d):
            local, utc = instant(val), instant(valUtc)
            if local != utc:
                different += 1
                if different <= 3:
                    print(f"  ❌ {name}: {k}={val} and {kUtc}={valUtc} are not the same instant")
                continue
            if zone is None or val.endswith("Z") or utc.year not in IANA_YEARS:
                continue
            checked += 1
            expected = utc.astimezone(zone)
            if expected.utcoffset() == local.utcoffset():
                continue
            wall = local.replace(tzinfo=None)
            import datetime
            if wall.replace(tzinfo=zone).astimezone(datetime.timezone.utc).astimezone(zone).replace(tzinfo=None) != wall:
                # A local time the artefact stored in the hour skipped in spring:
                # it has no offset of its own. Reported, not a defect of WAC.
                nonexistent += 1
                continue
            wrong_offset += 1
            if wrong_offset <= 3:
                print(f"  ❌ {name}: {k}={val}: offset {expected.strftime('%z')} expected in {key}")
    if different:
        print(f"  ❌ {different} local/UTC pair(s) naming two different instants")
        found += 1
    else:
        print("  ✅ local/UTC pairs name the same instant")
    if zone is None:
        print(f"  ⏭️  time zone {key!r} not in the IANA table: offsets per date not checked")
    elif wrong_offset:
        print(f"  ❌ {wrong_offset} local date(s) with an offset other than the one of their date ({key})")
        found += 1
    else:
        extra = f"; {nonexistent} local time(s) of a skipped hour" if nonexistent else ""
        print(f"  ✅ {checked} local date(s) carry the offset of their own date ({key}, tz database){extra}")
    return found


if __name__ == "__main__":
    sys.exit(main())
