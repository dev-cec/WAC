# measure-audit-policy.ps1 — measures the layout of Policy\PolAdtEv (backlog
# B-096): which bytes each audit subcategory sets, as auditpol sets it.
#
#   powershell -File measure-audit-policy.ps1 -Folder C:\wac-audit
#
# Run as SYSTEM (the SECURITY hive is read live). The machine's policy is
# kept by auditpol /backup, cleared (auditpol /clear), then each subcategory
# is set alone to success, then to failure; the bytes that change from the
# cleared value are printed. The policy is then restored (auditpol, then the
# original bytes), compared with the original ones, and the folder's files
# removed.
#
# Output, one line each:
#   ORIGINAL=<hex>            the value before
#   CLEARED=<hex>             the value with nothing audited
#   SUB=<guid>;<category guid>;<success: offset=hex,...>;<failure: offset=hex,...>
#   RESTORED=same|different
param([Parameter(Mandatory = $true)][string]$Folder)
$ErrorActionPreference = 'Stop'

function Read-PolAdtEv {
	$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SECURITY\Policy\PolAdtEv')
	try { return [byte[]]$key.GetValue('') } finally { $key.Close() }
}
function Hex([byte[]]$bytes) { ($bytes | ForEach-Object { $_.ToString('X2') }) -join '' }
function Changes([byte[]]$from, [byte[]]$to) {
	$out = @()
	for ($i = 0; $i -lt [Math]::Max($from.Length, $to.Length); $i++) {
		if ($i -ge $from.Length -or $i -ge $to.Length -or $from[$i] -ne $to[$i]) { $out += ('{0}={1}' -f $i, $to[$i].ToString('X2')) }
	}
	return ($out -join ',')
}

New-Item -ItemType Directory -Force -Path $Folder | Out-Null
$backup = Join-Path $Folder 'policy.csv'
$original = Read-PolAdtEv
"ORIGINAL=$(Hex $original)"
& auditpol /backup /file:$backup | Out-Null
try {
	& auditpol /clear /y | Out-Null
	$cleared = Read-PolAdtEv
	"CLEARED=$(Hex $cleared)"
	# The subcategories and their category, by GUID: language aside.
	$category = ''
	foreach ($line in (& auditpol /list /subcategory:* /v)) {
		if ($line -notmatch '\{([0-9A-Fa-f-]{36})\}\s*$') { continue }
		$guid = $Matches[1].ToUpper()
		if ($line -notmatch '^\s') { $category = $guid; continue }
		& auditpol /set /subcategory:"{$guid}" /success:enable /failure:disable | Out-Null
		$success = Changes $cleared (Read-PolAdtEv)
		& auditpol /set /subcategory:"{$guid}" /success:disable /failure:enable | Out-Null
		$failure = Changes $cleared (Read-PolAdtEv)
		& auditpol /set /subcategory:"{$guid}" /success:disable /failure:disable | Out-Null
		"SUB=$guid;$category;$success;$failure"
	}
} finally {
	& auditpol /restore /file:$backup | Out-Null
	Remove-Item -Force -Recurse $Folder
	# auditpol restores the meaning, not every byte: the slot after the last
	# subcategory came back zeroed on Server 2025 (measured). The original
	# bytes are written back, so the machine is left exactly as it was.
	if ((Hex (Read-PolAdtEv)) -ne (Hex $original)) {
		$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SECURITY\Policy\PolAdtEv', $true)
		try { $key.SetValue('', $original, [Microsoft.Win32.RegistryValueKind]::None) } finally { $key.Close() }
	}
	$restored = Read-PolAdtEv
	if ((Hex $restored) -eq (Hex $original)) { 'RESTORED=same' } else { "RESTORED=different $(Hex $restored)" }
}
