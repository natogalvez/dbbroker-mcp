"""Can a NON-elevated process (e.g. Claude) modify anything that handles the credentials, or read the vault?

- verify(paths=[...]): each path (and everything in it) must be modifiable only by
  SYSTEM / Administrators / TrustedInstaller, and the folders above it must not be
  renameable or have their permissions changed (that would allow replacing the whole folder).
- verify(secrets=[...]): additionally, nobody outside those groups can READ them (secure vault).

Runs System32's PowerShell (path taken from the Windows API, not from environment variables)
with -NoProfile, because the user's PowerShell profile is editable without elevation.
"""

from __future__ import annotations

import base64
import ctypes
import json
import subprocess
from pathlib import Path

MAX_REPORTED = 40

_PS = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$req = $env:DBBROKER_VERIFY_JSON | ConvertFrom-Json
$SID = [Security.Principal.SecurityIdentifier]
$trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
# Writes on the object: WriteData 0x2, AppendData 0x4, WriteEA 0x10, DeleteChild 0x40,
# WriteAttributes 0x100, Delete 0x10000, WriteDAC 0x40000, WriteOwner 0x80000, GENERIC_ALL/WRITE.
$fullMask = [int64](0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)
# Folders above: whatever allows renaming them, deleting/replacing children, or changing permissions.
$ancMask = [int64](0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000)
# Secrets: additionally, ReadData 0x1 and GENERIC_READ.
$readMask = [int64]($fullMask -bor 0x1 -bor 0x80000000)
$sections = [Security.AccessControl.AccessControlSections]'Owner, Access'
$problems = New-Object 'System.Collections.Generic.List[string]'
$seen = New-Object 'System.Collections.Generic.HashSet[string]'
$max = [int]$req.max

$script:full = $false
function Add([string]$msg) { $problems.Add($msg); if ($problems.Count -ge $max) { $script:full = $true } }
function Name($s) { try { (New-Object Security.Principal.SecurityIdentifier $s).Translate([Security.Principal.NTAccount]).Value } catch { $s } }

function Check([string]$path, [int64]$mask, [bool]$isDir) {
    if ($script:full -or -not $seen.Add("$mask|$path")) { return }
    try {
        $acl = if ($isDir) { [IO.Directory]::GetAccessControl($path, $sections) } else { [IO.File]::GetAccessControl($path, $sections) }
    } catch { Add "$path : could not read permissions ($($_.Exception.Message))"; return }
    $owner = $acl.GetOwner($SID).Value
    if ($trusted -notcontains $owner) { Add "$path : owner is $(Name $owner) (can change the permissions)" }
    foreach ($r in $acl.GetAccessRules($true, $true, $SID)) {
        if ($r.AccessControlType -ne 'Allow') { continue }
        if (([int]$r.PropagationFlags -band 2) -ne 0) { continue }   # InheritOnly: doesn't apply to this object
        if ($trusted -contains $r.IdentityReference.Value) { continue }
        if (([int64]$r.FileSystemRights -band $mask) -ne 0) {
            $verb = if ($mask -eq $readMask) { 'has access' } else { 'can modify' }
            Add "$path : $(Name $r.IdentityReference.Value) $verb ($($r.FileSystemRights))"
        }
    }
}

function Ancestors([string]$p) {
    $d = [IO.Path]::GetDirectoryName($p)
    while ($d) { Check $d $ancMask $true; $d = [IO.Path]::GetDirectoryName($d) }
}

function Tree([string]$p, [int64]$mask) {
    if ([IO.Directory]::Exists($p)) {
        Check $p $mask $true
        foreach ($i in [IO.Directory]::EnumerateFileSystemEntries($p, '*', [IO.SearchOption]::AllDirectories)) {
            if ($script:full) { break }
            Check $i $mask ([IO.Directory]::Exists($i))
        }
        Ancestors $p
    } elseif ([IO.File]::Exists($p)) {
        Check $p $mask $false
        Ancestors $p
    } else { Add "does not exist: $p" }
}

foreach ($p in @($req.paths)) { if ($p) { Tree $p $fullMask } }
foreach ($p in @($req.secrets)) { if ($p) { Tree $p $readMask } }
if ($script:full) { $problems.Add("(check stopped after $max problems)") }
ConvertTo-Json -Compress -InputObject @($problems)
"""


def _system32() -> Path:
    buf = ctypes.create_unicode_buffer(260)
    if not ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260):
        raise OSError("GetSystemDirectoryW failed")
    return Path(buf.value)


def verify(
    *,
    paths: list[str | Path] = (),  # type: ignore[assignment]
    secrets: list[str | Path] = (),  # type: ignore[assignment]
) -> list[str]:
    """List of problems; empty = OK."""
    req = {
        "paths": [str(Path(p).resolve()) for p in paths],
        "secrets": [str(Path(p).resolve()) for p in secrets],
        "max": MAX_REPORTED,
    }
    ps = _system32() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    encoded = base64.b64encode(_PS.encode("utf-16-le")).decode("ascii")
    # Minimal environment: nothing from the user's variables influences the check.
    sysroot = str(_system32().parent)
    env = {"SystemRoot": sysroot, "windir": sysroot, "DBBROKER_VERIFY_JSON": json.dumps(req)}
    try:
        r = subprocess.run(
            [str(ps), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
            env=env,
            capture_output=True,
            timeout=300,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return [f"could not verify: {e}"]
    if r.returncode != 0:
        return [f"could not verify: {r.stderr.decode('utf-8', 'replace').strip()[:500]}"]
    out = r.stdout.decode("utf-8-sig").strip()
    try:
        data = json.loads(out) if out else []
    except ValueError:
        return [f"unexpected response from the checker: {out[:300]}"]
    if isinstance(data, str):
        data = [data]
    return [str(x) for x in (data or [])]
