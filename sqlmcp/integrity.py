"""¿Puede un proceso NO elevado (p. ej. Claude) modificar algo que toca la master password?

- verify(paths=[...]): cada ruta (y todo su contenido) debe ser modificable solo por
  SYSTEM / Administradores / TrustedInstaller, y las carpetas de arriba no deben poder
  renombrarse ni cambiar de permisos (eso permitiría reemplazar la carpeta entera).
- verify(signed=exe): además, el .exe debe tener firma Authenticode válida del firmante esperado
  y su carpeta completa se revisa igual (las DLLs de KeePassXC casi nunca están firmadas).

Corre la PowerShell de System32 (ruta obtenida de la API de Windows, no de variables de entorno)
con -NoProfile, porque el perfil de PowerShell del usuario es editable sin elevar.
"""

from __future__ import annotations

import base64
import ctypes
import json
import subprocess
from pathlib import Path

KEEPASSXC_SIGNER = "DroidMonkey Apps, LLC"
MAX_REPORTED = 40

_PS = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$req = $env:SQLMCP_VERIFY_JSON | ConvertFrom-Json
$SID = [Security.Principal.SecurityIdentifier]
$trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
# Escritura sobre el objeto: WriteData 0x2, AppendData 0x4, WriteEA 0x10, DeleteChild 0x40,
# WriteAttributes 0x100, Delete 0x10000, WriteDAC 0x40000, WriteOwner 0x80000, GENERIC_ALL/WRITE.
$fullMask = [int64](0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)
# Carpetas de arriba: lo que permite renombrarlas, borrar/reemplazar hijos o cambiar permisos.
$ancMask = [int64](0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000)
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
    } catch { Add "$path : no se pudieron leer los permisos ($($_.Exception.Message))"; return }
    $owner = $acl.GetOwner($SID).Value
    if ($trusted -notcontains $owner) { Add "$path : el dueño es $(Name $owner) (puede cambiar los permisos)" }
    foreach ($r in $acl.GetAccessRules($true, $true, $SID)) {
        if ($r.AccessControlType -ne 'Allow') { continue }
        if (([int]$r.PropagationFlags -band 2) -ne 0) { continue }   # InheritOnly: no aplica a este objeto
        if ($trusted -contains $r.IdentityReference.Value) { continue }
        if (([int64]$r.FileSystemRights -band $mask) -ne 0) {
            Add "$path : $(Name $r.IdentityReference.Value) puede modificar ($($r.FileSystemRights))"
        }
    }
}

function Ancestors([string]$p) {
    $d = [IO.Path]::GetDirectoryName($p)
    while ($d) { Check $d $ancMask $true; $d = [IO.Path]::GetDirectoryName($d) }
}

function Tree([string]$p) {
    if ([IO.Directory]::Exists($p)) {
        Check $p $fullMask $true
        foreach ($i in [IO.Directory]::EnumerateFileSystemEntries($p, '*', [IO.SearchOption]::AllDirectories)) {
            if ($script:full) { break }
            Check $i $fullMask ([IO.Directory]::Exists($i))
        }
        Ancestors $p
    } elseif ([IO.File]::Exists($p)) {
        Check $p $fullMask $false
        Ancestors $p
    } else { Add "no existe: $p" }
}

if ($req.signed) {
    if (-not [IO.File]::Exists($req.signed)) { Add "no existe: $($req.signed)" }
    else {
        $sig = Get-AuthenticodeSignature -LiteralPath $req.signed
        $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.GetNameInfo('SimpleName', $false) } else { '(sin firma)' }
        if ($sig.Status -ne 'Valid' -or $signer -ne $req.signer) {
            Add "firma de $($req.signed) : estado=$($sig.Status), firmante=$signer (se esperaba '$($req.signer)')"
        }
        Tree ([IO.Path]::GetDirectoryName($req.signed))
    }
}
foreach ($p in @($req.paths)) { if ($p) { Tree $p } }
if ($script:full) { $problems.Add("(revisión detenida tras $max problemas)") }
ConvertTo-Json -Compress -InputObject @($problems)
"""


def _system32() -> Path:
    buf = ctypes.create_unicode_buffer(260)
    if not ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260):
        raise OSError("GetSystemDirectoryW falló")
    return Path(buf.value)


def verify(
    *,
    paths: list[str | Path] = (),  # type: ignore[assignment]
    signed: str | Path | None = None,
    signer: str = KEEPASSXC_SIGNER,
) -> list[str]:
    """Lista de problemas; vacía = OK."""
    req = {
        "paths": [str(Path(p).resolve()) for p in paths],
        "signed": str(Path(signed).resolve()) if signed else None,
        "signer": signer,
        "max": MAX_REPORTED,
    }
    ps = _system32() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    encoded = base64.b64encode(_PS.encode("utf-16-le")).decode("ascii")
    # Entorno mínimo: nada que venga de variables del usuario influye en la verificación.
    sysroot = str(_system32().parent)
    env = {"SystemRoot": sysroot, "windir": sysroot, "SQLMCP_VERIFY_JSON": json.dumps(req)}
    try:
        r = subprocess.run(
            [str(ps), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
            env=env,
            capture_output=True,
            timeout=300,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return [f"no se pudo verificar: {e}"]
    if r.returncode != 0:
        return [f"no se pudo verificar: {r.stderr.decode('utf-8', 'replace').strip()[:500]}"]
    out = r.stdout.decode("utf-8-sig").strip()
    try:
        data = json.loads(out) if out else []
    except ValueError:
        return [f"respuesta inesperada del verificador: {out[:300]}"]
    if isinstance(data, str):
        data = [data]
    return [str(x) for x in (data or [])]
