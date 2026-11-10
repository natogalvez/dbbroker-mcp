"""Verifica que keepassxc-cli sea de fiar ANTES de entregarle la master password.

Dos chequeos (los dos hacen falta):
1. Firma Authenticode válida del .exe, emitida a "DroidMonkey Apps, LLC" (quien publica KeePassXC).
2. Nadie fuera de SYSTEM / Administradores / TrustedInstaller puede modificar la carpeta del cli,
   sus archivos (casi todas las DLLs de Qt/OpenSSL NO están firmadas) ni renombrar las carpetas
   de arriba. Si un proceso no elevado (Claude) pudiera cambiar una DLL, tendría la master password.

Corre la PowerShell de System32 con -NoProfile (el perfil de usuario es editable por Claude),
y la ruta de System32 se obtiene de la API de Windows, no de variables de entorno.
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import subprocess
from pathlib import Path

EXPECTED_SIGNER = "DroidMonkey Apps, LLC"

_PS = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$cli = $env:SQLMCP_VERIFY_CLI
$expected = $env:SQLMCP_VERIFY_SIGNER
$SID = [Security.Principal.SecurityIdentifier]
$trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
# Escritura sobre el objeto: WriteData 0x2, AppendData 0x4, WriteEA 0x10, DeleteChild 0x40,
# WriteAttributes 0x100, Delete 0x10000, WriteDAC 0x40000, WriteOwner 0x80000, GENERIC_ALL/WRITE.
$fullMask = [int64](0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)
# Carpetas de arriba: lo que permite renombrarlas/reemplazar hijos o cambiar permisos.
$ancMask = [int64](0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000)
$problems = New-Object 'System.Collections.Generic.List[string]'

function Name($s) { try { (New-Object Security.Principal.SecurityIdentifier $s).Translate([Security.Principal.NTAccount]).Value } catch { $s } }

function Check($path, [int64]$mask) {
    $acl = Get-Acl -LiteralPath $path
    $owner = $acl.GetOwner($SID).Value
    if ($trusted -notcontains $owner) { $problems.Add("$path : el dueño es $(Name $owner) (puede cambiar los permisos)") }
    foreach ($r in $acl.GetAccessRules($true, $true, $SID)) {
        if ($r.AccessControlType -ne 'Allow') { continue }
        if (([int]$r.PropagationFlags -band 2) -ne 0) { continue }   # InheritOnly: no aplica a este objeto
        if ($trusted -contains $r.IdentityReference.Value) { continue }
        if (([int64]$r.FileSystemRights -band $mask) -ne 0) {
            $problems.Add("$path : $(Name $r.IdentityReference.Value) puede modificar ($($r.FileSystemRights))")
        }
    }
}

if (-not (Test-Path -LiteralPath $cli -PathType Leaf)) { $problems.Add("no existe: $cli") }
else {
    $sig = Get-AuthenticodeSignature -LiteralPath $cli
    $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.GetNameInfo('SimpleName', $false) } else { '(sin firma)' }
    if ($sig.Status -ne 'Valid' -or $signer -ne $expected) {
        $problems.Add("firma de $cli : estado=$($sig.Status), firmante=$signer (se esperaba '$expected')")
    }
    $dir = Split-Path -LiteralPath $cli
    Check $dir $fullMask
    Get-ChildItem -LiteralPath $dir -Recurse -Force | ForEach-Object { Check $_.FullName $fullMask }
    $d = Split-Path -LiteralPath $dir
    while ($d) { Check $d $ancMask; $d = Split-Path -LiteralPath $d }
}
ConvertTo-Json -Compress -InputObject @($problems)
"""


def _system32() -> Path:
    buf = ctypes.create_unicode_buffer(260)
    ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260)
    return Path(buf.value)


def verify(cli: str, expected_signer: str = EXPECTED_SIGNER) -> list[str]:
    """Lista de problemas; vacía = OK."""
    ps = _system32() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    encoded = base64.b64encode(_PS.encode("utf-16-le")).decode("ascii")
    env = {**os.environ, "SQLMCP_VERIFY_CLI": str(Path(cli).resolve()), "SQLMCP_VERIFY_SIGNER": expected_signer}
    r = subprocess.run(
        [str(ps), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
        env=env,
        capture_output=True,
        timeout=180,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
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
