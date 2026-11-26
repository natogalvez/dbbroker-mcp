<#
.SYNOPSIS
  MODO PROTEGIDO (opcional): copia la carpeta broker\ a C:\Program Files\sqlmcp-broker, donde solo
  escriben administradores, para que nada que toque la master password sea modificable sin elevar.

  Correr en una PowerShell COMO ADMINISTRADOR:

    powershell -NoProfile -ExecutionPolicy Bypass -File C:\Projects\SQLMCP-own\broker\install-protected.ps1

  Para actualizar después, usa la copia instalada (que nada sin elevar puede modificar):

    powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\sqlmcp-broker\install-protected.ps1"

.DESCRIPTION
  Qué instala (todo dentro de C:\Program Files\sqlmcp-broker):
    - la carpeta broker\ del ÚLTIMO COMMIT (git archive), no del working tree
    - config\broker.toml (te la muestra antes de copiarla)
    - bin\uv.exe (copia del uv actual, para no depender después del de tu perfil)
    - .python\ y .venv\ (los crea start-broker.ps1 con los hashes de uv.lock)
    - un acceso directo "sqlmcp broker" en el menú Inicio
  Qué NO hace: servicios, tareas programadas, arranque automático, registro, PATH.
  Desinstalar: borrar esa carpeta y el acceso directo (o correr con -Uninstall).
.PARAMETER Repo
  Carpeta del repo. Default: la del script, o la registrada en la instalación anterior.
.PARAMETER ConfigOnly
  Solo reemplaza la config instalada.
.PARAMETER Uninstall
  Borra la instalación protegida y el acceso directo.
#>
param(
    [string]$Repo,
    [switch]$ConfigOnly,
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Corre este script en una PowerShell COMO ADMINISTRADOR (con -NoProfile).'
}
Get-ChildItem env: | Where-Object { $_.Name -match '^(UV_|PYTHON|VIRTUAL_ENV|CONDA_|PIP_)' } |
    ForEach-Object { Remove-Item "env:$($_.Name)" }

$dest = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'sqlmcp-broker'
$ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$lnk = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'sqlmcp broker.lnk'
$stateFile = Join-Path $dest 'installed.json'
$state = if (Test-Path $stateFile) { Get-Content $stateFile -Raw | ConvertFrom-Json } else { $null }

function Confirm-Step([string]$question) {
    $r = Read-Host "$question [s/N]"
    if ($r -ne 's') { throw 'Cancelado.' }
}

if ($Uninstall) {
    Confirm-Step "¿Borrar $dest y el acceso directo?"
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    if (Test-Path $lnk) { Remove-Item -Force $lnk }
    Write-Host 'Desinstalado.' -ForegroundColor Green
    return
}

if (-not $Repo) {
    if ($PSScriptRoot -ne $dest) { $Repo = Split-Path $PSScriptRoot }   # el script vive en <repo>\broker
    elseif ($state) { $Repo = $state.repo }
    else { throw 'Indica -Repo <carpeta del repo>.' }
}
$Repo = (Resolve-Path $Repo).Path
$git = (Get-Command git -ErrorAction Stop).Source

# ---------------------------------------------------------------- config
$cfgSrc = Join-Path $Repo 'broker\config\broker.toml'
if (-not (Test-Path $cfgSrc)) { throw "No existe $cfgSrc. Copia broker.example.toml como broker.toml y ajústalo." }
$cfgText = [IO.File]::ReadAllText($cfgSrc)   # se lee UNA vez: lo que ves es lo que se instala
Write-Host ''
Write-Host "──── config a instalar ($cfgSrc) ────" -ForegroundColor Cyan
Write-Host $cfgText
Write-Host '────────────────────────────────────' -ForegroundColor Cyan
Write-Host 'Revisa sobre todo: server, keepass_entry, write_policy y trust_server_certificate.' -ForegroundColor Yellow
Confirm-Step '¿Instalar esta config?'

function Install-Config {
    New-Item -ItemType Directory -Force (Join-Path $dest 'config') | Out-Null
    [IO.File]::WriteAllText((Join-Path $dest 'config\broker.toml'), $cfgText, (New-Object Text.UTF8Encoding $false))
    Write-Host "Config instalada en $dest\config\broker.toml" -ForegroundColor Green
}
function Invoke-Check {
    & (Join-Path $dest '.venv\Scripts\python.exe') -I (Join-Path $dest 'run_broker.py') --config (Join-Path $dest 'config\broker.toml') --check
}

if ($ConfigOnly) {
    if (-not (Test-Path (Join-Path $dest '.venv'))) { throw 'El modo protegido no está instalado todavía; corre sin -ConfigOnly.' }
    Install-Config
    Invoke-Check
    return
}

# ---------------------------------------------------------------- uv (confianza inicial)
$uvInstalled = Join-Path $dest 'bin\uv.exe'
if (-not (Test-Path $uvInstalled)) {
    $uv = (Get-Command uv -ErrorAction Stop).Source
    Write-Warning "Primera instalación: se copiará uv desde $uv (una carpeta que tu usuario puede modificar)."
    Write-Warning 'Si dudas de este uv.exe, reinstálalo desde https://docs.astral.sh/uv/ antes de seguir.'
    Confirm-Step '¿Usar este uv?'
}

# ---------------------------------------------------------------- qué commit
$head = (& $git -C $Repo rev-parse HEAD).Trim()
Write-Host ''
if ($state -and $state.commit -and $state.commit -ne $head) {
    Write-Host "Commits nuevos desde la instalación anterior ($($state.commit.Substring(0,7))):" -ForegroundColor Cyan
    & $git -C $Repo --no-pager log --oneline "$($state.commit)..$head" -- broker
    & $git -C $Repo --no-pager diff --stat $state.commit $head -- broker
    Write-Host "Detalle: git -C `"$Repo`" diff $($state.commit.Substring(0,7)) $($head.Substring(0,7)) -- broker" -ForegroundColor Yellow
} elseif (-not $state) {
    Write-Host 'Primera instalación. Últimos commits de broker\:' -ForegroundColor Cyan
    & $git -C $Repo --no-pager log --oneline -10 -- broker
}
if (& $git -C $Repo status --porcelain -- broker) {
    Write-Warning 'Hay cambios sin commit en broker\: NO se instalan (solo se instala el commit).'
}
Confirm-Step "¿Instalar broker\ del commit $($head.Substring(0,7))?"

# ---------------------------------------------------------------- copia
New-Item -ItemType Directory -Force $dest | Out-Null
$staging = Join-Path $dest '_staging'   # dentro de Program Files: tu %TEMP% es editable sin elevar
if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
New-Item -ItemType Directory $staging | Out-Null
try {
    & $git -C $Repo archive --format=zip -o (Join-Path $staging 'src.zip') $head broker
    if ($LASTEXITCODE -ne 0) { throw 'git archive falló' }
    Expand-Archive (Join-Path $staging 'src.zip') (Join-Path $staging 'src')
    # Reemplaza el código; conserva .python, .venv, .uv-cache, bin, vault y la config instalada.
    & robocopy (Join-Path $staging 'src\broker') $dest /MIR /NFL /NDL /NJH /NJS /NP `
        /XD (Join-Path $dest '.python') (Join-Path $dest '.venv') (Join-Path $dest '.uv-cache') (Join-Path $dest 'bin') (Join-Path $dest 'vault') $staging `
        /XF broker.toml installed.json | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy falló ($LASTEXITCODE)" }
    New-Item -ItemType Directory -Force (Join-Path $dest 'bin') | Out-Null
    if (-not (Test-Path $uvInstalled)) { Copy-Item $uv $uvInstalled }
} finally {
    if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
}
Install-Config

# Python + dependencias, dentro de $dest (start-broker.ps1 usa bin\uv.exe y la caché de $dest)
& $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $dest 'start-broker.ps1') -NoElevate -SetupOnly
if ($LASTEXITCODE -ne 0) { throw 'La preparación del entorno falló' }

@{ commit = $head; repo = $Repo; installed = (Get-Date).ToString('s') } | ConvertTo-Json |
    Set-Content -Encoding UTF8 $stateFile

$shell = New-Object -ComObject WScript.Shell
$sc = $shell.CreateShortcut($lnk)
$sc.TargetPath = $ps
$sc.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$dest\start-broker.ps1`""
$sc.WorkingDirectory = $dest
$sc.Description = 'Arranca el broker de sqlmcp en modo protegido (pide elevación)'
$sc.Save()

Write-Host ''
Write-Host "Modo protegido instalado (commit $($head.Substring(0,7))) en $dest" -ForegroundColor Green
Write-Host "Acceso directo: menú Inicio → 'sqlmcp broker'" -ForegroundColor Green
Invoke-Check
