<#
.SYNOPSIS
  Instala (o actualiza) el broker en C:\Program Files\sqlmcp, donde solo escriben administradores.
  Correr en una PowerShell COMO ADMINISTRADOR, abierta con -NoProfile:

    powershell -NoProfile -ExecutionPolicy Bypass -File C:\Projects\SQLMCP-own\install-broker.ps1

  Después de la primera vez, usa la copia instalada (que yo, Claude, no puedo modificar):

    powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\sqlmcp\install-broker.ps1"

.DESCRIPTION
  - Instala el código del ÚLTIMO COMMIT (git archive), no del working tree: lo que instalas es lo que
    revisaste en el historial. Muestra los commits nuevos desde la instalación anterior y pide confirmación.
  - Python propio (uv) en Program Files, venv con SOLO las dependencias del broker, verificadas con los
    hashes de uv.lock y sin compilar nada (--only-binary). Sin caché de uv (está en tu perfil, editable).
  - Copia broker.toml mostrándotelo antes (la config decide a qué servidor se mandan las credenciales).
.PARAMETER Repo
  Carpeta del repo. Default: la carpeta de este script, o la registrada en la instalación anterior.
.PARAMETER Config
  broker.toml a instalar. Default: <Repo>\broker.toml.
.PARAMETER ConfigOnly
  Solo reemplaza la config instalada (no toca código ni Python).
.PARAMETER Root
  Carpeta de instalación (default: C:\Program Files\sqlmcp). Otra carpeta = NO segura; solo para probar.
.PARAMETER Yes
  No pedir confirmaciones (pruebas).
#>
param(
    [string]$Repo,
    [string]$Config,
    [switch]$ConfigOnly,
    [string]$PythonVersion = '3.12',
    [string]$Root,
    [switch]$Yes
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$defaultRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'sqlmcp'
$root = if ($Root) { [IO.Path]::GetFullPath($Root) } else { $defaultRoot }
$official = ($root -eq $defaultRoot)
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if ($official -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Corre este script en una PowerShell COMO ADMINISTRADOR (con -NoProfile).'
}
if (-not $official) { Write-Warning "Instalando en $root (no es Program Files): esta instalación NO es segura." }

# Variables de entorno del usuario que podrían redirigir uv o Python: fuera.
Get-ChildItem env: | Where-Object { $_.Name -match '^(UV_|PYTHON|VIRTUAL_ENV|CONDA_|PIP_)' } |
    ForEach-Object { Remove-Item "env:$($_.Name)" }

$ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$stateFile = Join-Path $root 'installed.json'
$state = if (Test-Path $stateFile) { Get-Content $stateFile -Raw | ConvertFrom-Json } else { $null }

if (-not $Repo) {
    if ($PSScriptRoot -ne $root) { $Repo = $PSScriptRoot }
    elseif ($state) { $Repo = $state.repo }
    else { throw 'Indica -Repo <carpeta del repo>.' }
}
$Repo = (Resolve-Path $Repo).Path

function Confirm-Step([string]$question) {
    if ($Yes) { Write-Host "$question [s/N] s (-Yes)"; return }
    $r = Read-Host "$question [s/N]"
    if ($r -ne 's') { throw 'Cancelado.' }
}

# ---------------------------------------------------------------- herramientas
$git = (Get-Command git -ErrorAction Stop).Source
$uvInstalled = Join-Path $root 'bin\uv.exe'
if (Test-Path $uvInstalled) {
    $uv = $uvInstalled
} else {
    $uv = (Get-Command uv -ErrorAction Stop).Source
    Write-Host ''
    Write-Warning "Primera instalación: se usará uv desde $uv (una carpeta que tu usuario puede modificar)."
    Write-Warning 'Se copiará a Program Files y las próximas actualizaciones usarán esa copia.'
    Write-Warning 'Si dudas de este uv.exe, reinstálalo desde https://docs.astral.sh/uv/ antes de seguir.'
    Confirm-Step '¿Usar este uv?'
}
Write-Host "git: $git"
Write-Host "uv:  $uv"

# ---------------------------------------------------------------- config
$cfgSrc = if ($Config) { (Resolve-Path $Config).Path } else { Join-Path $Repo 'broker.toml' }
if (-not (Test-Path $cfgSrc)) { throw "No existe $cfgSrc. Copia broker.example.toml como broker.toml y ajústalo." }
$cfgText = [IO.File]::ReadAllText($cfgSrc)   # se lee UNA vez: lo que ves es lo que se instala
Write-Host ''
Write-Host "──── config a instalar ($cfgSrc) ────" -ForegroundColor Cyan
Write-Host $cfgText
Write-Host '────────────────────────────────────' -ForegroundColor Cyan
Write-Host 'Revisa sobre todo: server, keepass_entry, write_policy y trust_server_certificate.' -ForegroundColor Yellow
Confirm-Step '¿Instalar esta config?'

function Install-Config {
    New-Item -ItemType Directory -Force $root | Out-Null
    [IO.File]::WriteAllText((Join-Path $root 'broker.toml'), $cfgText, (New-Object Text.UTF8Encoding $false))
    Write-Host "Config instalada en $root\broker.toml" -ForegroundColor Green
}

function Invoke-Check {
    $py = Join-Path $root 'venv\Scripts\python.exe'
    & $py -I -m sqlmcp.broker --config (Join-Path $root 'broker.toml') --check
    if ($LASTEXITCODE -ne 0) { Write-Warning 'La verificación encontró problemas (ver arriba).' }
}

if ($ConfigOnly) {
    if (-not (Test-Path (Join-Path $root 'venv'))) { throw 'El broker no está instalado todavía; corre sin -ConfigOnly.' }
    Install-Config
    Invoke-Check
    return
}

# ---------------------------------------------------------------- código: qué commit se instala
$head = (& $git -C $Repo rev-parse HEAD).Trim()
Write-Host ''
if ($state -and $state.commit) {
    if ($state.commit -eq $head) {
        Write-Host "Ya está instalado el commit $head; se reinstalará igual." -ForegroundColor Yellow
    } else {
        Write-Host "Commits nuevos desde la instalación anterior ($($state.commit.Substring(0,7))):" -ForegroundColor Cyan
        & $git -C $Repo --no-pager log --oneline "$($state.commit)..$head"
        & $git -C $Repo --no-pager diff --stat $state.commit $head
        Write-Host "Para ver el detalle: git -C `"$Repo`" diff $($state.commit.Substring(0,7)) $($head.Substring(0,7))" -ForegroundColor Yellow
    }
} else {
    Write-Host 'Primera instalación. Últimos commits:' -ForegroundColor Cyan
    & $git -C $Repo --no-pager log --oneline -10
}
$dirty = & $git -C $Repo status --porcelain
if ($dirty) { Write-Warning 'Hay cambios sin commit en el repo: NO se instalan (solo se instala el commit).' }
Confirm-Step "¿Instalar el commit $($head.Substring(0,7))?"

# ---------------------------------------------------------------- instalación
New-Item -ItemType Directory -Force $root | Out-Null
$staging = Join-Path $root '_staging'   # dentro de Program Files: tu %TEMP% es editable sin elevar
if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
New-Item -ItemType Directory $staging | Out-Null
try {
    & $git -C $Repo archive --format=zip -o (Join-Path $staging 'src.zip') $head
    if ($LASTEXITCODE -ne 0) { throw 'git archive falló' }
    Expand-Archive (Join-Path $staging 'src.zip') (Join-Path $staging 'src')
    $src = Join-Path $staging 'src'

    $uvCommon = @('--no-config', '--no-cache')

    Write-Host 'Instalando Python…' -ForegroundColor Cyan
    & $uv python install $PythonVersion --install-dir (Join-Path $root 'python') --no-bin --no-registry @uvCommon
    if ($LASTEXITCODE -ne 0) { throw 'uv python install falló' }
    $basePy = Get-ChildItem (Join-Path $root 'python') -Directory |
        Where-Object { $_.Name -like "cpython-$PythonVersion*" } | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $basePy) { throw 'No se encontró el Python instalado' }
    $basePyExe = Join-Path $basePy.FullName 'python.exe'

    Write-Host 'Creando entorno del broker…' -ForegroundColor Cyan
    $venv = Join-Path $root 'venv'
    if (Test-Path $venv) { Remove-Item -Recurse -Force $venv }
    & $uv venv $venv --python $basePyExe @uvCommon
    if ($LASTEXITCODE -ne 0) { throw 'uv venv falló' }
    $venvPy = Join-Path $venv 'Scripts\python.exe'

    $req = Join-Path $staging 'requirements.txt'
    & $uv export --project $src --frozen --only-group broker --no-emit-project --format requirements-txt -o $req @uvCommon
    if ($LASTEXITCODE -ne 0) { throw 'uv export falló' }
    & $uv pip install --python $venvPy --require-hashes --only-binary ':all:' -r $req @uvCommon
    if ($LASTEXITCODE -ne 0) { throw 'uv pip install falló' }

    Write-Host 'Copiando el broker…' -ForegroundColor Cyan
    $site = Join-Path $venv 'Lib\site-packages'
    Copy-Item (Join-Path $src 'sqlmcp') (Join-Path $site 'sqlmcp') -Recurse
    Copy-Item (Join-Path $src 'installer\start-broker.ps1') (Join-Path $root 'start-broker.ps1') -Force
    Copy-Item (Join-Path $src 'install-broker.ps1') (Join-Path $root 'install-broker.ps1') -Force
    New-Item -ItemType Directory -Force (Join-Path $root 'bin') | Out-Null
    if ($uv -ne $uvInstalled) { Copy-Item $uv $uvInstalled -Force }
} finally {
    if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
}

Install-Config
@{ commit = $head; repo = $Repo; installed = (Get-Date).ToString('s') } | ConvertTo-Json |
    Set-Content -Encoding UTF8 $stateFile

# Acceso directo en el menú Inicio (carpeta común: solo administradores pueden modificarlo)
if ($official) {
$lnk = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'sqlmcp broker.lnk'
$shell = New-Object -ComObject WScript.Shell
$sc = $shell.CreateShortcut($lnk)
$sc.TargetPath = $ps
$sc.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$root\start-broker.ps1`""
$sc.WorkingDirectory = $root
$sc.Description = 'Arranca el broker de sqlmcp (pide elevación)'
$sc.Save()
Write-Host "Acceso directo: menú Inicio → 'sqlmcp broker'" -ForegroundColor Green
}

Write-Host ''
Write-Host "Instalado el commit $($head.Substring(0,7)) en $root" -ForegroundColor Green
Write-Host ''
Invoke-Check
