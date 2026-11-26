<#
.SYNOPSIS
  Arranca el broker de sqlmcp. Lo corres TÚ, antes de abrir Claude (Claude no debe ejecutarlo:
  la master password se escribe en la ventana del broker, nunca en la de Claude).

  Todo queda dentro de esta carpeta: Python (.python), dependencias (.venv), caché de uv (.uv-cache)
  y config (config\broker.toml). La primera vez descarga Python y las dependencias (verificadas con
  los hashes de uv.lock); después solo comprueba que estén al día.

  Por defecto abre una ventana NUEVA, elevada y con -NoProfile: elevada para que un proceso sin
  elevar no pueda leer su memoria, y sin perfil porque tu perfil de PowerShell es editable sin elevar.
.PARAMETER NoElevate
  Corre en esta misma ventana, sin elevar (menos seguro: otro proceso tuyo podría leer su memoria).
.PARAMETER SetupOnly
  Solo prepara/actualiza el entorno y sale.
#>
param(
    [switch]$NoElevate,
    [switch]$SetupOnly,
    [switch]$Child   # uso interno: ya estamos en la ventana nueva
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = $PSScriptRoot
$ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'

if (-not $NoElevate -and -not $Child) {
    $argList = "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`" -Child"
    if ($SetupOnly) { $argList += ' -SetupOnly' }
    Start-Process -FilePath $ps -Verb RunAs -ArgumentList $argList
    Write-Host 'Broker abierto en una ventana de administrador. Cuando diga "Escuchando", ya puedes correr: claude'
    return
}

$Host.UI.RawUI.WindowTitle = 'sqlmcp-broker'

# Variables del usuario que podrían redirigir uv o Python: fuera. Todo lo de uv queda en esta carpeta.
Get-ChildItem env: | Where-Object { $_.Name -match '^(UV_|PYTHON|VIRTUAL_ENV|CONDA_|PIP_)' } |
    ForEach-Object { Remove-Item "env:$($_.Name)" }
$env:UV_CACHE_DIR = Join-Path $root '.uv-cache'
$env:UV_PYTHON_INSTALL_DIR = Join-Path $root '.python'

$uvLocal = Join-Path $root 'bin\uv.exe'   # lo deja install-protected.ps1 en el modo protegido
$uv = if (Test-Path $uvLocal) { $uvLocal } else { (Get-Command uv -ErrorAction Stop).Source }
$uvCommon = @('--no-config')

# ---------------------------------------------------------------- entorno
$pythonVersion = '3.12'
$basePy = Get-ChildItem (Join-Path $root '.python') -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "cpython-$pythonVersion*" } | Sort-Object Name -Descending | Select-Object -First 1
if (-not $basePy) {
    Write-Host "Primera vez: instalando Python $pythonVersion en $root\.python …" -ForegroundColor Cyan
    & $uv python install $pythonVersion --install-dir (Join-Path $root '.python') --no-bin --no-registry @uvCommon
    if ($LASTEXITCODE -ne 0) { throw 'uv python install falló' }
    $basePy = Get-ChildItem (Join-Path $root '.python') -Directory |
        Where-Object { $_.Name -like "cpython-$pythonVersion*" } | Sort-Object Name -Descending | Select-Object -First 1
}
$basePyExe = Join-Path $basePy.FullName 'python.exe'

# --frozen: exactamente lo de uv.lock (con sus hashes). --no-build: nunca compilar paquetes (eso ejecuta código).
& $uv sync --project $root --frozen --no-build --python $basePyExe --quiet @uvCommon
if ($LASTEXITCODE -ne 0) { throw 'uv sync falló' }

if ($SetupOnly) { Write-Host "Entorno listo en $root" -ForegroundColor Green; return }

# ---------------------------------------------------------------- broker
$py = Join-Path $root '.venv\Scripts\python.exe'
& $py -I (Join-Path $root 'run_broker.py') --config (Join-Path $root 'config\broker.toml')
