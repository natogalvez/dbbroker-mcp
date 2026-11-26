<#
.SYNOPSIS
  Arranca el broker de sqlmcp, o crea su bóveda. Lo corres TÚ, antes de abrir Claude. Claude no debe
  ejecutarlo: los datos de conexión se escriben en la ventana del broker, nunca en la de Claude.

  Todo queda dentro de esta carpeta: Python (.python), dependencias (.venv), caché de uv (.uv-cache),
  config (config\) y, si es insegura, la bóveda (vault\). La primera vez descarga Python y las
  dependencias (verificadas con los hashes de uv.lock); después solo comprueba que estén al día.

  Por defecto abre una ventana NUEVA, elevada y con -NoProfile: elevada para que un proceso sin
  elevar no pueda leer su memoria ni la bóveda segura, y sin perfil porque tu perfil de PowerShell
  es editable sin elevar.

.EXAMPLE
  .\start-broker.ps1 -NewVault -Secure          # bóveda en C:\ProgramData\sqlmcp-vault (pregunta los datos)
  .\start-broker.ps1 -NewVault -Insecure        # bóveda en broker\vault
  .\start-broker.ps1 -NewVault -Secure -From C:\ruta\conexiones.toml   # importa y BORRA el archivo
  .\start-broker.ps1                            # arranca con la bóveda segura si existe, si no la insegura
  .\start-broker.ps1 -Secure -Connection dev    # solo la conexión "dev" de la bóveda segura
.PARAMETER NewVault
  Crea la bóveda o le agrega conexiones. Requiere -Secure o -Insecure.
.PARAMETER Secure
  Bóveda en C:\ProgramData\sqlmcp-vault: solo SYSTEM y Administradores pueden leerla.
.PARAMETER Insecure
  Bóveda en broker\vault: cualquier proceso de tu usuario puede leerla.
.PARAMETER From
  Con -NewVault: importa las conexiones de un .toml y después lo sobrescribe y borra.
.PARAMETER Console
  Con -NewVault: pregunta los datos en la consola (clave oculta) en vez de abrir la ventana de edición.
.PARAMETER Vault
  Nombre de la bóveda (default: sqlmcp), para tener varias.
.PARAMETER Connection
  Solo conectar estas conexiones (separadas por coma). Default: todas las de la bóveda.
.PARAMETER NoElevate
  Corre en esta misma ventana, sin elevar (menos seguro; no puede usar la bóveda segura).
.PARAMETER SetupOnly
  Solo prepara/actualiza el entorno y sale.
#>
param(
    [switch]$NewVault,
    [switch]$Secure,
    [switch]$Insecure,
    [string]$From,
    [switch]$Console,
    [string]$Vault,
    [string]$Connection,
    [switch]$NoElevate,
    [switch]$SetupOnly,
    [switch]$Child   # uso interno: ya estamos en la ventana nueva
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = $PSScriptRoot
$ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'

if ($Secure -and $Insecure) { throw 'Usa -Secure o -Insecure, no los dos.' }
if ($NewVault -and -not ($Secure -or $Insecure)) { throw '-NewVault necesita -Secure o -Insecure.' }
if ($Console -and -not $NewVault) { throw '-Console solo se usa con -NewVault.' }
if ($From) {
    if (-not $NewVault) { throw '-From solo se usa con -NewVault.' }
    $From = (Resolve-Path -LiteralPath $From).Path   # ruta absoluta: la ventana nueva arranca en otra carpeta
}

if (-not $NoElevate -and -not $Child) {
    $argList = "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`" -Child"
    foreach ($sw in 'NewVault', 'Secure', 'Insecure', 'Console', 'SetupOnly') {
        if ((Get-Variable $sw).Value) { $argList += " -$sw" }
    }
    foreach ($opt in 'From', 'Vault', 'Connection') {
        $v = (Get-Variable $opt).Value
        if ($v) { $argList += " -$opt `"$v`"" }
    }
    Start-Process -FilePath $ps -Verb RunAs -ArgumentList $argList
    if ($NewVault) { Write-Host 'Se abrió una ventana de administrador para crear la bóveda.' }
    else { Write-Host 'Broker abierto en una ventana de administrador. Cuando diga "Escuchando", ya puedes correr: claude' }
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
# La config por defecto es config\ dentro de esta carpeta (ver DEFAULT_CONFIG en broker.py).
$brokerArgs = @('-I', (Join-Path $root 'run_broker.py'))
if ($Secure) { $brokerArgs += @('--vault-mode', 'secure') }
if ($Insecure) { $brokerArgs += @('--vault-mode', 'insecure') }
if ($Vault) { $brokerArgs += @('--vault', $Vault) }
if ($Connection) { $brokerArgs += @('--connection', $Connection) }
if ($NewVault) { $brokerArgs += '--new-vault' }
if ($From) { $brokerArgs += @('--from', $From) }
if ($Console) { $brokerArgs += '--console' }
& $py @brokerArgs
