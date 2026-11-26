<#
.SYNOPSIS
  Arranca el broker de sqlmcp, o crea su bóveda. Lo corres TÚ, antes de abrir Claude. Claude no debe
  ejecutarlo: los datos de conexión se escriben en la ventana del broker, nunca en la de Claude.

  Todo queda dentro de esta carpeta: Python (.python), dependencias (.venv), caché de uv (.uv-cache),
  config (config\) y, si es insegura, la bóveda (vault\). La primera vez descarga Python y las
  dependencias (verificadas con los hashes de uv.lock); después solo comprueba que estén al día.

  Abre una ventana NUEVA con -NoProfile (tu perfil de PowerShell es editable sin elevar):
    - bóveda segura (default): ventana ELEVADA, para que un proceso sin elevar no pueda leer su
      memoria ni la bóveda;
    - -Insecure: ventana SIN elevar (la bóveda ya es legible por tu usuario; elevar no aporta).
  Si todavía no hay bóveda, ofrece crearla ahí mismo y luego arranca.

.EXAMPLE
  .\start-broker.ps1 -NewVault                  # bóveda SEGURA en C:\ProgramData\sqlmcp-vault (ventana de edición)
  .\start-broker.ps1 -NewVault -Insecure        # bóveda en broker\vault, sin elevar
  .\start-broker.ps1 -NewVault -From C:\ruta\conexiones.toml   # importa y BORRA el archivo
  .\start-broker.ps1                            # arranca con la bóveda segura si existe, si no la insegura
  .\start-broker.ps1 -Connection dev            # solo la conexión "dev"
.PARAMETER NewVault
  Crea la bóveda o le agrega conexiones. Default: segura.
.PARAMETER Secure
  Bóveda en C:\ProgramData\sqlmcp-vault: solo SYSTEM y Administradores pueden leerla. Requiere elevar.
.PARAMETER Insecure
  Bóveda en broker\vault: cualquier proceso de tu usuario puede leerla. Corre sin elevar.
.PARAMETER From
  Con -NewVault: importa las conexiones de un .toml y después lo sobrescribe y borra.
.PARAMETER Console
  Con -NewVault: pregunta los datos en la consola (clave oculta) en vez de abrir la ventana de edición.
.PARAMETER Vault
  Nombre de la bóveda (default: sqlmcp), para tener varias.
.PARAMETER Connection
  Solo conectar estas conexiones (separadas por coma). Default: todas las de la bóveda.
.PARAMETER ListVaults
  Lista las bóvedas (registro en config\vaults.json + lo que haya en disco) y sale. Corre en esta ventana.
.PARAMETER NoElevate
  Corre en esta misma ventana, sin elevar ni abrir otra (no puede usar la bóveda segura).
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
    [switch]$ListVaults,
    [switch]$NoElevate,
    [switch]$SetupOnly,
    [switch]$CreateMissing,   # uso interno: si no hay bóveda, crearla sin preguntar (con -Secure/-Insecure)
    [switch]$Child   # uso interno: ya estamos en la ventana nueva
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = $PSScriptRoot
$ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'

if ($Secure -and $Insecure) { throw 'Usa -Secure o -Insecure, no los dos.' }
if ($ListVaults) { $NoElevate = [switch]$true }   # solo lectura del registro: en esta ventana, sin elevar
if ($NewVault -and -not $Insecure) { $Secure = [switch]$true }   # -NewVault: segura por defecto
if (-not $Secure -and -not $Insecure -and -not $Child) {
    # Sin -Secure/-Insecure: si no hay bóveda segura pero sí una insegura, no hace falta elevar.
    # (Sin elevar no se puede ver DENTRO de la carpeta segura, pero sí si la carpeta existe.)
    $vname = if ($Vault) { $Vault } else { 'sqlmcp' }
    $secureDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'sqlmcp-vault'
    if (-not (Test-Path $secureDir) -and (Test-Path (Join-Path $root "vault\$vname.kdbx"))) { $Insecure = [switch]$true }
}
if ($Secure -and $NoElevate) { throw 'La bóveda segura necesita elevar: quita -NoElevate (o usa -Insecure).' }
if ($Console -and -not $NewVault) { throw '-Console solo se usa con -NewVault.' }
if ($From) {
    if (-not $NewVault) { throw '-From solo se usa con -NewVault.' }
    $From = (Resolve-Path -LiteralPath $From).Path   # ruta absoluta: la ventana nueva arranca en otra carpeta
}

if (-not $NoElevate -and -not $Child) {
    $argList = "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`" -Child"
    foreach ($sw in 'NewVault', 'Secure', 'Insecure', 'Console', 'SetupOnly', 'CreateMissing') {
        if ((Get-Variable $sw).Value) { $argList += " -$sw" }
    }
    foreach ($opt in 'From', 'Vault', 'Connection') {
        $v = (Get-Variable $opt).Value
        if ($v) { $argList += " -$opt `"$v`"" }
    }
    if ($Insecure) {
        Start-Process -FilePath $ps -ArgumentList $argList                 # ventana nueva, SIN elevar
        $where = 'una ventana nueva (sin elevar)'
    } else {
        Start-Process -FilePath $ps -Verb RunAs -ArgumentList $argList     # ventana nueva, ELEVADA (UAC)
        $where = 'una ventana de administrador'
    }
    if ($NewVault) { Write-Host "Se abrió $where para crear la bóveda." }
    else { Write-Host "Broker abierto en $where. Cuando diga `"Escuchando`", ya puedes correr: claude" }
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
if ($ListVaults) { $brokerArgs += '--list-vaults' }
if ($CreateMissing) { $brokerArgs += @('--create-if-missing', $(if ($Insecure) { 'insecure' } else { 'secure' })) }
& $py @brokerArgs
