<#
.SYNOPSIS
  Starts the dbbroker, or creates its vault. YOU run it, before opening Claude. Claude must not
  run it: connection details are typed into the broker window, never into Claude's.

  Everything stays inside this folder: Python (.python), dependencies (.venv), uv cache (.uv-cache),
  config (config\) and, if insecure, the vault (vault\). The first time it downloads Python and the
  dependencies (verified against the hashes in uv.lock); after that it only checks they're up to date.

  It opens a NEW window with -NoProfile (your PowerShell profile is editable without elevation):
    - secure vault (default): ELEVATED window, so a non-elevated process can't read its memory or
      the vault;
    - -Insecure: NON-elevated window (the vault is already readable by your user; elevating adds nothing).
  If there is no vault yet, it offers to create one right there and then starts.

.EXAMPLE
  .\start-broker.ps1 -NewVault                  # SECURE vault in C:\ProgramData\dbbroker-vault (editor window)
  .\start-broker.ps1 -NewVault -Insecure        # vault in broker\vault, not elevated
  .\start-broker.ps1 -NewVault -From C:\path\connections.toml   # imports and DELETES the file
  .\start-broker.ps1                            # starts with the secure vault if it exists, otherwise the insecure one
  .\start-broker.ps1 -Connection dev            # only the "dev" connection
  .\start-broker.ps1 -NewVault -VaultName clients   # a second vault called "clients"
  .\start-broker.ps1 -VaultName clients         # start with that vault
.PARAMETER NewVault
  Creates the vault or adds connections to it. Default: secure.
.PARAMETER Secure
  Vault in C:\ProgramData\dbbroker-vault: only SYSTEM and Administrators can read it. Requires elevation.
.PARAMETER Insecure
  Vault in broker\vault: any process running as you can read it. Runs without elevation.
.PARAMETER From
  With -NewVault: imports the connections from a .toml file, then overwrites and deletes it.
.PARAMETER Console
  With -NewVault: asks for the data in the console (password hidden) instead of opening the editor window.
.PARAMETER VaultName
  Vault name (default: default), to have several. Used both to create it (-NewVault) and to start it.
.PARAMETER Connection
  Only connect these connections (comma-separated). Default: all connections in the vault.
.PARAMETER ListVaults
  Lists the vaults (registry in config\vaults.json + what's on disk) and exits. Runs in this window.
.PARAMETER NoElevate
  Runs in this same window, without elevating or opening another one (can't use the secure vault).
.PARAMETER SetupOnly
  Only prepares/updates the environment and exits.
#>
[CmdletBinding()]   # unknown parameters (e.g. -Name) are an error instead of being silently ignored
param(
    [switch]$NewVault,
    [switch]$Secure,
    [switch]$Insecure,
    [string]$From,
    [switch]$Console,
    [string]$VaultName,
    [string]$Connection,
    [switch]$ListVaults,
    [switch]$NoElevate,
    [switch]$SetupOnly,
    [switch]$CreateMissing,   # internal: if there is no vault, create it without asking (with -Secure/-Insecure)
    [switch]$Child   # internal: we're already in the new window
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = $PSScriptRoot
$ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'

if ($Secure -and $Insecure) { throw 'Use -Secure or -Insecure, not both.' }
if ($ListVaults) { $NoElevate = [switch]$true }   # only reads the registry: in this window, not elevated
if ($NewVault -and -not $Insecure) { $Secure = [switch]$true }   # -NewVault: secure by default
if (-not $Secure -and -not $Insecure -and -not $Child) {
    # Without -Secure/-Insecure: if there's no secure vault but there is an insecure one, no need to elevate.
    # (Without elevation you can't see INSIDE the secure folder, but you can see whether it exists.)
    $vname = if ($VaultName) { $VaultName } else { 'default' }
    $programData = [Environment]::GetFolderPath('CommonApplicationData')
    $secureDir = Join-Path $programData 'dbbroker-vault'
    $legacyDir = Join-Path $programData 'sqlmcp-vault'   # before the rename; the broker moves it over
    $hasInsecure = (Test-Path (Join-Path $root "vault\$vname.kdbx")) -or ((-not $VaultName) -and (Test-Path (Join-Path $root 'vault\sqlmcp.kdbx')))
    if (-not (Test-Path $secureDir) -and -not (Test-Path $legacyDir) -and $hasInsecure) { $Insecure = [switch]$true }
}
if ($Secure -and $NoElevate) { throw 'The secure vault requires elevation: remove -NoElevate (or use -Insecure).' }
if ($Console -and -not $NewVault) { throw '-Console is only used with -NewVault.' }
if ($From) {
    if (-not $NewVault) { throw '-From is only used with -NewVault.' }
    $From = (Resolve-Path -LiteralPath $From).Path   # absolute path: the new window starts in another folder
}

if (-not $NoElevate -and -not $Child) {
    $argList = "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`" -Child"
    foreach ($sw in 'NewVault', 'Secure', 'Insecure', 'Console', 'SetupOnly', 'CreateMissing') {
        if ((Get-Variable $sw).Value) { $argList += " -$sw" }
    }
    foreach ($opt in 'From', 'VaultName', 'Connection') {
        $v = (Get-Variable $opt).Value
        if ($v) { $argList += " -$opt `"$v`"" }
    }
    if ($Insecure) {
        Start-Process -FilePath $ps -ArgumentList $argList                 # new window, NOT elevated
        $where = 'a new window (not elevated)'
    } else {
        Start-Process -FilePath $ps -Verb RunAs -ArgumentList $argList     # new window, ELEVATED (UAC)
        $where = 'an administrator window'
    }
    if ($NewVault) { Write-Host "Opened $where to create the vault." }
    else { Write-Host "Broker opened in $where. Once it says `"Listening`", you can run: claude" }
    return
}

$Host.UI.RawUI.WindowTitle = 'dbbroker'

# User variables that could redirect uv or Python: out. Everything uv-related stays in this folder.
Get-ChildItem env: | Where-Object { $_.Name -match '^(UV_|PYTHON|VIRTUAL_ENV|CONDA_|PIP_)' } |
    ForEach-Object { Remove-Item "env:$($_.Name)" }
$env:UV_CACHE_DIR = Join-Path $root '.uv-cache'
$env:UV_PYTHON_INSTALL_DIR = Join-Path $root '.python'

$uvLocal = Join-Path $root 'bin\uv.exe'   # left there by install-protected.ps1 in protected mode
$uv = if (Test-Path $uvLocal) { $uvLocal } else { (Get-Command uv -ErrorAction Stop).Source }
$uvCommon = @('--no-config')

# ---------------------------------------------------------------- environment
$pythonVersion = '3.12'
$basePy = Get-ChildItem (Join-Path $root '.python') -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "cpython-$pythonVersion*" } | Sort-Object Name -Descending | Select-Object -First 1
if (-not $basePy) {
    Write-Host "First run: installing Python $pythonVersion in $root\.python ..." -ForegroundColor Cyan
    & $uv python install $pythonVersion --install-dir (Join-Path $root '.python') --no-bin --no-registry @uvCommon
    if ($LASTEXITCODE -ne 0) { throw 'uv python install failed' }
    $basePy = Get-ChildItem (Join-Path $root '.python') -Directory |
        Where-Object { $_.Name -like "cpython-$pythonVersion*" } | Sort-Object Name -Descending | Select-Object -First 1
}
$basePyExe = Join-Path $basePy.FullName 'python.exe'

# --frozen: exactly what's in uv.lock (with its hashes). --no-build: never build packages (that runs code).
& $uv sync --project $root --frozen --no-build --python $basePyExe --quiet @uvCommon
if ($LASTEXITCODE -ne 0) { throw 'uv sync failed' }

if ($SetupOnly) { Write-Host "Environment ready in $root" -ForegroundColor Green; return }

# ---------------------------------------------------------------- broker
$py = Join-Path $root '.venv\Scripts\python.exe'
# The default config is config\ inside this folder (see DEFAULT_CONFIG in broker.py).
$brokerArgs = @('-I', (Join-Path $root 'run_broker.py'))
if ($Secure) { $brokerArgs += @('--vault-mode', 'secure') }
if ($Insecure) { $brokerArgs += @('--vault-mode', 'insecure') }
if ($VaultName) { $brokerArgs += @('--vault-name', $VaultName) }
if ($Connection) { $brokerArgs += @('--connection', $Connection) }
if ($NewVault) { $brokerArgs += '--new-vault' }
if ($From) { $brokerArgs += @('--from', $From) }
if ($Console) { $brokerArgs += '--console' }
if ($ListVaults) { $brokerArgs += '--list-vaults' }
if ($CreateMissing) { $brokerArgs += @('--create-if-missing', $(if ($Insecure) { 'insecure' } else { 'secure' })) }
& $py @brokerArgs
