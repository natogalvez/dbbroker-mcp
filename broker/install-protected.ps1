<#
.SYNOPSIS
  PROTECTED MODE (optional): copies the broker\ folder to C:\Program Files\dbbroker, where only
  administrators can write, so nothing that handles the credentials can be modified without elevation.

  Run it in a PowerShell AS ADMINISTRATOR:

    powershell -NoProfile -ExecutionPolicy Bypass -File C:\src\dbbroker-mcp\broker\install-protected.ps1

  To update later, use the installed copy (which nothing non-elevated can modify):

    powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\dbbroker\install-protected.ps1"

.DESCRIPTION
  What it installs (everything inside C:\Program Files\dbbroker):
    - the broker\ folder from the LAST COMMIT (git archive), not from the working tree
    - config\broker.toml (shown to you before it's copied)
    - bin\uv.exe (a copy of the current uv, so it no longer depends on the one in your profile)
    - .python\ and .venv\ (created by start-broker.ps1 with the hashes in uv.lock)
    - a "dbbroker" shortcut in the Start menu
  What it does NOT do: services, scheduled tasks, autostart, registry, PATH.
  Uninstall: delete that folder and the shortcut (or run with -Uninstall).
.PARAMETER Repo
  Repo folder. Default: the script's, or the one recorded by the previous install.
.PARAMETER ConfigOnly
  Only replaces the installed config.
.PARAMETER Uninstall
  Deletes the protected install and the shortcut.
#>
[CmdletBinding()]   # unknown parameters are an error instead of being silently ignored
param(
    [string]$Repo,
    [switch]$ConfigOnly,
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in a PowerShell AS ADMINISTRATOR (with -NoProfile).'
}
Get-ChildItem env: | Where-Object { $_.Name -match '^(UV_|PYTHON|VIRTUAL_ENV|CONDA_|PIP_)' } |
    ForEach-Object { Remove-Item "env:$($_.Name)" }

$dest = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'dbbroker'
$ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$lnk = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'dbbroker.lnk'
$stateFile = Join-Path $dest 'installed.json'
$state = if (Test-Path $stateFile) { Get-Content $stateFile -Raw | ConvertFrom-Json } else { $null }

function Confirm-Step([string]$question) {
    $r = Read-Host "$question [y/N]"
    if ($r -ne 'y') { throw 'Cancelled.' }
}

if ($Uninstall) {
    Confirm-Step "Delete $dest and the shortcut?"
    if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
    if (Test-Path $lnk) { Remove-Item -Force $lnk }
    Write-Host 'Uninstalled.' -ForegroundColor Green
    return
}

if (-not $Repo) {
    if ($PSScriptRoot -ne $dest) { $Repo = Split-Path $PSScriptRoot }   # the script lives in <repo>\broker
    elseif ($state) { $Repo = $state.repo }
    else { throw 'Pass -Repo <repo folder>.' }
}
$Repo = (Resolve-Path $Repo).Path
$git = (Get-Command git -ErrorAction Stop).Source

# ---------------------------------------------------------------- config
$cfgSrc = Join-Path $Repo 'broker\config\broker.toml'
if (-not (Test-Path $cfgSrc)) { throw "$cfgSrc does not exist. Copy broker.example.toml as broker.toml and adjust it." }
$cfgText = [IO.File]::ReadAllText($cfgSrc)   # read ONCE: what you see is what gets installed
Write-Host ''
Write-Host "---- config to install ($cfgSrc) ----" -ForegroundColor Cyan
Write-Host $cfgText
Write-Host '-------------------------------------' -ForegroundColor Cyan
Write-Host 'Check especially: write_policy, the [vault] section and trust_server_certificate.' -ForegroundColor Yellow
Confirm-Step 'Install this config?'

function Install-Config {
    New-Item -ItemType Directory -Force (Join-Path $dest 'config') | Out-Null
    [IO.File]::WriteAllText((Join-Path $dest 'config\broker.toml'), $cfgText, (New-Object Text.UTF8Encoding $false))
    Write-Host "Config installed in $dest\config\broker.toml" -ForegroundColor Green
}
function Invoke-Check {
    & (Join-Path $dest '.venv\Scripts\python.exe') -I (Join-Path $dest 'run_broker.py') --config (Join-Path $dest 'config\broker.toml') --check
}

if ($ConfigOnly) {
    if (-not (Test-Path (Join-Path $dest '.venv'))) { throw 'Protected mode is not installed yet; run without -ConfigOnly.' }
    Install-Config
    Invoke-Check
    return
}

# ---------------------------------------------------------------- uv (initial trust)
$uvInstalled = Join-Path $dest 'bin\uv.exe'
if (-not (Test-Path $uvInstalled)) {
    $uv = (Get-Command uv -ErrorAction Stop).Source
    Write-Warning "First install: uv will be copied from $uv (a folder your user can modify)."
    Write-Warning 'If you have doubts about this uv.exe, reinstall it from https://docs.astral.sh/uv/ before continuing.'
    Confirm-Step 'Use this uv?'
}

# ---------------------------------------------------------------- which commit
$head = (& $git -C $Repo rev-parse HEAD).Trim()
Write-Host ''
if ($state -and $state.commit -and $state.commit -ne $head) {
    Write-Host "New commits since the previous install ($($state.commit.Substring(0,7))):" -ForegroundColor Cyan
    & $git -C $Repo --no-pager log --oneline "$($state.commit)..$head" -- broker
    & $git -C $Repo --no-pager diff --stat $state.commit $head -- broker
    Write-Host "Details: git -C `"$Repo`" diff $($state.commit.Substring(0,7)) $($head.Substring(0,7)) -- broker" -ForegroundColor Yellow
} elseif (-not $state) {
    Write-Host 'First install. Latest commits in broker\:' -ForegroundColor Cyan
    & $git -C $Repo --no-pager log --oneline -10 -- broker
}
if (& $git -C $Repo status --porcelain -- broker) {
    Write-Warning 'There are uncommitted changes in broker\: they are NOT installed (only the commit is).'
}
Confirm-Step "Install broker\ from commit $($head.Substring(0,7))?"

# ---------------------------------------------------------------- copy
New-Item -ItemType Directory -Force $dest | Out-Null
$staging = Join-Path $dest '_staging'   # inside Program Files: your %TEMP% is editable without elevation
if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
New-Item -ItemType Directory $staging | Out-Null
try {
    & $git -C $Repo archive --format=zip -o (Join-Path $staging 'src.zip') $head broker
    if ($LASTEXITCODE -ne 0) { throw 'git archive failed' }
    Expand-Archive (Join-Path $staging 'src.zip') (Join-Path $staging 'src')
    # Replaces the code; keeps .python, .venv, .uv-cache, bin, vault and the installed config.
    & robocopy (Join-Path $staging 'src\broker') $dest /MIR /NFL /NDL /NJH /NJS /NP `
        /XD (Join-Path $dest '.python') (Join-Path $dest '.venv') (Join-Path $dest '.uv-cache') (Join-Path $dest 'bin') (Join-Path $dest 'vault') $staging `
        /XF broker.toml installed.json | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy failed ($LASTEXITCODE)" }
    New-Item -ItemType Directory -Force (Join-Path $dest 'bin') | Out-Null
    if (-not (Test-Path $uvInstalled)) { Copy-Item $uv $uvInstalled }
} finally {
    if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
}
Install-Config

# Python + dependencies, inside $dest (start-broker.ps1 uses bin\uv.exe and the cache in $dest)
& $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $dest 'start-broker.ps1') -NoElevate -SetupOnly
if ($LASTEXITCODE -ne 0) { throw 'Environment setup failed' }

@{ commit = $head; repo = $Repo; installed = (Get-Date).ToString('s') } | ConvertTo-Json |
    Set-Content -Encoding UTF8 $stateFile

$shell = New-Object -ComObject WScript.Shell
$sc = $shell.CreateShortcut($lnk)
$sc.TargetPath = $ps
$sc.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$dest\start-broker.ps1`""
$sc.WorkingDirectory = $dest
$sc.Description = 'Starts the dbbroker in protected mode (asks for elevation)'
$sc.Save()

Write-Host ''
Write-Host "Protected mode installed (commit $($head.Substring(0,7))) in $dest" -ForegroundColor Green
Write-Host "Shortcut: Start menu -> 'dbbroker'" -ForegroundColor Green
Invoke-Check
