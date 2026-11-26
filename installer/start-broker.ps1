<#
.SYNOPSIS
  Lanzador INSTALADO del broker (vive en C:\Program Files\sqlmcp; solo administradores pueden modificarlo).
  Siempre abre una ventana NUEVA, elevada y con -NoProfile: el perfil de PowerShell del usuario es
  editable sin elevar y no debe correr junto a la master password.
.PARAMETER Insecure
  Pide la master password aunque la verificación de la instalación falle (solo pruebas).
#>
param(
    [switch]$Insecure,
    [switch]$Child   # uso interno: ya estamos en la ventana elevada y limpia
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$ps = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'

if (-not $Child) {
    $argList = "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$PSCommandPath`" -Child"
    if ($Insecure) { $argList += ' -Insecure' }
    Start-Process -FilePath $ps -Verb RunAs -ArgumentList $argList
    Write-Host 'Broker abierto en una ventana de administrador. Cuando diga "Escuchando", ya puedes correr: claude'
    return
}

$Host.UI.RawUI.WindowTitle = 'sqlmcp-broker'
$py = Join-Path $root 'venv\Scripts\python.exe'
$brokerArgs = @('-I', '-m', 'sqlmcp.broker', '--config', (Join-Path $root 'broker.toml'))
if ($Insecure) { $brokerArgs += '--insecure' }
& $py @brokerArgs
