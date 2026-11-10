<#
.SYNOPSIS
  Arranca el broker de sqlmcp. Córrelo ANTES de abrir Claude, en su propia ventana.
.PARAMETER Elevate
  Si no estás como admin, abre una ventana nueva elevada para el broker (recomendado).
.PARAMETER Config
  Ruta a la config (default: broker.toml junto a este script).
#>
param(
    [switch]$Elevate,
    [string]$Config,
    [switch]$InsecureKeepass   # omite la verificación de keepassxc-cli (solo pruebas)
)

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

$brokerArgs = @('run', '--directory', $PSScriptRoot, 'sqlmcp-broker')
if ($Config) { $brokerArgs += @('--config', $Config) }
if ($InsecureKeepass) { $brokerArgs += '--insecure-keepass' }

if ($Elevate -and -not $isAdmin) {
    $uv = (Get-Command uv).Source
    $quoted = ($brokerArgs | ForEach-Object { '"' + $_ + '"' }) -join ' '
    Start-Process powershell -Verb RunAs -ArgumentList @('-NoExit', '-Command', "& `"$uv`" $quoted")
    Write-Host "Broker abierto en una ventana de administrador. Ya puedes correr: claude"
    return
}

& uv @brokerArgs
