<#
.SYNOPSIS
  MODO DESARROLLO: arranca el broker desde el repo (NO seguro: el código es editable sin elevar).
  Para uso real: install-broker.ps1 y luego C:\Program Files\sqlmcp\start-broker.ps1.
.PARAMETER Elevate
  Si no estás como admin, abre una ventana nueva elevada para el broker (recomendado).
.PARAMETER Config
  Ruta a la config (default: broker.toml junto a este script).
#>
param(
    [switch]$Elevate,
    [string]$Config,
    [switch]$Insecure   # pide la master password aunque la instalación no sea segura (pruebas)
)

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

$brokerArgs = @('run', '--directory', $PSScriptRoot, 'sqlmcp-broker')
if ($Config) { $brokerArgs += @('--config', $Config) }
if ($Insecure) { $brokerArgs += '--insecure' }

if ($Elevate -and -not $isAdmin) {
    $uv = (Get-Command uv).Source
    $quoted = ($brokerArgs | ForEach-Object { '"' + $_ + '"' }) -join ' '
    Start-Process powershell -Verb RunAs -ArgumentList @('-NoExit', '-Command', "& `"$uv`" $quoted")
    Write-Host "Broker abierto en una ventana de administrador. Ya puedes correr: claude"
    return
}

& uv @brokerArgs
