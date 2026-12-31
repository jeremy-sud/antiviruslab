#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Detiene y elimina el servicio nativo de Windows AegisEDR de forma segura.
.PARAMETER PurgeVault
    Si se especifica, elimina también C:\ProgramData\AegisEDR (incluyendo cuarentena y logs).
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "AegisEDR",
    [string]$InstallDir = "C:\Program Files\AegisEDR",
    [string]$DataDir = "C:\ProgramData\AegisEDR",
    [switch]$PurgeVault
)

$ErrorActionPreference = "Stop"
$scExe = Join-Path $env:SystemRoot "System32\sc.exe"

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") {
        Write-Host "[Aegis EDR] Deteniendo servicio '$ServiceName' ..." -ForegroundColor Yellow
        Stop-Service -Name $ServiceName -Force
    }
    & $scExe delete $ServiceName | Out-Null
    Write-Host "[Aegis EDR] Servicio '$ServiceName' eliminado del Service Control Manager." -ForegroundColor Green
}

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force -Path $InstallDir
}

if ($PurgeVault -and (Test-Path $DataDir)) {
    Remove-Item -Recurse -Force -Path $DataDir
    Write-Host "[Aegis EDR] Datos y cuarentena eliminados de $DataDir." -ForegroundColor Yellow
} elseif (Test-Path $DataDir) {
    Write-Host "[Aegis EDR] Se conservó la cuarentena en $DataDir (usa -PurgeVault para borrarla)." -ForegroundColor Cyan
}
