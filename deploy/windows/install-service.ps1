#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Instala y registra Aegis EDR como servicio nativo de Windows (SCM) con ACLs NTFS estrictas.
.DESCRIPTION
    Copia los binarios a Program Files, endurece C:\ProgramData\AegisEDR\quarantine con
    permisos exclusivos para SYSTEM y Administradores (equivalente a POSIX 0o600/0o700),
    registra el servicio AegisEDR con recuperación automática ante fallos e inicia la protección.
#>
[CmdletBinding()]
param(
    [string]$SourceDir = $PSScriptRoot,
    [string]$InstallDir = "C:\Program Files\AegisEDR",
    [string]$DataDir = "C:\ProgramData\AegisEDR",
    [string]$ServiceName = "AegisEDR"
)

$ErrorActionPreference = "Stop"

Write-Host "[Aegis EDR] Instalando en $InstallDir y datos en $DataDir ..." -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $DataDir "rules") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $DataDir "quarantine") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $DataDir "logs") | Out-Null

foreach ($bin in @("av-cli.exe", "av-daemon.exe", "av-ui.exe")) {
    $src = Join-Path $SourceDir $bin
    if (Test-Path $src) {
        Copy-Item -Force -Path $src -Destination (Join-Path $InstallDir $bin)
    }
}

$rulesSrc = Join-Path $SourceDir "rules"
if (Test-Path $rulesSrc) {
    Copy-Item -Recurse -Force -Path (Join-Path $rulesSrc "*") -Destination (Join-Path $DataDir "rules")
}

$cfgDest = Join-Path $DataDir "aegis.toml"
if (-not (Test-Path $cfgDest)) {
    $cfgSrc = Join-Path $SourceDir "aegis-windows.toml"
    if (Test-Path $cfgSrc) {
        Copy-Item -Force -Path $cfgSrc -Destination $cfgDest
    }
}

# Endurecer ACLs NTFS en la bóveda de cuarentena (solo SYSTEM y Administradores, sin herencia)
$quarantineDir = Join-Path $DataDir "quarantine"
$icacls = Join-Path $env:SystemRoot "System32\icacls.exe"
& $icacls $quarantineDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /Q
if ($LASTEXITCODE -ne 0) {
    throw "No se pudieron aplicar permisos NTFS estrictos sobre $quarantineDir (codigo $LASTEXITCODE)"
}

$daemonExe = Join-Path $InstallDir "av-daemon.exe"
$scExe = Join-Path $env:SystemRoot "System32\sc.exe"

# Detener y reemplazar servicio previo si ya existía
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force
    }
    & $scExe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

$binPathArg = "`"$daemonExe`" --config `"$cfgDest`""
& $scExe create $ServiceName "binPath= $binPathArg" "start= delayed-auto" "DisplayName= Aegis EDR Security Service" "obj= LocalSystem" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Error registrando el servicio Windows SCM (codigo $LASTEXITCODE)"
}

& $scExe description $ServiceName "Aegis EDR open-source real-time antivirus and endpoint security service" | Out-Null
& $scExe failure $ServiceName "reset= 86400" "actions= restart/5000/restart/15000/restart/60000" | Out-Null

Start-Service -Name $ServiceName
Write-Host "[Aegis EDR] Servicio '$ServiceName' instalado, endurecido e iniciado correctamente." -ForegroundColor Green
