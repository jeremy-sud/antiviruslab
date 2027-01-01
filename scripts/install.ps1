<#
.SYNOPSIS
    Instalador oficial de Aegis Antivirus / Aegis EDR para Windows (x86_64).
.DESCRIPTION
    Descarga la última versión publicada en GitHub Releases, verifica su checksum SHA-256,
    instala av-ui.exe, av-cli.exe y av-daemon.exe sin requerir permisos de administrador
    (en %LOCALAPPDATA%\AegisEDR) y crea un acceso directo en el Menú Inicio.
.EXAMPLE
    irm https://raw.githubusercontent.com/jeremy-sud/antiviruslab/main/scripts/install.ps1 | iex
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "AegisEDR")
)

$ErrorActionPreference = "Stop"
$Repo = "jeremy-sud/antiviruslab"
$ReleasesBase = "https://github.com/$Repo/releases"

if ([Environment]::Is64BitOperatingSystem -eq $false) {
    throw "Aegis Antivirus requiere Windows de 64 bits (x86_64)."
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    Write-Host "[Aegis Antivirus] Consultando la última versión en GitHub Releases..." -ForegroundColor Cyan
    $req = [System.Net.HttpWebRequest]::Create("$ReleasesBase/latest")
    $req.AllowAutoRedirect = $true
    $resp = $req.GetResponse()
    try {
        $finalUrl = $resp.ResponseUri.AbsoluteUri
    } finally {
        $resp.Close()
    }
    $Tag = $finalUrl.TrimEnd('/').Split('/')[-1]
    if ([string]::IsNullOrWhiteSpace($Tag) -or $Tag -eq "latest") {
        throw "No se encontró ninguna release publicada en $ReleasesBase."
    }
} else {
    $Tag = $Version
}

$ArchiveName = "aegis-edr-$Tag-x86_64-pc-windows-msvc.zip"
$DownloadBase = "$ReleasesBase/download/$Tag"
$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("aegis-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    $ZipPath = Join-Path $TempDir $ArchiveName
    $SumsPath = Join-Path $TempDir "SHA256SUMS.txt"

    Write-Host "[Aegis Antivirus] Descargando $Tag ($ArchiveName)..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri "$DownloadBase/$ArchiveName" -OutFile $ZipPath
    Invoke-WebRequest -Uri "$DownloadBase/SHA256SUMS.txt" -OutFile $SumsPath

    Write-Host "[Aegis Antivirus] Verificando integridad SHA-256..." -ForegroundColor Cyan
    $expectedLine = Get-Content $SumsPath | Where-Object { $_ -match [regex]::Escape($ArchiveName) } | Select-Object -First 1
    if (-not $expectedLine) {
        throw "No se encontró el checksum de $ArchiveName en SHA256SUMS.txt."
    }
    $expectedHash = ($expectedLine -split '\s+')[0].Trim().ToLowerInvariant()
    $actualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "Verificación SHA-256 fallida (esperado: $expectedHash, obtenido: $actualHash)."
    }

    Write-Host "[Aegis Antivirus] Instalando en $InstallDir..." -ForegroundColor Cyan
    $ExtractDir = Join-Path $TempDir "extract"
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
    $PkgRoot = Join-Path $ExtractDir "aegis-edr-$Tag-x86_64-pc-windows-msvc"

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $RulesDir = Join-Path $InstallDir "rules"
    $QuarantineDir = Join-Path $InstallDir "quarantine"
    New-Item -ItemType Directory -Force -Path $RulesDir | Out-Null
    New-Item -ItemType Directory -Force -Path $QuarantineDir | Out-Null

    Copy-Item -Force -Path (Join-Path $PkgRoot "av-ui.exe"), (Join-Path $PkgRoot "av-cli.exe"), (Join-Path $PkgRoot "av-daemon.exe") -Destination $InstallDir
    Copy-Item -Recurse -Force -Path (Join-Path $PkgRoot "rules\*") -Destination $RulesDir
    foreach ($helper in @("aegis-windows.toml", "install-service.ps1", "uninstall-service.ps1")) {
        $helperSrc = Join-Path $PkgRoot $helper
        if (Test-Path $helperSrc) {
            Copy-Item -Force -Path $helperSrc -Destination (Join-Path $InstallDir $helper)
        }
    }

    # Añadir al PATH del usuario si aún no está registrado
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ([string]::IsNullOrWhiteSpace($userPath)) {
        [Environment]::SetEnvironmentVariable("Path", $InstallDir, "User")
    } elseif ($userPath.Split(';') -notcontains $InstallDir) {
        [Environment]::SetEnvironmentVariable("Path", "$userPath;$InstallDir", "User")
    }

    # Crear acceso directo en el Menú Inicio
    $startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Aegis Antivirus"
    New-Item -ItemType Directory -Force -Path $startMenuDir | Out-Null
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut((Join-Path $startMenuDir "Aegis Antivirus.lnk"))
    $shortcut.TargetPath = Join-Path $InstallDir "av-ui.exe"
    $shortcut.Arguments = "--rules `"$RulesDir`" --quarantine-dir `"$QuarantineDir`""
    $shortcut.WorkingDirectory = $InstallDir
    $shortcut.Description = "Aegis Antivirus — Protección automática ligera y local"
    $shortcut.Save()

    # Verificación post-instalación sin efectos secundarios (v1.2.0+)
    $avCliPath = Join-Path $InstallDir "av-cli.exe"
    $diagHelp = & $avCliPath diagnose --help 2>$null | Out-String
    if ($diagHelp -match "--self-test") {
        Write-Host "[Aegis Antivirus] Ejecutando autodiagnóstico de verificación..." -ForegroundColor Cyan
        & $avCliPath --quarantine-dir $QuarantineDir diagnose --rules $RulesDir --self-test
        if ($LASTEXITCODE -ne 0) {
            throw "El autodiagnóstico post-instalación detectó un problema (código $LASTEXITCODE)."
        }
    }

    Write-Host ""
    Write-Host "================================================================" -ForegroundColor Green
    Write-Host "  Aegis Antivirus $Tag instalado correctamente" -ForegroundColor Green
    Write-Host "================================================================" -ForegroundColor Green
    Write-Host "  Carpeta    : $InstallDir"
    Write-Host "  Menú Inicio: Aegis Antivirus"
    Write-Host ""
    Write-Host "  Ábrelo desde el Menú Inicio o ejecuta:"
    Write-Host "    `"$InstallDir\av-ui.exe`" --rules `"$RulesDir`" --quarantine-dir `"$QuarantineDir`""
    Write-Host "  Luego abre http://127.0.0.1:8787 en tu navegador."
    Write-Host "================================================================" -ForegroundColor Green
} finally {
    if (Test-Path $TempDir) {
        Remove-Item -Recurse -Force $TempDir
    }
}
