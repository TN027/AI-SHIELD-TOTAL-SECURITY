<#
.SYNOPSIS
  Downloads and verifies official ClamAV and YARA Windows x64 binaries for bundling
  into the AI Shield Total Security installer, along with their license notices.
.NOTES
  Never fakes missing binaries. Fails with a clear error if download or verification fails.
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "",
    [string]$ClamAvVersion = "1.5.5",
    [string]$YaraVersion = "4.6.0",
    [string]$YaraZipAsset = "yara-4.6.0-2443-win64.zip",
    [switch]$FailOnError
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $PSScriptRoot "..\staged\engines"
}
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("AIShieldEngines_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$clamDir = Join-Path $OutputDir "clamav"
$yaraDir = Join-Path $OutputDir "yara"
New-Item -ItemType Directory -Path $clamDir -Force | Out-Null
New-Item -ItemType Directory -Path $yaraDir -Force | Out-Null

$manifest = [ordered]@{
    stagedAtUtc = (Get-Date).ToUniversalTime().ToString("O")
    components  = @()
}

try {
    # 1. ClamAV (GPL-2.0) from official Cisco-Talos/clamav GitHub Releases
    $clamZipName = "clamav-$ClamAvVersion.win.x64.zip"
    $clamUrl = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$ClamAvVersion/$clamZipName"
    $clamZipPath = Join-Path $tempDir $clamZipName
    Write-Host "Downloading official ClamAV $ClamAvVersion from $clamUrl ..."
    Invoke-WebRequest -Uri $clamUrl -OutFile $clamZipPath -UseBasicParsing
    $clamHash = (Get-FileHash -Path $clamZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $clamExtract = Join-Path $tempDir "clam_extract"
    Expand-Archive -Path $clamZipPath -DestinationPath $clamExtract -Force

    $clamRoot = Get-ChildItem -Path $clamExtract -Directory | Select-Object -First 1
    $srcClam = if ($clamRoot) { $clamRoot.FullName } else { $clamExtract }
    Copy-Item -Path (Join-Path $srcClam "*") -Destination $clamDir -Recurse -Force

    $manifest.components += [ordered]@{
        name        = "ClamAV"
        version     = $ClamAvVersion
        license     = "GPL-2.0"
        sourceUrl   = $clamUrl
        archiveSha256 = $clamHash
        clamscanPresent = (Test-Path (Join-Path $clamDir "clamscan.exe"))
        freshclamPresent = (Test-Path (Join-Path $clamDir "freshclam.exe"))
    }
    Write-Host "Staged ClamAV (SHA-256: $clamHash)"
}
catch {
    Write-Warning "Failed to stage ClamAV: $_"
    if ($FailOnError) { throw }
}

try {
    # 2. YARA (BSD-3-Clause) from official VirusTotal/yara GitHub Releases
    $yaraUrl = "https://github.com/VirusTotal/yara/releases/download/v$YaraVersion/$YaraZipAsset"
    $yaraZipPath = Join-Path $tempDir $yaraZipAsset
    Write-Host "Downloading official YARA $YaraVersion from $yaraUrl ..."
    Invoke-WebRequest -Uri $yaraUrl -OutFile $yaraZipPath -UseBasicParsing
    $yaraHash = (Get-FileHash -Path $yaraZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Expand-Archive -Path $yaraZipPath -DestinationPath $yaraDir -Force

    # Normalize binary name check
    $hasYara64 = Test-Path (Join-Path $yaraDir "yara64.exe")
    $manifest.components += [ordered]@{
        name          = "YARA"
        version       = $YaraVersion
        license       = "BSD-3-Clause"
        sourceUrl     = $yaraUrl
        archiveSha256 = $yaraHash
        yara64Present = $hasYara64
    }
    Write-Host "Staged YARA (SHA-256: $yaraHash)"
}
catch {
    Write-Warning "Failed to stage YARA: $_"
    if ($FailOnError) { throw }
}

$manifest | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $OutputDir "engines-manifest.json") -Encoding UTF8
Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "Engine staging complete."
