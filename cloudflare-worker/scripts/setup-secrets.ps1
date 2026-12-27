<#
.SYNOPSIS
  Secure interactive Cloudflare Worker secret bootstrap for AI Shield Total Security.
  Prompts for Ravi Patel's admin password locally via Read-Host -AsSecureString,
  computes a salted PBKDF2-SHA256 hash (100,000 iterations), and uploads only
  the hash + randomly generated signing secrets via `npx.cmd wrangler secret put`.
  NEVER prints, saves, or commits any plaintext password.
#>
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

Write-Host "=== AI Shield Cloudflare Worker Secret Setup ===" -ForegroundColor Cyan
Write-Host "Admin Username: Ravi Patel"
Write-Host "Worker: ai-shield  |  D1: ai-shield-licenses (ebd7ceab-e0aa-4201-b81e-ddcab4593738)"
Write-Host ""

$pw1 = Read-Host "Enter NEW Admin Password for 'Ravi Patel' (min 10 characters)" -AsSecureString
$pw2 = Read-Host "Confirm Admin Password" -AsSecureString

$b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw1)
$b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw2)
try {
    $s1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1)
    $s2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b2)
    if ($s1 -ne $s2) { throw "Passwords do not match." }
    if ($s1.Length -lt 10) { throw "Password must be at least 10 characters." }

    # Compute salted PBKDF2-SHA256 (100,000 iterations, matching Workers Web Crypto cap)
    # Compatible with Windows PowerShell 5.1 (.NET Framework 4.8) AND PowerShell 7+
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $salt = New-Object byte[] 16
        $rng.GetBytes($salt)
        $sessBytes = New-Object byte[] 32
        $rng.GetBytes($sessBytes)
        $licBytes = New-Object byte[] 32
        $rng.GetBytes($licBytes)
    } finally {
        $rng.Dispose()
    }
    $pwBytes = [Text.Encoding]::UTF8.GetBytes($s1)
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes($pwBytes, $salt, 100000, [Security.Cryptography.HashAlgorithmName]::SHA256)
    try {
        $hashBytes = $kdf.GetBytes(32)
    } finally {
        $kdf.Dispose()
    }
    $saltHex = ($salt | ForEach-Object { $_.ToString("x2") }) -join ""
    $hashHex = ($hashBytes | ForEach-Object { $_.ToString("x2") }) -join ""
    $storedHash = "pbkdf2-sha256`$100000`$$saltHex`$$hashHex"
}
finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2)
    $s1 = $null; $s2 = $null
}

$sessSecret = [Convert]::ToBase64String($sessBytes)
$licSecret = [Convert]::ToBase64String($licBytes)

Write-Host "Uploading ADMIN_PASSWORD_HASH (salted PBKDF2-SHA256 hash only)..."
$storedHash | & npx.cmd wrangler secret put ADMIN_PASSWORD_HASH
if ($LASTEXITCODE -ne 0) { throw "Failed to upload ADMIN_PASSWORD_HASH" }

Write-Host "Uploading SESSION_SIGNING_SECRET..."
$sessSecret | & npx.cmd wrangler secret put SESSION_SIGNING_SECRET
if ($LASTEXITCODE -ne 0) { throw "Failed to upload SESSION_SIGNING_SECRET" }

Write-Host "Uploading LICENSE_TOKEN_SECRET..."
$licSecret | & npx.cmd wrangler secret put LICENSE_TOKEN_SECRET
if ($LASTEXITCODE -ne 0) { throw "Failed to upload LICENSE_TOKEN_SECRET" }

Write-Host "`nAll secrets uploaded securely to Worker 'ai-shield'." -ForegroundColor Green
