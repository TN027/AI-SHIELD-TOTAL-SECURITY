<#
.SYNOPSIS
  AI Shield Total Security — Cloudflare Worker Secret Setup Wrapper.
  Delegates to scripts\setup-secrets.mjs using Node.js and `npx.cmd` so Windows
  PowerShell script execution policies blocking npx.ps1 never interfere.
  Never prints, logs, or stores any plaintext password.
#>
$ErrorActionPreference = "Stop"
& node "$PSScriptRoot\setup-secrets.mjs" @args
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
