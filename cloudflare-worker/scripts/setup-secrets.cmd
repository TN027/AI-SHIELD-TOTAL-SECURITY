@echo off
setlocal
echo Running AI Shield Cloudflare Worker Secret Setup (no PowerShell policy required)...
where node >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Node.js is required but was not found on PATH.
  exit /b 1
)
node "%~dp0setup-secrets.mjs" %*
exit /b %ERRORLEVEL%
