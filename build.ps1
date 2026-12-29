# Build a single double-click CyberNews.exe with PyInstaller.
# Run:  right-click > Run with PowerShell   (uses the project's .venv)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

$py = Join-Path $here ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }

& $py -m pip install pyinstaller | Out-Host

# --add-data uses ';' as the path separator on Windows.
& $py -m PyInstaller --noconfirm --clean --windowed --name CyberNews `
    --add-data "web;web" `
    --add-data "config;config" `
    app.py

Write-Host ""
Write-Host "Done. Your app is at:  dist\CyberNews\CyberNews.exe"
Write-Host "Config + data are created under %LOCALAPPDATA%\CyberNews on first run."
