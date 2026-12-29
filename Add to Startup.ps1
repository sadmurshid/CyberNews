# Adds / removes a CyberNews shortcut in the Windows Startup folder so the app
# launches silently when you log in.  Run:  right-click > Run with PowerShell
# Remove with:  powershell -File "Add to Startup.ps1" -Remove

param([switch]$Remove)

$ErrorActionPreference = "Stop"
$here      = Split-Path -Parent $MyInvocation.MyCommand.Path
$startup   = [Environment]::GetFolderPath("Startup")
$lnkPath   = Join-Path $startup "CyberNews.lnk"
$target    = Join-Path $here "Launch CyberNews (silent).vbs"

if ($Remove) {
    if (Test-Path $lnkPath) { Remove-Item $lnkPath; Write-Host "Removed CyberNews from Startup." }
    else { Write-Host "No CyberNews startup entry found." }
    return
}

$ws = New-Object -ComObject WScript.Shell
$sc = $ws.CreateShortcut($lnkPath)
$sc.TargetPath       = "wscript.exe"
$sc.Arguments        = '"' + $target + '"'
$sc.WorkingDirectory = $here
$sc.Description       = "CyberNews - security news dashboard"
$sc.Save()
Write-Host "CyberNews will now start automatically at login."
Write-Host "Shortcut: $lnkPath"
