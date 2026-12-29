' Silent launcher - runs CyberNews with no console window.
' Use this (or the Startup shortcut) AFTER the first-run setup via run.bat.
Set sh = CreateObject("WScript.Shell")
scriptDir = Left(WScript.ScriptFullName, InStrRev(WScript.ScriptFullName, "\"))
sh.CurrentDirectory = scriptDir
If CreateObject("Scripting.FileSystemObject").FileExists(scriptDir & ".venv\Scripts\pythonw.exe") Then
    sh.Run """" & scriptDir & ".venv\Scripts\pythonw.exe"" app.py", 0, False
Else
    ' Not set up yet - fall back to the visible first-run installer.
    sh.Run """" & scriptDir & "run.bat""", 1, False
End If
