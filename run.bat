@echo off
rem ============================================================
rem  CyberNews launcher. Double-click to run.
rem  First run creates a private virtual env and installs deps.
rem  Robust against Python 3.14's broken in-venv pip bootstrap:
rem  if the venv has no pip, we install using the base pip's
rem  --python targeting instead.
rem ============================================================
setlocal
cd /d "%~dp0"

set "VENV_PY=.venv\Scripts\python.exe"
set "VENV_PYW=.venv\Scripts\pythonw.exe"

if not exist "%VENV_PY%" (
    echo [CyberNews] First run - creating virtual environment...
    py -3 -m venv .venv 2>nul || python -m venv .venv
    if not exist "%VENV_PY%" (
        echo [CyberNews] Could not create venv. Is Python 3.10+ installed and on PATH?
        pause & exit /b 1
    )
)

rem Have deps already? (bleach is a good sentinel)
"%VENV_PY%" -c "import webview, bleach, trafilatura, feedparser" 2>nul
if not errorlevel 1 goto :launch

echo [CyberNews] Installing dependencies ^(one-time, ~2-3 min^)...
rem Try the venv's own pip first...
"%VENV_PY%" -m pip install -r requirements.txt 2>nul
"%VENV_PY%" -c "import webview, bleach" 2>nul
if not errorlevel 1 goto :launch

rem ...fall back to the base interpreter's pip targeting the venv.
echo [CyberNews] Using base pip to populate the venv...
py -3 -m pip --python "%VENV_PY%" install -r requirements.txt || python -m pip --python "%VENV_PY%" install -r requirements.txt
"%VENV_PY%" -c "import webview, bleach" 2>nul
if errorlevel 1 (
    echo [CyberNews] Dependency install failed. See messages above.
    pause & exit /b 1
)

:launch
start "" "%VENV_PYW%" app.py
exit /b 0
