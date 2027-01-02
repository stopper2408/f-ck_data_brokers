@echo off
setlocal
cd /d "%~dp0"

if not exist "fuck_data_brokers.py" (
    echo.
    echo Could not find fuck_data_brokers.py in:
    echo   %CD%
    echo.
    echo Keep launch_fdb_ui.bat in the same folder as fuck_data_brokers.py.
    echo.
    pause
    exit /b 1
)

set "PY_CMD="
set "PY_ARGS="

if exist ".venv\Scripts\activate.bat" (
    call ".venv\Scripts\activate.bat"
    if exist ".venv\Scripts\python.exe" (
        set "PY_CMD=.venv\Scripts\python.exe"
    )
)

if not defined PY_CMD (
    where py >nul 2>nul
    if not errorlevel 1 (
        py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>nul
        if not errorlevel 1 (
            set "PY_CMD=py"
            set "PY_ARGS=-3"
        )
    )
)

if not defined PY_CMD (
    where python >nul 2>nul
    if not errorlevel 1 (
        python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>nul
        if not errorlevel 1 (
            set "PY_CMD=python"
        )
    )
)

if not defined PY_CMD (
    echo.
    echo Python 3.8 or newer was not found on this computer.
    echo.
    echo Install it free from https://www.python.org/downloads/
    echo During installation, check "Add python.exe to PATH".
    echo Then double-click launch_fdb_ui.bat again.
    echo.
    pause
    exit /b 1
)

echo Starting f*ck_data_brokers local web UI...
echo Keep this window open while you use the browser.
echo To stop, click "Stop server" at the bottom of the page or press Ctrl+C.
echo.

"%PY_CMD%" %PY_ARGS% "fuck_data_brokers.py" ui %*
set "EXIT_CODE=%ERRORLEVEL%"

if not "%EXIT_CODE%"=="0" (
    echo.
    echo The web UI stopped with an error (exit code %EXIT_CODE%).
    echo Review the message above before trying again.
    echo.
    pause
)

exit /b %EXIT_CODE%
