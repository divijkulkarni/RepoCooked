@echo off
setlocal
cd /d "%~dp0"
call "%~dp0Local-Env.cmd"
if not exist ".venv\Scripts\python.exe" (
    py -3.12 -m venv .venv
    if errorlevel 1 (
        echo Install Python 3.12 with the Windows Python Launcher and try again.
        goto failed
    )
)
".venv\Scripts\python.exe" launch.py --port 8765 %*
if not errorlevel 1 exit /b 0
:failed
if "%~1"=="" pause
exit /b 1
