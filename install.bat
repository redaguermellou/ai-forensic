@echo off
setlocal EnableDelayedExpansion
title Aegis-DFIR v2.1 - 1-Click Easy Installer
color 0B

echo ===============================================================================
echo                   AEGIS-DFIR v2.1 - 1-CLICK EASY INSTALLER
echo               Multi-Stage AI Digital Forensics Platform (Windows)
echo ===============================================================================
echo.

:: Step 1: Locate Python interpreter
set "PY_CMD="
where python >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    python -c "import sys; exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if !ERRORLEVEL! EQU 0 set "PY_CMD=python"
)

if "%PY_CMD%"=="" (
    where py >nul 2>&1
    if !ERRORLEVEL! EQU 0 (
        py -3 -c "import sys; exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
        if !ERRORLEVEL! EQU 0 set "PY_CMD=py -3"
    )
)

if "%PY_CMD%"=="" (
    for /d %%D in ("%LOCALAPPDATA%\Python\pythoncore-*" "%LOCALAPPDATA%\Programs\Python\Python3*") do (
        if exist "%%D\python.exe" (
            "%%D\python.exe" -c "import sys; exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
            if !ERRORLEVEL! EQU 0 set "PY_CMD=%%D\python.exe"
        )
    )
)

if "%PY_CMD%"=="" (
    echo [X] Python 3.10+ was not found on your system.
    echo     Please install Python from https://www.python.org/downloads/
    echo     (Make sure to check "Add Python to PATH" during installation.)
    echo.
    pause
    exit /b 1
)

echo [1/4] Found Python: %PY_CMD%
%PY_CMD% --version
echo.

:: Step 2: Create isolated virtual environment (.venv)
if not exist ".venv\Scripts\python.exe" (
    echo [2/4] Creating isolated virtual environment (.venv)...
    %PY_CMD% -m venv .venv
    if !ERRORLEVEL! NEQ 0 (
        echo [X] Failed to create virtual environment.
        pause
        exit /b 1
    )
) else (
    echo [2/4] Reusing existing virtual environment (.venv)...
)

set "VENV_PY=.venv\Scripts\python.exe"
echo.

:: Step 3: Install production dependencies
echo [3/4] Installing Aegis-DFIR dependencies (this may take 1-3 minutes on first run)...
"%VENV_PY%" -m pip install --upgrade pip --quiet
"%VENV_PY%" -m pip install -r requirements.txt
if %ERRORLEVEL% NEQ 0 (
    echo [X] Dependency installation failed. Check your internet connection and retry.
    pause
    exit /b 1
)
echo.

:: Step 4: Run Production Health Check
echo [4/4] Verifying AI Models (XGBoost 3.1.0, PyTorch GNN, Chroma MITRE RAG)...
set OMP_NUM_THREADS=1
set OPENBLAS_NUM_THREADS=1
set MKL_NUM_THREADS=1
"%VENV_PY%" cli.py health
if %ERRORLEVEL% NEQ 0 (
    echo [!] Health check reported warnings. Review the output above.
) else (
    echo.
    echo ===============================================================================
    echo   INSTALLATION COMPLETE! Aegis-DFIR is ready.
    echo   Next time, just double-click:  start.bat
    echo ===============================================================================
)
echo.

set /p LAUNCH_NOW="Launch Aegis-DFIR Dashboard now? (Y/N): "
if /i "%LAUNCH_NOW%"=="Y" (
    call start.bat
)
endlocal
