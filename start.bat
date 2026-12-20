@echo off
setlocal EnableDelayedExpansion
title Aegis-DFIR v2.1 - Forensic AI Command Center
color 0A

set OMP_NUM_THREADS=1
set OPENBLAS_NUM_THREADS=1
set MKL_NUM_THREADS=1

set "RUN_PY="
if exist ".venv\Scripts\python.exe" (
    set "RUN_PY=.venv\Scripts\python.exe"
) else (
    where python >nul 2>&1
    if !ERRORLEVEL! EQU 0 (
        python -c "import streamlit" >nul 2>&1
        if !ERRORLEVEL! EQU 0 set "RUN_PY=python"
    )
)

if "%RUN_PY%"=="" (
    for /d %%D in ("%LOCALAPPDATA%\Python\pythoncore-*" "%LOCALAPPDATA%\Programs\Python\Python3*") do (
        if exist "%%D\python.exe" (
            "%%D\python.exe" -c "import streamlit" >nul 2>&1
            if !ERRORLEVEL! EQU 0 set "RUN_PY=%%D\python.exe"
        )
    )
)

if "%RUN_PY%"=="" (
    echo [!] Aegis-DFIR is not installed yet. Running install.bat first...
    call install.bat
    exit /b %ERRORLEVEL%
)

echo ===============================================================================
echo   Starting Aegis-DFIR Dashboard on http://localhost:8501
echo   Press Ctrl+C in this window to stop the server.
echo ===============================================================================
echo.

start "" "http://localhost:8501"
"%RUN_PY%" -m streamlit run app.py --server.port 8501 --server.headless true
endlocal
