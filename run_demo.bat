@echo off
title Aegis-DFIR v2.1 Production - Multi-Stage AI Forensic Analysis Platform
color 0A

echo ===============================================================================
echo              AEGIS-DFIR v2.1: MULTI-STAGE AI FORENSIC PLATFORM
echo                    Production Verification & Launch Suite
echo ===============================================================================
echo.

set OMP_NUM_THREADS=1
set OPENBLAS_NUM_THREADS=1
set MKL_NUM_THREADS=1

echo [1/4] Verifying Production Model & RAG Health...
python cli.py health
if %ERRORLEVEL% NEQ 0 (
    echo [!] Health check failed. Please verify requirements.txt and model artifacts.
    pause
    exit /b 1
)
echo.

echo [2/4] Running Automated Forensic Verification Test Suite...
python -m pytest tests -v
if %ERRORLEVEL% NEQ 0 (
    echo [!] Warning: Some tests reported failures.
) else (
    echo [v] All verification tests passed successfully.
)
echo.

echo [3/4] Executing Headless CLI Pipeline on Sample Multi-Source Telemetry...
python cli.py analyze --dir sample_data --export-case case_bundle_cli.jsonld --output incident_report_cli.json
echo.

echo [4/4] Launching Enterprise Streamlit Dashboard...
echo Dashboard will be available at: http://localhost:8501
echo.
python -m streamlit run app.py --server.port 8501
pause
