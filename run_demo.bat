@echo off
title Aegis-DFIR - Multi-Stage AI Forensic Analysis Platform
color 0A

echo ===============================================================================
echo                AEGIS-DFIR: AI-DRIVEN FORENSIC ANALYSIS PLATFORM
echo                     Final Year Graduation Project (PFA)
echo ===============================================================================
echo.

set OMP_NUM_THREADS=1
set OPENBLAS_NUM_THREADS=1
set MKL_NUM_THREADS=1

echo [1/3] Running Automated Forensic Verification Suite...
python -m pytest tests -v
if %ERRORLEVEL% NEQ 0 (
    echo [!] Warning: Some tests reported warnings or failures.
) else (
    echo [v] All 16 unit tests passed successfully.
)
echo.

echo [2/3] Executing Headless CLI Pipeline on Multi-Source Telemetry...
python cli.py analyze --evtx sample_data/evtx_sample.json --pslist sample_data/volatility_pslist.json --malfind sample_data/volatility_malfind.json --netscan sample_data/volatility_netscan.json --weights models/custom_weights.joblib --export-case case_bundle_cli.jsonld --output incident_report_cli.json
echo.

echo [3/3] Launching Enterprise Streamlit Dashboard...
echo Dashboard will be available at: http://localhost:8501
echo.
python -m streamlit run app.py --server.port 8501
pause

