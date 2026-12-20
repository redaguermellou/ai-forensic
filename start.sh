#!/usr/bin/env bash
set -euo pipefail

export OMP_NUM_THREADS=1
export OPENBLAS_NUM_THREADS=1
export MKL_NUM_THREADS=1

if [ -x ".venv/bin/python" ]; then
    PY=".venv/bin/python"
elif command -v python3 >/dev/null 2>&1 && python3 -c "import streamlit" >/dev/null 2>&1; then
    PY="python3"
else
    echo "[!] Aegis-DFIR is not installed yet. Running ./install.sh first..."
    bash ./install.sh
    PY=".venv/bin/python"
fi

echo "==============================================================================="
echo "  Starting Aegis-DFIR Dashboard on http://localhost:8501"
echo "  Press Ctrl+C to stop."
echo "==============================================================================="
exec "$PY" -m streamlit run app.py --server.port 8501 --server.headless true
