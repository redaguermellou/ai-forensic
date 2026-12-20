#!/usr/bin/env bash
set -euo pipefail

echo "==============================================================================="
echo "                 AEGIS-DFIR v2.1 - 1-COMMAND EASY INSTALLER"
echo "             Multi-Stage AI Digital Forensics Platform (Linux/macOS)"
echo "==============================================================================="
echo

# 1. Verify Python 3.10+
if ! command -v python3 >/dev/null 2>&1; then
    echo "[X] python3 not found. Please install Python 3.10+ and retry."
    exit 1
fi

python3 -c 'import sys; assert sys.version_info >= (3, 10), "Python 3.10+ required"'
echo "[1/4] Found $(python3 --version)"

# 2. Create virtual environment
if [ ! -x ".venv/bin/python" ]; then
    echo "[2/4] Creating isolated virtual environment (.venv)..."
    python3 -m venv .venv
else
    echo "[2/4] Reusing existing virtual environment (.venv)..."
fi

# 3. Install dependencies
echo "[3/4] Installing dependencies from requirements.txt..."
.venv/bin/python -m pip install --upgrade pip --quiet
.venv/bin/python -m pip install -r requirements.txt

# 4. Run production health check
echo "[4/4] Verifying AI Models (XGBoost 3.1.0, PyTorch GNN, Chroma MITRE RAG)..."
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
.venv/bin/python cli.py health

chmod +x start.sh
echo
echo "==============================================================================="
echo "  INSTALLATION COMPLETE! Launch anytime with:  ./start.sh"
echo "==============================================================================="
