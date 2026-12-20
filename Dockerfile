# Aegis-DFIR Production Container
# Multi-Stage AI Forensic Analysis Platform

FROM python:3.11-slim

# System dependencies for forensic parsing, health checks, and scientific libraries
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    libgomp1 \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged runtime user
RUN useradd --create-home --shell /bin/bash aegis

WORKDIR /app

# Install Python dependencies (leverages Docker layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir volatility3

# Copy application codebase and set ownership
COPY --chown=aegis:aegis . .
RUN mkdir -p /app/uploads /app/reports && chown -R aegis:aegis /app/uploads /app/reports

USER aegis

# Deterministic single-threaded execution & headless Streamlit server settings
ENV OMP_NUM_THREADS=1 \
    OPENBLAS_NUM_THREADS=1 \
    MKL_NUM_THREADS=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_LOG_LEVEL=INFO \
    STREAMLIT_SERVER_PORT=8501 \
    STREAMLIT_SERVER_ADDRESS=0.0.0.0 \
    STREAMLIT_SERVER_HEADLESS=true \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false

EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD curl --fail http://localhost:8501/_stcore/health || exit 1

CMD ["python", "-m", "streamlit", "run", "app.py"]
