# Aegis-DFIR Production Container
# Multi-Stage AI Forensic Analysis Platform for PFA Graduation Project

FROM python:3.11-slim

# Install system dependencies & build tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    git \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy dependency specifications
COPY requirements.txt .

# Install Python packages
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir volatility3

# Copy application codebase
COPY . .

# Set environment variables for thread safety and headless execution
ENV OMP_NUM_THREADS=1 \
    OPENBLAS_NUM_THREADS=1 \
    MKL_NUM_THREADS=1 \
    PYTHONUNBUFFERED=1 \
    STREAMLIT_SERVER_PORT=8501 \
    STREAMLIT_SERVER_ADDRESS=0.0.0.0 \
    STREAMLIT_SERVER_HEADLESS=true

# Expose Streamlit investigative UI port
EXPOSE 8501

# Default command: launch the enterprise Streamlit dashboard
CMD ["streamlit", "run", "app.py"]

