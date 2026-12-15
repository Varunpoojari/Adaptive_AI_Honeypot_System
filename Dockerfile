# Use a supported Python release, matching the CI matrix
FROM python:3.12-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy project files
COPY . .

# The honeypot takes input from untrusted clients, so it must not run as root.
# Only the logs directory is writable by the service user. The fixed UID lets a
# host directory mounted over it be given matching ownership.
RUN useradd --system --uid 10001 --no-create-home honeypot && \
    mkdir -p logs && \
    chown honeypot logs
USER 10001

# Set environment variables
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1

# Expose necessary ports
EXPOSE 21 22 80 443

# Run the honeypot
CMD ["python", "src/core/honeypot.py"]