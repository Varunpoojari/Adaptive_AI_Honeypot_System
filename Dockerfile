# Use a supported Python release, matching the CI matrix
FROM python:3.12-slim

# Set working directory
WORKDIR /app

# Copy project files. There are no packages to install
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