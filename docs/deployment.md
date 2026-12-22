# Deployment guide

Run the honeypot only on a network you are allowed to monitor. Keep it in an isolated container or VM with no route to production systems.

## Requirements

- Docker 20.10 or later, or Python 3.10 or later
- Ports 21, 22, 80 and 443 free on the host. If you manage the host over SSH, map the honeypot's port 22 to another host port

There are no Python packages to install.

## Docker

```bash
git clone https://github.com/Varunpoojari/Adaptive_AI_Honeypot_System.git
cd Adaptive_AI_Honeypot_System
docker build -t honeypot:latest .
```

The container runs as UID 10001, not root, so give that user the log directory first:

```bash
sudo mkdir -p /var/log/honeypot
sudo chown 10001 /var/log/honeypot

docker run -d \
  --name honeypot \
  --restart unless-stopped \
  -p 21:21 -p 2222:22 -p 80:80 -p 443:443 \
  -v /var/log/honeypot:/app/logs \
  honeypot:latest
```

This example puts the fake SSH service on host port 2222.

## Without Docker

```bash
PYTHONPATH=. python3 src/core/honeypot.py
```

Ports below 1024 may need extra privileges. To use other settings, start it from Python. A service is chosen by port number, so unlisted ports only record what they receive:

```python
from src.core.honeypot import Honeypot

Honeypot(host="127.0.0.1", ports=[21, 80]).start()
```

There is no configuration file.

## Watch it

```bash
docker logs -f honeypot
tail -F /var/log/honeypot/events_*.jsonl
```

Each start creates new log files. Nothing rotates or deletes them, so watch the disk space. The honeypot sends no alerts. Send the `.jsonl` files to your SIEM and alert there.

## Update it

Restarting a container does not pick up a new image, so replace the container:

```bash
git pull origin main
docker build -t honeypot:latest .
docker rm -f honeypot
```

Then use the `docker run` command above again.

## If a port does not open

The log shows `Error starting service on port ...`, and the honeypot tries again every 30 seconds. Usually another program holds the port, or the user may not bind to it:

```bash
sudo ss -ltnp
```
