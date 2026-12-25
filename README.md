# Multi-Service Honeypot

[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A small honeypot that imitates FTP, SSH and HTTP services and records what clients send, as JSON events ready for a SIEM.

There is no machine learning in this version. Clustering sessions by attacker behaviour is a future idea, listed under [Next](#next).

## What it does

- Listens on configurable ports. The defaults are 21, 22, 80 and 443.
- Answers like a real server. FTP asks for a login, records it and always rejects it. HTTP waits for a full request before it replies. SSH sends a version banner.
- Writes one JSON object per event: `connect`, `data`, `login`, `tls_client_hello` or `refused`.
- Escapes control characters in the text log, so a client cannot forge log lines.
- Limits itself to 200 connections, a 30-second idle timeout and five minutes per session.
- Restarts a service that fails, without disturbing the others.
- Runs as an unprivileged user in Docker.

A TLS client on port 443 (or 80) has the server name (SNI) and ALPN protocols of its ClientHello recorded, then gets the handshake-failure alert a real TLS server sends when it shares no cipher. Plain HTTP on 443 is answered like port 80. No TLS handshake is ever completed.

## Run it

```bash
git clone https://github.com/Varunpoojari/Adaptive_AI_Honeypot_System.git
cd Adaptive_AI_Honeypot_System
PYTHONPATH=. python3 src/core/honeypot.py
```

The honeypot uses only the Python standard library. Ports below 1024 may need extra privileges on your system.

## Read the events

```json
{"timestamp": "2026-12-13T04:00:00.000000+00:00", "event": "data", "src_ip": "203.0.113.9", "src_port": 51514, "dst_port": 21, "data": "USER root\r\n", "size": 11}
```

```bash
# Busiest sources
jq -r 'select(.event=="connect") | .src_ip' logs/events_*.jsonl | sort | uniq -c | sort -rn
# Login attempts
jq -r 'select(.event=="login") | [.username, .password] | @tsv' logs/events_*.jsonl | sort | uniq -c | sort -rn
# Host names TLS scanners asked for
jq -r 'select(.event=="tls_client_hello") | .server_name // "-"' logs/events_*.jsonl | sort | uniq -c | sort -rn
```

`data`, `username`, `password`, `server_name` and `alpn` are controlled by the attacker. Treat them as untrusted wherever you display them.

## Test

```bash
python -m pytest
```

19 tests cover the service replies, logging, connection limits and restarts.

## Safety

Run it only on a network you are allowed to monitor, isolated from anything you care about. It is a low-interaction honeypot, so a careful attacker can tell that it is not a real server.

## Next

- Group sessions by behaviour, and publish the method and results
- A Sigma rule for repeated FTP logins across sources

## License

[MIT](LICENSE)
