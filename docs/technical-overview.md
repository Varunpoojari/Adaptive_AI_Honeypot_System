# Technical overview

This page describes the code in `src/` as it works today. There is no machine learning in this version.

## How a connection is handled

```mermaid
graph LR
    A[Client] --> B[Listener, one thread per port]
    B --> C{Under 200 connections?}
    C -- no --> D[Log refused and close]
    C -- yes --> E[Session thread]
    E --> F[Fake service]
    E --> G[Text log]
    E --> H[JSON events]
```

1. `Honeypot.start()` opens one listener thread per port. If a listener fails, it is restarted after 30 seconds without touching the others.
2. Each accepted client gets its own thread and its own responder, chosen by port.
3. The session ends when the service hangs up, after 30 seconds of silence, or after five minutes in total.

## Services

| Port | Service | Behaviour |
|---|---|---|
| 21 | FTP | Sends a greeting, asks for a login, records it and always rejects it |
| 22 | SSH | Sends a version banner and records what arrives. It does not complete a key exchange, so no SSH passwords are captured |
| 80 | HTTP | Waits for the full request, answers once and closes |
| 443 | HTTP | The same as port 80. A TLS ClientHello has its server name and ALPN recorded and is refused with a handshake-failure alert |
| Any other | None | Records what arrives and says nothing |

## Limits

These are constants in the code, not measured performance figures.

| Setting | Value | Where |
|---|---|---|
| Connections at once | 200 | `src/core/honeypot.py` |
| Idle timeout | 30 seconds | `src/core/honeypot.py` |
| Session lifetime | 5 minutes | `src/core/honeypot.py` |
| Logged data per message | 512 characters | `src/core/honeypot.py` |
| HTTP request held in memory | 64 KiB | `src/core/services.py` |
| FTP line held in memory | 512 bytes | `src/core/services.py` |

## Logging

Each run writes two files in `logs/`:

- `honeypot_<time>.log` is for people. Control characters are escaped, so a client cannot forge a log line.
- `events_<time>.jsonl` is for a SIEM, with one JSON object per line.

Logs are not encrypted or rotated. They hold whatever clients send, including passwords, so restrict who can read them.

## What it does not do

- Classify attacks or score attackers
- Change its behaviour to suit an attacker
- Emulate vulnerabilities or a shell
- Send alerts

## See also

- [Code reference](api-reference.md)
- [Deployment guide](deployment.md)
