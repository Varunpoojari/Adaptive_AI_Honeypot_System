# Code reference

The classes and functions that exist in `src/`.

## `src.core.honeypot`

### `Honeypot(host='0.0.0.0', ports=None)`

Listens on `ports`, which defaults to 21, 22, 80 and 443.

| Method | What it does |
|---|---|
| `start()` | Starts every service and blocks until `stop()` is called or you press Ctrl+C |
| `stop()` | Tells the service and session loops to finish |

```python
from src.core.honeypot import Honeypot

Honeypot(host="127.0.0.1", ports=[21, 80]).start()
```

### `sanitize_for_log(text, limit=512)`

Escapes control characters and shortens `text`, so it is safe to write as one log line.

## `src.core.services`

### `responder_for(port)`

Returns a new responder for one connection: `FTPResponder`, `SSHResponder`, `HTTPResponder`, or a silent `Responder` for any other port.

| Member | Meaning |
|---|---|
| `greeting` | Bytes sent as soon as the client connects |
| `feed(data)` | Takes bytes from the client and returns the reply |
| `logins` | Username and password pairs not yet logged |
| `events` | `(event, fields)` pairs not yet logged, such as `tls_client_hello` |
| `close` | True once the service would hang up |

To add a service, subclass `Responder` and add it to `RESPONDERS`.

## `src.utils.logger`

### `HoneypotLogger(log_dir='logs')`

| Method | What it does |
|---|---|
| `log_connection(ip, port, data=None)` | Writes a line to the text log |
| `log_attack(ip, port, attack_type, payload=None)` | Writes a warning to the text log. The honeypot does not call it |
| `log_error(error_msg)` | Writes an error to the text log |
| `log_event(event, src_ip, src_port, dst_port, **fields)` | Appends one JSON object to the events file |

## Events

Every event has `timestamp`, `event`, `src_ip`, `src_port` and `dst_port`.

| Event | Extra fields | When |
|---|---|---|
| `connect` | none | A client connects |
| `data` | `data`, `size` | A client sends bytes |
| `login` | `username`, `password` | An FTP login is attempted |
| `tls_client_hello` | `server_name` and `alpn`, when the client sent them | A TLS client starts a handshake on an HTTP port |
| `refused` | none | The connection limit is reached |
