import socket
import threading
import time
from src.core.services import responder_for
from src.utils.logger import HoneypotLogger

# Pause before a dead service is retried, so a port that stays unavailable
# (already in use, or no permission to bind) does not spin or flood the log.
RESTART_DELAY = 30
# Idle clients are dropped after this many seconds so they cannot hold a
# handler thread open forever.
CLIENT_TIMEOUT = 30
# The idle timeout alone does not stop a client that sends a byte now and then,
# so each session also has a total lifetime.
MAX_SESSION_SECONDS = 300
# Upper bound on handler threads, so a connection flood cannot exhaust the host.
MAX_CONNECTIONS = 200
# Maximum number of characters of attacker-supplied data written to the log.
MAX_LOGGED_DATA = 512


def sanitize_for_log(text, limit=MAX_LOGGED_DATA):
    """Make attacker-controlled text safe to write as a single log line.

    Control characters (including CR/LF) are escaped so a client cannot forge
    extra log entries, and the length is capped.
    """
    escaped = ''.join(
        ch if ch.isprintable() else ch.encode('unicode_escape').decode('ascii')
        for ch in text
    )
    if len(escaped) > limit:
        escaped = escaped[:limit] + '...[truncated]'
    return escaped


class Honeypot:
    def __init__(self, host='0.0.0.0', ports=None):
        self.host = host
        self.ports = list(ports) if ports is not None else [21, 22, 80, 443]
        self.active_connections = {}
        self.logger = HoneypotLogger()
        self.running = True
        self._connection_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def start_service(self, port):
        server = None
        try:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((self.host, port))
            server.listen(5)
            
            self.logger.log_connection("SERVER", port, f"Started honeypot service on port {port}")
            
            while self.running:
                try:
                    client, address = server.accept()
                    self._dispatch(client, address, port)
                except Exception as e:
                    self.logger.log_error(f"Error accepting connection on port {port}: {str(e)}")
                    
        except Exception as e:
            self.logger.log_error(f"Error starting service on port {port}: {str(e)}")
        finally:
            if server is not None:
                server.close()

    def _dispatch(self, client_socket, address, port):
        """Handle a client on its own thread, or refuse it when at capacity."""
        if not self._connection_slots.acquire(blocking=False):
            self.logger.log_connection(address[0], port, "Refused: connection limit reached")
            self.logger.log_event("refused", address[0], address[1], port)
            client_socket.close()
            return

        def run():
            try:
                self.handle_connection(client_socket, address, port)
            finally:
                self._connection_slots.release()

        try:
            threading.Thread(target=run, daemon=True).start()
        except RuntimeError:
            self._connection_slots.release()
            client_socket.close()
            raise

    def handle_connection(self, client_socket, address, port):
        ip = address[0]
        deadline = time.monotonic() + MAX_SESSION_SECONDS
        self.logger.log_connection(ip, port)
        self.logger.log_event("connect", ip, address[1], port)
        
        try:
            service = responder_for(port)
            if service.greeting:
                client_socket.sendall(service.greeting)
            
            while self.running:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.logger.log_connection(ip, port, "Session time limit reached, closing connection")
                    break
                try:
                    client_socket.settimeout(min(CLIENT_TIMEOUT, remaining))
                    data = client_socket.recv(1024)
                    if not data:
                        break
                        
                    decoded_data = sanitize_for_log(
                        data.decode('utf-8', errors='ignore').strip()
                    )
                    self.logger.log_connection(ip, port, decoded_data)
                    self.logger.log_event(
                        "data", ip, address[1], port,
                        data=data.decode('utf-8', errors='replace')[:MAX_LOGGED_DATA],
                        size=len(data),
                    )
                    
                    reply = service.feed(data)
                    for username, password in service.logins:
                        self.logger.log_event(
                            "login", ip, address[1], port,
                            username=username[:MAX_LOGGED_DATA],
                            password=password[:MAX_LOGGED_DATA],
                        )
                    service.logins.clear()
                    for event, fields in service.events:
                        self.logger.log_event(event, ip, address[1], port, **fields)
                    service.events.clear()
                    if reply:
                        client_socket.sendall(reply)
                    if service.close:
                        break
                        
                except socket.timeout:
                    reason = "Session time limit reached" if time.monotonic() >= deadline else "Idle timeout"
                    self.logger.log_connection(ip, port, f"{reason}, closing connection")
                    break
                except Exception as e:
                    self.logger.log_error(f"Error receiving data from {ip}:{port} - {str(e)}")
                    break
                    
        except Exception as e:
            self.logger.log_error(f"Error handling connection from {ip}:{port} - {str(e)}")
        finally:
            client_socket.close()

    def _start_thread(self, port):
        thread = threading.Thread(target=self.start_service, args=(port,), daemon=True)
        thread.start()
        return thread

    def start(self):
        self.logger.log_connection("SERVER", 0, "Starting honeypot...")

        threads = {port: self._start_thread(port) for port in self.ports}
        died_at = {}
        try:
            while self.running:
                # Restart only the services that died. Restarting everything would
                # try to bind ports that healthy threads still hold.
                for port, thread in threads.items():
                    if thread.is_alive():
                        continue
                    now = time.monotonic()
                    if port not in died_at:
                        died_at[port] = now
                        self.logger.log_error(
                            f"Service on port {port} stopped. Retrying in {RESTART_DELAY}s"
                        )
                    elif now - died_at[port] >= RESTART_DELAY:
                        del died_at[port]
                        threads[port] = self._start_thread(port)
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        self.running = False
        self.logger.log_connection("SERVER", 0, "Stopping honeypot...")

if __name__ == "__main__":
    honeypot = Honeypot()
    honeypot.start()