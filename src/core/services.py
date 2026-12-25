"""What the fake services say, and what they learn from the client.

One responder is created per connection. ``greeting`` is sent as soon as the
client connects and ``feed`` is called with the bytes it sends. Real HTTP servers
stay silent until asked, and no server repeats its banner, so doing either would
tell a scanner at once that it has found a honeypot.
"""
import re
import struct
from email.utils import formatdate

# Upper bound on what one client can make a responder hold in memory.
MAX_HTTP_REQUEST = 65536
MAX_FTP_LINE = 512

SERVER_HEADER = "Apache/2.4.41 (Ubuntu)"
# A TLS record carrying a handshake message, as the first bytes of a ClientHello
TLS_HANDSHAKE = re.compile(rb"\x16\x03[\x00-\x04]")
TLS_MAX_RECORD = 16384 + 2048
# Fatal handshake_failure alert, which is what a TLS server sends when it shares
# no cipher suite or protocol version with the client
TLS_HANDSHAKE_FAILURE = b"\x15\x03\x03\x00\x02\x02\x28"
REQUEST_LINE = re.compile(rb"([A-Z]+) (\S+) HTTP/1\.[01]\r?\n")
CONTENT_LENGTH = re.compile(rb"^content-length:[ \t]*(\d{1,10})[ \t]*\r?$", re.IGNORECASE | re.MULTILINE)


class Responder:
    """A service that says ``greeting`` and then only listens."""

    greeting = b""

    def __init__(self):
        self.close = False  # set once the server would hang up
        self.logins = []  # (username, password) pairs not yet logged
        self.events = []  # (event name, fields) pairs not yet logged

    def feed(self, data):
        """Take bytes from the client and return the bytes to answer with."""
        return b""


class SSHResponder(Responder):
    greeting = b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1\r\n"


class FTPResponder(Responder):
    """Asks for a login, records it, and always rejects it."""

    greeting = b"220 FTP server ready\r\n"

    def __init__(self):
        super().__init__()
        self._buffer = b""
        self._username = None

    def feed(self, data):
        self._buffer += data
        replies = []
        while b"\n" in self._buffer and not self.close:
            line, self._buffer = self._buffer.split(b"\n", 1)
            replies.append(self._command(line.rstrip(b"\r").decode("utf-8", errors="replace")))
        if len(self._buffer) > MAX_FTP_LINE:
            self._buffer = b""
            replies.append("500 Command line too long.")
        return "".join(reply + "\r\n" for reply in replies).encode()

    def _command(self, line):
        verb, _, argument = line.partition(" ")
        verb = verb.upper()
        if verb == "USER":
            self._username = argument
            return "331 Please specify the password."
        if verb == "PASS":
            if self._username is None:
                return "503 Login with USER first."
            self.logins.append((self._username, argument))
            self._username = None
            return "530 Login incorrect."
        if verb == "QUIT":
            self.close = True
            return "221 Goodbye."
        return "530 Please login with USER and PASS."


class HTTPResponder(Responder):
    """Answers one request, after its body has arrived, and hangs up."""

    def __init__(self):
        super().__init__()
        self._buffer = b""

    def feed(self, data):
        self._buffer += data
        if TLS_HANDSHAKE.match(self._buffer):
            return self._tls_hello()
        if REQUEST_LINE.match(self._buffer) is None:
            # Not HTTP, for example a TLS handshake. Wait only while the request
            # line may still be incomplete.
            if b"\n" not in self._buffer and re.match(rb"[A-Z]+( |$)", self._buffer) \
                    and len(self._buffer) < MAX_HTTP_REQUEST:
                return b""
            return self._answer("400 Bad Request", "Bad Request")

        end = re.search(rb"\r?\n\r?\n", self._buffer)
        if end is None:
            if len(self._buffer) < MAX_HTTP_REQUEST:
                return b""
            return self._answer("400 Bad Request", "Bad Request")

        # Exploits are often in the body, so do not hang up before it is here
        length = CONTENT_LENGTH.search(self._buffer, 0, end.end())
        expected = end.end() + (int(length.group(1)) if length else 0)
        if len(self._buffer) < min(expected, MAX_HTTP_REQUEST):
            return b""

        method, target = REQUEST_LINE.match(self._buffer).groups()
        with_body = method != b"HEAD"
        if target.split(b"?")[0] in (b"/", b"/index.html"):
            return self._answer("200 OK", "It works!", with_body)
        return self._answer("404 Not Found", "Not Found", with_body)

    def _tls_hello(self):
        """Record what a TLS client asked for, then refuse the handshake.

        The server name (SNI) shows which host a scanner was looking for, and
        ALPN which protocol it wanted. Answering a ClientHello with plain HTTP
        is something no real TLS server does, so the honeypot answers with the
        alert a server sends when it cannot agree on a cipher suite.
        """
        if len(self._buffer) < 5:
            return b""
        record_length = struct.unpack(">H", self._buffer[3:5])[0]
        if len(self._buffer) < 5 + record_length and len(self._buffer) < TLS_MAX_RECORD:
            return b""
        server_name, alpn = parse_client_hello(self._buffer[5:5 + record_length])
        fields = {}
        if server_name is not None:
            fields["server_name"] = server_name
        if alpn:
            fields["alpn"] = alpn
        self.events.append(("tls_client_hello", fields))
        self.close = True
        return TLS_HANDSHAKE_FAILURE

    def _answer(self, status, text, with_body=True):
        self.close = True
        body = f"<html><body><h1>{text}</h1></body></html>\n"
        head = (
            f"HTTP/1.1 {status}\r\n"
            f"Date: {formatdate(usegmt=True)}\r\n"
            f"Server: {SERVER_HEADER}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n"
            "Content-Type: text/html\r\n\r\n"
        )
        return (head + (body if with_body else "")).encode()


def parse_client_hello(handshake):
    """Return (server name or None, list of ALPN protocols) from a ClientHello.

    ``handshake`` is the body of the first TLS record. A message that is cut
    short or malformed yields whatever was read before the damage.
    """
    server_name, alpn = None, []
    try:
        if handshake[0] != 1:  # not a ClientHello
            return server_name, alpn
        pos = 4 + 2 + 32  # message header, client_version, random
        pos += 1 + handshake[pos]  # session_id
        pos += 2 + struct.unpack(">H", handshake[pos:pos + 2])[0]  # cipher_suites
        pos += 1 + handshake[pos]  # compression_methods
        end = min(len(handshake), pos + 2 + struct.unpack(">H", handshake[pos:pos + 2])[0])
        pos += 2
        while pos + 4 <= end:
            kind, length = struct.unpack(">HH", handshake[pos:pos + 4])
            body = handshake[pos + 4:pos + 4 + length]
            pos += 4 + length
            if kind == 0 and len(body) >= 5 and body[2] == 0:  # server_name, host_name
                name_length = struct.unpack(">H", body[3:5])[0]
                server_name = body[5:5 + name_length].decode("ascii", errors="replace")[:255]
            elif kind == 16 and len(body) >= 2:  # application_layer_protocol_negotiation
                item = 2
                while item < len(body) and len(alpn) < 16:
                    size = body[item]
                    alpn.append(body[item + 1:item + 1 + size].decode("ascii", errors="replace"))
                    item += 1 + size
    except (IndexError, struct.error):
        pass
    return server_name, alpn


RESPONDERS = {21: FTPResponder, 22: SSHResponder, 80: HTTPResponder, 443: HTTPResponder}


def responder_for(port):
    return RESPONDERS.get(port, Responder)()
