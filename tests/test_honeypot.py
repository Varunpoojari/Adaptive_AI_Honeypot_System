import http.client
import json
import socket
import ssl
import tempfile
import threading
import unittest
from unittest import mock

from src.core import honeypot as hp
from src.core import services
from src.core.services import responder_for
from src.utils.logger import HoneypotLogger


def client_hello(server_name="intranet.example", alpn=("h2", "http/1.1")):
    """The first bytes a real TLS client sends, made by Python's ssl module."""
    context = ssl.create_default_context()
    context.check_hostname = server_name is not None
    if alpn:
        context.set_alpn_protocols(list(alpn))
    outgoing = ssl.MemoryBIO()
    tls = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=server_name)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


class TestSanitize(unittest.TestCase):
    def test_escapes_newlines_so_log_lines_cannot_be_forged(self):
        out = hp.sanitize_for_log("GET /\r\nINFO fake entry")
        self.assertNotIn("\n", out)
        self.assertNotIn("\r", out)
        self.assertIn("\\r\\n", out)

    def test_truncates_long_input(self):
        out = hp.sanitize_for_log("A" * 5000)
        self.assertTrue(out.endswith("...[truncated]"))
        self.assertLess(len(out), 600)


class TestHoneypot(unittest.TestCase):
    def make(self, **kw):
        with mock.patch.object(hp, "HoneypotLogger"):
            return hp.Honeypot(**kw)

    def test_default_ports_not_shared_between_instances(self):
        a, b = self.make(), self.make()
        a.ports.append(2222)
        self.assertNotIn(2222, b.ports)

    def test_handle_connection_logs_sanitized_data_and_closes(self):
        pot = self.make()
        server, client = socket.socketpair()
        try:
            client.sendall(b"USER root\r\nFAKE LOG LINE")
            client.shutdown(socket.SHUT_WR)
            pot.handle_connection(server, ("203.0.113.9", 12345), 21)
        finally:
            client.close()
        logged = [c.args[2] for c in pot.logger.log_connection.call_args_list
                  if len(c.args) > 2 and c.args[2]]
        self.assertTrue(any("USER root" in d for d in logged))
        self.assertFalse(any("\n" in d for d in logged))
        self.assertEqual(server.fileno(), -1)

    def test_idle_client_is_dropped(self):
        pot = self.make()
        server, client = socket.socketpair()
        try:
            with mock.patch.object(hp, "CLIENT_TIMEOUT", 0.05):
                pot.handle_connection(server, ("203.0.113.9", 1), 80)
        finally:
            client.close()
        self.assertEqual(server.fileno(), -1)

    def test_session_ends_even_if_the_client_keeps_sending(self):
        pot = self.make()
        server, client = socket.socketpair()
        clock = iter(range(0, 10000, 100))
        try:
            client.sendall(b"x" * 8192)  # never goes idle
            with mock.patch.object(hp.time, "monotonic", lambda: next(clock)):
                pot.handle_connection(server, ("203.0.113.9", 1), 21)
        finally:
            client.close()
        logged = [c.args[2] for c in pot.logger.log_connection.call_args_list
                  if len(c.args) > 2 and c.args[2]]
        self.assertIn("Session time limit reached, closing connection", logged)
        self.assertEqual(server.fileno(), -1)

    def test_connections_over_the_limit_are_refused_and_slots_are_returned(self):
        with mock.patch.object(hp, "MAX_CONNECTIONS", 1):
            pot = self.make()
        release, entered = threading.Event(), threading.Event()

        def fake_handle(*_):
            entered.set()
            release.wait(2)

        first, second = mock.Mock(), mock.Mock()
        with mock.patch.object(pot, "handle_connection", fake_handle):
            pot._dispatch(first, ("203.0.113.9", 1), 21)
            self.assertTrue(entered.wait(2))
            pot._dispatch(second, ("203.0.113.10", 2), 21)
            second.close.assert_called_once()
            first.close.assert_not_called()
            release.set()
            self.assertTrue(pot._connection_slots.acquire(timeout=2))

    def test_unbindable_port_is_retried_without_recursing(self):
        pot = self.make(ports=[2121, 2222])
        started = []

        def fake_service(port):
            started.append(port)  # port 2121 "fails" at once; 2222 stays up
            while port == 2222 and pot.running:
                release.wait(0.01)

        release = threading.Event()
        clock = iter(range(0, 1000, 20))
        ticks = []

        def fake_sleep(_):
            release.wait(0.02)
            ticks.append(1)
            if len(ticks) >= 5:
                pot.stop()

        with mock.patch.object(pot, "start_service", fake_service), \
                mock.patch.object(hp.time, "sleep", fake_sleep), \
                mock.patch.object(hp.time, "monotonic", lambda: next(clock)):
            pot.start()

        self.assertEqual(started.count(2222), 1)
        self.assertGreater(started.count(2121), 1)

    def test_connection_and_data_are_recorded_as_events(self):
        pot = self.make()
        server, client = socket.socketpair()
        try:
            client.sendall(b"USER root\r\n")
            client.shutdown(socket.SHUT_WR)
            pot.handle_connection(server, ("203.0.113.9", 51514), 21)
        finally:
            client.close()
        calls = pot.logger.log_event.call_args_list
        self.assertEqual([c.args[0] for c in calls], ["connect", "data"])
        self.assertEqual(calls[1].args, ("data", "203.0.113.9", 51514, 21))
        self.assertEqual(calls[1].kwargs, {"data": "USER root\r\n", "size": 11})


    def test_ftp_login_is_recorded_as_an_event(self):
        pot = self.make()
        server, client = socket.socketpair()
        try:
            client.sendall(b"USER root\r\nPASS hunter 2\r\nQUIT\r\n")
            pot.handle_connection(server, ("203.0.113.9", 51514), 21)
            replies = client.recv(4096).decode().splitlines()
        finally:
            client.close()
        self.assertEqual([r[:3] for r in replies], ["220", "331", "530", "221"])
        logins = [c for c in pot.logger.log_event.call_args_list if c.args[0] == "login"]
        self.assertEqual(len(logins), 1)
        self.assertEqual(logins[0].kwargs, {"username": "root", "password": "hunter 2"})

    def test_http_client_gets_one_complete_response(self):
        pot = self.make()
        server, client = socket.socketpair()
        try:
            client.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            pot.handle_connection(server, ("203.0.113.9", 1), 80)
            response = http.client.HTTPResponse(client)
            response.begin()
            self.assertEqual(response.status, 200)
            self.assertIn(b"It works!", response.read())
            self.assertEqual(client.recv(1), b"")  # and the server hung up
        finally:
            client.close()


    def test_tls_client_hello_is_recorded_as_an_event(self):
        pot = self.make()
        server, client = socket.socketpair()
        try:
            client.sendall(client_hello(server_name="vpn.example"))
            pot.handle_connection(server, ("203.0.113.9", 4433), 443)
            self.assertEqual(client.recv(64), services.TLS_HANDSHAKE_FAILURE)
        finally:
            client.close()
        events = [c for c in pot.logger.log_event.call_args_list if c.args[0] == "tls_client_hello"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].args, ("tls_client_hello", "203.0.113.9", 4433, 443))
        self.assertEqual(events[0].kwargs["server_name"], "vpn.example")


class TestServices(unittest.TestCase):
    def test_http_is_silent_until_asked(self):
        for port in (80, 443):
            self.assertEqual(responder_for(port).greeting, b"")

    def test_ssh_banner_is_not_repeated(self):
        ssh = responder_for(22)
        self.assertTrue(ssh.greeting.startswith(b"SSH-2.0-"))
        self.assertEqual(ssh.feed(b"SSH-2.0-Go\r\n"), b"")

    def test_http_waits_for_the_whole_request_including_the_body(self):
        http_service = responder_for(80)
        for chunk in (b"PO", b"ST /login HTTP/1.1\r\n", b"Content-Length: 5\r\n\r\n", b"a=1"):
            self.assertEqual(http_service.feed(chunk), b"")
            self.assertFalse(http_service.close)
        self.assertIn(b"404 Not Found", http_service.feed(b"&b"))
        self.assertTrue(http_service.close)

    def test_head_response_has_no_body(self):
        self.assertTrue(responder_for(80).feed(b"HEAD / HTTP/1.0\r\n\r\n").endswith(b"\r\n\r\n"))

    def test_bytes_that_are_not_http_are_rejected(self):
        self.assertIn(b"400 Bad Request", responder_for(80).feed(b"\x00\x01binary\r\n"))

    def test_tls_client_hello_is_recorded_and_refused_like_a_tls_server(self):
        hello = client_hello()
        web = responder_for(443)
        self.assertEqual(web.feed(hello[:3]), b"")  # waits for the whole record
        self.assertEqual(web.feed(hello[3:20]), b"")
        self.assertEqual(web.feed(hello[20:]), services.TLS_HANDSHAKE_FAILURE)
        self.assertTrue(web.close)
        self.assertEqual(web.events, [("tls_client_hello", {
            "server_name": "intranet.example", "alpn": ["h2", "http/1.1"]})])

    def test_client_hello_without_sni_or_alpn(self):
        web = responder_for(443)
        hello = client_hello(server_name=None, alpn=())
        self.assertEqual(web.feed(hello), services.TLS_HANDSHAKE_FAILURE)
        self.assertEqual(web.events, [("tls_client_hello", {})])

    def test_damaged_client_hello_does_not_raise(self):
        hello = client_hello()
        for cut in (6, 40, 80, len(hello) - 3):
            record = hello[:3] + (cut - 5).to_bytes(2, "big") + hello[5:cut]
            web = responder_for(443)
            self.assertEqual(web.feed(record), services.TLS_HANDSHAKE_FAILURE)
            self.assertEqual(web.events[0][0], "tls_client_hello")

    def test_buffers_are_bounded(self):
        ftp, web = responder_for(21), responder_for(80)
        self.assertTrue(ftp.feed(b"A" * 600).startswith(b"500"))
        self.assertEqual(ftp.feed(b"NOOP\r\n")[:3], b"530")
        web.feed(b"POST / HTTP/1.1\r\nContent-Length: 9999999999\r\n\r\n")
        self.assertIn(b"200 OK", web.feed(b"A" * services.MAX_HTTP_REQUEST))

    def test_ftp_commands_may_arrive_in_pieces(self):
        ftp = responder_for(21)
        self.assertEqual(ftp.feed(b"PASS x\r\n")[:3], b"503")
        self.assertEqual(ftp.feed(b"user adm"), b"")
        self.assertEqual(ftp.feed(b"in\r\n")[:3], b"331")
        ftp.feed(b"pass p\r\n")
        self.assertEqual(ftp.logins, [("admin", "p")])


class TestEventLog(unittest.TestCase):
    def test_one_record_per_line_whatever_the_client_sends(self):
        with tempfile.TemporaryDirectory() as directory:
            logger = HoneypotLogger(log_dir=directory)
            payload = 'x\n{"event": "forged"}\x1b[2J\u2028'
            logger.log_event("data", "203.0.113.9", 1, 21, data=payload)
            logger.log_event("connect", "203.0.113.9", 2, 22)
            with open(logger.events_file, encoding="ascii") as f:
                lines = f.read().splitlines()
        records = [json.loads(line) for line in lines]
        self.assertEqual([r["event"] for r in records], ["data", "connect"])
        self.assertEqual(records[0]["data"], payload)
        self.assertNotIn("\x1b", lines[0])


if __name__ == "__main__":
    unittest.main()
