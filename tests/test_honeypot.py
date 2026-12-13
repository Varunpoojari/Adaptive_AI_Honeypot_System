import json
import socket
import tempfile
import threading
import unittest
from unittest import mock

from src.core import honeypot as hp
from src.utils.logger import HoneypotLogger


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
