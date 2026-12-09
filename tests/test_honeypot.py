import socket
import unittest
from unittest import mock

from src.core import honeypot as hp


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


if __name__ == "__main__":
    unittest.main()
