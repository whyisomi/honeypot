import http.client
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlencode

import honeypot as hp


class TestHttpHoneypot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = hp.EventLog(str(Path(self.tmp.name, "honeypot.log")))
        self.server = hp.make_http_server("127.0.0.1", 0, self.log)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_login_page_and_probe_logging(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/admin", headers={"User-Agent": "sqlmap/1.8"})
        resp = conn.getresponse()
        body = resp.read().decode()
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertIn("Sign in", body)
        ev = self.log.events[-1]
        self.assertEqual(ev["type"], "http_probe")
        self.assertTrue(ev["scanner_ua"])

    def test_login_attempt_logged_without_plaintext_password(self):
        body = urlencode({"username": "admin", "password": "P@ssw0rd123"})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("POST", "/login", body=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        ev = self.log.events[-1]
        self.assertEqual(ev["type"], "http_login_attempt")
        self.assertEqual(ev["username"], "admin")
        self.assertEqual(ev["password_len"], 11)
        self.assertTrue(ev["password_sha256_prefix"])
        self.assertNotIn("P@ssw0rd123", str(ev))

    def test_unknown_path_404(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/wp-admin/xyz")
        resp = conn.getresponse()
        resp.read()
        conn.close()
        self.assertEqual(resp.status, 404)


class TestTcpBanner(unittest.TestCase):
    def test_banner_and_connection_logged(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = hp.EventLog(str(Path(tmp, "h.log")))
            srv = hp.TcpBannerServer("127.0.0.1", 0, log)
            srv.start()
            try:
                with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as s:
                    banner = s.recv(64)
                    s.sendall(b"SSH-2.0-client probe\r\n")
                for _ in range(50):
                    if log.events:
                        break
                    threading.Event().wait(0.1)
            finally:
                srv.stop()
            self.assertTrue(banner.startswith(b"SSH-2.0-"))
            self.assertEqual(log.events[-1]["type"], "tcp_connection")
            self.assertIn("SSH-2.0-client", log.events[-1]["client_preview"])


if __name__ == "__main__":
    unittest.main()
