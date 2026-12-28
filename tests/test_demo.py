"""DEMO mode must be isolated: no agent, no Dokploy, no host reads."""
import http.cookiejar
import socket
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "backend"))

import demo_seed  # noqa: E402
import noc_server  # noqa: E402
from settings import DEMO_MARKER  # noqa: E402

PASSWORD = "demo-password-123"


class DemoModeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        db = os.path.join(cls.tmp.name, "inventory.db")
        state = os.path.join(cls.tmp.name, "state.json")
        demo_seed.seed(db, state)
        with open(os.path.join(cls.tmp.name, DEMO_MARKER), "w", encoding="utf-8") as fh:
            fh.write("demo\n")
        conn = noc_server.db_connect(db)
        noc_server.init_db(conn)
        conn.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                     ("admin", noc_server.hash_password(PASSWORD), "admin", 0))
        conn.commit()
        conn.close()

        # Any attempt to open a socket would blow up loudly.
        cls._real_socket = noc_server.socket.socket

        real_socket = noc_server.socket.socket

        def bomb(family=socket.AF_INET, *args, **kwargs):
            if family == real_socket.__mro__[0].AF_UNIX if False else family == 1:
                raise AssertionError("el modo DEMO intentó abrir un socket")
            return real_socket(family, *args, **kwargs)

        noc_server.DEMO = True
        noc_server.CFG["cookie_secure"] = False
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), noc_server.make_handler(noc_server.App(db, state)))
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        # From now on, any socket opened by the application fails the test.
        noc_server.socket.socket = bomb
        cls.jar = http.cookiejar.CookieJar()
        cls.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cls.jar))

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        noc_server.socket.socket = cls._real_socket
        noc_server.DEMO = False
        cls.tmp.cleanup()

    def url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def get(self, path):
        with self.opener.open(self.url(path), timeout=10) as resp:
            return resp.status, resp.read()

    def post(self, path, payload):
        req = urllib.request.Request(self.url(path), data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with self.opener.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())

    def test_login_and_read_views(self):
        html = self.get("/login")[1].decode()
        csrf = re.search(r'name="csrf" value="([^"]+)"', html).group(1)
        body = urllib.parse.urlencode({"csrf": csrf, "username": "admin", "password": PASSWORD}).encode()
        with self.opener.open(urllib.request.Request(self.url("/login"), data=body), timeout=10) as resp:
            self.assertEqual(resp.status, 200)
        status, raw = self.get("/api/dashboard")
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertEqual(data["state"]["host"]["hostname"], "demo-node")
        self.assertGreaterEqual(len(data["metrics"]), 200)
        for view in ("devices", "network", "firewall", "services", "backups", "cloud", "soc", "audit"):
            status, _ = self.get(f"/api/{view}")
            self.assertEqual(status, 200, view)

    def test_mutations_are_refused(self):
        for path, payload in [("/api/firewall/apply", {"id": 1}), ("/api/firewall/delete", {"num": 1}),
                              ("/api/service/action", {"unit": "sshd.service", "action": "restart"}),
                              ("/api/backup/run", {"unit": "x.service"}), ("/api/dns/proposal", {"title": "x", "content": "address=/a/1.2.3.4"})]:
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self.post(path, payload)
            self.assertEqual(ctx.exception.code, 403, path)
            self.assertIn(b"demo", ctx.exception.read())

    def test_demo_requires_marker(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "inventory.db")
            open(db, "w").close()
            with self.assertRaises(SystemExit):
                noc_server.App(db, os.path.join(td, "state.json"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
