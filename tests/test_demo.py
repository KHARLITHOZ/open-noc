"""End-to-end test of the DEMO mode: seed, login and read every API view."""
import http.cookiejar
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "backend"))

import demo_seed  # noqa: E402
import noc_server  # noqa: E402

PASSWORD = "demo-password-123"


class DemoModeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        db = os.path.join(cls.tmp.name, "inventory.db")
        state = os.path.join(cls.tmp.name, "state.json")
        demo_seed.seed(db, state)
        conn = noc_server.db_connect(db)
        noc_server.init_db(conn)
        conn.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                     ("admin", noc_server.hash_password(PASSWORD), "admin", 0))
        conn.commit()
        conn.close()
        noc_server.CFG["cookie_secure"] = False
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), noc_server.make_handler(noc_server.App(db, state)))
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.jar = http.cookiejar.CookieJar()
        cls.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cls.jar))

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def get(self, path):
        with self.opener.open(self.url(path), timeout=10) as resp:
            return resp.status, resp.read()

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
        self.assertGreaterEqual(len(data["alerts"]), 4)
        self.assertGreaterEqual(len(data["metrics"]), 200)
        for view in ("devices", "network", "firewall", "services", "backups", "cloud", "soc", "audit"):
            status, _ = self.get(f"/api/{view}")
            self.assertEqual(status, 200, view)

    def test_unauthenticated_is_rejected(self):
        anon = urllib.request.build_opener()
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            anon.open(self.url("/api/dashboard"), timeout=10)
        self.assertEqual(ctx.exception.code, 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
