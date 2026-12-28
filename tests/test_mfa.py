"""MFA TOTP: enrollment, login, replay protection and single-use recovery codes."""
import http.cookiejar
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

import mfa  # noqa: E402
import noc_server  # noqa: E402

PASSWORD = "correct horse battery staple"

if not mfa.available():
    raise unittest.SkipTest("pyotp no instalado")


class MfaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        db = os.path.join(cls.tmp.name, "inventory.db")
        cls.db = db
        state = os.path.join(cls.tmp.name, "state.json")
        with open(state, "w", encoding="utf-8") as fh:
            json.dump({"ts": 0, "host": {}, "network": {}, "services": {}, "internet": {}, "backups": {}}, fh)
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

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def new_client(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def setUp(self):
        conn = noc_server.db_connect(self.db)
        conn.execute("UPDATE users SET totp_enabled=0, totp_secret='', totp_last_counter=0")
        conn.execute("DELETE FROM mfa_recovery")
        conn.execute("DELETE FROM mfa_pending")
        conn.commit()
        conn.close()
        self.new_client()

    def url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def get(self, path):
        with self.opener.open(self.url(path), timeout=10) as resp:
            return resp.status, resp.read()

    def post_form(self, path, fields):
        data = urllib.parse.urlencode(fields).encode()
        return self.opener.open(urllib.request.Request(self.url(path), data=data), timeout=10)

    def login(self):
        html = self.get("/login")[1].decode()
        csrf = re.search(r'name="csrf" value="([^"]+)"', html).group(1)
        return self.post_form("/login", {"csrf": csrf, "username": "admin", "password": PASSWORD})

    def enable_mfa(self):
        self.login()
        me = json.loads(self.get("/api/me")[1])
        self.assertFalse(me["mfa_enabled"])
        status, raw = self._post_json("/api/mfa/start", {})
        self.assertEqual(status, 200)
        secret = json.loads(raw)["secret"]
        code = mfa.pyotp.TOTP(secret).now()
        status, raw = self._post_json("/api/mfa/enable", {"code": code})
        self.assertEqual(status, 200)
        return secret, json.loads(raw)["recovery_codes"]

    def _post_json(self, path, payload):
        me = json.loads(self.get("/api/me")[1])
        csrf = me["csrf"]
        with self.opener.open(urllib.request.Request(
                self.url("/api/reauth"), data=json.dumps({"password": PASSWORD}).encode(),
                headers={"Content-Type": "application/json", "X-CSRF-Token": csrf}), timeout=10):
            pass
        req = urllib.request.Request(self.url(path), data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json", "X-CSRF-Token": csrf})
        try:
            with self.opener.open(req, timeout=10) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def test_enrollment_and_login(self):
        secret, codes = self.enable_mfa()
        self.assertEqual(len(codes), 10)
        self.assertTrue(mfa.pyotp.TOTP(secret).verify(mfa.pyotp.TOTP(secret).now()))

        # New browser: password alone must not create a session.
        self.new_client()
        resp = self.login()
        body = resp.read().decode()
        self.assertEqual(resp.status, 200)
        self.assertIn("Verificación en dos pasos", body)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.get("/api/dashboard")
        self.assertEqual(ctx.exception.code, 401)

        # Next 30 s window: the code used to confirm enrollment cannot be replayed.
        code = mfa.pyotp.TOTP(secret).at((int(mfa.time.time()) // mfa.STEP + 1) * mfa.STEP)
        resp = self.post_form("/login", {"stage": "totp", "code": code})
        self.assertEqual(resp.status, 200)
        self.assertEqual(self.get("/api/me")[0], 200)

        # Same code again is rejected (replay) and does not open a session.
        self.new_client()
        self.login()
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.post_form("/login", {"stage": "totp", "code": code})
        self.assertEqual(ctx.exception.code, 401)

    def test_recovery_code_is_single_use(self):
        _secret, codes = self.enable_mfa()
        self.new_client()
        self.login()
        resp = self.post_form("/login", {"stage": "recovery", "code": codes[0]})
        self.assertEqual(resp.status, 200)
        self.assertEqual(self.get("/api/me")[0], 200)

        self.new_client()
        self.login()
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.post_form("/login", {"stage": "recovery", "code": codes[0]})
        self.assertEqual(ctx.exception.code, 401)

    def test_disable_requires_password_and_code(self):
        secret, _codes = self.enable_mfa()
        status, _ = self._post_json("/api/mfa/disable", {"password": "mala", "code": "000000"})
        self.assertEqual(status, 401)
        next_window = (int(mfa.time.time()) // mfa.STEP + 1) * mfa.STEP
        status, _ = self._post_json("/api/mfa/disable",
                                    {"password": PASSWORD, "code": mfa.pyotp.TOTP(secret).at(next_window)})
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
