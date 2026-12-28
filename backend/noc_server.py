#!/usr/bin/env python3
"""OpenNOC web backend (runs unprivileged).

Binds to the configured address and, when a certificate is provided, serves
HTTPS directly. Privileged actions go through a local Unix-socket agent that
only accepts a fixed allowlist.
"""
import argparse
import base64
import csv
import hashlib
import hmac
import html
import io
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import mfa
import noc_agent
import noc_collector
from settings import CFG, DEMO_MARKER, VERSION

APP_VERSION = VERSION
ROLE_ORDER = {"viewer": 1, "operator": 2, "admin": 3}
CATEGORIES = {"personal", "iot", "invitado", "infraestructura", "unknown", "blocked", "pending"}
AGENT_SOCKET = CFG["agent_socket"]
DOKPLOY = CFG["dokploy"]
TRUSTED_PROXIES = [ipaddress.ip_network(str(p), strict=False) for p in CFG["trusted_proxies"]]
DEMO = bool(CFG["demo"])
DEMO_BLOCKED_POSTS = {
    "/api/firewall/apply", "/api/firewall/delete", "/api/service/action",
    "/api/backup/run", "/api/dns/proposal",
}
def cookie_flags():
    return "; Secure" if CFG["cookie_secure"] else ""
MAX_BODY = 1024 * 1024
SESSION_TTL = 8 * 3600
REAUTH_TTL = 300
WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
LOGIN_HTML = """<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OpenNOC — Acceso</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#08111f;color:#e2e8f0;font:15px/1.45 system-ui,sans-serif}
form{width:min(380px,calc(100vw - 32px));background:#101c2d;border:1px solid #263850;border-radius:14px;padding:24px;box-shadow:0 20px 60px #0008}
h1{font-size:1.35rem;margin:0 0 4px}p{color:#94a3b8;margin:0 0 20px;font-size:.9rem}label{display:block;font-size:.82rem;color:#94a3b8;margin:12px 0 5px}
input{width:100%;padding:10px 11px;border-radius:8px;border:1px solid #334155;background:#0b1625;color:#e2e8f0;font:inherit}
button{width:100%;margin-top:18px;padding:11px;border:0;border-radius:8px;background:#0ea5e9;color:#03111d;font-weight:700;cursor:pointer}
.err{background:#3b1720;border:1px solid #7f1d1d;color:#fecaca;border-radius:8px;padding:8px 10px;margin-bottom:10px;font-size:.86rem}
</style></head><body><form method="post" action="/login">
<img src="/static/logo.svg" alt="" width="44" height="44" style="display:block;margin-bottom:12px"><h1>OpenNOC</h1><p>Acceso privado · infraestructura autorizada</p>
{error}<input type="hidden" name="csrf" value="{csrf}">
<label for="username">Usuario</label><input id="username" name="username" autocomplete="username" required maxlength="64">
<label for="password">Contraseña</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="256">
<button type="submit">Entrar</button></form></body></html>"""


class ApiError(Exception):
    def __init__(self, status, message, code=""):
        super().__init__(message)
        self.status = status
        self.code = code


def login_page(error="", csrf=""):
    return LOGIN_HTML.replace("{error}", error).replace("{csrf}", csrf)


MFA_HTML = """<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OpenNOC — Verificación</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#08111f;color:#e2e8f0;font:15px/1.45 system-ui,sans-serif}
form{width:min(380px,calc(100vw - 32px));background:#101c2d;border:1px solid #263850;border-radius:14px;padding:24px;box-shadow:0 20px 60px #0008}
h1{font-size:1.35rem;margin:0 0 4px}p{color:#94a3b8;margin:0 0 20px;font-size:.9rem}label{display:block;font-size:.82rem;color:#94a3b8;margin:12px 0 5px}
input{width:100%;padding:10px 11px;border-radius:8px;border:1px solid #334155;background:#0b1625;color:#e2e8f0;font:inherit;letter-spacing:.2em;text-align:center}
button{width:100%;margin-top:18px;padding:11px;border:0;border-radius:8px;background:#0ea5e9;color:#03111d;font-weight:700;cursor:pointer}
.err{background:#3b1720;border:1px solid #7f1d1d;color:#fecaca;border-radius:8px;padding:8px 10px;margin-bottom:10px;font-size:.86rem}
</style></head><body><form method="post" action="/login">
<h1>Verificación en dos pasos</h1><p>Introduce el código de tu aplicación TOTP.</p>{error}
<input type="hidden" name="stage" value="totp">
<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="10" required autofocus>
<button type="submit">Verificar</button></form></body></html>"""

RECOVERY_HTML = MFA_HTML.replace('name="stage" value="totp"', 'name="stage" value="recovery"') \
    .replace("Introduce el código de tu aplicación TOTP.", "Introduce un código de recuperación (se consume al usarlo).") \
    .replace('inputmode="numeric" autocomplete="one-time-code" maxlength="10"',
             'autocomplete="off" maxlength="32" style="letter-spacing:.05em"')


def mfa_page(error="", recovery=False):
    return (RECOVERY_HTML if recovery else MFA_HTML).replace("{error}", error)


# ----------------------------- database / auth -----------------------------

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def verify_password(password, stored):
    try:
        algo, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected))
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def db_connect(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_db(conn):
    conn.executescript(noc_collector.SCHEMA)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'viewer', created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, csrf TEXT NOT NULL,
        created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
        reauth_until INTEGER NOT NULL DEFAULT 0, ip TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, username TEXT NOT NULL,
        action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
        ip TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT 'ok'
    );
    CREATE TABLE IF NOT EXISTS firewall_proposals (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
        action TEXT NOT NULL, protocol TEXT NOT NULL, port INTEGER NOT NULL, source TEXT NOT NULL,
        interface TEXT NOT NULL DEFAULT '', comment TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'draft',
        applied_at INTEGER, agent_result TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS dns_proposals (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
        title TEXT NOT NULL, content TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'draft',
        validation TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, alert_key TEXT NOT NULL, severity TEXT NOT NULL,
        message TEXT NOT NULL, created_at INTEGER NOT NULL, resolved_at INTEGER,
        acknowledged_by TEXT, acknowledged_at INTEGER, note TEXT NOT NULL DEFAULT ''
    );
    """)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS mfa_pending (
        token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS mfa_recovery (
        username TEXT NOT NULL, code_hash TEXT PRIMARY KEY, used_at INTEGER
    );
    """)
    user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
    for col, ddl in [("totp_secret", "TEXT NOT NULL DEFAULT ''"),
                     ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
                     ("totp_last_counter", "INTEGER NOT NULL DEFAULT 0")]:
        if col not in user_cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
    alerts_cols = {r["name"] for r in conn.execute("PRAGMA table_info(alerts)").fetchall()}
    for col, ddl in [("acknowledged_by", "TEXT"), ("acknowledged_at", "INTEGER"), ("note", "TEXT NOT NULL DEFAULT ''")]:
        if col not in alerts_cols:
            conn.execute(f"ALTER TABLE alerts ADD COLUMN {col} {ddl}")
    conn.commit()


def audit(conn, username, action, target="", detail="", ip="", result="ok"):
    conn.execute("INSERT INTO audit_log(ts,username,action,target,detail,ip,result) VALUES(?,?,?,?,?,?,?)",
                 (int(time.time()), username, action, str(target)[:200], str(detail)[:2000], ip[:80], result))


class AuthManager:
    def __init__(self, db_path):
        self.db_path = db_path
        self.login_fails = {}
        self.lock = threading.Lock()

    def conn(self):
        c = db_connect(self.db_path)
        init_db(c)
        return c

    def rate_limited(self, ip):
        now = time.time()
        with self.lock:
            arr = [t for t in self.login_fails.get(ip, []) if now - t < 300]
            self.login_fails[ip] = arr
            return len(arr) >= 6

    def login_fail(self, ip):
        with self.lock:
            self.login_fails.setdefault(ip, []).append(time.time())

    def login_ok(self, ip):
        with self.lock:
            self.login_fails.pop(ip, None)

    def create_session(self, username, role, ip):
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        now = int(time.time())
        h = hashlib.sha256(token.encode()).hexdigest()
        c = self.conn()
        try:
            c.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            c.execute("INSERT INTO sessions(token_hash,username,csrf,created_at,expires_at,reauth_until,ip) VALUES(?,?,?,?,?,?,?)",
                      (h, username, csrf, now, now + SESSION_TTL, 0, ip))
            c.commit()
        finally:
            c.close()
        return token, csrf

    def get_session(self, token):
        if not token:
            return None
        h = hashlib.sha256(token.encode()).hexdigest()
        c = self.conn()
        try:
            row = c.execute("SELECT s.*, u.role FROM sessions s JOIN users u ON u.username=s.username WHERE s.token_hash=? AND s.expires_at>?",
                            (h, int(time.time()))).fetchone()
            return dict(row) if row else None
        finally:
            c.close()

    def drop_session(self, token):
        if not token:
            return
        h = hashlib.sha256(token.encode()).hexdigest()
        c = self.conn()
        try:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (h,))
            c.commit()
        finally:
            c.close()

    def create_pending(self, username):
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        c = self.conn()
        try:
            c.execute("DELETE FROM mfa_pending WHERE expires_at < ?", (now,))
            c.execute("INSERT INTO mfa_pending(token_hash,username,created_at,expires_at,attempts) VALUES(?,?,?,?,0)",
                      (hashlib.sha256(token.encode()).hexdigest(), username, now, now + REAUTH_TTL))
            c.commit()
        finally:
            c.close()
        return token

    def get_pending(self, token):
        if not token:
            return None
        row = None
        c = self.conn()
        try:
            row = c.execute("SELECT * FROM mfa_pending WHERE token_hash=? AND expires_at>?",
                            (hashlib.sha256(token.encode()).hexdigest(), int(time.time()))).fetchone()
        finally:
            c.close()
        return dict(row) if row else None

    def bump_pending(self, token):
        c = self.conn()
        try:
            h = hashlib.sha256(token.encode()).hexdigest()
            c.execute("UPDATE mfa_pending SET attempts=attempts+1 WHERE token_hash=?", (h,))
            c.execute("DELETE FROM mfa_pending WHERE token_hash=? AND attempts>=5", (h,))
            c.commit()
        finally:
            c.close()

    def drop_pending(self, token):
        if not token:
            return
        c = self.conn()
        try:
            c.execute("DELETE FROM mfa_pending WHERE token_hash=?",
                      (hashlib.sha256(token.encode()).hexdigest(),))
            c.commit()
        finally:
            c.close()

    def set_reauth(self, token):
        h = hashlib.sha256(token.encode()).hexdigest()
        c = self.conn()
        try:
            c.execute("UPDATE sessions SET reauth_until=? WHERE token_hash=?", (int(time.time()) + REAUTH_TTL, h))
            c.commit()
        finally:
            c.close()


# ----------------------------- helpers -----------------------------

def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


def read_state(state_path):
    state = read_json(state_path, None)
    if not isinstance(state, dict):
        raise ApiError(503, "Estado del colector no disponible", "no_state")
    return state


def agent_call(op, payload=None, timeout=40):
    if DEMO:
        raise ApiError(403, "Acción no disponible en modo DEMO", "demo")
    msg = (json.dumps({"op": op, "payload": payload or {}}) + "\n").encode("utf-8")
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(AGENT_SOCKET)
        s.sendall(msg)
        buf = b""
        while b"\n" not in buf and len(buf) < 1024 * 1024:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        s.close()
        data = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
        if not data.get("ok"):
            raise ApiError(400, data.get("error", "operación rechazada por el agente"), "agent_error")
        return data.get("result")
    except ApiError:
        raise
    except Exception as exc:
        raise ApiError(503, "Agente local no disponible: " + type(exc).__name__, "agent_unavailable")


def row_dicts(rows):
    return [dict(r) for r in rows]


def dokploy_get(path):
    if DEMO or not DOKPLOY.get("enabled"):
        return {"__error__": "disabled"}
    try:
        with open(DOKPLOY["key_file"], encoding="utf-8") as fh:
            key = fh.read().strip()
        req = urllib.request.Request(DOKPLOY["url"].rstrip("/") + "/api" + path, headers={"x-api-key": key})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return {"__error__": type(exc).__name__}


def export_csv(conn, kind):
    out = io.StringIO()
    w = csv.writer(out)
    if kind == "devices":
        w.writerow(["mac", "name", "vendor", "category", "authorized", "online", "last_ip", "last_segment", "last_seen"])
        for r in conn.execute("SELECT k.mac,k.name,k.vendor,k.category,k.authorized,COALESCE(d.online,0) online,COALESCE(d.last_ip,'') last_ip,COALESCE(d.last_segment,'') last_segment,d.last_seen FROM known_devices k LEFT JOIN devices d ON d.mac=k.mac ORDER BY k.name"):
            w.writerow([r["mac"], r["name"], r["vendor"], r["category"], int(r["authorized"]), int(r["online"]), r["last_ip"], r["last_segment"], r["last_seen"] or ""])
    elif kind == "alerts":
        w.writerow(["id", "created_at", "resolved_at", "severity", "alert_key", "message", "acknowledged_by", "acknowledged_at", "note"])
        for r in conn.execute("SELECT * FROM alerts ORDER BY created_at DESC LIMIT 1000"):
            w.writerow([r["id"], r["created_at"], r["resolved_at"] or "", r["severity"], r["alert_key"], r["message"], r.get("acknowledged_by") or "", r.get("acknowledged_at") or "", r.get("note") or ""])
    elif kind == "audit":
        w.writerow(["id", "ts", "username", "action", "target", "detail", "ip", "result"])
        for r in conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 2000"):
            w.writerow([r["id"], r["ts"], r["username"], r["action"], r["target"], r["detail"], r["ip"], r["result"]])
    elif kind == "observations":
        w.writerow(["seen_at", "mac", "ip", "segment", "iface", "hostname"])
        for r in conn.execute("SELECT * FROM observations ORDER BY seen_at DESC LIMIT 5000"):
            w.writerow([r["seen_at"], r["mac"], r["ip"], r["segment"], r["iface"], r["hostname"]])
    elif kind == "reservations":
        w.writerow(["mac", "segment", "ip", "source"])
        for r in conn.execute("SELECT * FROM reservations ORDER BY segment, ip"):
            w.writerow([r["mac"], r["segment"], r["ip"], r["source"]])
    else:
        raise ApiError(400, "tipo de exportación inválido")
    return out.getvalue()


def recommendations(state):
    recs = []
    net = state.get("network", {})
    speed = None
    for i in net.get("interfaces", []):
        if i.get("name") == CFG["wan_interface"]:
            speed = i.get("speed_mbps")
    if speed and speed < 1000:
        recs.append({"severity": "warning", "text": f"El enlace Ethernet {CFG['wan_interface']} negocia a {speed} Mb/s; revisar cable/puerto antes de usarlo como WAN."})
    for unit, st in (state.get("services") or {}).items():
        if st != "active":
            recs.append({"severity": "critical", "text": f"Servicio {unit} no está activo ({st})."})
    if not (state.get("internet") or {}).get("ok"):
        recs.append({"severity": "critical", "text": "La comprobación HTTPS de Internet está fallando."})
    backups = (state.get("backups") or {}).get("restic_snapshots") or {}
    now = int(time.time())
    for name, ts in backups.items():
        if ts and now - int(ts) > 36 * 3600:
            recs.append({"severity": "warning", "text": f"Último snapshot restic de {name} tiene más de 36 h."})
    if int(time.time()) - int(state.get("ts") or 0) > 300:
        recs.append({"severity": "warning", "text": "El colector del panel no actualiza el estado hace más de 5 minutos."})
    if not recs:
        recs.append({"severity": "ok", "text": "Sin hallazgos críticos en las métricas actuales."})
    return recs


# ----------------------------- HTTP server -----------------------------

class App:
    def __init__(self, db_path, state_path):
        self.db_path = db_path
        self.state_path = state_path
        self.demo = DEMO
        if self.demo:
            marker = os.path.join(os.path.dirname(os.path.abspath(db_path)), DEMO_MARKER)
            if not os.path.exists(marker):
                raise SystemExit("modo DEMO exige un directorio marcado; genera los datos con demo_seed.py")
        self.auth = AuthManager(db_path)
        self.web_dir = WEB_DIR

    def conn(self):
        c = db_connect(self.db_path)
        init_db(c)
        return c


def _is_trusted(peer):
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(addr in net for net in TRUSTED_PROXIES)


def client_ip(headers, peer):
    forwarded = headers.get("X-Forwarded-For")
    if forwarded and _is_trusted(peer):
        return forwarded.split(",")[0].strip()[:80]
    return peer[:80]


def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        server_version = "opennoc"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _headers(self, status, ctype, length, extra=None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            if extra:
                for k, v in extra:
                    self.send_header(k, v)
            self.end_headers()

        def send_raw(self, status, ctype, data, extra=None):
            if isinstance(data, str):
                data = data.encode("utf-8")
            self._headers(status, ctype, len(data), extra)
            if self.command != "HEAD":
                self.wfile.write(data)

        def send_json(self, status, obj, extra=None):
            self.send_raw(status, "application/json; charset=utf-8", json.dumps(obj, ensure_ascii=False), extra)

        def send_error_json(self, status, message, code=""):
            self.send_json(status, {"error": message, "code": code})

        def cookies(self):
            raw = self.headers.get("Cookie", "")
            out = {}
            for item in raw.split(";"):
                if "=" in item:
                    k, v = item.strip().split("=", 1)
                    out[k] = urllib.parse.unquote(v)
            return out

        def session(self):
            token = self.cookies().get("noc_session")
            if not token:
                return None, None
            return app.auth.get_session(token), token

        def require(self, min_role="viewer"):
            sess, token = self.session()
            if not sess:
                raise ApiError(401, "Sesión requerida", "auth_required")
            if ROLE_ORDER.get(sess.get("role"), 0) < ROLE_ORDER[min_role]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            return sess, token

        def require_csrf(self, sess):
            provided = self.headers.get("X-CSRF-Token", "")
            if not provided or not hmac.compare_digest(provided, sess.get("csrf", "")):
                raise ApiError(403, "Token CSRF inválido", "csrf")

        def require_reauth(self, sess, token):
            if int(sess.get("reauth_until") or 0) < int(time.time()):
                raise ApiError(403, "Reautenticación requerida para esta acción", "reauth_required")

        def read_body(self, max_len=MAX_BODY):
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > max_len:
                raise ApiError(413, "Cuerpo demasiado grande")
            raw = self.rfile.read(length) if length else b""
            return raw

        def read_json(self):
            raw = self.read_body()
            if not raw:
                return {}
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                raise ApiError(400, "JSON inválido")
            if not isinstance(data, dict):
                raise ApiError(400, "Se esperaba un objeto JSON")
            return data

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            try:
                self.route_get()
            except ApiError as exc:
                self.send_error_json(exc.status, str(exc), exc.code)
            except Exception:
                self.send_error_json(500, "Error interno")

        def do_POST(self):
            try:
                self.route_post()
            except ApiError as exc:
                self.send_error_json(exc.status, str(exc), exc.code)
            except Exception:
                self.send_error_json(500, "Error interno")

        # ---------- routing ----------
        def route_get(self):
            path = urlparse(self.path).path
            qs = parse_qs(urlparse(self.path).query)
            if path == "/healthz":
                return self.send_raw(200, "text/plain; charset=utf-8", "ok\n")
            if path == "/favicon.ico":
                return self.send_raw(204, "image/x-icon", b"")
            if path == "/login":
                token = secrets.token_urlsafe(24)
                return self.send_raw(200, "text/html; charset=utf-8",
                                     login_page("", token),
                                     [("Set-Cookie", f"noc_login_csrf={token}; Path=/; HttpOnly{cookie_flags()}; SameSite=Strict; Max-Age=300")])
            if path == "/":
                return self.static_file("index.html")
            if path.startswith("/static/"):
                return self.static_file(path[len("/static/"):])

            if path == "/api/me":
                sess, token = self.require()
                c = app.conn()
                try:
                    row = c.execute("SELECT totp_enabled FROM users WHERE username=?", (sess["username"],)).fetchone()
                finally:
                    c.close()
                return self.send_json(200, {"username": sess["username"], "role": sess["role"],
                                            "csrf": sess["csrf"], "reauth_until": sess["reauth_until"],
                                            "mfa_enabled": bool(row and row["totp_enabled"]),
                                            "mfa_available": mfa.available()})
            if path == "/api/dashboard":
                self.require()
                return self.api_dashboard()
            if path == "/api/devices":
                self.require()
                return self.api_devices()
            if path == "/api/network":
                self.require()
                return self.api_network()
            if path == "/api/firewall":
                self.require()
                return self.api_firewall()
            if path == "/api/services":
                self.require()
                return self.api_services()
            if path == "/api/service":
                self.require()
                unit = qs.get("unit", [""])[0]
                return self.send_json(200, {"info": agent_call("service_info", {"unit": unit}),
                                            "logs": agent_call("service_logs", {"unit": unit})})
            if path == "/api/cloud":
                self.require()
                return self.api_cloud()
            if path == "/api/backups":
                self.require()
                return self.api_backups()
            if path == "/api/soc":
                self.require()
                return self.api_soc()
            if path == "/api/audit":
                self.require()
                c = app.conn()
                try:
                    rows = row_dicts(c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 500").fetchall())
                finally:
                    c.close()
                return self.send_json(200, {"audit": rows})
            if path == "/api/export.csv":
                self.require()
                kind = qs.get("type", ["devices"])[0]
                c = app.conn()
                try:
                    body = export_csv(c, kind)
                finally:
                    c.close()
                name = f"opennoc-{kind}-{time.strftime('%Y%m%d-%H%M%S')}.csv"
                return self.send_raw(200, "text/csv; charset=utf-8", body,
                                     [("Content-Disposition", f'attachment; filename="{name}"')])
            return self.send_error_json(404, "No encontrado")

        def route_post(self):
            path = urlparse(self.path).path
            ip = client_ip(self.headers, self.client_address[0])
            if path == "/login":
                return self.handle_login(ip)
            if DEMO and path in DEMO_BLOCKED_POSTS:
                return self.send_error_json(403, "Acción no disponible en modo DEMO", "demo")
            if path == "/api/logout":
                sess, token = self.require()
                self.require_csrf(sess)
                app.auth.drop_session(token)
                c = app.conn()
                try:
                    audit(c, sess["username"], "logout", ip=ip)
                    c.commit()
                finally:
                    c.close()
                return self.send_json(200, {"ok": True}, [("Set-Cookie", f"noc_session=; Path=/; HttpOnly{cookie_flags()}; SameSite=Strict; Max-Age=0")])

            sess, token = self.require()
            self.require_csrf(sess)
            c = app.conn()
            try:
                if path == "/api/reauth":
                    data = self.read_json()
                    row = c.execute("SELECT password_hash FROM users WHERE username=?", (sess["username"],)).fetchone()
                    if not row or not verify_password(str(data.get("password", "")), row["password_hash"]):
                        audit(c, sess["username"], "reauth", detail="contraseña incorrecta", ip=ip, result="denied")
                        c.commit()
                        raise ApiError(401, "Contraseña incorrecta", "bad_password")
                    app.auth.set_reauth(token)
                    audit(c, sess["username"], "reauth", ip=ip)
                    c.commit()
                    return self.send_json(200, {"ok": True, "reauth_for": REAUTH_TTL})
                if path == "/api/mfa/start":
                    self.require_reauth(sess, token)
                    return self.api_mfa_start(c, sess, ip)
                if path == "/api/mfa/enable":
                    self.require_reauth(sess, token)
                    return self.api_mfa_enable(c, sess, ip)
                if path == "/api/mfa/disable":
                    self.require_reauth(sess, token)
                    return self.api_mfa_disable(c, sess, ip)
                if path == "/api/device/update":
                    return self.api_device_update(c, sess, ip)
                if path == "/api/soc/alert/ack":
                    return self.api_alert_action(c, sess, ip, resolve=False)
                if path == "/api/soc/alert/resolve":
                    return self.api_alert_action(c, sess, ip, resolve=True)
                if path == "/api/firewall/proposal":
                    return self.api_firewall_proposal(c, sess, ip)
                if path == "/api/firewall/proposal/delete":
                    return self.api_firewall_proposal_delete(c, sess, ip)
                if path == "/api/firewall/apply":
                    self.require_reauth(sess, token)
                    return self.api_firewall_apply(c, sess, ip)
                if path == "/api/firewall/delete":
                    self.require_reauth(sess, token)
                    return self.api_firewall_delete(c, sess, ip)
                if path == "/api/service/action":
                    self.require_reauth(sess, token)
                    return self.api_service_action(c, sess, ip)
                if path == "/api/backup/run":
                    self.require_reauth(sess, token)
                    return self.api_backup_run(c, sess, ip)
                if path == "/api/dns/proposal":
                    return self.api_dns_proposal(c, sess, ip)
                return self.send_error_json(404, "No encontrado")
            finally:
                c.close()

        def static_file(self, name):
            safe = os.path.normpath(name).lstrip("/")
            if safe.startswith("..") or "/" in safe and safe.split("/")[0] == "..":
                return self.send_error_json(404, "No encontrado")
            full = os.path.join(app.web_dir, safe)
            if not os.path.isfile(full) or not os.path.abspath(full).startswith(os.path.abspath(app.web_dir) + os.sep):
                return self.send_error_json(404, "No encontrado")
            ext = os.path.splitext(full)[1].lower()
            ctype = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
                     ".js": "application/javascript; charset=utf-8", ".svg": "image/svg+xml",
                     ".png": "image/png", ".ico": "image/x-icon"}.get(ext, "application/octet-stream")
            with open(full, "rb") as fh:
                return self.send_raw(200, ctype, fh.read())

        def handle_login(self, ip):
            if app.auth.rate_limited(ip):
                return self.send_raw(429, "text/html; charset=utf-8", login_page("<div class='err'>Demasiados intentos. Espera unos minutos.</div>", ""))
            form = parse_qs(self.read_body(8192).decode("utf-8", "replace"))
            stage = form.get("stage", ["password"])[0]
            if stage in {"totp", "recovery"}:
                return self.finish_mfa(form, ip, stage)

            csrf_form = form.get("csrf", [""])[0]
            csrf_cookie = self.cookies().get("noc_login_csrf", "")
            username = (form.get("username", [""])[0] or "").strip()
            password = form.get("password", [""])[0] or ""
            if not csrf_form or not csrf_cookie or not hmac.compare_digest(csrf_form, csrf_cookie):
                return self.send_raw(400, "text/html; charset=utf-8", login_page("<div class='err'>Sesión de formulario inválida.</div>", ""))
            c = app.conn()
            try:
                row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
                ok = bool(row and verify_password(password, row["password_hash"]))
                if not ok:
                    app.auth.login_fail(ip)
                    audit(c, username, "login", detail="credenciales inválidas", ip=ip, result="denied")
                    c.commit()
                    token = secrets.token_urlsafe(24)
                    return self.send_raw(401, "text/html; charset=utf-8", login_page("<div class='err'>Usuario o contraseña incorrectos.</div>", token),
                                         [("Set-Cookie", f"noc_login_csrf={token}; Path=/; HttpOnly{cookie_flags()}; SameSite=Strict; Max-Age=300")])
                role = row["role"]
                if row["totp_enabled"] and mfa.available():
                    pending = app.auth.create_pending(username)
                    app.auth.login_ok(ip)
                    audit(c, username, "login", detail="password ok; TOTP pendiente", ip=ip, result="ok")
                    c.commit()
                    return self.send_raw(200, "text/html; charset=utf-8", mfa_page(),
                                         [("Set-Cookie", f"noc_mfa={pending}; Path=/; HttpOnly{cookie_flags()}; SameSite=Strict; Max-Age=300")])
                app.auth.login_ok(ip)
                audit(c, username, "login", detail=f"role={role}", ip=ip)
                c.commit()
            finally:
                c.close()
            return self.start_session(username, role, ip)

        def start_session(self, username, role, ip, extra_cookies=()):
            token, _csrf = app.auth.create_session(username, role, ip)
            cookie = f"noc_session={token}; Path=/; HttpOnly{cookie_flags()}; SameSite=Strict; Max-Age={SESSION_TTL}"
            return self.send_raw(303, "text/plain; charset=utf-8", "",
                                 [("Location", "/"), ("Set-Cookie", cookie)] + list(extra_cookies))

        def finish_mfa(self, form, ip, stage):
            pending_token = self.cookies().get("noc_mfa", "")
            pending = app.auth.get_pending(pending_token)
            if not pending:
                return self.send_raw(401, "text/html; charset=utf-8",
                                     mfa_page("<div class='err'>Verificación expirada. Vuelve a iniciar sesión.</div>"),
                                     [("Set-Cookie", f"noc_mfa=; Path=/; HttpOnly{cookie_flags()}; SameSite=Strict; Max-Age=0")])
            if app.auth.rate_limited(ip):
                return self.send_raw(429, "text/html; charset=utf-8", mfa_page("<div class='err'>Demasiados intentos. Espera unos minutos.</div>"))
            code = form.get("code", [""])[0]
            username = pending["username"]
            c = app.conn()
            try:
                row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
                ok = False
                if row and row["totp_enabled"]:
                    if stage == "totp":
                        ok, counter = mfa.verify(row["totp_secret"], code, row["totp_last_counter"])
                        if ok:
                            c.execute("UPDATE users SET totp_last_counter=? WHERE username=?", (counter, username))
                    else:
                        code_hash = mfa.hash_code(code)
                        row2 = c.execute("SELECT code_hash FROM mfa_recovery WHERE username=? AND code_hash=? AND used_at IS NULL",
                                         (username, code_hash)).fetchone()
                        if row2:
                            c.execute("UPDATE mfa_recovery SET used_at=? WHERE code_hash=?", (int(time.time()), code_hash))
                            ok = True
                pending_hash = hashlib.sha256(pending_token.encode()).hexdigest()
                if not ok:
                    app.auth.login_fail(ip)
                    c.execute("UPDATE mfa_pending SET attempts=attempts+1 WHERE token_hash=?", (pending_hash,))
                    c.execute("DELETE FROM mfa_pending WHERE token_hash=? AND attempts>=5", (pending_hash,))
                    audit(c, username, "login", detail=f"segundo factor inválido ({stage})", ip=ip, result="denied")
                    c.commit()
                    return self.send_raw(401, "text/html; charset=utf-8",
                                         mfa_page("<div class='err'>Código incorrecto.</div>", recovery=(stage == "recovery")))
                app.auth.login_ok(ip)
                c.execute("DELETE FROM mfa_pending WHERE token_hash=?", (pending_hash,))
                audit(c, username, "login", detail=f"role={row['role']} mfa={stage}", ip=ip)
                c.commit()
                role = row["role"]
            finally:
                c.close()
            return self.start_session(username, role, ip,
                                      [("Set-Cookie", f"noc_mfa=; Path=/; HttpOnly{cookie_flags()}; SameSite=Strict; Max-Age=0")])

        # ---------- API data ----------
        def api_dashboard(self):
            state = read_state(app.state_path)
            c = app.conn()
            try:
                known = row_dicts(c.execute("SELECT k.*, COALESCE(d.online,0) online, d.last_seen, d.last_ip, d.last_segment FROM known_devices k LEFT JOIN devices d ON d.mac=k.mac ORDER BY k.name COLLATE NOCASE").fetchall())
                devices = row_dicts(c.execute("SELECT * FROM devices ORDER BY name COLLATE NOCASE").fetchall())
                alerts = row_dicts(c.execute("SELECT * FROM alerts ORDER BY (resolved_at IS NULL) DESC, created_at DESC LIMIT 40").fetchall())
                metrics = row_dicts(c.execute("SELECT * FROM metrics_history WHERE ts >= ? ORDER BY ts", (int(time.time()) - 86400,)).fetchall())
                reservations = row_dicts(c.execute("SELECT * FROM reservations ORDER BY segment, ip").fetchall())
                obs = row_dicts(c.execute("SELECT * FROM observations ORDER BY seen_at DESC LIMIT 60").fetchall())
            finally:
                c.close()
            return self.send_json(200, {"app_version": APP_VERSION, "state": state, "known": known, "devices": devices,
                                        "alerts": alerts, "metrics": metrics, "reservations": reservations,
                                        "observations": obs, "recommendations": recommendations(state)})

        def api_devices(self):
            read_state(app.state_path)  # 503 explícito si el colector no ha corrido
            c = app.conn()
            try:
                known = row_dicts(c.execute("SELECT k.*, COALESCE(d.online,0) online, d.last_seen, d.last_ip, d.last_segment, d.first_seen, d.last_iface FROM known_devices k LEFT JOIN devices d ON d.mac=k.mac ORDER BY k.name COLLATE NOCASE").fetchall())
                devices = row_dicts(c.execute("SELECT * FROM devices ORDER BY online DESC, name COLLATE NOCASE").fetchall())
                reservations = row_dicts(c.execute("SELECT * FROM reservations ORDER BY segment, ip").fetchall())
                obs = row_dicts(c.execute("SELECT * FROM observations ORDER BY seen_at DESC LIMIT 250").fetchall())
            finally:
                c.close()
            return self.send_json(200, {"known": known, "devices": devices, "reservations": reservations, "observations": obs})

        def api_network(self):
            state = read_state(app.state_path)
            c = app.conn()
            try:
                reservations = row_dicts(c.execute("SELECT * FROM reservations ORDER BY segment, ip").fetchall())
                leases = row_dicts(c.execute("SELECT * FROM devices WHERE last_segment='AP' ORDER BY last_seen DESC").fetchall())
                metrics = row_dicts(c.execute("SELECT * FROM metrics_history WHERE ts >= ? ORDER BY ts", (int(time.time()) - 86400,)).fetchall())
                dns_props = row_dicts(c.execute("SELECT * FROM dns_proposals ORDER BY id DESC LIMIT 50").fetchall())
            finally:
                c.close()
            dns_conf = ""
            if not DEMO:
                try:
                    with open(CFG["dns_conf"], encoding="utf-8") as fh:
                        dns_conf = fh.read()
                except OSError:
                    dns_conf = ""
            return self.send_json(200, {"state": state, "reservations": reservations, "ap_leases": leases,
                                        "metrics": metrics, "dns_config": dns_conf, "dns_proposals": dns_props})

        def api_firewall(self):
            try:
                status = agent_call("ufw_status")
                logs = agent_call("ufw_logs")
            except ApiError:
                status = {"active": None, "rules": [], "added": [], "versions": [], "raw": ""}
                logs = {"lines": []}
            c = app.conn()
            try:
                proposals = row_dicts(c.execute("SELECT * FROM firewall_proposals ORDER BY id DESC LIMIT 100").fetchall())
            finally:
                c.close()
            return self.send_json(200, {"ufw": status, "logs": logs.get("lines", []), "proposals": proposals})

        def api_services(self):
            state = read_state(app.state_path)
            return self.send_json(200, {"services": state.get("services", {}),
                                        "allowed_actions": {u: sorted(a) for u, a in noc_agent.SERVICE_ACTIONS.items()},
                                        "monitored": sorted(noc_agent.MONITORED_SERVICES)})

        def api_cloud(self):
            state = read_state(app.state_path)
            projects = dokploy_get("/project.all")
            deployments = dokploy_get("/deployment.allCentralized")
            if isinstance(projects, dict):
                p_err = projects.get("__error__")
                projects = []
            else:
                p_err = None
            if not isinstance(deployments, list):
                deployments = []
            try:
                docker = agent_call("docker_overview", timeout=25)
            except ApiError as exc:
                docker = {"containers": [], "stats": [], "services": [], "docker_df": [], "error": str(exc)}
            flattened = []
            for p in projects if isinstance(projects, list) else []:
                for env in p.get("environments", []) or []:
                    for kind in ("applications", "compose", "postgres", "mysql", "mariadb", "mongo", "redis", "libsql"):
                        for svc in env.get(kind, []) or []:
                            flattened.append({"project": p.get("name"), "environment": env.get("name"), "type": kind,
                                              "name": svc.get("name") or svc.get("appName") or svc.get("composeName") or "?"})
            return self.send_json(200, {
                "dokploy": {"url": DOKPLOY.get("url") or "", "projects": projects if isinstance(projects, list) else [],
                            "deployments": deployments[:50], "services": flattened, "error": p_err},
                "docker": docker, "state": {"backups": state.get("backups", {}), "host": state.get("host", {})},
                "services_state": state.get("services", {}),
            })

        def api_backups(self):
            state = read_state(app.state_path)
            try:
                info = agent_call("backup_status", timeout=20)
            except ApiError as exc:
                info = {"timers": {}, "log_lines": [], "error": str(exc)}
            return self.send_json(200, {"backups": state.get("backups", {}), "agent": info,
                                        "allowed_units": sorted(noc_agent.BACKUP_SERVICES)})

        def api_soc(self):
            state = read_state(app.state_path)
            c = app.conn()
            try:
                alerts = row_dicts(c.execute("SELECT * FROM alerts ORDER BY (resolved_at IS NULL) DESC, created_at DESC LIMIT 100").fetchall())
                audit_rows = row_dicts(c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 120").fetchall())
            finally:
                c.close()
            try:
                fw_logs = agent_call("ufw_logs").get("lines", [])
            except ApiError:
                fw_logs = []
            try:
                auth_events = agent_call("auth_events").get("lines", [])
            except ApiError:
                auth_events = []
            try:
                updates = agent_call("update_status")
            except ApiError as exc:
                updates = {"lines": [], "note": str(exc)}
            return self.send_json(200, {"state": state, "alerts": alerts, "audit": audit_rows,
                                        "firewall_logs": fw_logs, "auth_events": auth_events,
                                        "updates": updates, "recommendations": recommendations(state)})

        # ---------- MFA ----------
        def api_mfa_start(self, c, sess, ip):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["admin"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            if not mfa.available():
                raise ApiError(503, "MFA no disponible: instala la dependencia opcional pyotp", "mfa_unavailable")
            secret = mfa.new_secret()
            c.execute("UPDATE users SET totp_secret=?, totp_enabled=0, totp_last_counter=0 WHERE username=?",
                      (secret, sess["username"]))
            audit(c, sess["username"], "mfa_start", ip=ip)
            c.commit()
            return self.send_json(200, {"secret": secret, "uri": mfa.provisioning_uri(secret, sess["username"])})

        def api_mfa_enable(self, c, sess, ip):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["admin"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            if not mfa.available():
                raise ApiError(503, "MFA no disponible: instala la dependencia opcional pyotp", "mfa_unavailable")
            d = self.read_json()
            row = c.execute("SELECT totp_secret FROM users WHERE username=?", (sess["username"],)).fetchone()
            if not row or not row["totp_secret"]:
                raise ApiError(400, "Inicia primero el alta de MFA", "mfa_not_started")
            ok, counter = mfa.verify(row["totp_secret"], str(d.get("code", "")), 0)
            if not ok:
                audit(c, sess["username"], "mfa_enable", detail="código inválido", ip=ip, result="denied")
                c.commit()
                raise ApiError(400, "Código incorrecto", "bad_code")
            codes = mfa.new_recovery_codes()
            c.execute("DELETE FROM mfa_recovery WHERE username=?", (sess["username"],))
            for code in codes:
                c.execute("INSERT INTO mfa_recovery(username,code_hash) VALUES(?,?)",
                          (sess["username"], mfa.hash_code(code)))
            c.execute("UPDATE users SET totp_enabled=1, totp_last_counter=? WHERE username=?", (counter, sess["username"]))
            audit(c, sess["username"], "mfa_enable", ip=ip)
            c.commit()
            return self.send_json(200, {"ok": True, "recovery_codes": codes})

        def api_mfa_disable(self, c, sess, ip):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["admin"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            d = self.read_json()
            row = c.execute("SELECT * FROM users WHERE username=?", (sess["username"],)).fetchone()
            if not row or not verify_password(str(d.get("password", "")), row["password_hash"]):
                audit(c, sess["username"], "mfa_disable", detail="contraseña incorrecta", ip=ip, result="denied")
                c.commit()
                raise ApiError(401, "Contraseña incorrecta", "bad_password")
            ok = False
            if mfa.available() and row["totp_secret"]:
                ok, _ = mfa.verify(row["totp_secret"], str(d.get("code", "")), row["totp_last_counter"])
            if not ok:
                raise ApiError(400, "Código incorrecto", "bad_code")
            c.execute("UPDATE users SET totp_enabled=0, totp_secret='', totp_last_counter=0 WHERE username=?",
                      (sess["username"],))
            c.execute("DELETE FROM mfa_recovery WHERE username=?", (sess["username"],))
            audit(c, sess["username"], "mfa_disable", ip=ip)
            c.commit()
            return self.send_json(200, {"ok": True})

        # ---------- admin write APIs ----------
        def api_device_update(self, c, sess, ip):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["operator"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            d = self.read_json()
            mac = str(d.get("mac", "")).strip().lower().replace("-", ":")
            if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                raise ApiError(400, "MAC inválida")
            name = str(d.get("name", "")).strip()
            if not name or len(name) > 64 or any(ord(ch) < 32 for ch in name):
                raise ApiError(400, "Nombre inválido (1–64 caracteres)")
            category = str(d.get("category", "unknown"))
            if category not in CATEGORIES:
                raise ApiError(400, "Categoría inválida")
            notes = str(d.get("notes", ""))
            if len(notes) > 500:
                raise ApiError(400, "Notas demasiado largas")
            authorized = 1 if d.get("authorized") else 0
            vendor = str(d.get("vendor", ""))[:80]
            c.execute("INSERT INTO known_devices(mac,name,vendor,category,authorized,notes) VALUES(?,?,?,?,?,?) "
                      "ON CONFLICT(mac) DO UPDATE SET name=excluded.name,category=excluded.category,"
                      "authorized=excluded.authorized,notes=excluded.notes,"
                      "vendor=CASE WHEN excluded.vendor!='' THEN excluded.vendor ELSE vendor END",
                      (mac, name, vendor, category, authorized, notes))
            audit(c, sess["username"], "device_update", target=mac,
                  detail=f"name={name} category={category} authorized={authorized}", ip=ip)
            c.commit()
            return self.send_json(200, {"ok": True, "mac": mac})

        def api_alert_action(self, c, sess, ip, resolve):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["operator"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            d = self.read_json()
            try:
                aid = int(d.get("id"))
            except (TypeError, ValueError):
                raise ApiError(400, "ID inválido")
            note = str(d.get("note", ""))[:500]
            row = c.execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone()
            if not row:
                raise ApiError(404, "Alerta no encontrada")
            now = int(time.time())
            if resolve:
                c.execute("UPDATE alerts SET resolved_at=?, acknowledged_by=?, acknowledged_at=?, note=? WHERE id=?",
                          (now, sess["username"], now, note, aid))
                audit(c, sess["username"], "alert_resolve", target=str(aid), detail=note, ip=ip)
            else:
                c.execute("UPDATE alerts SET acknowledged_by=?, acknowledged_at=?, note=? WHERE id=?",
                          (sess["username"], now, note, aid))
                audit(c, sess["username"], "alert_ack", target=str(aid), detail=note, ip=ip)
            c.commit()
            return self.send_json(200, {"ok": True})

        def api_firewall_proposal(self, c, sess, ip):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["operator"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            d = self.read_json()
            action = str(d.get("action", "allow"))
            proto = str(d.get("protocol", "tcp"))
            try:
                port = int(d.get("port"))
            except (TypeError, ValueError):
                raise ApiError(400, "Puerto inválido")
            if action not in {"allow", "deny", "limit"} or proto not in {"tcp", "udp"} or not 1 <= port <= 65535:
                raise ApiError(400, "Regla inválida")
            source = str(d.get("source", "any")).strip() or "any"
            interface = str(d.get("interface", "")).strip()
            comment = str(d.get("comment", "")).strip()
            if not comment or len(comment) > 60 or any(ord(ch) < 32 for ch in comment):
                raise ApiError(400, "Comentario requerido (máx. 60)")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{0,15}", interface):
                raise ApiError(400, "Interfaz inválida")
            c.execute("INSERT INTO firewall_proposals(created_by,created_at,action,protocol,port,source,interface,comment) VALUES(?,?,?,?,?,?,?,?)",
                      (sess["username"], int(time.time()), action, proto, port, source, interface, comment))
            pid = c.execute("SELECT last_insert_rowid()").fetchone()[0]
            audit(c, sess["username"], "firewall_proposal", target=str(pid), detail=f"{action} {proto}/{port} from {source}", ip=ip)
            c.commit()
            return self.send_json(200, {"ok": True, "id": pid})

        def api_firewall_proposal_delete(self, c, sess, ip):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["operator"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            d = self.read_json()
            try:
                pid = int(d.get("id"))
            except (TypeError, ValueError):
                raise ApiError(400, "ID inválido")
            row = c.execute("SELECT * FROM firewall_proposals WHERE id=?", (pid,)).fetchone()
            if not row:
                raise ApiError(404, "Propuesta no encontrada")
            if row["status"] != "draft":
                raise ApiError(400, "Solo se pueden borrar propuestas en borrador")
            c.execute("DELETE FROM firewall_proposals WHERE id=?", (pid,))
            audit(c, sess["username"], "firewall_proposal_delete", target=str(pid), ip=ip)
            c.commit()
            return self.send_json(200, {"ok": True})

        def api_firewall_apply(self, c, sess, ip):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["admin"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            d = self.read_json()
            try:
                pid = int(d.get("id"))
            except (TypeError, ValueError):
                raise ApiError(400, "ID inválido")
            row = c.execute("SELECT * FROM firewall_proposals WHERE id=?", (pid,)).fetchone()
            if not row:
                raise ApiError(404, "Propuesta no encontrada")
            if row["status"] != "draft":
                raise ApiError(400, "La propuesta ya no está en borrador")
            payload = {k: row[k] for k in ("action", "protocol", "port", "source", "interface", "comment")}
            payload["mode"] = "add"
            payload["direction"] = "in"
            result = agent_call("ufw_apply_rule", payload)
            c.execute("UPDATE firewall_proposals SET status='applied', applied_at=?, agent_result=? WHERE id=?",
                      (int(time.time()), json.dumps({"backup": result.get("backup")}, ensure_ascii=False), pid))
            audit(c, sess["username"], "firewall_apply", target=str(pid),
                  detail=f"{row['action']} {row['protocol']}/{row['port']} from {row['source']}", ip=ip)
            c.commit()
            return self.send_json(200, {"ok": True, "result": result})

        def api_firewall_delete(self, c, sess, ip):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["admin"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            d = self.read_json()
            try:
                num = int(d.get("num"))
            except (TypeError, ValueError):
                raise ApiError(400, "Número inválido")
            result = agent_call("ufw_apply_rule", {"mode": "delete", "num": num})
            audit(c, sess["username"], "firewall_rule_delete", target=str(num), detail=result.get("rule", ""), ip=ip)
            c.commit()
            return self.send_json(200, {"ok": True, "result": result})

        def api_service_action(self, c, sess, ip):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["admin"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            d = self.read_json()
            unit = str(d.get("unit", ""))
            action = str(d.get("action", ""))
            result = agent_call("service_action", {"unit": unit, "action": action})
            audit(c, sess["username"], "service_action", target=unit, detail=action, ip=ip)
            c.commit()
            return self.send_json(200, {"ok": True, "result": result})

        def api_backup_run(self, c, sess, ip):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["admin"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            d = self.read_json()
            unit = str(d.get("unit", ""))
            result = agent_call("backup_run", {"unit": unit}, timeout=130)
            audit(c, sess["username"], "backup_run", target=unit, ip=ip)
            c.commit()
            return self.send_json(200, {"ok": True, "result": result})

        def api_dns_proposal(self, c, sess, ip):
            if ROLE_ORDER[sess["role"]] < ROLE_ORDER["operator"]:
                raise ApiError(403, "Permiso insuficiente", "forbidden")
            d = self.read_json()
            title = str(d.get("title", "")).strip()
            content = str(d.get("content", ""))
            if not title or len(title) > 80 or any(ord(ch) < 32 for ch in title):
                raise ApiError(400, "Título inválido")
            result = agent_call("dns_validate", {"content": content})
            status = "validated" if result.get("ok") else "invalid"
            c.execute("INSERT INTO dns_proposals(created_by,created_at,title,content,status,validation) VALUES(?,?,?,?,?,?)",
                      (sess["username"], int(time.time()), title, content, status, str(result.get("output", ""))[:2000]))
            pid = c.execute("SELECT last_insert_rowid()").fetchone()[0]
            audit(c, sess["username"], "dns_proposal", target=str(pid), detail=title, ip=ip, result="ok" if result.get("ok") else "invalid")
            c.commit()
            return self.send_json(200, {"ok": True, "id": pid, "validation": result})

    return Handler


def show_login_error(msg):
    return login_page(f"<div class='err'>{esc(msg)}</div>", esc(secrets.token_urlsafe(24)))


def esc(value):
    return html.escape(str(value if value is not None else "-"))


def manage_user(db_path, username, role):
    password = sys.stdin.readline().rstrip("\n")
    if len(password) < 12:
        print("La contraseña debe tener al menos 12 caracteres", file=sys.stderr)
        return 1
    conn = db_connect(db_path)
    init_db(conn)
    conn.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?) "
                 "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash,role=excluded.role",
                 (username, hash_password(password), role, int(time.time())))
    conn.commit()
    conn.close()
    print(f"user_ok={username} role={role}")
    return 0


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default=CFG["bind_host"])
    p.add_argument("--port", type=int, default=CFG["bind_port"])
    p.add_argument("--db", default=os.path.join(CFG["data_dir"], "inventory.db"))
    p.add_argument("--state", default=os.path.join(CFG["data_dir"], "state.json"))
    p.add_argument("--create-user", default="", help="crear/actualizar usuario leyendo contraseña por stdin")
    p.add_argument("--role", default="admin")
    p.add_argument("--tls-cert", default=CFG["tls_cert"])
    p.add_argument("--tls-key", default=CFG["tls_key"])
    args = p.parse_args()
    if args.create_user:
        sys.exit(manage_user(args.db, args.create_user, args.role))
    app = App(args.db, args.state)
    c = app.conn()
    init_db(c)
    c.close()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(app))
    server.daemon_threads = True
    if args.tls_cert or args.tls_key:
        if not (args.tls_cert and args.tls_key):
            raise SystemExit("TLS requiere certificado y clave")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
