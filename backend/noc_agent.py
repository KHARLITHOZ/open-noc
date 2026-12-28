#!/usr/bin/env python3
"""OpenNOC privileged local agent with an allowlist of operations.

It never exposes a shell. It listens on a Unix socket only and validates every
operation; the web server runs unprivileged.
"""
import argparse
import grp
import ipaddress
import json
import os
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import time

from settings import CFG

SOCKET_PATH = CFG["agent_socket"]
UFW_BACKUP_ROOT = CFG["ufw_backup_root"]
MAX_REQUEST = 65536
MANAGED_PREFIX = CFG["managed_prefix"]
ALLOW_MUTATIONS = bool(CFG["allow_mutations"])
MUTATING_OPS = {"ufw_apply_rule", "service_action", "backup_run"}
AGENT_GID = 0


def _unit(service):
    return service if service.endswith(".service") else service + ".service"


MONITORED_SERVICES = {_unit(s) for s in CFG["monitored_services"]} | {
    "open-noc-server.service", "open-noc-collector.service", "open-noc-agent.service",
}
SERVICE_ACTIONS = {_unit(unit): set(actions) for unit, actions in CFG["service_actions"].items()}
BACKUP_TIMERS = list(CFG["backup_timers"])
BACKUP_SERVICES = set(CFG["backup_services"])
CRITICAL_PORTS = set(CFG["critical_ports"])
DNS_ALLOWED = re.compile(
    r"^(address|server|no-resolv|no-hosts|domain-needed|bogus-priv|cache-size|"
    r"listen-address|interface|no-dhcp-interface|dhcp-range|dhcp-option|dhcp-host|"
    r"dhcp-authoritative|expand-hosts|local|rev-server|log-queries)(=|\s|$)"
)


def _peer_ok(sock):
    """Only root or a process whose primary group is the agent group may call us."""
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, gid = struct.unpack("3i", raw)
    except (AttributeError, OSError):
        return False
    return uid == 0 or gid == AGENT_GID


def _run(args, timeout=20, input_data=None):
    try:
        p = subprocess.run(args, input=input_data, text=True, capture_output=True, timeout=timeout, check=False)
        return {"rc": p.returncode, "stdout": p.stdout[-12000:], "stderr": p.stderr[-4000:]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"rc": 1, "stdout": "", "stderr": str(exc)}


def _valid_iface(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", value))


def _valid_source(value):
    if value in (None, "", "any", "Anywhere"):
        return "any"
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        raise ValueError("source inválida")


def _rule_text(line):
    m = re.match(r"^\s*\[\s*(\d+)\]\s+(.*)$", line)
    if not m:
        return None
    return int(m.group(1)), m.group(2).strip()


def _ufw_list():
    numbered = _run(["ufw", "status", "numbered"], timeout=5)
    rules, active = [], False
    for line in numbered["stdout"].splitlines():
        if line.startswith("Status: active"):
            active = True
        parsed = _rule_text(line)
        if parsed:
            num, text = parsed
            managed = MANAGED_PREFIX in text
            rules.append({"num": num, "text": text, "managed": managed, "protected": not managed})
    added = _run(["ufw", "show", "added"], timeout=5)
    added_lines = [x.strip() for x in added["stdout"].splitlines() if x.strip().startswith("ufw ")]
    versions = []
    try:
        for name in sorted(os.listdir(UFW_BACKUP_ROOT), reverse=True)[:20]:
            path = os.path.join(UFW_BACKUP_ROOT, name)
            if os.path.isdir(path):
                versions.append({"name": name, "mtime": int(os.path.getmtime(path))})
    except OSError:
        pass
    return {"active": active, "rules": rules, "added": added_lines, "versions": versions,
            "raw": numbered["stdout"]}


def op_ufw_status(_payload):
    return _ufw_list()


def op_ufw_logs(_payload):
    p = _run(["journalctl", "-k", "--since", "24 hours ago", "--no-pager"], timeout=10)
    lines = [ln for ln in p["stdout"].splitlines() if "UFW BLOCK" in ln or "UFW AUDIT" in ln]
    return {"lines": lines[-100:]}


def _backup_ufw():
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(UFW_BACKUP_ROOT, stamp)
    os.makedirs(dest, mode=0o700, exist_ok=True)
    for name in ("user.rules", "user6.rules", "ufw.conf"):
        src = os.path.join("/etc/ufw", name)
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(dest, name))
            os.chmod(os.path.join(dest, name), 0o600)
    return dest


def _restore_ufw(dest):
    for name in ("user.rules", "user6.rules", "ufw.conf"):
        src = os.path.join(dest, name)
        if os.path.exists(src):
            shutil.copy2(src, os.path.join("/etc/ufw", name))
    _run(["ufw", "reload"], timeout=10)


def op_ufw_apply_rule(payload):
    mode = payload.get("mode")
    if mode == "delete":
        num = payload.get("num")
        if not isinstance(num, int) or num < 1:
            raise ValueError("número de regla inválido")
        current = _ufw_list()
        target = next((r for r in current["rules"] if r["num"] == num), None)
        if not target:
            raise ValueError("la regla ya no existe")
        if not target["managed"]:
            raise ValueError("regla protegida: solo se pueden borrar reglas creadas por OpenNOC")
        backup = _backup_ufw()
        result = _run(["ufw", "--force", "delete", str(num)], timeout=15, input_data="y\n")
        if result["rc"] != 0:
            _restore_ufw(backup)
            raise RuntimeError("UFW falló al borrar; configuración restaurada: " + result["stderr"][-300:])
        return {"ok": True, "action": "delete", "rule": target["text"], "backup": backup, "status": _ufw_list()}

    if mode != "add":
        raise ValueError("modo inválido")
    action = payload.get("action")
    if action not in {"allow", "deny", "limit"}:
        raise ValueError("acción inválida")
    direction = payload.get("direction", "in")
    if direction != "in":
        raise ValueError("solo se admiten reglas de entrada")
    proto = payload.get("protocol", "tcp")
    if proto not in {"tcp", "udp"}:
        raise ValueError("protocolo inválido")
    try:
        port = int(payload.get("port"))
    except (TypeError, ValueError):
        raise ValueError("puerto inválido")
    if not 1 <= port <= 65535:
        raise ValueError("puerto fuera de rango")
    source = _valid_source(payload.get("source", "any"))
    iface = payload.get("interface") or ""
    if iface and not _valid_iface(iface):
        raise ValueError("interfaz inválida")
    comment = str(payload.get("comment", "")).strip()
    if not comment or len(comment) > 60 or any(ord(c) < 32 for c in comment):
        raise ValueError("comentario requerido, máximo 60 caracteres")
    if port in CRITICAL_PORTS and source in {"any", "0.0.0.0/0", "::/0"}:
        raise ValueError("regla crítica protegida: no se permite abrir este puerto desde cualquier origen")
    args = ["ufw", action, "in"]
    if iface:
        args += ["on", iface]
    args += ["proto", proto, "from", source, "to", "any", "port", str(port), "comment", MANAGED_PREFIX + " " + comment]
    backup = _backup_ufw()
    result = _run(args, timeout=15, input_data="y\n")
    if result["rc"] != 0:
        _restore_ufw(backup)
        raise RuntimeError("UFW falló al añadir; configuración restaurada: " + result["stderr"][-300:])
    return {"ok": True, "action": "add", "args": args, "backup": backup, "status": _ufw_list()}


def _unit_name(unit):
    if not isinstance(unit, str) or unit not in MONITORED_SERVICES:
        raise ValueError("servicio no permitido")
    return unit


def op_service_info(payload):
    unit = _unit_name(payload.get("unit"))
    props = ["Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState",
             "MainPID", "MemoryCurrent", "CPUUsageNSec", "NRestarts", "Result",
             "ExecMainStatus", "ActiveEnterTimestamp", "ActiveExitTimestamp", "FragmentPath"]
    args = ["systemctl", "show", unit]
    for prop in props:
        args += ["-p", prop]
    p = _run(args, timeout=6)
    info = {}
    for line in p["stdout"].splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k] = v
    deps = _run(["systemctl", "list-dependencies", "--plain", "--no-pager", unit], timeout=6)
    return {"unit": unit, "info": info, "dependencies": deps["stdout"].splitlines()[:80]}


def op_service_logs(payload):
    unit = _unit_name(payload.get("unit"))
    p = _run(["journalctl", "-u", unit, "-n", "80", "--no-pager"], timeout=8)
    return {"unit": unit, "lines": p["stdout"].splitlines()}


def op_service_action(payload):
    unit = _unit_name(payload.get("unit"))
    action = payload.get("action")
    if unit not in SERVICE_ACTIONS or action not in SERVICE_ACTIONS[unit]:
        raise ValueError("acción no autorizada para este servicio")
    p = _run(["systemctl", action, unit], timeout=20)
    state = _run(["systemctl", "is-active", unit], timeout=4)
    if p["rc"] != 0:
        raise RuntimeError(p["stderr"][-400:] or p["stdout"][-400:] or "systemctl falló")
    return {"ok": True, "unit": unit, "action": action, "active": state["stdout"].strip(), "stderr": p["stderr"][-500:]}


def op_backup_status(_payload):
    timers = {}
    for t in BACKUP_TIMERS:
        p = _run(["systemctl", "show", t, "-p", "Id", "-p", "ActiveState", "-p", "SubState",
                  "-p", "LastTriggerUSec", "-p", "NextElapseUSecRealtime", "-p", "Result"], timeout=5)
        timers[t] = dict(line.split("=", 1) for line in p["stdout"].splitlines() if "=" in line)
    units = []
    for unit in sorted(BACKUP_SERVICES):
        units += ["-u", unit]
    if not units:
        return {"timers": timers, "log_lines": []}
    logs = _run(["journalctl"] + units + ["-n", "80", "--no-pager"], timeout=8)
    return {"timers": timers, "log_lines": logs["stdout"].splitlines()}


def op_backup_run(payload):
    unit = payload.get("unit")
    if unit not in BACKUP_SERVICES:
        raise ValueError("respaldo no autorizado")
    active = _run(["systemctl", "is-active", unit], timeout=4)["stdout"].strip()
    if active in {"active", "activating"}:
        raise ValueError("el respaldo ya está en ejecución")
    p = _run(["systemctl", "start", unit], timeout=120)
    if p["rc"] != 0:
        raise RuntimeError(p["stderr"][-400:] or "systemctl start falló")
    state = _run(["systemctl", "is-active", unit], timeout=4)["stdout"].strip()
    return {"ok": True, "unit": unit, "active": state}


def op_update_status(_payload):
    p = _run(["pacman", "-Qu"], timeout=10)
    lines = [x.strip() for x in p["stdout"].splitlines() if x.strip()]
    return {"lines": lines, "rc": p["rc"], "note": "Actualizaciones pendientes según la base local de pacman; no se ejecutó sincronización"}


def op_auth_events(_payload):
    p = _run(["journalctl", "-u", "sshd", "-t", "sudo", "--since", "24 hours ago", "--no-pager", "-n", "80"], timeout=8)
    return {"lines": p["stdout"].splitlines()}


def op_docker_overview(_payload):
    def lines_json(args, timeout=10):
        p = _run(args, timeout=timeout)
        out = []
        for line in p["stdout"].splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
        return out
    containers = lines_json(["docker", "ps", "-a", "--format", "{{json .}}"], timeout=8)
    stats = lines_json(["docker", "stats", "--no-stream", "--format", "{{json .}}"], timeout=15)
    services = lines_json(["docker", "service", "ls", "--format", "{{json .}}"], timeout=8)
    df = _run(["docker", "system", "df"], timeout=8)
    return {"containers": containers, "stats": stats, "services": services,
            "docker_df": df["stdout"].splitlines()[:20]}


def op_dns_validate(payload):
    content = payload.get("content")
    if not isinstance(content, str) or len(content) > 8192:
        raise ValueError("contenido inválido o demasiado grande")
    lines = []
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not DNS_ALLOWED.match(line):
            raise ValueError("directiva DNS no permitida: " + line[:40])
        lines.append(line)
    fd, tmp = tempfile.mkstemp(prefix="opennoc-dns-", suffix=".conf")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        p = _run(["dnsmasq", "--test", "--conf-file=" + tmp], timeout=8)
        return {"ok": p["rc"] == 0, "rc": p["rc"], "output": (p["stdout"] + p["stderr"])[-2000:], "line_count": len(lines)}
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


OPS = {
    "ufw_status": op_ufw_status,
    "ufw_logs": op_ufw_logs,
    "ufw_apply_rule": op_ufw_apply_rule,
    "service_info": op_service_info,
    "service_logs": op_service_logs,
    "service_action": op_service_action,
    "backup_status": op_backup_status,
    "backup_run": op_backup_run,
    "update_status": op_update_status,
    "auth_events": op_auth_events,
    "docker_overview": op_docker_overview,
    "dns_validate": op_dns_validate,
}


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        if not _peer_ok(self.request):
            try:
                self.wfile.write(b'{"ok":false,"error":"cliente no autorizado"}\n')
            except OSError:
                pass
            return
        raw = self.rfile.readline(MAX_REQUEST + 1)
        if not raw or len(raw) > MAX_REQUEST:
            self.wfile.write('{"ok":false,"error":"petición demasiado grande"}\n'.encode("utf-8"))
            return
        try:
            req = json.loads(raw.decode("utf-8"))
            op = req.get("op")
            if op not in OPS:
                raise ValueError("operación no permitida")
            if op in MUTATING_OPS and not ALLOW_MUTATIONS:
                raise ValueError("mutaciones deshabilitadas: activa allow_mutations en la configuración")
            result = OPS[op](req.get("payload") or {})
            resp = {"ok": True, "result": result}
        except Exception as exc:
            resp = {"ok": False, "error": str(exc)[:600]}
        try:
            self.wfile.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
        except OSError:
            pass


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--socket", default=SOCKET_PATH)
    args = p.parse_args()
    path = args.socket
    try:
        gid = grp.getgrnam(CFG["agent_group"]).gr_gid
    except KeyError:
        gid = int(os.environ.get("NOC_GID", "0"))
    os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
    try:
        os.chown(os.path.dirname(path), 0, gid)
    except OSError:
        pass
    try:
        os.chmod(os.path.dirname(path), 0o750)
    except OSError:
        pass
    if os.path.exists(path):
        os.unlink(path)
    server = Server(path, Handler)
    try:
        os.chown(path, 0, gid)
    except OSError:
        pass
    os.chmod(path, 0o660)
    server.serve_forever()


if __name__ == "__main__":
    main()
