#!/usr/bin/env python3
"""OpenNOC collector: read-only local inventory and health."""
import argparse
import datetime as dt
import json
import os
import re
import socket
import sqlite3
import subprocess
import time
import urllib.request

from settings import CFG, VERSION

SERVICES = CFG["monitored_services"]
SEGMENTS = CFG["segments"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS known_devices (
    mac TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'unknown',
    authorized INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS reservations (
    mac TEXT NOT NULL,
    segment TEXT NOT NULL,
    ip TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (mac, segment)
);
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'pending',
    authorized INTEGER NOT NULL DEFAULT 0,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    last_ip TEXT NOT NULL DEFAULT '',
    last_segment TEXT NOT NULL DEFAULT '',
    last_iface TEXT NOT NULL DEFAULT '',
    online INTEGER NOT NULL DEFAULT 0,
    pending INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT NOT NULL,
    ip TEXT NOT NULL,
    segment TEXT NOT NULL,
    iface TEXT NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    seen_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_key TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    resolved_at INTEGER
);
CREATE TABLE IF NOT EXISTS metrics_history (
    ts INTEGER PRIMARY KEY,
    load1 REAL,
    mem_avail_mb INTEGER,
    disk_root INTEGER,
    disk_homelab INTEGER,
    internet_ok INTEGER,
    latency_ms REAL,
    rx_bytes INTEGER,
    tx_bytes INTEGER
);
CREATE TABLE IF NOT EXISTS station_stats (
    ts INTEGER NOT NULL,
    mac TEXT NOT NULL,
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    signal INTEGER,
    PRIMARY KEY (ts, mac)
);
"""


def run(cmd, timeout=5):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return type("R", (), {"returncode": 1, "stdout": "", "stderr": str(exc)})()


def norm_mac(value):
    value = (value or "").strip().lower().replace("-", ":")
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", value):
        return ""
    return value


def valid_ipv4(value):
    try:
        socket.inet_aton(value)
        return value.count(".") == 3
    except OSError:
        return False


def norm_neighbor_state(value):
    if isinstance(value, list):
        value = " ".join(str(x) for x in value)
    return str(value or "").upper()


def load_known(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise ValueError("known_devices debe ser una lista")
    return data


def seed_known(conn, known):
    # Solo siembra valores ausentes; la edición administrativa en SQLite prevalece.
    for item in known:
        mac = norm_mac(item.get("mac"))
        if not mac:
            raise ValueError("MAC inválida en known_devices")
        conn.execute(
            "INSERT OR IGNORE INTO known_devices(mac,name,vendor,category,authorized,notes) VALUES(?,?,?,?,?,?)",
            (mac, item.get("name", mac), item.get("vendor", ""), item.get("category", "unknown"),
             1 if item.get("authorized") else 0, item.get("notes", "")),
        )
        for res in item.get("reservations", []):
            ip = str(res.get("ip", ""))
            segment = str(res.get("segment", ""))
            if valid_ipv4(ip) and segment:
                conn.execute(
                    "INSERT OR IGNORE INTO reservations(mac,segment,ip,source) VALUES(?,?,?,?)",
                    (mac, segment, ip, res.get("source", "config")),
                )


def read_neighbors(ignored_ips=()):
    proc = run(["ip", "-j", "neigh", "show"], timeout=3)
    if proc.returncode != 0:
        return []
    try:
        rows = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []
    out = []
    for row in rows:
        ip = row.get("dst", "")
        mac = norm_mac(row.get("lladdr", ""))
        iface = row.get("dev", "")
        state = norm_neighbor_state(row.get("state", ""))
        if not valid_ipv4(ip) or not mac or iface not in SEGMENTS:
            continue
        if ip in ignored_ips or state in {"FAILED", "INCOMPLETE"}:
            continue
        out.append({"ip": ip, "mac": mac, "iface": iface, "segment": SEGMENTS[iface], "state": state})
    return out


def read_leases(path):
    out = []
    now = int(time.time())
    try:
        fh = open(path, encoding="utf-8")
    except OSError:
        return out
    with fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 4:
                continue
            try:
                expiry = int(parts[0])
            except ValueError:
                continue
            if expiry and expiry < now:
                continue
            mac = norm_mac(parts[1])
            if not mac or not valid_ipv4(parts[2]):
                continue
            out.append({"ip": parts[2], "mac": mac, "iface": "wlp0s26u1u1", "segment": "AP",
                        "hostname": parts[3] if parts[3] != "*" else "", "expiry": expiry})
    return out


def ping(ip):
    proc = run(["ping", "-n", "-c", "1", "-W", "1", ip], timeout=2)
    return proc.returncode == 0


def service_states():
    states = {}
    for unit in SERVICES:
        p = run(["systemctl", "is-active", unit], timeout=2)
        states[unit] = p.stdout.strip() or "unknown"
    return states


def internet_check():
    url = CFG["internet_check_url"]
    start = time.monotonic()
    try:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": f"opennoc/{VERSION}"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            code = resp.status
        return {"ok": 200 <= code < 400, "http": code, "latency_ms": round((time.monotonic() - start) * 1000, 1), "url": url}
    except Exception as exc:
        return {"ok": False, "http": 0, "latency_ms": None, "url": url, "error": type(exc).__name__}


def host_stats():
    mem = {}
    with open("/proc/meminfo", encoding="utf-8") as fh:
        for line in fh:
            k, v = line.split(":", 1)
            if k in {"MemTotal", "MemAvailable"}:
                mem[k] = int(v.split()[0]) // 1024
    load = os.getloadavg()[0]
    disk = {}
    for label, path in CFG["disks"].items():
        p = run(["df", "-P", path], timeout=2)
        if p.returncode == 0 and len(p.stdout.splitlines()) >= 2:
            cols = p.stdout.splitlines()[-1].split()
            disk[label] = int(cols[-2].rstrip("%")) if cols[-2].rstrip("%").isdigit() else None
    uptime = 0
    try:
        uptime = int(float(open("/proc/uptime", encoding="utf-8").read().split()[0]))
    except OSError:
        pass
    return {"hostname": socket.gethostname(), "uptime_s": uptime, "load1": round(load, 2),
            "cpu_count": os.cpu_count() or 0, "mem_total_mb": mem.get("MemTotal", 0),
            "mem_avail_mb": mem.get("MemAvailable", 0), "disk_pct": disk}


def network_stats():
    interfaces = []
    p = run(["ip", "-j", "addr", "show", "up"], timeout=3)
    try:
        for item in json.loads(p.stdout):
            name = item.get("ifname", "")
            addrs = [a.get("local") for a in item.get("addr_info", []) if a.get("family") in {"inet", "inet6"}]
            if name in SEGMENTS or name == "tailscale0":
                speed = None
                if name == CFG["wan_interface"]:
                    try:
                        value = open(f"/sys/class/net/{name}/speed", encoding="utf-8").read().strip()
                        speed = int(value) if value.lstrip("-").isdigit() and int(value) > 0 else None
                    except (OSError, ValueError):
                        speed = None
                interfaces.append({"name": name, "mac": item.get("address", ""), "addrs": addrs, "speed_mbps": speed})
    except Exception:
        pass
    default = ""
    p = run(["ip", "-4", "route", "show", "default"], timeout=2)
    if p.returncode == 0:
        default = p.stdout.strip().splitlines()[0] if p.stdout.strip() else ""
    ts = {"available": False}
    p = run(["tailscale", "status", "--json"], timeout=5)
    if p.returncode == 0:
        try:
            data = json.loads(p.stdout)
            peers = list((data.get("Peer") or {}).values())
            ts = {"available": True, "backend": data.get("BackendState", "unknown"),
                  "self_ip": (data.get("Self") or {}).get("TailscaleIPs", []),
                  "peers_total": len(peers), "peers_online": sum(1 for x in peers if x.get("Online"))}
        except Exception:
            pass
    return {"default_route": default, "interfaces": interfaces, "tailscale": ts}


def backups_stats():
    out = {}
    snap = CFG["restic_root"]
    try:
        for name in sorted(os.listdir(snap)):
            d = os.path.join(snap, name, "snapshots")
            if os.path.isdir(d):
                mtimes = [os.path.getmtime(os.path.join(d, f)) for f in os.listdir(d) if os.path.isfile(os.path.join(d, f))]
                out[name] = int(max(mtimes)) if mtimes else None
    except OSError:
        pass
    newest = None
    try:
        files = [os.path.join(CFG["backup_dir"], f) for f in os.listdir(CFG["backup_dir"])]
        files = [f for f in files if os.path.isfile(f)]
        newest = int(max(os.path.getmtime(f) for f in files)) if files else None
    except OSError:
        pass
    return {"restic_snapshots": out, "backup_dir_latest": newest}


def firewall_stats():
    p = run(["ufw", "status"], timeout=3)
    lines = p.stdout.splitlines()
    active = any(line.strip() == "Status: active" for line in lines)
    rules = sum(1 for line in lines if re.search(r"\b(ALLOW|DENY|LIMIT|REJECT)\b", line) and not line.startswith("--"))
    return {"ufw_active": active, "rules_count": rules}


def read_station_stats():
    if not CFG["ap_interface"]:
        return []
    proc = run(["iw", "dev", CFG["ap_interface"], "station", "dump"], timeout=3)
    stations = []
    current = None
    for line in proc.stdout.splitlines():
        if line.startswith("Station "):
            if current:
                stations.append(current)
            mac = norm_mac(line.split()[1])
            current = {"mac": mac, "rx_bytes": 0, "tx_bytes": 0, "signal": None} if mac else None
        elif current is not None:
            m = re.match(r"^\s+signal:\s+(-?\d+)", line)
            if m:
                current["signal"] = int(m.group(1))
            m = re.match(r"^\s+rx bytes:\s+(\d+)", line)
            if m:
                current["rx_bytes"] = int(m.group(1))
            m = re.match(r"^\s+tx bytes:\s+(\d+)", line)
            if m:
                current["tx_bytes"] = int(m.group(1))
    if current:
        stations.append(current)
    return stations


def ap_stats():
    if not CFG["ap_interface"]:
        return {"ssid": "", "stations": 0, "station_stats": []}
    iw = run(["iw", "dev", CFG["ap_interface"], "info"], timeout=3)
    ssid = ""
    if iw.returncode == 0:
        m = re.search(r"^\s*ssid\s+(.+)$", iw.stdout, re.M)
        if m:
            ssid = m.group(1).strip()
    stations = read_station_stats()
    return {"ssid": ssid, "stations": len(stations), "station_stats": stations}


def iface_bytes(name):
    try:
        with open(f"/sys/class/net/{name}/statistics/rx_bytes", encoding="utf-8") as fh:
            rx = int(fh.read().strip())
        with open(f"/sys/class/net/{name}/statistics/tx_bytes", encoding="utf-8") as fh:
            tx = int(fh.read().strip())
        return rx, tx
    except (OSError, ValueError):
        return 0, 0


def local_ipv4(iface):
    if not iface:
        return ""
    p = run(["ip", "-4", "-o", "addr", "show", "dev", iface], timeout=2)
    m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", p.stdout)
    return m.group(1) if m else ""


def evaluate_alerts(known_by_mac, reservations, observed, now):
    """Devuelve alertas por identidad/IP; las políticas de servicio se añaden aparte."""
    alerts = []
    reserved_by_ip = {}
    for res in reservations:
        reserved_by_ip.setdefault(res["ip"], set()).add(res["mac"])
    for obs in observed:
        mac = obs["mac"]
        known = known_by_mac.get(mac)
        if not known:
            alerts.append(("new_device:" + mac, "warning", f"Dispositivo no registrado {obs['ip']} · {mac} ({obs['segment']})"))
            continue
        if not known["authorized"]:
            continue
        expected = {r["ip"] for r in reservations if r["mac"] == mac and r["segment"] == obs["segment"]}
        if expected and obs["ip"] not in expected:
            alerts.append((f"ip_change:{mac}:{obs['ip']}", "warning", f"{known['name']} cambió de IP: {obs['ip']} (reserva {'/'.join(sorted(expected))})"))
        owners = reserved_by_ip.get(obs["ip"], set())
        if owners and mac not in owners:
            alerts.append((f"ip_conflict:{obs['ip']}:{mac}", "critical", f"Conflicto de IP {obs['ip']}: {mac} no es titular de la reserva"))
    return alerts


def open_db(path):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def save_alert(conn, alert_key, severity, message, now, active_keys):
    existing = conn.execute("SELECT id FROM alerts WHERE alert_key=? AND resolved_at IS NULL", (alert_key,)).fetchone()
    if alert_key in active_keys:
        if not existing:
            conn.execute("INSERT INTO alerts(alert_key,severity,message,created_at) VALUES(?,?,?,?)", (alert_key, severity, message, now))
    elif existing:
        conn.execute("UPDATE alerts SET resolved_at=? WHERE id=?", (now, existing["id"]))


def collect(args):
    now = int(time.time())
    conn = open_db(args.db)
    con = json.loads(open(args.known, encoding="utf-8").read()) if os.path.exists(args.known) else []
    seed_known(conn, con)

    known_rows = conn.execute("SELECT * FROM known_devices").fetchall()
    known_by_mac = {r["mac"]: dict(r) for r in known_rows}
    reservations = [dict(r) for r in conn.execute("SELECT * FROM reservations").fetchall()]

    # Gateway is infrastructure, not an endpoint in the device registry.
    gateway = ""
    route = run(["ip", "-4", "route", "show", "default"], timeout=2).stdout.strip().splitlines()
    if route:
        m = re.search(r"via\s+(\S+)", route[0])
        gateway = m.group(1) if m else ""
    observed = read_neighbors(ignored_ips={gateway} if gateway else set())
    leases = read_leases(CFG["dns_leases"])

    by_mac = {}
    for item in observed:
        by_mac[item["mac"]] = item
    for lease in leases:
        cur = by_mac.setdefault(lease["mac"], {"ip": lease["ip"], "mac": lease["mac"], "iface": lease["iface"],
                                                 "segment": lease["segment"], "hostname": lease.get("hostname", "")})
        if lease.get("hostname"):
            cur["hostname"] = lease["hostname"]

    # Ping known authorized endpoints to distinguish online/offline; only own configured hosts.
    probe = set()
    for r in reservations:
        if known_by_mac.get(r["mac"], {}).get("authorized"):
            probe.add(r["ip"])
    for mac, item in by_mac.items():
        if known_by_mac.get(mac, {}).get("authorized"):
            probe.add(item["ip"])
    alive = {ip for ip in probe if ping(ip)}
    # Add self/local server as a known always-on endpoint.
    wan = CFG["wan_interface"]
    self_mac = norm_mac(run(["cat", f"/sys/class/net/{wan}/address"], timeout=1).stdout) if wan else ""
    self_ip = CFG["self_ip"] or local_ipv4(wan)
    if self_mac and self_ip:
        by_mac.setdefault(self_mac, {"ip": self_ip, "mac": self_mac, "iface": wan,
                                     "segment": SEGMENTS.get(wan, "LAN"), "hostname": socket.gethostname()})
        alive.add(self_ip)
    for item in by_mac.values():
        if item["ip"] in alive:
            item["online"] = True

    # Update registry with observations; unknown devices become pending, never blocked.
    for obs in by_mac.values():
        if obs["ip"] == gateway:
            continue
        known = known_by_mac.get(obs["mac"])
        name = obs.get("hostname") or (known["name"] if known else "desconocido")
        vendor = known["vendor"] if known else ""
        category = known["category"] if known else "pending"
        authorized = known["authorized"] if known else 0
        online = 1 if (obs["ip"] in alive or obs["segment"] in {"AP"} and any(
            n["mac"] == obs["mac"] and n["ip"] == obs["ip"] for n in observed
        )) else 0
        row = conn.execute("SELECT first_seen FROM devices WHERE mac=?", (obs["mac"],)).fetchone()
        if row:
            conn.execute("UPDATE devices SET name=?,vendor=?,category=?,authorized=?,last_seen=?,last_ip=?,last_segment=?,last_iface=?,online=?,pending=? WHERE mac=?",
                         (name, vendor, category, authorized, now, obs["ip"], obs["segment"], obs["iface"], online, 1 if not known else 0, obs["mac"]))
        else:
            conn.execute("INSERT INTO devices(mac,name,vendor,category,authorized,first_seen,last_seen,last_ip,last_segment,last_iface,online,pending) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                         (obs["mac"], name, vendor, category, authorized, now, now, obs["ip"], obs["segment"], obs["iface"], online, 1 if not known else 0))
        last_hist = conn.execute("SELECT MAX(seen_at) FROM observations WHERE mac=?", (obs["mac"],)).fetchone()[0]
        if last_hist is None or now - last_hist >= 300:
            conn.execute("INSERT INTO observations(mac,ip,segment,iface,hostname,seen_at) VALUES(?,?,?,?,?,?)",
                         (obs["mac"], obs["ip"], obs["segment"], obs["iface"], obs.get("hostname", ""), now))
    # Mark devices not observed in this scan as offline but keep their last_seen.
    observed_macs = [m for m in by_mac if by_mac[m]["ip"] != gateway]
    if observed_macs:
        marks = ",".join("?" for _ in observed_macs)
        conn.execute(f"UPDATE devices SET online=0 WHERE mac NOT IN ({marks})", observed_macs)
    else:
        conn.execute("UPDATE devices SET online=0")

    alerts = evaluate_alerts(known_by_mac, reservations, list(by_mac.values()), now)
    services = service_states()
    internet = internet_check()
    for unit, state in services.items():
        if state != "active":
            alerts.append((f"service_down:{unit}", "critical", f"Servicio {unit} no está activo ({state})"))
    if not internet["ok"]:
        alerts.append(("internet_down", "critical", "Comprobación HTTPS a Internet falló"))
    active_keys = {a[0] for a in alerts}
    for key, sev, msg in alerts:
        save_alert(conn, key, sev, msg, now, active_keys)
    # Resolve alerts no longer active on this scan.
    for row in conn.execute("SELECT id,alert_key FROM alerts WHERE resolved_at IS NULL").fetchall():
        if row["alert_key"] not in active_keys:
            conn.execute("UPDATE alerts SET resolved_at=? WHERE id=?", (now, row["id"]))

    host_data = host_stats()
    ap_data = ap_stats()
    rx_bytes, tx_bytes = iface_bytes(CFG["wan_interface"])
    conn.execute(
        "INSERT OR REPLACE INTO metrics_history(ts,load1,mem_avail_mb,disk_root,disk_homelab,internet_ok,latency_ms,rx_bytes,tx_bytes) VALUES(?,?,?,?,?,?,?,?,?)",
        (now, host_data.get("load1"), host_data.get("mem_avail_mb"),
         (host_data.get("disk_pct") or {}).get("root"), (host_data.get("disk_pct") or {}).get("homelab"),
         1 if internet.get("ok") else 0, internet.get("latency_ms"), rx_bytes, tx_bytes),
    )
    for st in ap_data.get("station_stats", []):
        conn.execute("INSERT OR REPLACE INTO station_stats(ts,mac,rx_bytes,tx_bytes,signal) VALUES(?,?,?,?,?)",
                     (now, st["mac"], st["rx_bytes"], st["tx_bytes"], st["signal"]))
    cutoff = now - 7 * 86400
    conn.execute("DELETE FROM metrics_history WHERE ts < ?", (cutoff,))
    conn.execute("DELETE FROM station_stats WHERE ts < ?", (cutoff,))

    snapshot = {
        "ts": now,
        "host": host_data,
        "network": network_stats(),
        "firewall": firewall_stats(),
        "services": services,
        "internet": internet,
        "ap": ap_data,
        "leases": [{"ip": x["ip"], "mac": x["mac"], "hostname": x.get("hostname", ""), "expiry": x.get("expiry")} for x in leases],
        "backups": backups_stats(),
    }
    os.makedirs(os.path.dirname(args.state), exist_ok=True)
    tmp = args.state + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(snapshot, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, args.state)
    conn.commit()
    conn.close()
    print(f"collector ok ts={now} observed={len(observed)} leases={len(leases)} alerts={len(alerts)}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--db", default=os.path.join(CFG["data_dir"], "inventory.db"))
    p.add_argument("--state", default=os.path.join(CFG["data_dir"], "state.json"))
    p.add_argument("--known", default=os.path.join(CFG["config_dir"], "known_devices.json"))
    args = p.parse_args()
    collect(args)


if __name__ == "__main__":
    main()
