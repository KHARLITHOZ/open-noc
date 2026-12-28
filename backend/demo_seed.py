#!/usr/bin/env python3
"""OpenNOC demo data generator.

Writes a fully synthetic state.json and inventory.db, using only documentation
address ranges and fake hostnames. It never reads the local machine, never
contacts the network and never talks to the agent.
"""
import argparse
import json
import os
import sqlite3
import sys
import time

import noc_server
from settings import DEMO_MARKER


def _device(mac, name, vendor, category, authorized, ip, segment="LAN", online=1):
    now = int(time.time())
    return {
        "mac": mac, "name": name, "vendor": vendor, "category": category,
        "authorized": authorized, "first_seen": now - 9 * 86400,
        "last_seen": now - 30, "last_ip": ip, "last_segment": segment,
        "last_iface": "eth0", "online": online, "pending": 0 if authorized else 1,
    }


def seed(db_path, state_path):
    now = int(time.time())
    devices = [
        _device("02:00:00:00:00:11", "core-router", "Example Networks", "infraestructura", 1, "10.0.0.1"),
        _device("02:00:00:00:00:21", "monitor-host", "Example Systems", "infraestructura", 1, "10.0.0.10"),
        _device("02:00:00:00:00:31", "workstation", "Example Systems", "personal", 1, "10.0.0.20"),
        _device("02:00:00:00:00:41", "Desconocido .99", "Unknown", "unknown", 0, "10.0.0.99", online=0),
        _device("02:00:00:00:00:51", "nas-demo", "Example Storage", "infraestructura", 1, "10.0.0.30"),
    ]
    known = []
    for d in devices:
        known.append({
            "mac": d["mac"], "name": d["name"], "vendor": d["vendor"],
            "category": d["category"], "authorized": d["authorized"],
            "notes": "Dato ficticio del modo DEMO",
        })

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    noc_server.init_db(conn)
    conn.execute("DELETE FROM known_devices")
    conn.execute("DELETE FROM reservations")
    conn.execute("DELETE FROM devices")
    conn.execute("DELETE FROM observations")
    conn.execute("DELETE FROM alerts")
    conn.execute("DELETE FROM metrics_history")
    conn.execute("DELETE FROM station_stats")
    for k in known:
        conn.execute("INSERT INTO known_devices(mac,name,vendor,category,authorized,notes) VALUES(?,?,?,?,?,?)",
                     (k["mac"], k["name"], k["vendor"], k["category"], k["authorized"], k["notes"]))
        if k["authorized"]:
            ip = next(d["last_ip"] for d in devices if d["mac"] == k["mac"])
            conn.execute("INSERT INTO reservations(mac,segment,ip,source) VALUES(?,?,?,?)",
                         (k["mac"], "LAN", ip, "static"))
    for d in devices:
        conn.execute("INSERT INTO devices(mac,name,vendor,category,authorized,first_seen,last_seen,last_ip,"
                     "last_segment,last_iface,online,pending) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                     (d["mac"], d["name"], d["vendor"], d["category"], d["authorized"], d["first_seen"],
                      d["last_seen"], d["last_ip"], d["last_segment"], d["last_iface"], d["online"], d["pending"]))
        conn.execute("INSERT INTO observations(mac,ip,segment,iface,hostname,seen_at) VALUES(?,?,?,?,?,?)",
                     (d["mac"], d["last_ip"], d["last_segment"], "eth0", d["name"], now - 120))

    alerts = [
        ("new_device:02:00:00:00:00:99", "critical", "Dispositivo no autorizado en 10.0.0.99", None),
        ("service_down:fail2ban.service", "critical", "Servicio fail2ban no está activo (inactive)", None),
        ("backup_stale:demo", "warning", "Último snapshot de demo tiene más de 36 h", None),
        ("ip_change:02:00:00:00:00:31", "warning", "workstation cambió de IP reservada", now - 4 * 3600),
    ]
    for key, sev, msg, resolved in alerts:
        conn.execute("INSERT INTO alerts(alert_key,severity,message,created_at,resolved_at) VALUES(?,?,?,?,?)",
                     (key, sev, msg, now - 3600, resolved))
    conn.execute("INSERT INTO alerts(alert_key,severity,message,created_at,resolved_at,acknowledged_by,acknowledged_at,note) "
                 "VALUES(?,?,?,?,?,?,?,?)",
                 ("auth_failures", "warning", "Intentos SSH fallidos repetidos desde 10.0.0.99",
                  now - 7200, now - 7000, "admin", now - 7100, "Origen identificado y bloqueado en el borde"))

    for i in range(0, 288):
        ts = now - (287 - i) * 300
        conn.execute("INSERT OR REPLACE INTO metrics_history(ts,load1,mem_avail_mb,disk_root,disk_homelab,"
                     "internet_ok,latency_ms,rx_bytes,tx_bytes) VALUES(?,?,?,?,?,?,?,?,?)",
                     (ts, round(0.4 + 0.35 * ((i % 24) / 24.0), 2), 14000 - (i % 48) * 12,
                      41 + (i % 7), None, 1, round(11 + (i % 13) * 0.7, 1),
                      10_000_000 + i * 240_000, 6_000_000 + i * 180_000))

    conn.execute("INSERT INTO audit_log(ts,username,action,target,detail,ip,result) VALUES(?,?,?,?,?,?,?)",
                 (now - 600, "admin", "login", "", "role=admin", "127.0.0.1", "ok"))
    conn.execute("INSERT INTO audit_log(ts,username,action,target,detail,ip,result) VALUES(?,?,?,?,?,?,?)",
                 (now - 500, "operator", "alert_ack", "1", "revisado en demo", "127.0.0.1", "ok"))
    conn.commit()
    conn.close()

    state = {
        "ts": now,
        "host": {
            "hostname": "demo-node", "uptime_s": 3 * 86400 + 7200, "load1": 0.62,
            "cpu_count": 4, "mem_total_mb": 16384, "mem_avail_mb": 11200,
            "disk_pct": {"root": 42},
        },
        "network": {
            "default_route": "default via 10.0.0.1 dev eth0",
            "interfaces": [{"name": "eth0", "mac": "02:00:00:00:00:21",
                            "addrs": ["10.0.0.10", "2001:db8::10"], "speed_mbps": 1000}],
            "tailscale": {"available": False},
        },
        "firewall": {"ufw_active": True, "rules_count": 12},
        "services": {"ufw": "active", "sshd": "active", "docker": "active", "fail2ban": "inactive"},
        "internet": {"ok": True, "http": 200, "latency_ms": 12.4, "url": "https://example.com/"},
        "ap": {"ssid": "", "stations": 0, "station_stats": []},
        "leases": [],
        "backups": {"restic_snapshots": {"demo": now - 40 * 3600}, "backup_dir_latest": now - 6 * 3600},
    }
    os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
    tmp = state_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False, indent=2, sort_keys=True)
    os.replace(tmp, state_path)


def _set_admin(db, password):
    if len(password) < 12:
        print("La contraseña debe tener al menos 12 caracteres", file=sys.stderr)
        return 2
    conn = noc_server.db_connect(db)
    noc_server.init_db(conn)
    conn.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?) "
                 "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash,role=excluded.role",
                 ("admin", noc_server.hash_password(password), "admin", int(time.time())))
    conn.commit()
    conn.close()
    return 0


def main():
    p = argparse.ArgumentParser(description="Genera datos DEMO ficticios para OpenNOC")
    p.add_argument("--data-dir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data"))
    p.add_argument("--force", action="store_true", help="regenera datos DEMO ya marcados")
    p.add_argument("--with-admin", action="store_true", help="crea el usuario admin leyendo la contraseña por stdin")
    args = p.parse_args()
    db = os.path.join(args.data_dir, "inventory.db")
    state = os.path.join(args.data_dir, "state.json")
    marker = os.path.join(args.data_dir, DEMO_MARKER)

    # Only a directory that we created can be overwritten, and only explicitly.
    if os.path.exists(db):
        if not os.path.exists(marker):
            print(f"{db} no está marcado como DEMO; no se sobrescribe. Usa otro directorio.", file=sys.stderr)
            return 1
        if not args.force:
            print(f"Ya existe un DEMO en {db}; usa --force para regenerarlo", file=sys.stderr)
            return 1

    os.makedirs(args.data_dir, exist_ok=True)
    seed(db, state)
    with open(marker, "w", encoding="utf-8") as fh:
        fh.write("directorio de datos DEMO generado por demo_seed.py\n")

    password = os.environ.get("OPENNOC_ADMIN_PASSWORD", "")
    if not password and args.with_admin:
        password = sys.stdin.readline().rstrip("\n")
    if password:
        rc = _set_admin(db, password)
        if rc:
            return rc
    else:
        print("Aviso: no se creó usuario admin (define OPENNOC_ADMIN_PASSWORD o usa --with-admin)",
              file=sys.stderr)
    print(f"demo ok db={db} state={state}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
