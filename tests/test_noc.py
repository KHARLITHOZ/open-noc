"""Unit tests for OpenNOC core logic (no network, no privileged calls)."""
import json
import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "backend"))

import noc_agent as ag  # noqa: E402
import noc_collector as col  # noqa: E402
import noc_server as srv  # noqa: E402

EXAMPLES = os.path.join(HERE, "..", "examples", "known_devices.example.json")


class CollectorTests(unittest.TestCase):
    def test_mac_normalization_rejects_garbage(self):
        self.assertEqual(col.norm_mac("02-00-00-00-00-11"), "02:00:00:00:00:11")
        self.assertEqual(col.norm_mac(" nonsense "), "")

    def test_neighbor_state_accepts_string_and_list(self):
        self.assertEqual(col.norm_neighbor_state("reachable"), "REACHABLE")
        self.assertEqual(col.norm_neighbor_state(["DELAY"]), "DELAY")
        self.assertEqual(col.norm_neighbor_state(None), "")

    def test_seed_known_and_alert_identity(self):
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "inventory.db")
            conn = col.open_db(db)
            col.seed_known(conn, col.load_known(EXAMPLES))
            rows = {r["mac"]: dict(r) for r in conn.execute("SELECT * FROM known_devices")}
            reservations = [dict(r) for r in conn.execute("SELECT * FROM reservations")]
            self.assertTrue(rows["02:00:00:00:00:21"]["authorized"])
            self.assertFalse(rows["02:00:00:00:00:41"]["authorized"])
            self.assertEqual(col.evaluate_alerts(rows, reservations, [
                {"mac": "02:00:00:00:00:21", "ip": "10.0.0.10", "segment": "LAN"}
            ], 1), [])
            alerts = col.evaluate_alerts(rows, reservations, [
                {"mac": "02:00:00:00:00:99", "ip": "10.0.0.88", "segment": "LAN"},
                {"mac": "02:00:00:00:00:21", "ip": "10.0.0.20", "segment": "LAN"},
            ], 1)
            keys = {a[0] for a in alerts}
            self.assertIn("new_device:02:00:00:00:00:99", keys)
            self.assertTrue(any(k.startswith("ip_change:02:00:00:00:00:21") for k in keys))
            self.assertTrue(any(k.startswith("ip_conflict:10.0.0.20") for k in keys))
            col.save_alert(conn, "a", "warning", "msg", 10, {"a"})
            col.save_alert(conn, "a", "warning", "msg", 11, {"a"})
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
            conn.close()


class ServerTests(unittest.TestCase):
    def test_password_hash_and_verify(self):
        stored = srv.hash_password("correct horse battery staple")
        self.assertTrue(srv.verify_password("correct horse battery staple", stored))
        self.assertFalse(srv.verify_password("wrong", stored))
        self.assertNotIn("correct horse", stored)

    def test_v3_schema_and_recommendations(self):
        with tempfile.TemporaryDirectory() as td:
            conn = srv.db_connect(os.path.join(td, "inventory.db"))
            srv.init_db(conn)
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({"users", "sessions", "audit_log", "firewall_proposals", "dns_proposals"} <= tables)
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(alerts)")}
            self.assertIn("acknowledged_by", cols)
            conn.close()
        previous = srv.CFG["wan_interface"]
        srv.CFG["wan_interface"] = "eth0"
        try:
            state = {"ts": int(time.time()), "network": {"interfaces": [{"name": "eth0", "speed_mbps": 100}]},
                     "services": {"ufw": "active"}, "internet": {"ok": True}, "backups": {"restic_snapshots": {}}}
            recs = srv.recommendations(state)
        finally:
            srv.CFG["wan_interface"] = previous
        self.assertTrue(any("100 Mb/s" in r["text"] for r in recs))

    def test_agent_input_validation(self):
        self.assertEqual(ag._valid_source("10.0.0.10/24"), "10.0.0.0/24")
        self.assertTrue(ag._valid_iface("eth0"))
        self.assertFalse(ag._valid_iface("bad iface"))


class ConfigTests(unittest.TestCase):
    def test_defaults_are_portable(self):
        import settings
        self.assertFalse(settings.DEFAULTS["dokploy"]["enabled"])
        self.assertEqual(settings.DEFAULTS["bind_host"], "127.0.0.1")
        self.assertEqual(settings.DEFAULTS["service_actions"], {})
        self.assertEqual(json.load(open(os.path.join(HERE, "..", "config", "open-noc.example.json")))["dokploy"]["enabled"], False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
