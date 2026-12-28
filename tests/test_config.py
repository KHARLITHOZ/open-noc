"""Configuration validation must fail closed."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "backend"))

import settings  # noqa: E402


def config(**overrides):
    cfg = settings._merge(settings.DEFAULTS, overrides)
    return cfg


class ConfigValidationTests(unittest.TestCase):
    def test_defaults_are_safe(self):
        cfg = config()
        settings._check(cfg, "test")
        self.assertFalse(cfg["allow_mutations"])
        self.assertFalse(cfg["allow_insecure_http"])
        self.assertFalse(cfg["demo"])
        self.assertEqual(cfg["bind_host"], "127.0.0.1")
        self.assertFalse(cfg["dokploy"]["enabled"])

    def test_non_loopback_without_tls_is_rejected(self):
        cfg = config(bind_host="0.0.0.0")
        with self.assertRaises(SystemExit):
            settings._check(cfg, "test")
        cfg = config(bind_host="0.0.0.0", allow_insecure_http=True)
        settings._check(cfg, "test")

    def test_invalid_values_are_rejected(self):
        cases = [
            dict(bind_port=0),
            dict(segments=["eth0"]),
            dict(disks=["/"]),
            dict(service_actions={"sshd": ["rm"]}),
            dict(critical_ports=["22"]),
            dict(trusted_proxies=["no-es-una-red"]),
            dict(managed_prefix=" "),
        ]
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(SystemExit):
                    settings._check(config(**case), "test")

    def test_service_actions_accept_only_safe_verbs(self):
        settings._check(config(service_actions={"dnsmasq": ["restart", "start"]}), "test")


if __name__ == "__main__":
    unittest.main(verbosity=2)
