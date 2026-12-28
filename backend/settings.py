"""OpenNOC configuration: JSON file + environment overrides.

Every host-specific value lives here so the code stays portable. Precedence:
environment > config file > defaults. A missing config file is not an error.
"""
import json
import os

VERSION = "1.0.0"

DEFAULTS = {
    "data_dir": "/var/lib/open-noc",
    "config_dir": "/etc/open-noc",
    "bind_host": "127.0.0.1",
    "bind_port": 8088,
    "tls_cert": "",
    "tls_key": "",
    "cookie_secure": True,
    "agent_socket": "/run/open-noc/agent.sock",
    "agent_group": "open-noc",
    "ufw_backup_root": "/var/backups/open-noc/ufw",
    "managed_prefix": "OPENNOC:",
    "wan_interface": "",
    "ap_interface": "",
    "self_ip": "",
    "segments": {},
    "ap_segment": "AP",
    "dns_leases": "/var/lib/misc/dnsmasq.leases",
    "dns_conf": "/etc/dnsmasq.d/open-noc.conf",
    "internet_check_url": "https://example.com/",
    "monitored_services": ["ufw", "sshd", "docker"],
    "service_actions": {},
    "backup_timers": [],
    "backup_services": [],
    "critical_ports": [22],
    "disks": {"root": "/"},
    "restic_root": "",
    "backup_dir": "",
    "dokploy": {"enabled": False, "url": "", "key_file": ""},
}

ENV_MAP = {
    "OPENNOC_DATA_DIR": ("data_dir", str),
    "OPENNOC_HOST": ("bind_host", str),
    "OPENNOC_PORT": ("bind_port", int),
    "OPENNOC_TLS_CERT": ("tls_cert", str),
    "OPENNOC_TLS_KEY": ("tls_key", str),
    "OPENNOC_COOKIE_SECURE": ("cookie_secure", lambda v: v not in {"0", "false", "no"}),
    "OPENNOC_AGENT_SOCKET": ("agent_socket", str),
    "OPENNOC_WAN_INTERFACE": ("wan_interface", str),
    "OPENNOC_AP_INTERFACE": ("ap_interface", str),
    "OPENNOC_DOKPLOY_URL": ("dokploy.url", str),
    "OPENNOC_DOKPLOY_KEY_FILE": ("dokploy.key_file", str),
}


def _merge(base, extra):
    out = dict(base)
    for key, value in (extra or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def _set_path(cfg, dotted, value):
    node = cfg
    parts = dotted.split(".")
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value


def load():
    cfg = _merge(DEFAULTS, {})
    path = os.environ.get("OPENNOC_CONFIG", os.path.join(cfg["config_dir"], "config.json"))
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            cfg = _merge(cfg, data)
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        raise SystemExit(f"OpenNOC: configuración inválida en {path}: {type(exc).__name__}")
    for env, (target, convert) in ENV_MAP.items():
        if env in os.environ:
            _set_path(cfg, target, convert(os.environ[env]))
    return cfg


CFG = load()


def data_path(name):
    return os.path.join(CFG["data_dir"], name)
