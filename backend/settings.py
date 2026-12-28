"""OpenNOC configuration: JSON file + environment overrides.

Precedence: environment > config file > defaults. A missing config file is not
an error. Invalid values are rejected at load time; the process exits instead of
running with a partially understood configuration.
"""
import ipaddress
import json
import os

VERSION = "1.1.0"

DEFAULTS = {
    "data_dir": "/var/lib/open-noc",
    "config_dir": "/etc/open-noc",
    "bind_host": "127.0.0.1",
    "bind_port": 8088,
    "tls_cert": "",
    "tls_key": "",
    "cookie_secure": True,
    "allow_insecure_http": False,
    "trusted_proxies": [],
    "demo": False,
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
    "allow_mutations": False,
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
    "OPENNOC_ALLOW_INSECURE_HTTP": ("allow_insecure_http", lambda v: v in {"1", "true", "yes"}),
    "OPENNOC_DEMO": ("demo", lambda v: v in {"1", "true", "yes"}),
    "OPENNOC_AGENT_SOCKET": ("agent_socket", str),
    "OPENNOC_WAN_INTERFACE": ("wan_interface", str),
    "OPENNOC_AP_INTERFACE": ("ap_interface", str),
    "OPENNOC_DOKPLOY_URL": ("dokploy.url", str),
    "OPENNOC_DOKPLOY_KEY_FILE": ("dokploy.key_file", str),
}

DEMO_MARKER = ".opennoc-demo"
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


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


def _check(cfg, source):
    def fail(msg):
        raise SystemExit(f"OpenNOC: configuración inválida ({source}): {msg}")

    if not isinstance(cfg["bind_port"], int) or not 1 <= cfg["bind_port"] <= 65535:
        fail("bind_port fuera de rango")
    if not isinstance(cfg["segments"], dict):
        fail("segments debe ser un objeto {interfaz: etiqueta}")
    if not isinstance(cfg["disks"], dict):
        fail("disks debe ser un objeto {etiqueta: ruta}")
    for key in ("monitored_services", "backup_timers", "backup_services", "critical_ports", "trusted_proxies"):
        if not isinstance(cfg[key], list):
            fail(f"{key} debe ser una lista")
    if not isinstance(cfg["service_actions"], dict):
        fail("service_actions debe ser un objeto {unidad: [acciones]}")
    for unit, actions in cfg["service_actions"].items():
        if not isinstance(actions, list) or not set(actions) <= {"start", "stop", "restart"}:
            fail(f"service_actions[{unit}] solo admite start/stop/restart")
    for port in cfg["critical_ports"]:
        if not isinstance(port, int) or not 1 <= port <= 65535:
            fail("critical_ports contiene un puerto inválido")
    for proxy in cfg["trusted_proxies"]:
        try:
            ipaddress.ip_network(str(proxy), strict=False)
        except ValueError:
            fail(f"trusted_proxies: red inválida {proxy!r}")
    if not isinstance(cfg["dokploy"], dict):
        fail("dokploy debe ser un objeto")
    if not isinstance(cfg["managed_prefix"], str) or not cfg["managed_prefix"].strip():
        fail("managed_prefix no puede estar vacío")
    tls = bool(cfg["tls_cert"] and cfg["tls_key"])
    if not tls and cfg["bind_host"] not in LOOPBACK and not cfg["allow_insecure_http"]:
        fail("sin TLS el panel sólo puede escuchar en loopback; "
             "configura tls_cert/tls_key o allow_insecure_http=true de forma explícita")
    if cfg["demo"] and tls and not cfg["allow_insecure_http"]:
        pass  # demo over TLS is fine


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
    _check(cfg, path)
    return cfg


CFG = load()


def data_path(name):
    return os.path.join(CFG["data_dir"], name)
