# OpenNOC

NOC/SOC monitoring for **your own or explicitly authorized infrastructure**.
No frontend dependencies, no cloud services, no telemetry.

[README en español](README.md)

## Features

- Dashboard with CPU, RAM, disks, network, latency and a 24 h history.
- Asset inventory with DHCP reservations and unknown-device detection.
- Defensive alerts: service down, new device, IP change, stale backups.
- SOC center with alert acknowledge/resolve, auth events and audit log.
- UFW firewall manager through proposals, reauthentication and pre-change backups.
- Service and backup supervision through an allowlisted systemd agent.
- **Optional** Dokploy (read-only API) and Docker integration.
- Optional TOTP MFA with single-use recovery codes.
- Isolated DEMO mode: no agent, no Dokploy, no host reads.

## Screenshots (DEMO mode)

![Dashboard](docs/captures/dashboard-demo.png)
![Device inventory](docs/captures/devices-demo.png)
![SOC center](docs/captures/soc-demo.png)

## Requirements

- Linux with systemd (agent and collector).
- Python ≥ 3.10, standard library only.
- UFW optional; Docker/Dokploy optional.

## Quick start (DEMO)

```bash
cd backend
OPENNOC_ADMIN_PASSWORD='change-this-password' python3 demo_seed.py --data-dir /tmp/open-noc-demo
OPENNOC_DEMO=1 OPENNOC_ALLOW_INSECURE_HTTP=1 OPENNOC_COOKIE_SECURE=0 \
  python3 noc_server.py --db /tmp/open-noc-demo/inventory.db --state /tmp/open-noc-demo/state.json
```

Open `http://127.0.0.1:8088` and sign in as `admin`.

With Docker:

```bash
cp .env.example .env    # set OPENNOC_ADMIN_PASSWORD
docker compose up -d --build
```

## Native install

See [docs/INSTALL.md](docs/INSTALL.md). In short: copy `backend/` to `/opt/open-noc`,
create the `open-noc` system user, edit `/etc/open-noc/config.json`, create the admin
user with `--create-user` (password read from stdin) and enable the units in
`config/systemd/`.

## Security model

scrypt password hashing, hashed session tokens, CSRF protection, RBAC, optional TOTP
MFA and mandatory reauthentication for destructive actions. TLS is required outside
loopback unless explicitly allowed. The privileged agent accepts only a fixed
allowlist configured by you. The server binds to `127.0.0.1` by default; put it behind
TLS and a private network before exposing it.

## Scope

OpenNOC is meant for infrastructure you own or are authorized to operate. It ships no
offensive capabilities and no third-party network scanning.

## License

MIT. See [LICENSE](LICENSE).
