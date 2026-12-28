# Modo DEMO

Objetivo: probar el panel completo sin datos reales, sin leer el host y sin tocar la red.

## Qué genera

- 5 dispositivos ficticios (rango de documentación `10.0.0.0/24`, MAC `02:00:…`).
- 288 puntos de métricas (24 h cada 5 min) y 5 alertas, una ya reconocida.
- Eventos de auditoría, reservas DHCP y respaldos simulados.
- `hostname: demo-node`, sin Tailscale, sin AP y sin Dokploy.

## Ejecutar

```bash
cd backend
python3 demo_seed.py --data-dir /tmp/open-noc-demo --admin-password 'clave-de-demo-123'
OPENNOC_COOKIE_SECURE=0 python3 noc_server.py \
  --db /tmp/open-noc-demo/inventory.db --state /tmp/open-noc-demo/state.json
```

`http://127.0.0.1:8088` → usuario `admin`, la contraseña indicada.

Regenerar los datos:

```bash
python3 demo_seed.py --data-dir /tmp/open-noc-demo --force --admin-password 'clave-de-demo-123'
```

## Con Docker

```bash
docker compose up --build
```

Si no defines `OPENNOC_ADMIN_PASSWORD`, el contenedor genera una contraseña aleatoria
y la imprime una única vez en los logs (`docker compose logs opennoc`).

## Qué NO hace

- No ejecuta `systemctl`, `ufw`, `docker` ni lee `/proc`, `/sys` o leases.
- No contacta Dokploy ni servicios externos.
- No escribe en rutas del sistema: todo queda en el directorio `--data-dir`.

## Capturas

Añade tus capturas a `docs/captures/` (ignoradas por `.gitignore` salvo `.gitkeep`).
Recomendado: Dashboard, SOC Center y Firewall en modo DEMO, sin datos personales.
