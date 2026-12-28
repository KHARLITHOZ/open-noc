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
OPENNOC_ADMIN_PASSWORD='clave-de-demo-123' python3 demo_seed.py --data-dir /tmp/open-noc-demo
OPENNOC_DEMO=1 OPENNOC_ALLOW_INSECURE_HTTP=1 OPENNOC_COOKIE_SECURE=0 \
  python3 noc_server.py --db /tmp/open-noc-demo/inventory.db --state /tmp/open-noc-demo/state.json
```

El generador crea `/tmp/open-noc-demo/.opennoc-demo`. Sin esa marca, OpenNOC se niega a
sobrescribir el directorio, incluso con `--force`.

`http://127.0.0.1:8088` → usuario `admin`, la contraseña indicada.

Regenerar los datos:

```bash
OPENNOC_ADMIN_PASSWORD='clave-de-demo-123' python3 demo_seed.py --data-dir /tmp/open-noc-demo --force
```

## Con Docker

```bash
docker compose up --build
```

Si no defines `OPENNOC_ADMIN_PASSWORD`, el contenedor genera una contraseña aleatoria
y la imprime una única vez en los logs (`docker compose logs opennoc`).

## Qué NO hace (verificado en pruebas)

- No abre sockets: ni agente Unix, ni Dokploy, ni Internet. Las pruebas fallan si se
  intenta una conexión.
- No ejecuta `systemctl`, `ufw`, `docker` ni lee `/proc`, `/sys` o leases.
- Rechaza UFW, servicios, respaldos y propuestas DNS con `403 demo`.
- No escribe en rutas del sistema: todo queda en el directorio `--data-dir`.

Los cambios permitidos son solo sobre la base sintética: iniciar sesión, reconocer o
cerrar alertas, editar el nombre/categoría de un dispositivo ficticio.

## Capturas

Añade tus capturas a `docs/captures/` (ignoradas por `.gitignore` salvo `.gitkeep`).
Recomendado: Dashboard, SOC Center y Firewall en modo DEMO, sin datos personales.
