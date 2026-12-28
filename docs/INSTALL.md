# Instalación

## 1. Requisitos

| Componente | Requisito |
|---|---|
| SO | Linux con systemd (probado en Arch Linux; cualquier distro con systemd sirve) |
| Python | ≥ 3.10, solo biblioteca estándar |
| Opcional | UFW, Docker, dnsmasq, `iw` (Wi-Fi), Dokploy |

No hay dependencias de Python que instalar ni `npm`.

## 2. Instalación nativa (modo completo)

```bash
sudo install -d -m 0755 /opt/open-noc
sudo install -d -m 0750 /etc/open-noc /var/lib/open-noc /var/backups/open-noc
sudo useradd --system --no-create-home --shell /usr/sbin/nologin open-noc
sudo groupadd --system open-noc 2>/dev/null || true
sudo usermod -aG open-noc open-noc

sudo cp backend/*.py /opt/open-noc/
sudo cp -r backend/web /opt/open-noc/
sudo cp config/open-noc.example.json /etc/open-noc/config.json

# Usuario administrador: la contraseña se lee por stdin (mín. 12 caracteres).
sudo -u open-noc python3 /opt/open-noc/noc_server.py \
  --db /var/lib/open-noc/inventory.db --create-user admin
```

Edita `/etc/open-noc/config.json` (ver [CONFIGURATION.md](CONFIGURATION.md)) y revisa
al menos `wan_interface`, `segments`, `disks`, `monitored_services` y `bind_host`.

Instala las unidades:

```bash
sudo cp config/systemd/*.service config/systemd/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now open-noc-agent.service open-noc-server.service
sudo systemctl enable --now open-noc-collector.timer
```

Comprueba:

```bash
curl -s http://127.0.0.1:8088/healthz
systemctl --failed --no-pager
```

### TLS (obligatorio fuera de loopback)

El servidor no arranca si escucha en una dirección no local sin TLS, salvo que
pongas `allow_insecure_http: true` de forma explícita. `trusted_proxies` define quién
puede enviar `X-Forwarded-For`.

### Certificado

Genera un certificado (autofirmado o de tu CA interna) y apunta `tls_cert`/`tls_key`
en la configuración:

```bash
sudo install -d -m 0750 /etc/open-noc/tls
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -keyout /etc/open-noc/tls/server.key -out /etc/open-noc/tls/server.crt \
  -subj "/CN=open-noc.local"
sudo chown -R root:open-noc /etc/open-noc/tls
sudo chmod 0640 /etc/open-noc/tls/server.key
```

Con TLS activo deja `cookie_secure: true`. HTTP solo se permite en loopback o con
`allow_insecure_http: true`; en ese caso `OPENNOC_COOKIE_SECURE=0` y nunca en producción.

### MFA (opcional)

```bash
pip install -r requirements-mfa.txt
```
Actívalo en **Auditoría → Seguridad de la cuenta**. Detalles en [MFA.md](MFA.md).

## 3. Instalación con Docker (modo DEMO / solo lectura)

```bash
cp .env.example .env
sed -i 's/^OPENNOC_ADMIN_PASSWORD=.*/OPENNOC_ADMIN_PASSWORD=una-clave-larga/' .env
docker compose up -d --build
```

El contenedor sirve el panel en `127.0.0.1:8088` con el conjunto DEMO. **No** puede
leer métricas reales del host ni ejecutar acciones de UFW/systemd: eso requiere el
agente nativo. Para monitorizar un host real usa la instalación nativa y, si quieres,
publica el panel detrás de tu proxy.

## 4. Actualización

```bash
sudo systemctl stop open-noc-server.service
sudo cp backend/*.py /opt/open-noc/ && sudo cp -r backend/web /opt/open-noc/
sudo cp config/systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start open-noc-server.service
```

La base de datos es SQLite y las migraciones de esquema son aditivas (`init_db` crea
columnas que falten al arrancar).

## 5. Recuperación

- Copia la base de datos antes de cambios grandes:
  `sudo cp /var/lib/open-noc/inventory.db /var/backups/open-noc/inventory-$(date +%F).db`
- Si el servidor no arranca, revisa `journalctl -u open-noc-server -n 100`.
- Para reiniciar credenciales:
  `sudo -u open-noc python3 /opt/open-noc/noc_server.py --db /var/lib/open-noc/inventory.db --create-user admin`
- Para reconstruir el estado, borra `state.json` y espera al colector (60 s).

## 6. Problemas frecuentes

| Síntoma | Causa habitual |
|---|---|
| `503 Estado del colector no disponible` | el timer no corrió: `systemctl list-timers open-noc-collector.timer` |
| Panel sin métricas del host | `wan_interface`/`segments` no coinciden con tus interfaces (`ip -br addr`) |
| Firewall en solo lectura | agente caído o `service_actions` vacío en la configuración |
| Login no persiste | `cookie_secure: true` sobre HTTP; usa HTTPS o desactívalo en local |
| Dispositivos todos "desconocidos" | edita `/etc/open-noc/known_devices.json` (formato en `examples/`) |
| Sin datos de Wi-Fi | `ap_interface` vacío o falta `iw` |
