# OpenNOC

Panel de monitorización NOC/SOC para **infraestructura propia o expresamente autorizada**.
Sin dependencias externas de frontend, sin servicios en la nube y sin telemetría.

[English README](README.en.md)

## Qué incluye

- Dashboard con CPU, RAM, discos, red, latencia e histórico de 24 h.
- Inventario de activos con reservas DHCP y detección de dispositivos desconocidos.
- Alertas defensivas: servicio caído, dispositivo nuevo, cambio de IP, respaldos vencidos.
- Centro SOC con reconocimiento/cierre de alertas, eventos de autenticación y auditoría.
- Gestor de firewall UFW por propuestas con reautenticación y copia previa.
- Supervisor de servicios y de respaldos (systemd) mediante agente con allowlist.
- Integración **opcional** con Dokploy (API de solo lectura) y Docker.
- MFA TOTP opcional con códigos de recuperación de un solo uso.
- Modo DEMO aislado: sin agent, sin Dokploy y sin lecturas del host.

## Capturas (modo DEMO)

![Dashboard](docs/captures/dashboard-demo.png)
![Inventario de dispositivos](docs/captures/devices-demo.png)
![SOC Center](docs/captures/soc-demo.png)

## Requisitos

- Linux con systemd (para el agente y el colector).
- Python ≥ 3.10, solo biblioteca estándar.
- UFW opcional; Docker/Dokploy opcionales.

## Arranque rápido (DEMO, 2 minutos)

```bash
cd backend
OPENNOC_ADMIN_PASSWORD='cambia-esta-clave' python3 demo_seed.py --data-dir /tmp/open-noc-demo
OPENNOC_DEMO=1 OPENNOC_ALLOW_INSECURE_HTTP=1 OPENNOC_COOKIE_SECURE=0 \
  python3 noc_server.py --db /tmp/open-noc-demo/inventory.db --state /tmp/open-noc-demo/state.json
```

Abre `http://127.0.0.1:8088`, entra con `admin` y la contraseña que elegiste.
El demo no lee el host ni contacta la red.

Con Docker:

```bash
cp .env.example .env    # define OPENNOC_ADMIN_PASSWORD
docker compose up -d --build
```

## Instalación nativa

Ver [docs/INSTALL.md](docs/INSTALL.md). Resumen:

```bash
sudo install -d -m 0750 /opt/open-noc /etc/open-noc /var/lib/open-noc
sudo useradd --system --no-create-home --shell /usr/sbin/nologin open-noc
sudo cp backend/*.py /opt/open-noc/ && sudo cp -r backend/web /opt/open-noc/
sudo cp config/open-noc.example.json /etc/open-noc/config.json
sudo python3 /opt/open-noc/noc_server.py --create-user admin   # pide contraseña por stdin
```

Después ajusta `config.json`, instala las unidades de `config/systemd/` y habilita
`open-noc-agent`, `open-noc-server` y `open-noc-collector.timer`.

## Documentación

| Documento | Contenido |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | Instalación, actualización, recuperación, problemas |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Todas las claves de configuración |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Componentes, flujo de datos y modelo de seguridad |
| [docs/DEMO.md](docs/DEMO.md) | Modo demostración |
| [docs/DOKPLOY.md](docs/DOKPLOY.md) | Despliegue opcional con Dokploy |
| [docs/MFA.md](docs/MFA.md) | Verificación en dos pasos |
| [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | Revisión de seguridad y resultados |
| [SECURITY.md](SECURITY.md) | Política de seguridad y reporte de vulnerabilidades |

## Seguridad

- Autenticación con scrypt, sesiones con token hasheado, CSRF y RBAC (`viewer`/`operator`/`admin`).
- MFA TOTP opcional; TLS obligatorio fuera de loopback salvo permiso explícito.
- Reautenticación obligatoria para acciones destructivas (firewall, servicios, respaldos).
- El agente privilegiado no acepta comandos libres: solo una allowlist por configuración.
- Secretos por entorno o archivos con permisos restringidos; nunca en el repositorio.
- Escucha en `127.0.0.1` por defecto. Expón el panel solo tras TLS y una red privada.

## Alcance y uso responsable

OpenNOC está pensado para administrar **tu propia infraestructura** o la que tengas
autorización explícita de operar. No incluye capacidades ofensivas ni escaneo de redes
de terceros.

## Licencia

MIT. Ver [LICENSE](LICENSE).
