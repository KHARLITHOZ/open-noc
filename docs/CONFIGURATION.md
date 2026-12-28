# Configuración

Precedencia: **variable de entorno > `/etc/open-noc/config.json` > valores por defecto**.
El archivo se elige con `OPENNOC_CONFIG`. Si no existe, se usan los valores por defecto.

Plantilla completa: [`config/open-noc.example.json`](../config/open-noc.example.json).

| Clave | Tipo | Defecto | Uso |
|---|---|---|---|
| `data_dir` | str | `/var/lib/open-noc` | base de datos y `state.json` |
| `config_dir` | str | `/etc/open-noc` | ubicación de `config.json` y `known_devices.json` |
| `bind_host` | str | `127.0.0.1` | dirección de escucha |
| `bind_port` | int | `8088` | puerto |
| `tls_cert` / `tls_key` | str | vacío | activa HTTPS si ambos tienen valor |
| `cookie_secure` | bool | `true` | marca `Secure` en cookies; desactivar solo en HTTP local |
| `allow_insecure_http` | bool | `false` | permite HTTP fuera de loopback; obligatorio explicarlo |
| `trusted_proxies` | list | `[]` | redes que pueden enviar `X-Forwarded-For` |
| `demo` | bool | `false` | modo DEMO: sin agente, sin Dokploy, sin host |
| `allow_mutations` | bool | `false` | habilita UFW/systemd/respaldos en el agente |
| `agent_socket` | str | `/run/open-noc/agent.sock` | socket del agente |
| `agent_group` | str | `open-noc` | grupo con acceso al socket |
| `ufw_backup_root` | str | `/var/backups/open-noc/ufw` | copias previas de UFW |
| `managed_prefix` | str | `OPENNOC:` | prefijo de comentario de reglas gestionadas |
| `wan_interface` | str | vacío | interfaz principal (métricas, topología) |
| `ap_interface` | str | vacío | interfaz Wi-Fi AP (opcional) |
| `self_ip` | str | vacío | IP propia a registrar; si vacío se detecta |
| `segments` | obj | `{}` | `{"eth0": "LAN"}`: interfaz → etiqueta de segmento |
| `ap_segment` | str | `AP` | etiqueta del segmento inalámbrico |
| `dns_leases` | str | `/var/lib/misc/dnsmasq.leases` | leases DHCP (opcional) |
| `dns_conf` | str | `/etc/dnsmasq.d/open-noc.conf` | configuración DNS mostrada |
| `internet_check_url` | str | `https://example.com/` | prueba de conectividad |
| `monitored_services` | list | `["ufw","sshd","docker"]` | unidades systemd vigiladas |
| `service_actions` | obj | `{}` | `{"dnsmasq": ["restart"]}`: acciones permitidas |
| `backup_timers` | list | `[]` | timers de respaldo mostrados |
| `backup_services` | list | `[]` | servicios de respaldo ejecutables desde el panel |
| `critical_ports` | list | `[22]` | puertos que nunca se borran como regla gestionada |
| `disks` | obj | `{"root": "/"}` | `{"root": "/", "datos": "/srv/data"}` |
| `restic_root` | str | vacío | raíz con snapshots restic (solo lectura) |
| `backup_dir` | str | vacío | directorio de copias más reciente |
| `dokploy.enabled` | bool | `false` | activa el panel Cloud |
| `dokploy.url` | str | vacío | URL base de Dokploy |
| `dokploy.key_file` | str | vacío | archivo con la API key de **solo lectura** |

## Variables de entorno

`OPENNOC_CONFIG`, `OPENNOC_DATA_DIR`, `OPENNOC_HOST`, `OPENNOC_PORT`,
`OPENNOC_TLS_CERT`, `OPENNOC_TLS_KEY`, `OPENNOC_COOKIE_SECURE`,
`OPENNOC_AGENT_SOCKET`, `OPENNOC_WAN_INTERFACE`, `OPENNOC_AP_INTERFACE`,
`OPENNOC_DOKPLOY_URL`, `OPENNOC_DOKPLOY_KEY_FILE`.

## Allowlist del agente

`service_actions` y `backup_services` están **vacías por defecto**, y además
`allow_mutations` es `false`: ninguna acción de UFW, systemd o respaldo se ejecuta
hasta que actives explícitamente ambas cosas. La allowlist de servicios por sí sola
no abre el firewall. Cada entrada debe ser explícita:

```json
"service_actions": { "dnsmasq": ["restart"] },
"backup_services": ["open-noc-backup.service"],
"backup_timers": ["open-noc-backup.timer"]
```

El agente acepta como máximo `start`, `stop` y `restart` sobre las unidades listadas y
`systemctl start` sobre los servicios de respaldo listados.

## Inventario

`known_devices.json` vive junto a la configuración. Formato en
[`examples/known_devices.example.json`](../examples/known_devices.example.json).
Los dispositivos no listados aparecen como `pending`/`unknown` y generan alerta; nunca
se bloquean automáticamente.
