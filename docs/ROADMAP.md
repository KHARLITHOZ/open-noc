# Roadmap

## v1.0 (actual)

- Dashboard, inventario, alertas, SOC, firewall UFW, servicios, respaldos.
- Modo DEMO, instalación nativa y Docker Compose.

## v1.1 (actual)

- MFA TOTP opcional, modo DEMO aislado, agente con mutaciones desactivadas por defecto.
- Notificaciones salientes configurables (webhook + SMTP), sin servicios obligatorios.
- Exportación de informes en PDF además de CSV.
- Pruebas del agente con dobles de `systemctl`/`ufw`.

## v1.2

- Adaptadores opcionales para firewalls distintos de UFW (nftables, firewalld).
- Métricas por interfaz múltiple y detección de cambios de topología.

## Backlog

- Política de rotación de contraseñas y MFA obligatorio opcional por política.
- Soporte de PostgreSQL como almacenamiento alternativo.
- Empaquetado `.deb`/`.rpm` y unidad de instalación guiada.
