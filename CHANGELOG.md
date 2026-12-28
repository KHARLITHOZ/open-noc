# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es/1.1.0/).
Versionado [SemVer](https://semver.org/lang/es/).

## [1.0.0] - 2026-12-28

### Añadido

- Primera versión pública de OpenNOC.
- Dashboard con métricas de host, red, latencia e histórico de 24 h.
- Inventario de activos con reservas DHCP y detección de desconocidos.
- Centro SOC con alertas, reconocimiento, cierre y auditoría.
- Gestor de firewall UFW por propuestas con reautenticación y copia previa.
- Supervisor de servicios y respaldos mediante agente con allowlist.
- Integración opcional Dokploy (API de solo lectura) y Docker.
- Modo DEMO con datos sintéticos, sin acceso al host.
- Instalación nativa systemd y empaquetado Docker Compose.
- Documentación ES/EN, política de seguridad y pruebas automatizadas.

### Seguridad

- scrypt para contraseñas, tokens de sesión hasheados, CSRF, RBAC y rate limit.
- Escucha en `127.0.0.1` por defecto y cookies `Secure` cuando hay TLS.
- Allowlist vacía por defecto para acciones privilegiadas.
