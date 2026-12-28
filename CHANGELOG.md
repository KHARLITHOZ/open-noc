# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es/1.1.0/).
Versionado [SemVer](https://semver.org/lang/es/).

## [1.1.0] - 2026-12-28

### Corregido

- Gráfica del dashboard: los selectores `latency`/`load` ahora leen `latency_ms`/`load1`.
- Contador de alertas: cuenta solo alertas abiertas y se actualiza en cada vista.
- Banner crítico: se oculta al resolverse las alertas o al cambiar de vista.

### Añadido

- MFA TOTP opcional (pyotp) con anti-repetición y códigos de recuperación de un solo uso.
- Modo DEMO explícito y aislado, con directorio marcado y rechazo de sobrescritura.
- `allow_mutations`, `trusted_proxies`, `allow_insecure_http` y validación de configuración.
- `SO_PEERCRED` en el agente y temporales 0600 para validación DNS.
- Pruebas frontend reales (Node + DOM), de MFA, de configuración y de aislamiento DEMO.
- CI con análisis estático, pruebas, Gitleaks y Trivy sobre la imagen.
- Documentación `docs/MFA.md` y `docs/SECURITY_REVIEW.md`.

### Cambiado

- Imagen base a `python:3.12-alpine` con `apk upgrade` (0 HIGH/CRITICAL).
- La contraseña inicial del contenedor se escribe en `/data/.admin-password` (0600).
- TLS obligatorio fuera de loopback salvo permiso explícito.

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
