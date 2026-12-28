# Política de seguridad

## Versiones soportadas

Solo la última versión menor recibe correcciones de seguridad.

## Reportar una vulnerabilidad

No abras un issue público. Usa el reporte privado de vulnerabilidades de GitHub
("Security" → "Report a vulnerability") o escribe al mantenedor indicado en el
perfil del repositorio. Incluye:

- versión y sistema operativo,
- pasos de reproducción mínimos,
- impacto esperado,
- si es explotable sin autenticación.

Acuse de recibo en 72 h y plan de corrección en 7 días para hallazgos válidos.

## Modelo de amenazas

OpenNOC se ejecuta en una red privada y administra el host donde vive. Las
propiedades que intenta mantener:

1. **Sin acceso anónimo**: toda la API exige sesión; el login tiene rate limit.
2. **Acciones acotadas**: el agente solo acepta la allowlist configurada; no hay shell.
3. **Integridad de cambios**: firewall, servicios y respaldos exigen reautenticación y
   dejan copia previa y entrada de auditoría.
4. **Sin secretos en el repositorio**: configuración por entorno y archivos 0640.

## Fuera de alcance

- Hosts comprometidos a nivel root (el agente es root por diseño).
- Ataques de red entre el navegador y el panel sin TLS.
- MFA, SSO y federación de identidades (no implementados).
- Escaneo o explotación de terceros: el proyecto es defensivo.

## Buenas prácticas de despliegue

- Escucha en `127.0.0.1` y publica mediante VPN (WireGuard/Tailscale) o un proxy TLS.
- Mantén `cookie_secure: true` cuando sirvas HTTPS.
- Deja `service_actions` y `backup_services` vacías hasta necesitarlas.
- Revisa `audit_log` y rota la contraseña de admin periódicamente.
- Haz copia de `/var/lib/open-noc/inventory.db` antes de actualizar.
