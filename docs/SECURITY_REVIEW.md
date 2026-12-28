# Revisión de seguridad — 2026-12-28

Alcance: copia aislada `~/Documents/open-noc-oss` (OpenNOC 1.1.0). No se modificó
CaidoPC. Comandos y versiones exactas para reproducir.

## Herramientas

| Herramienta | Versión | Uso |
|---|---|---|
| Python | 3.10 (CI) / 3.14.10 (local) | pruebas backend |
| Node.js | v26.13.0 | pruebas frontend reales |
| Ruff | 0.17.8 | análisis estático |
| Gitleaks | v8.30.1 | secretos (árbol + historial) |
| Trivy | 0.77.0 | imagen Docker |
| Docker | 29.10.1 | build y ejecución |

## Resultados

| Prueba | Comando | Resultado |
|---|---|---|
| Unitarias + integración | `python -m unittest discover -s tests` | 17 OK |
| Frontend (DOM real) | `node tests/frontend_test.js` | 6 OK |
| Estático | `ruff check backend tests` | 0 hallazgos |
| Secretos (árbol) | `gitleaks detect --no-git` | 0 |
| Secretos (historial) | `gitleaks detect` (2 commits) | 0 |
| Vulnerabilidades imagen | `trivy image --severity HIGH,CRITICAL` | **0** (Alpine + `apk upgrade`) |
| Compose | `docker compose config -q` | válido |
| Arranque limpio | `docker run` + `/healthz` | 200 |

### Nota sobre la imagen

La base `python:3.12-slim` (Debian) reportó **53 HIGH** en paquetes del sistema
(util-linux, perl, libc, libsqlite3). Se cambió a `python:3.12-alpine` con
`apk upgrade --no-cache`: **0 HIGH/CRITICAL**. No se añadieron exclusiones ni
`.trivyignore`.

## Controles implementados en 1.1.0

- Mutaciones del agente **desactivadas por defecto** (`allow_mutations: false`);
  la allowlist de servicios no habilita UFW ni acciones de systemd por sí sola.
- Verificación de identidad del cliente del socket (`SO_PEERCRED`): solo root o el
  grupo del agente.
- Validación de configuración al arrancar; error y salida si algo no cuadra.
- Archivos temporales con `mkstemp` (0600) para validación DNS.
- Modo DEMO explícito: sin sockets, sin Dokploy, sin lecturas del host; exige
  directorio marcado y rechaza sobrescribir datos no marcados.
- TLS obligatorio fuera de loopback salvo `allow_insecure_http` explícito.
- `X-Forwarded-For` solo se acepta desde `trusted_proxies`.
- MFA TOTP opcional con anti-repetición y códigos de recuperación de un solo uso.
- Contraseñas nunca en argv: `--create-user` lee por stdin; el contenedor escribe
  la clave generada en `/data/.admin-password` (0600) en lugar de los logs.

## Riesgos aceptados / pendientes

1. **Sin MFA obligatorio**: es opcional; un despliegue sin pyotp queda solo con
   contraseña. La política recomendada es activarlo.
2. **Agente root**: necesario para UFW/systemd; el límite es la allowlist, no la
   bajada de privilegios.
3. **Sin validación en VM desechable**: no hay imagen de VM disponible en el host
   (`/var/lib/machines` vacío). La instalación nativa systemd **no** se declara
   verificada en un sistema limpio; solo se validó el arranque del servidor, las
   pruebas y el contenedor.
4. **Imagen Docker = DEMO**: no monitoriza el host ni ejecuta acciones reales.
5. **SQLite local**: sin cifrado en reposo; depende de permisos y del disco.
6. **Certificado autofirmado**: válido para laboratorio; en producción usa tu CA.
7. **Sin auditoría externa**: este informe es autocontrol, no un pentest.

## Reproducir

```bash
pip install ruff pyotp
python -m unittest discover -s tests -v
node tests/frontend_test.js
ruff check backend tests
docker build -f docker/Dockerfile -t opennoc:dev .
docker save opennoc:dev -o /tmp/open-noc.tar
docker run --rm -v /tmp:/scan aquasec/trivy:latest image \
  --input /scan/open-noc.tar --severity HIGH,CRITICAL --exit-code 1
docker run --rm -v "$PWD:/repo" zricethezav/gitleaks:latest detect --source /repo --redact -v
```
