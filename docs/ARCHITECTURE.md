# Arquitectura

```text
             ┌──────────────────────────── host Linux ────────────────────────────┐
             │                                                                    │
  navegador  │   open-noc-server (usuario open-noc, sin privilegios)              │
  (TLS) ─────┼──►  HTTP/HTTPS :8088  ──► SQLite /var/lib/open-noc/inventory.db    │
             │         │                        ▲                                 │
             │         │ Unix socket            │ escribe                         │
             │         ▼                        │                                 │
             │   open-noc-agent (root)     open-noc-collector (timer 60 s)        │
             │   allowlist: UFW, systemd,   lee /proc, ip, df, ufw, iw, tailscale  │
             │   backups, DNS test, Docker                                         │
             └────────────────────────────────────────────────────────────────────┘
```

## Componentes

| Componente | Archivo | Privilegios | Responsabilidad |
|---|---|---|---|
| Servidor web | `backend/noc_server.py` | usuario sin privilegios | UI, API, auth, auditoría |
| Agente | `backend/noc_agent.py` | root | operaciones de allowlist sobre el host |
| Colector | `backend/noc_collector.py` | oneshot sin privilegios | inventario y métricas cada 60 s |
| Configuración | `backend/settings.py` | — | JSON + entorno, sin valores del host |
| Frontend | `backend/web/` | — | HTML/CSS/JS sin dependencias |

## Flujo de datos

1. El colector lee estado local y escribe `state.json` + tablas en SQLite.
2. El servidor sirve el snapshot y las tablas; el frontend solo consume su propia API.
3. Las acciones sensibles viajan por el socket Unix al agente, que valida unidad,
   acción y parámetros contra la allowlist y deja copia previa cuando aplica.
4. Toda acción queda en `audit_log` con usuario, objetivo, IP y resultado.

## Modelo de seguridad

- Contraseñas con scrypt (`n=16384, r=8, p=1`), sal aleatoria por usuario.
- MFA TOTP opcional (pyotp, MIT) con anti-repetición por contador y códigos de
  recuperación de un solo uso almacenados como SHA-256.
- Sesiones: token aleatorio de 32 bytes; en base de datos solo su SHA-256.
- CSRF por formulario y por cabecera `X-CSRF-Token`; cookies `HttpOnly` + `SameSite=Strict`.
- Rate limit de login (6 fallos / 5 min por IP).
- RBAC `viewer < operator < admin`; reautenticación de 300 s para firewall, servicios y respaldos.
- El agente no expone shell: 12 operaciones fijas, validación de entrada y comentario
  de regla con prefijo configurable para no tocar reglas ajenas.
- El agente valida el cliente por `SO_PEERCRED` (root o grupo del agente) y todas las
  mutaciones requieren `allow_mutations: true`.
- El modo DEMO no abre sockets, no lee el host y rechaza acciones privilegiadas.
- Redacción: los errores del agente se devuelven truncados; los secretos nunca se
  registran ni se sirven por la API.

## Límites conocidos

- El agente depende de systemd y UFW: en otras plataformas el panel queda en solo lectura.
- La supervisión de ancho de banda por dispositivo requiere mirroring o hardware externo.
- El modo Docker sirve el conjunto DEMO; no ejecuta acciones privilegiadas.
- MFA es opcional: sin pyotp el panel queda solo con contraseña.
- Fuera de loopback se exige TLS salvo `allow_insecure_http` explícito.
