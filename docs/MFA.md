# MFA (TOTP, opcional)

OpenNOC admite verificación en dos pasos por TOTP (RFC 6238) usando
[pyotp](https://github.com/pyauth/pyotp) (licencia MIT). Sin esa dependencia el
panel funciona igual y la API responde `503 mfa_unavailable` al intentar activar
MFA; nunca falla en silencio.

## Instalación

```bash
sudo pip install --break-system-packages -r requirements-mfa.txt
# o en un entorno del sistema:
sudo python3 -m venv /opt/open-noc/venv && sudo /opt/open-noc/venv/bin/pip install pyotp
```

Con el venv, ajusta `ExecStart` de `open-noc-server.service` para usar
`/opt/open-noc/venv/bin/python3`. Reinicia el servicio.

## Alta

1. Entra como `admin`.
2. La API exige reautenticación reciente (`/api/reauth`).
3. `POST /api/mfa/start` → `{secret, uri}` (secreto guardado en la base, aún inactivo).
4. Añade el secreto/URI en tu app TOTP.
5. `POST /api/mfa/enable` con `{"code": "123456"}` → activa y devuelve **10 códigos de
   recuperación** (solo se muestran una vez; en la base quedan como SHA-256).

Ejemplo con curl (sesión ya autenticada):

```bash
CSRF=$(curl -s -b cj http://127.0.0.1:8088/api/me | python3 -c 'import json,sys;print(json.load(sys.stdin)["csrf"])')
curl -s -b cj -X POST -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
     -d '{"password":"TU_CLAVE"}' http://127.0.0.1:8088/api/reauth
curl -s -b cj -X POST -H "X-CSRF-Token: $CSRF" http://127.0.0.1:8088/api/mfa/start
```

En la interfaz: **Auditoría → Seguridad de la cuenta → Activar MFA**.

## Login

1. Contraseña correcta → no se crea sesión; se emite un vale temporal de 5 minutos
   (`noc_mfa`, HttpOnly) y se muestra el formulario de código.
2. Código TOTP válido (±1 ventana de 30 s) → sesión.
3. Un código aceptado no se puede reutilizar: se guarda el contador usado.
4. 5 intentos fallidos invalidan el vale.

## Recuperación

- Cada código de recuperación sirve **una vez** y se marca como usado.
- Si pierdes el dispositivo y los códigos, como administrador del host puedes
  desactivar MFA desde la base de datos (acceso físico/root, decide tú el control):

```bash
sudo sqlite3 /var/lib/open-noc/inventory.db \
  "UPDATE users SET totp_enabled=0, totp_secret='', totp_last_counter=0 WHERE username='admin';
   DELETE FROM mfa_recovery WHERE username='admin';"
```

Después, cambia la contraseña con `--create-user` y vuelve a enrolar.

## Protección del secreto

- El secreto TOTP vive en la base SQLite (`/var/lib/open-noc`, 0640 root:open-noc).
- Protégelo como una credencial: copias cifradas, sin exportarlo a tickets ni logs.
- No se registra en `audit_log` ni en la API `/api/me`.
