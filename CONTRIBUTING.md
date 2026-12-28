# Contribuir

## Flujo

1. Abre un issue describiendo el problema o la propuesta antes de cambios grandes.
2. Haz fork y trabaja en una rama corta (`fix/collector-ip`, `feat/demo-metrics`).
3. Mantén el alcance mínimo: sin dependencias nuevas si la biblioteca estándar basta.
4. Añade o ajusta pruebas en `tests/` (sin red y sin privilegios).
5. Ejecuta `python3 -m unittest discover -s tests -v` antes de abrir el PR.
6. Describe en el PR qué cambia, por qué y cómo lo verificaste.

## Estilo

- Python 3.10+, biblioteca estándar, sin frameworks.
- Frontend: HTML/CSS/JS sin compilación ni dependencias.
- Comentarios solo para el "por qué"; el código debe explicarse solo.
- Textos de interfaz en español; documentación principal bilingüe (ES/EN).

## Seguridad

- Nunca incluyas IPs, MACs, dominios, nombres de host ni credenciales reales.
  Usa rangos de documentación (`10.0.0.0/24`, `192.0.2.0/24`, `2001:db8::/32`).
- No añadas datos de `/var/lib`, `/etc` o `/proc` como fixtures.
- Si tocas autenticación, permisos o el agente, actualiza `SECURITY.md` y las pruebas.

## Licencia

Al contribuir aceptas que tu aporte se publique bajo la licencia MIT del proyecto.
