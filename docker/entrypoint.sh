#!/bin/sh
set -eu

DATA="${OPENNOC_DATA_DIR:-/data}"
cd /app

if [ ! -f "$DATA/inventory.db" ]; then
  PASSFILE="$DATA/.admin-password"
  if [ -z "${OPENNOC_ADMIN_PASSWORD:-}" ]; then
    OPENNOC_ADMIN_PASSWORD="$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')"
    (umask 077; printf '%s\n' "$OPENNOC_ADMIN_PASSWORD" > "$PASSFILE")
    echo "OpenNOC: contraseña inicial generada en $PASSFILE (0600). Cámbiala tras el primer acceso."
  fi
  export OPENNOC_ADMIN_PASSWORD
  python3 demo_seed.py --data-dir "$DATA"
fi

exec python3 noc_server.py --db "$DATA/inventory.db" --state "$DATA/state.json"
