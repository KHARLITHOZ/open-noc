#!/bin/sh
set -eu

DATA="${OPENNOC_DATA_DIR:-/data}"
cd /app

if [ ! -f "$DATA/inventory.db" ]; then
  if [ -z "${OPENNOC_ADMIN_PASSWORD:-}" ]; then
    OPENNOC_ADMIN_PASSWORD="$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')"
    echo "OpenNOC: contraseña inicial generada para el usuario admin: $OPENNOC_ADMIN_PASSWORD"
    echo "OpenNOC: guárdala y cámbiala con: python3 noc_server.py --create-user admin"
  fi
  python3 demo_seed.py --data-dir "$DATA" --admin-password "$OPENNOC_ADMIN_PASSWORD"
fi

exec python3 noc_server.py --db "$DATA/inventory.db" --state "$DATA/state.json"
