#!/bin/sh
# Arranque de DOMINI en el laboratorio. Si no se definen SECRET_KEY o
# ADMIN_PASSWORD, se generan aleatorias en el primer arranque y se guardan en
# el volumen de datos (instance/.lab-secrets, permisos 600), de modo que se
# mantienen entre reinicios. No hay ninguna credencial fija en el repositorio.
set -e
SECRETS=/app/instance/.lab-secrets
if [ ! -s "$SECRETS" ]; then
  (umask 077 && python -c 'import secrets
print("LAB_SECRET_KEY=" + secrets.token_hex(32))
print("LAB_ADMIN_PASSWORD=" + secrets.token_urlsafe(18))' > "$SECRETS")
fi
. "$SECRETS"
export SECRET_KEY="${SECRET_KEY:-$LAB_SECRET_KEY}"
if [ -z "$ADMIN_PASSWORD" ]; then
  export ADMIN_PASSWORD="$LAB_ADMIN_PASSWORD"
  echo "================================================================"
  echo " DOMINI lab  ->  https://localhost:8443"
  echo " usuario: ${ADMIN_USERNAME:-admin}"
  echo " contraseña (generada, se conserva entre reinicios): $ADMIN_PASSWORD"
  echo "================================================================"
fi
python -c 'from pathlib import Path; from app import create_self_signed_cert; create_self_signed_cert(Path("certs"))'
exec gunicorn -w 1 --threads 4 --timeout 600 \
  --certfile certs/domini.crt --keyfile certs/domini.key -b 0.0.0.0:8443 app:app
