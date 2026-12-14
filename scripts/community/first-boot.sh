#!/usr/bin/env bash
# Community first-boot: unique JWT + .env; force password change (FB-A-007/008).
# Safe to run on a community image. Do not run on the live HA lab unless ROOT is a copy.
set -euo pipefail
ROOT="${ROOT:-/home/swg/swg-project}"
USER_NAME="${SWG_OPERATOR_USER:-swg}"

mkdir -p "${ROOT}/config/jwt"
if [[ ! -s "${ROOT}/config/jwt/private.pem" ]]; then
  openssl genrsa -out "${ROOT}/config/jwt/private.pem" 2048
  openssl rsa -in "${ROOT}/config/jwt/private.pem" -pubout -out "${ROOT}/config/jwt/public.pem"
  chmod 600 "${ROOT}/config/jwt/private.pem"
  echo "generated JWT keypair"
fi

if [[ ! -f "${ROOT}/.env" ]]; then
  if [[ -f "${ROOT}/.env.example" ]]; then
    cp -a "${ROOT}/.env.example" "${ROOT}/.env"
  else
    touch "${ROOT}/.env"
  fi
  rand() { openssl rand -base64 24 | tr -d '\n'; }
  {
    echo "REDIS_PASSWORD=$(rand)"
    echo "MONGODB_ROOT_PASSWORD=$(rand)"
    echo "KEYCLOAK_ADMIN_PASSWORD=$(rand)"
    echo "GF_SECURITY_ADMIN_PASSWORD=$(rand)"
    echo "FAIL_OPEN=false"
    echo "EMAIL_FAIL_OPEN_ENABLED=0"
  } >> "${ROOT}/.env"
  chmod 600 "${ROOT}/.env"
  echo "generated .env from examples + random secrets"
fi

if id "${USER_NAME}" >/dev/null 2>&1; then
  chage -d 0 "${USER_NAME}" 2>/dev/null || true
  echo "forced password aging for ${USER_NAME}"
fi
echo "first-boot: done"
