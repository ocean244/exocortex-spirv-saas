#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v docker >/dev/null 2>&1; then
    printf '[ERR] Docker not installed. Install via: curl -fsSL https://get.docker.com | sh\n' >&2
    exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
    printf '[ERR] Docker Compose v2 plugin not available.\n' >&2
    exit 1
fi

if [ ! -f .env ]; then
    cp .env.example .env
    chmod 600 .env
    python3 - .env << 'PY_GEN_ENV'
import base64
import os
import secrets
import sys
import tempfile

env_path = sys.argv[1]
with open(env_path, "r", encoding="utf-8") as f:
    txt = f.read()

txt = txt.replace(
    "POSTGRES_PASSWORD=REPLACE_WITH_OPENSSL_RAND_HEX_32",
    "POSTGRES_PASSWORD=" + secrets.token_hex(24),
    1,
)
txt = txt.replace(
    "ADMIN_TOKEN=REPLACE_WITH_OPENSSL_RAND_HEX_32",
    "ADMIN_TOKEN=" + secrets.token_hex(32),
    1,
)
txt = txt.replace(
    "CLAIM_ENCRYPTION_KEY=REPLACE_WITH_HIGH_ENTROPY_SECRET_OR_FERNET_KEY",
    "CLAIM_ENCRYPTION_KEY=" + base64.urlsafe_b64encode(os.urandom(32)).decode("ascii"),
    1,
)

parent = os.path.dirname(os.path.abspath(env_path))
fd, tmp = tempfile.mkstemp(prefix=".env_", dir=parent)
try:
    with os.fdopen(fd, "wb") as f:
        f.write(txt.encode("utf-8"))
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, env_path)
except Exception:
    if os.path.exists(tmp):
        os.unlink(tmp)
    raise
print("[ENV_GENERATED] Secrets populated in .env (chmod 600).")
PY_GEN_ENV
    printf '[ACTION_REQUIRED] Edit .env to set DOMAIN, ACME_EMAIL, PUBLIC_BASE_URL, and Stripe/Lemon Squeezy keys, then re-run ./deploy_vps.sh\n'
    exit 0
fi

DOMAIN_VAL="$(grep -E '^DOMAIN=' .env | head -n1 | cut -d= -f2-)"
if [ -z "${DOMAIN_VAL}" ] || [ "${DOMAIN_VAL}" = "spirv-audit.example.com" ]; then
    printf '[ERR] Set your real DOMAIN and PUBLIC_BASE_URL in .env before starting Caddy TLS.\n' >&2
    exit 1
fi

docker compose config -q
docker compose up -d --build
docker compose exec -T api python3 -m unittest tests/test_saas_e2e.py

printf '[VPS_LIVE] https://%s/health\n' "${DOMAIN_VAL}"
curl -fsS --retry 10 --retry-delay 2 "https://${DOMAIN_VAL}/health"
printf '\n'
