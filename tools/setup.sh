#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if [ ! -f .env ]; then
  cp .env.example .env
  sed -i "s/^JWT_SECRET=.*/JWT_SECRET=$(openssl rand -hex 32)/" .env
  echo "Created .env with a random JWT_SECRET"
fi

chmod 755 db
chmod 644 db/*.sql

docker compose up -d --build

echo "Waiting for services to become healthy..."
ready=0
for i in $(seq 1 60); do
  if curl -sf localhost:8000/health >/dev/null && curl -sf localhost:8001/health >/dev/null; then
    ready=1
    break
  fi
  sleep 2
done
if [ "$ready" -ne 1 ]; then
  echo "Timed out. Check: docker compose ps && docker compose logs --tail 30"
  exit 1
fi
echo "Ready: dashboard at http://localhost:8001"

if [ ! -d tests/integration/.venv ]; then
  python3 -m venv tests/integration/.venv
  tests/integration/.venv/bin/pip install -q pytest requests websockets redis "psycopg[binary]"
fi
echo "Run tests: cd tests/integration && source .venv/bin/activate && pytest -v"