#!/usr/bin/env bash
# Usage: ./tools/set_admin_password.sh 'new-password-at-least-12-chars'
set -euo pipefail
PW="${1:?Missing new password}"
if [ "${#PW}" -lt 12 ]; then
  echo "Password must be at least 12 characters"
  exit 1
fi
docker compose exec -T postgres psql -U siem -d siem -v pw="$PW" <<'SQL'
UPDATE users SET password_hash = crypt(:'pw', gen_salt('bf', 10)) WHERE email = 'admin@siem.local';
SQL
echo "Admin password updated."