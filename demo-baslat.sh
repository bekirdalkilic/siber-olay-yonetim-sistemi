#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

KEY_FILE="$HOME/.config/siber-olay-demo/api_key"

if [[ ! -s "$KEY_FILE" ]]; then
    echo "HATA: Demo API anahtarı bulunamadı."
    exit 1
fi

export PGPASSFILE="$HOME/.pgpass_siber"
export DATABASE_URL="postgresql://siber_api@127.0.0.1:5432/siber_olay_yonetimi"
export API_KEY="$(cat "$KEY_FILE")"
export SECRET_KEY="$(.venv/bin/python -c 'import secrets; print(secrets.token_hex(32))')"
export AUTO_ASSIGN_ENABLED=true
export ANALYST_EVENTS_ENABLED=true

echo "Siber Olay Yönetimi başlatılıyor..."
exec .venv/bin/python -m flask --app src.api.app:create_app run \
    --host 127.0.0.1 --port 5000
