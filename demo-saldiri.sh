#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

KEY_FILE="$HOME/.config/siber-olay-demo/api_key"
LOG_FILE="$HOME/.config/siber-olay-demo/nft_sunum_20261208.log"

if [[ ! -s "$KEY_FILE" || ! -s "$LOG_FILE" ]]; then
    echo "HATA: Demo API anahtarı veya log dosyası bulunamadı."
    exit 1
fi

API_KEY="$(cat "$KEY_FILE")" \
.venv/bin/python -m src.nft_ajan \
    --log "$LOG_FILE" \
    --yil 2026 \
    --cihaz-adi demo-fw-01 \
    --saat-dilimi Europe/Istanbul \
    --api-url http://127.0.0.1:5000 \
    "$@"
