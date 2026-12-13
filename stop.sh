#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
PID_FILE="$APP_DIR/data/server.pid"

if [ ! -f "$PID_FILE" ]; then
  pkill -f "rust-panel" && echo "[OK] Rust cPanel dihentikan." || echo "[INFO] Tidak ada proses berjalan."
  exit 0
fi

PID="$(cat "$PID_FILE")"
if kill -0 "$PID" 2>/dev/null; then
  kill -TERM "$PID"
  sleep 1
  if kill -0 "$PID" 2>/dev/null; then
    kill -KILL "$PID"
  fi
  echo "[OK] Rust cPanel (PID $PID) dihentikan."
fi
rm -f "$PID_FILE"
