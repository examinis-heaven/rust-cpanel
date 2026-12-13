#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$APP_DIR"

BIN="$APP_DIR/target/release/rust-panel"
PID_FILE="$APP_DIR/data/server.pid"
LOG_FILE="$APP_DIR/data/server.log"

mkdir -p "$APP_DIR/data"

if [ ! -x "$BIN" ]; then
  echo "[ERROR] Binary belum di-compile. Jalankan ./install.sh terlebih dahulu."
  exit 1
fi

if [ ! -f "$APP_DIR/data/users.json" ]; then
  echo "[ERROR] Admin belum dibuat. Jalankan: $BIN --setup"
  exit 1
fi

if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "[INFO] Rust cPanel sudah berjalan (PID $(cat "$PID_FILE"))."
  exit 0
fi

nohup "$BIN" >> "$LOG_FILE" 2>&1 &
echo $! > "$PID_FILE"
sleep 1

if kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "[OK] Rust cPanel berjalan (PID $(cat "$PID_FILE"))"
  tail -n 5 "$LOG_FILE"
else
  echo "[ERROR] Gagal start. Cek log:"
  tail -n 20 "$LOG_FILE"
  exit 1
fi
