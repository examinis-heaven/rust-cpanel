#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$APP_DIR"

source "$HOME/.cargo/env" 2>/dev/null || true

echo "=== [1/3] Download aset frontend offline (xterm.js & Chart.js) ==="
mkdir -p static/js static/css data
curl -fsSL "https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.min.js" -o static/js/xterm.min.js \
  || curl -fsSL "https://cdn.jsdelivr.net/npm/xterm@5.3.0/lib/xterm.min.js" -o static/js/xterm.min.js
curl -fsSL "https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css" -o static/css/xterm.css \
  || curl -fsSL "https://cdn.jsdelivr.net/npm/xterm@5.3.0/css/xterm.css" -o static/css/xterm.css
curl -fsSL "https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.min.js" -o static/js/xterm-addon-fit.min.js \
  || curl -fsSL "https://cdn.jsdelivr.net/npm/xterm-addon-fit@0.8.0/lib/xterm-addon-fit.min.js" -o static/js/xterm-addon-fit.min.js
curl -fsSL "https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js" -o static/js/chart.umd.min.js

echo "=== [2/3] Compile binary Rust (release) ==="
cargo build --release

echo "=== [3/3] Cek setup admin ==="
if [ ! -f "data/users.json" ]; then
  if [ -t 0 ]; then
    ./target/release/rust-panel --setup
  else
    echo "[INFO] Mode non-interaktif: jalankan './target/release/rust-panel --setup' sebelum ./start.sh"
  fi
fi

echo "=== Selesai! Jalankan: ./start.sh ==="
