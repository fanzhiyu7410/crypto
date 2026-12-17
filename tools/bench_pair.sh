#!/usr/bin/env bash
# 同口径对照：固定 bulk + min_sec，先后跑 OpenSSL 与 cryptolib。
# 用法: ./tools/bench_pair.sh [bulk_bytes] [min_sec]
# macOS：优先 Homebrew openssl@4（系统 /usr/bin/openssl 多为 LibreSSL）。
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

bulk="${1:-67108864}"
min_sec="${2:-3.0}"

if [[ -x /opt/homebrew/opt/openssl@4/bin/openssl ]]; then
  export PATH="/opt/homebrew/opt/openssl@4/bin:$PATH"
  export OpenSSL_ROOT="/opt/homebrew/opt/openssl@4"
  export OPENSSL_ROOT_DIR="$OpenSSL_ROOT"
elif [[ -x /usr/local/opt/openssl@3/bin/openssl ]]; then
  export PATH="/usr/local/opt/openssl@3/bin:$PATH"
  export OpenSSL_ROOT="/usr/local/opt/openssl@3"
  export OPENSSL_ROOT_DIR="$OpenSSL_ROOT"
fi

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  ${OpenSSL_ROOT:+-DOpenSSL_ROOT="$OpenSSL_ROOT"} \
  ${OPENSSL_ROOT_DIR:+-DOPENSSL_ROOT_DIR="$OPENSSL_ROOT_DIR"} >/dev/null
cmake --build build --config Release --target bench_hw bench_openssl -j "$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"

hw=build/examples/bench_hw
ossl=build/examples/bench_openssl
mkdir -p build

echo "=== pair: bulk=$bulk min_sec=$min_sec ==="
echo "NOTE: 请空载运行；macOS -Pin 为 QoS=USER_INTERACTIVE"
if [[ -x "$ossl" ]]; then
  "$ossl" "$bulk" "$min_sec" -Pin 2>&1 | tee build/bench_openssl_out.txt
else
  echo "bench_openssl not built (OpenSSL not found). Only cryptolib."
fi
"$hw" "$bulk" "$min_sec" -Pin 2>&1 | tee build/bench_out.txt
echo "Wrote build/bench_openssl_out.txt and build/bench_out.txt"
