#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARTIFACT_DIR="${ARTIFACT_DIR:-$ROOT/artifacts/crosschain-btc-ltc-regtest}"
BTC_DATADIR="${BTC_DATADIR:-$ARTIFACT_DIR/bitcoin}"
LTC_DATADIR="${LTC_DATADIR:-$ARTIFACT_DIR/litecoin}"
BTC_RPC_PORT="${BTC_RPC_PORT:-18443}"
LTC_RPC_PORT="${LTC_RPC_PORT:-19444}"
RPC_USER="${RPC_USER:-user}"
RPC_PASS="${RPC_PASS:-pass}"

mkdir -p "$BTC_DATADIR" "$LTC_DATADIR" "$ARTIFACT_DIR"

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 1
  }
}

wait_rpc() {
  local chain="$1"
  local url="$2"
  cargo run -p ag-crosschain-demo --release -- wait-rpc \
    --rpc-url "$url" \
    --rpc-user "$RPC_USER" \
    --rpc-pass "$RPC_PASS"
  echo "$chain RPC ready at $url"
}

stop_daemons() {
  set +e
  bitcoin-cli -regtest -datadir="$BTC_DATADIR" -rpcuser="$RPC_USER" -rpcpassword="$RPC_PASS" -rpcport="$BTC_RPC_PORT" stop >/dev/null 2>&1
  litecoin-cli -regtest -datadir="$LTC_DATADIR" -rpcuser="$RPC_USER" -rpcpassword="$RPC_PASS" -rpcport="$LTC_RPC_PORT" stop >/dev/null 2>&1
}

require_cmd bitcoind
require_cmd bitcoin-cli
require_cmd litecoind
require_cmd litecoin-cli
require_cmd cargo

trap stop_daemons EXIT

bitcoind \
  -regtest \
  -daemon \
  -datadir="$BTC_DATADIR" \
  -server=1 \
  -listen=0 \
  -txindex=1 \
  -fallbackfee=0.0001 \
  -rpcuser="$RPC_USER" \
  -rpcpassword="$RPC_PASS" \
  -rpcport="$BTC_RPC_PORT"

litecoind \
  -regtest \
  -daemon \
  -datadir="$LTC_DATADIR" \
  -server=1 \
  -listen=0 \
  -txindex=1 \
  -fallbackfee=0.0001 \
  -rpcuser="$RPC_USER" \
  -rpcpassword="$RPC_PASS" \
  -rpcport="$LTC_RPC_PORT"

BTC_RPC_URL="http://127.0.0.1:$BTC_RPC_PORT"
LTC_RPC_URL="http://127.0.0.1:$LTC_RPC_PORT"

wait_rpc bitcoin "$BTC_RPC_URL"
wait_rpc litecoin "$LTC_RPC_URL"

cargo run -p ag-crosschain-demo --release -- smoke-litecoin \
  --rpc-url "$LTC_RPC_URL" \
  --rpc-user "$RPC_USER" \
  --rpc-pass "$RPC_PASS" \
  --out "$ARTIFACT_DIR/litecoin-smoke.json"

cargo run -p ag-crosschain-demo --release -- run \
  --mode losing \
  --profile cut-and-choose-batched \
  --btc-rpc-url "$BTC_RPC_URL" \
  --btc-rpc-user "$RPC_USER" \
  --btc-rpc-pass "$RPC_PASS" \
  --ltc-rpc-url "$LTC_RPC_URL" \
  --ltc-rpc-user "$RPC_USER" \
  --ltc-rpc-pass "$RPC_PASS" \
  --out "$ARTIFACT_DIR/losing.json"

cargo run -p ag-crosschain-demo --release -- run \
  --mode winning \
  --profile cut-and-choose-batched \
  --btc-rpc-url "$BTC_RPC_URL" \
  --btc-rpc-user "$RPC_USER" \
  --btc-rpc-pass "$RPC_PASS" \
  --ltc-rpc-url "$LTC_RPC_URL" \
  --ltc-rpc-user "$RPC_USER" \
  --ltc-rpc-pass "$RPC_PASS" \
  --out "$ARTIFACT_DIR/winning.json"

cargo run -p ag-crosschain-demo --release -- run \
  --mode dealer-abort \
  --profile cut-and-choose-batched \
  --btc-rpc-url "$BTC_RPC_URL" \
  --btc-rpc-user "$RPC_USER" \
  --btc-rpc-pass "$RPC_PASS" \
  --ltc-rpc-url "$LTC_RPC_URL" \
  --ltc-rpc-user "$RPC_USER" \
  --ltc-rpc-pass "$RPC_PASS" \
  --out "$ARTIFACT_DIR/dealer-abort.json"

echo "cross-chain demo artifacts written to $ARTIFACT_DIR"
