#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="${STATE_DIR:-$HOME/Library/Application Support/ag-crosschain-testnet}"
BTC_DATADIR="${BTC_DATADIR:-$STATE_DIR/bitcoin-testnet4}"
LTC_DATADIR="${LTC_DATADIR:-$STATE_DIR/litecoin-testnet}"
BTC_RPC_PORT="${BTC_RPC_PORT:-48342}"
LTC_RPC_PORT="${LTC_RPC_PORT:-19332}"
RPC_USER="${RPC_USER:-user}"
RPC_PASS="${RPC_PASS:-pass}"
BTC_WALLET="${BTC_WALLET:-ag-crosschain-btc-testnet4}"
LTC_WALLET="${LTC_WALLET:-ag-crosschain-ltc-testnet}"
OUT="${OUT:-$ROOT/artifacts/crosschain-public-testnet/funding-addresses.json}"

mkdir -p "$BTC_DATADIR" "$LTC_DATADIR" "$(dirname "$OUT")"

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 1
  }
}

require_cmd bitcoind
require_cmd bitcoin-cli
require_cmd litecoind
require_cmd litecoin-cli
require_cmd cargo

if ! bitcoin-cli -testnet4 -datadir="$BTC_DATADIR" -rpcuser="$RPC_USER" -rpcpassword="$RPC_PASS" -rpcport="$BTC_RPC_PORT" getblockchaininfo >/dev/null 2>&1; then
  bitcoind \
    -testnet4 \
    -daemon \
    -datadir="$BTC_DATADIR" \
    -server=1 \
    -listen=0 \
    -fallbackfee=0.0001 \
    -rpcuser="$RPC_USER" \
    -rpcpassword="$RPC_PASS" \
    -rpcport="$BTC_RPC_PORT"
fi

if ! litecoin-cli -testnet -datadir="$LTC_DATADIR" -rpcuser="$RPC_USER" -rpcpassword="$RPC_PASS" -rpcport="$LTC_RPC_PORT" getblockchaininfo >/dev/null 2>&1; then
  litecoind \
    -testnet \
    -daemon \
    -datadir="$LTC_DATADIR" \
    -server=1 \
    -listen=0 \
    -fallbackfee=0.0001 \
    -rpcuser="$RPC_USER" \
    -rpcpassword="$RPC_PASS" \
    -rpcport="$LTC_RPC_PORT"
fi

cargo run -p ag-crosschain-demo --release -- wait-rpc \
  --network bitcoin-testnet4 \
  --rpc-url "http://127.0.0.1:$BTC_RPC_PORT" \
  --rpc-user "$RPC_USER" \
  --rpc-pass "$RPC_PASS" \
  --wallet "$BTC_WALLET" \
  --bootstrap-blocks 0 \
  --confirmations 0

cargo run -p ag-crosschain-demo --release -- wait-rpc \
  --network litecoin-testnet \
  --rpc-url "http://127.0.0.1:$LTC_RPC_PORT" \
  --rpc-user "$RPC_USER" \
  --rpc-pass "$RPC_PASS" \
  --wallet "$LTC_WALLET" \
  --bootstrap-blocks 0 \
  --confirmations 0

cargo run -p ag-crosschain-demo --release -- funding-addresses \
  --network public-testnet \
  --btc-rpc-url "http://127.0.0.1:$BTC_RPC_PORT" \
  --btc-rpc-user "$RPC_USER" \
  --btc-rpc-pass "$RPC_PASS" \
  --btc-wallet "$BTC_WALLET" \
  --ltc-rpc-url "http://127.0.0.1:$LTC_RPC_PORT" \
  --ltc-rpc-user "$RPC_USER" \
  --ltc-rpc-pass "$RPC_PASS" \
  --ltc-wallet "$LTC_WALLET" \
  --out "$OUT"

echo "funding addresses written to $OUT"
