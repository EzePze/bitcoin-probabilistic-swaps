#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATADIR="${AG_BITCOIN_TESTNET4_DATADIR:-$ROOT_DIR/artifacts/bitcoin-testnet4}"
RPC_MODE="${AG_BITCOIN_TESTNET4_RPC_MODE:-cookie}"
RPC_USER="${AG_BITCOIN_TESTNET4_RPC_USER:-user}"
RPC_PASS="${AG_BITCOIN_TESTNET4_RPC_PASS:-pass}"
PRUNE_MIB="${AG_BITCOIN_TESTNET4_PRUNE_MIB:-550}"
FALLBACK_FEE="${AG_BITCOIN_TESTNET4_FALLBACK_FEE:-0.0002}"

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  cat <<'EOF'
Usage: ./scripts/start-bitcoin-core-testnet4.sh

Starts a local Bitcoin Core testnet4 node for the public AG demo flow.

Environment variables:
  BITCOIN_CORE_BIN                  Override the Bitcoin Core binary path.
  AG_BITCOIN_TESTNET4_DATADIR       Data directory. Default: artifacts/bitcoin-testnet4
  AG_BITCOIN_TESTNET4_RPC_MODE      cookie or userpass. Default: cookie
  AG_BITCOIN_TESTNET4_RPC_USER      RPC username when RPC mode is userpass.
  AG_BITCOIN_TESTNET4_RPC_PASS      RPC password when RPC mode is userpass.
  AG_BITCOIN_TESTNET4_PRUNE_MIB     Prune target in MiB. Default: 550
  AG_BITCOIN_TESTNET4_FALLBACK_FEE  Fallback fee rate. Default: 0.0002
EOF
  exit 0
fi

find_binary() {
  if [[ -n "${BITCOIN_CORE_BIN:-}" ]]; then
    echo "$BITCOIN_CORE_BIN"
    return 0
  fi
  if command -v bitcoind >/dev/null 2>&1; then
    command -v bitcoind
    return 0
  fi
  if [[ -x "/Applications/Bitcoin Core.app/Contents/MacOS/Bitcoin-Qt" ]]; then
    echo "/Applications/Bitcoin Core.app/Contents/MacOS/Bitcoin-Qt"
    return 0
  fi
  echo "Could not find bitcoind or Bitcoin-Qt. Set BITCOIN_CORE_BIN to a Bitcoin Core binary." >&2
  return 1
}

BIN="$(find_binary)"
mkdir -p "$DATADIR"

ARGS=(
  -server=1
  -testnet4=1
  -datadir="$DATADIR"
  -prune="$PRUNE_MIB"
  -fallbackfee="$FALLBACK_FEE"
  -rpcbind=127.0.0.1
)

if [[ "$RPC_MODE" == "userpass" ]]; then
  ARGS+=(-rpcuser="$RPC_USER" -rpcpassword="$RPC_PASS")
fi

echo "Starting Bitcoin Core testnet4 node"
echo "binary: $BIN"
echo "datadir: $DATADIR"
echo "rpc url: http://127.0.0.1:48332"
if [[ "$RPC_MODE" == "userpass" ]]; then
  echo "rpc auth: userpass"
  echo "ag-cli flags: --rpc-auth userpass --rpc-user $RPC_USER --rpc-pass $RPC_PASS"
else
  echo "rpc auth: cookiefile"
  echo "ag-cli flags: --rpc-auth cookiefile --rpc-cookie-file $DATADIR/testnet4/.cookie"
fi

if [[ "$(basename "$BIN")" == "bitcoind" ]]; then
  exec "$BIN" "${ARGS[@]}" -printtoconsole=1
fi

echo "Using Bitcoin-Qt fallback. This runs in the foreground for reliability on macOS." >&2
exec "$BIN" "${ARGS[@]}" -printtoconsole=1
