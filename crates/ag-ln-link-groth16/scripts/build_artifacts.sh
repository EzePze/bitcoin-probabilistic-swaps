#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BUILD="$ROOT/target/ln-link-groth16"
EXTERNAL="$BUILD/external"
CIRCOM_ECDSA="$EXTERNAL/circom-ecdsa"
NLOHMANN_JSON="$EXTERNAL/nlohmann-json"
CIRCOM_ECDSA_REV="${CIRCOM_ECDSA_REV:-d87eb7068cb35c951187093abe966275c1839ead}"
NLOHMANN_JSON_REV="${NLOHMANN_JSON_REV:-98386eb08b609c172f9f4bf3e74c8d18c5ad583c}"
CIRCUIT="$ROOT/crates/ag-ln-link-groth16/circuits/htlc_dlog_link_v1.circom"
CPP_OPT_LEVEL="${AG_LN_LINK_CPP_OPT_LEVEL:--O0}"

mkdir -p "$BUILD" "$EXTERNAL"

ensure_repo_at_rev() {
  local url="$1"
  local path="$2"
  local rev="$3"
  if [ ! -d "$path/.git" ]; then
    git clone --no-checkout "$url" "$path"
  fi
  git -C "$path" fetch --depth 1 origin "$rev"
  git -C "$path" checkout --detach "$rev"
}

ensure_repo_at_rev https://github.com/0xPARC/circom-ecdsa.git "$CIRCOM_ECDSA" "$CIRCOM_ECDSA_REV"
ensure_repo_at_rev https://github.com/nlohmann/json.git "$NLOHMANN_JSON" "$NLOHMANN_JSON_REV"

GMP_PREFIX=""
if command -v brew >/dev/null 2>&1; then
  GMP_PREFIX="$(brew --prefix gmp 2>/dev/null || true)"
fi
GMP_INCLUDE_FLAGS=""
if [ -n "$GMP_PREFIX" ]; then
  GMP_INCLUDE_FLAGS="-I$GMP_PREFIX/include"
  export LIBRARY_PATH="$GMP_PREFIX/lib:${LIBRARY_PATH:-}"
fi

npm install --prefix "$CIRCOM_ECDSA"

circom "$CIRCUIT" \
  --O2 \
  --r1cs \
  --wasm \
  --c \
  --no_asm \
  --sym \
  -l "$CIRCOM_ECDSA/circuits" \
  -l "$CIRCOM_ECDSA/node_modules/circomlib/circuits" \
  -o "$BUILD"

rm -f "$BUILD/htlc_dlog_link_v1_cpp"/*.o "$BUILD/htlc_dlog_link_v1_cpp/htlc_dlog_link_v1"
python3 - <<PY
from pathlib import Path
header = Path("$BUILD/htlc_dlog_link_v1_cpp/fr.hpp")
text = header.read_text()
text = text.replace("typedef uint64_t FrRawElement[Fr_N64];", "typedef mp_limb_t FrRawElement[Fr_N64];")
header.write_text(text)
source = Path("$BUILD/htlc_dlog_link_v1_cpp/fr.cpp")
text = source.read_text()
text = text.replace("uint64_t", "mp_limb_t")
source.write_text(text)
PY
make -C "$BUILD/htlc_dlog_link_v1_cpp" \
  CFLAGS="-std=c++11 $CPP_OPT_LEVEL -I. -I$NLOHMANN_JSON/single_include $GMP_INCLUDE_FLAGS"

cargo run -p ag-ln-link-groth16 --example setup -- "$BUILD"

AG_LN_LINK_GROTH16_WITNESS_BACKEND=cpp \
  cargo test -p ag-ln-link-groth16 --release \
    groth16_proof_rejects_mutated_statement_proof_and_vk -- --ignored --test-threads=1

echo "Built Rust Groth16 artifacts under $BUILD"
echo "Built C++ witness binary at $BUILD/htlc_dlog_link_v1_cpp/htlc_dlog_link_v1"
