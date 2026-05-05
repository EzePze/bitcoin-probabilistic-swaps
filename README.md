# Probabilistic Payments

Reference implementation for *Probabilistic Atomic Swaps for Bitcoin and Friends*.
 
## Prototype Warning

This is a research artifact. It is not production software and has not been
audited. The demos use deterministic keys in several places so runs are
reproducible. Do not use generated wallets, sessions, seeds, witnesses, or
preimages with real funds.

The artifact implements the protocol equations, transcripts, proof checks, and
transaction flows.

## Quickstart

Prerequisites:

- Rust from `rust-toolchain.toml`.
- `bitcoind` for Bitcoin regtest, public testnet, and Lightning demos.
- `litecoind` for the Bitcoin-Litecoin cross-chain demo.
- `circom`, `npm`, `git`, `make`, `python3`, and GMP development headers for
  the Groth16 Lightning HTLC link proof.

Fast source checks:

```bash
cargo check --workspace
cargo test --workspace
```

Minimal simulated protocol run:

```bash
cargo run -p ag-cli -- demo simulate \
  --scenario winning \
  --profile cut-and-choose-batched \
  --out-dir artifacts/simulated-winning
```

Benchmark table generation:

```bash
cargo run --release -p ag-bench -- \
  --profile groth-det-bp,cut-and-choose,cut-and-choose-batched \
  --ell 8,12,16 \
  --lambda-win 80 \
  --out-dir artifacts/paper
```

## Active Profiles

| CLI profile | Internal variant | Use |
| --- | --- | --- |
| `groth-det-bp` | `GrothDetBpV1` | Bulletproof `R_win` with deterministic Groth-style map-to-curve for `H_G`. |
| `cut-and-choose` | `CutAndChoose` | Figure-style cut-and-choose `R_win` with verifier-sampled setup challenge. |
| `cut-and-choose-batched` | `CutAndChooseBatched` | Batched cut-and-choose verifier path. Use this for the faster cut-and-choose demos. |

`--lambda-win` is meaningful only for the cut-and-choose profiles. The
GrothDet Bulletproof profile ignores it.

## Repository Map

- `crates/ag-crypto`: OPRF, ElGamal-style encryption helpers, adaptor signatures, Groth map helpers.
- `crates/ag-proof`: DLog, `R_Enc`, `R_win`, cut-and-choose, and Lightning link proof facade.
- `crates/ag-rwin-core`: GrothDet `H_G`, `H_win`, request, and finalize helpers.
- `crates/ag-rwin-bulletproof`: Bulletproof implementation of the GrothDet `R_win` relation.
- `crates/ag-chain`: Bitcoin Taproot/CLTV transaction construction.
- `crates/ag-protocol`: typed protocol messages, engines, persistence, and session store.
- `crates/ag-integration`: simulated, regtest, public-network, and Lightning orchestration helpers.
- `crates/ag-cli`: main artifact CLI for simulation, Bitcoin regtest/public flows, Lightning, and paper packaging.
- `crates/ag-bench`: benchmark emitter for proof timings, proof sizes, communication, and on-chain cost tables.
- `crates/ag-crosschain-demo`: Bitcoin-Litecoin Taproot/Schnorr cross-chain demo.
- `crates/ag-ln-link-groth16`: Groth16/Circom Lightning HTLC hash/DLog link proof backend.

## Main CLI

Inspect commands with:

```bash
cargo run -p ag-cli -- --help
cargo run -p ag-bench -- --help
cargo run -p ag-crosschain-demo -- --help
```

The useful `ag-cli` command groups are:

- `demo simulate`: no daemon required; writes a complete local scenario artifact.
- `demo regtest`: runs the Bitcoin on-chain protocol against a local Bitcoin Core regtest node.
- `demo lightning`: runs the local two-node Lightning HTLC variant.
- `protocol dealer ...` / `protocol party ...`: run the protocol as dealer/party JSON steps.
- `public prepare` / `public execute`: prepare and execute Bitcoin public-testnet traces from funded UTXOs.
- `artifact info` / `artifact validate` / `artifact package`: inspect, schema-check, and package generated outputs.

## Protocol CLI

The `protocol` command runs the off-chain protocol as separate dealer and party steps. Each step reads JSON from the previous step and writes the next message or private state file.

Create the dealer offer:

```bash
cargo run -p ag-cli -- protocol dealer init \
  --ell 4 \
  --target-value 1 \
  --out-dir artifacts/protocol/dealer
```

Inspect the offer and create the party request:

```bash
cargo run -p ag-cli -- artifact info \
  --file artifacts/protocol/dealer/public-offer.json

cargo run -p ag-cli -- protocol party accept \
  --offer artifacts/protocol/dealer/public-offer.json \
  --guess-value 1 \
  --out-dir artifacts/protocol/party
```

Create the dealer response:

```bash
cargo run -p ag-cli -- protocol dealer respond \
  --dealer-private artifacts/protocol/dealer/dealer-private.json \
  --party-request artifacts/protocol/party/party-request.json \
  --out-dir artifacts/protocol/dealer
```

Finalize after the claim secret is available:

```bash
cargo run -p ag-cli -- protocol party finalize \
  --party-private artifacts/protocol/party/party-private.json \
  --dealer-response artifacts/protocol/dealer/dealer-response.json \
  --claim-secret artifacts/protocol/dealer/claim-secret.json \
  --out-dir artifacts/protocol/final
```

This path currently supports only the one-shot `groth-det-bp` setup proof as our interactive cut-and-choose needs an extra setup challenge round, and so is currently only available through `demo` and the benchmark commands. Also note that files named `*-private.json`, `claim-secret.json`, or `final-transcript.json` contain witnesses; do not reuse them with live funds.

## Bitcoin Regtest

Start a Bitcoin Core regtest node yourself, or use Docker/Makefile targets if
your local setup has them:

```bash
make regtest-up
make regtest-win
make regtest-lose
make regtest-timeout
```

Equivalent direct CLI command:

```bash
cargo run -p ag-cli -- demo regtest \
  --scenario winning \
  --profile cut-and-choose-batched \
  --rpc-url http://127.0.0.1:18443 \
  --rpc-user user \
  --rpc-pass pass \
  --out-dir artifacts/regtest-winning
```

Regtest outputs include the persisted session, transaction hex, communication
accounting, and on-chain cost accounting under the selected `--out-dir`.

## Bitcoin-Litecoin Cross-Chain Demo

The cross-chain demo keeps both adaptor witnesses in secp256k1/BIP340 form:
`z` unlocks the Litecoin payment/decryption path, and `y_win` unlocks the
Bitcoin reward path.

Full local regtest script:

```bash
scripts/demo-btc-ltc-regtest.sh
```

Direct command against already-running daemons:

```bash
cargo run --release -p ag-crosschain-demo -- run \
  --network regtest \
  --mode winning \
  --profile cut-and-choose-batched \
  --btc-rpc-url http://127.0.0.1:18443 \
  --ltc-rpc-url http://127.0.0.1:19444
```

The Litecoin smoke test checks Taproot script-path spending before the full
protocol:

```bash
cargo run --release -p ag-crosschain-demo -- smoke-litecoin
```

Public testnet setup:

```bash
scripts/setup-btc-ltc-testnet.sh
```

That script starts persistent Bitcoin testnet4 and Litecoin testnet nodes and
writes funding addresses to `artifacts/crosschain-public-testnet/`. Public
testnet losing/refund flows require real locktime expiry, so use regtest for the
automated refund demo.

### Public Testnet Transactions

These are the public Bitcoin testnet4 and Litecoin testnet transactions
referenced in the paper.

| Run | Event | Chain | Transaction |
| --- | --- | --- | --- |
| Win | Dealer funding | Bitcoin testnet4 | [c69fc5c174fa9013367fca5870e333150c7928432c8532857e3015e8fedcec33](https://mempool.space/testnet4/tx/c69fc5c174fa9013367fca5870e333150c7928432c8532857e3015e8fedcec33) |
| Win | Party funding | Litecoin testnet | [32aa28fc6b66cf419ddf974189c0d7fa514598cfad049c8ecc0c6e453fc4f32e](https://blockexplorer.one/litecoin/testnet/tx/32aa28fc6b66cf419ddf974189c0d7fa514598cfad049c8ecc0c6e453fc4f32e) |
| Win | Dealer claim | Litecoin testnet | [e71cae45ab0d68ebaa6b6f314b0a8e808857b2bdb39c4cba7cde7c740e96c04f](https://blockexplorer.one/litecoin/testnet/tx/e71cae45ab0d68ebaa6b6f314b0a8e808857b2bdb39c4cba7cde7c740e96c04f) |
| Win | Party claim | Bitcoin testnet4 | [7ad17bae032b5e9579582a83a1139301ea119d8cd86808716ede50a127e0fff8](https://mempool.space/testnet4/tx/7ad17bae032b5e9579582a83a1139301ea119d8cd86808716ede50a127e0fff8) |
| Lose | Dealer funding | Bitcoin testnet4 | [0f42a6e66756d053c1e4f92018cae71ac3d9aa3d3e6b5c2a70d608e2aab1ffd1](https://mempool.space/testnet4/tx/0f42a6e66756d053c1e4f92018cae71ac3d9aa3d3e6b5c2a70d608e2aab1ffd1) |
| Lose | Party funding | Litecoin testnet | [08c9e270c522aa78da5b5f6494ec0556e959578052e7cc7da3d990280381fbde](https://blockexplorer.one/litecoin/testnet/tx/08c9e270c522aa78da5b5f6494ec0556e959578052e7cc7da3d990280381fbde) |
| Lose | Dealer claim | Litecoin testnet | [43a5c8648f42974a91b80e1de0b252700da316b4ea59ab14ee2036fb2cf78e6d](https://blockexplorer.one/litecoin/testnet/tx/43a5c8648f42974a91b80e1de0b252700da316b4ea59ab14ee2036fb2cf78e6d) |
| Lose | Dealer refund | Bitcoin testnet4 | [6014382a6fdfe7326db91e7691f5e962ee2be322a0b7354ba5aad58806955d89](https://mempool.space/testnet4/tx/6014382a6fdfe7326db91e7691f5e962ee2be322a0b7354ba5aad58806955d89) |

## Lightning HTLC Variant

The Lightning demo uses standard HTLC preimage release, not adaptor-signature
channel-state updates. It is a Lightning HTLC specialization, not a
PTLC/adaptor-channel implementation of the paper protocol. It is also separate
from the main adaptor-signature theorem as written: it replaces adaptor
extraction with HTLC preimage release plus the hash/DLog link proof below.

For standard Lightning HTLCs, the payment layer enforces only
`h = SHA256(p)`. The link proof binds that HTLC preimage to the protocol
witness: `exists w such that X = [w]G and h = SHA256(enc_32(w))`.

Build the Groth16/Circom artifacts before running the Lightning demo:

```bash
crates/ag-ln-link-groth16/scripts/build_artifacts.sh
```

The build script pins external revisions under `target/ln-link-groth16/external`,
runs `npm install` for the 0xPARC `circom-ecdsa` dependency, compiles the
circuit with `circom --O2`, builds the C++ witness generator, runs a local
Groth16 setup, and finishes with a mutation smoke test. The C++ witness binary
defaults to `-O0` to keep artifact verification fast; set
`AG_LN_LINK_CPP_OPT_LEVEL=-O2` for optimized witness benchmarks.

The setup is a local Groth16 trusted setup over BN254 against proof-of-concept
secp256k1 Circom circuits. It is fine for this artifact and is not audited
cryptography. Groth16 work directories contain private HTLC preimages and
witness files; do not publish them or reuse them with live funds.

Run the local Lightning demo:

```bash
AG_LN_LINK_GROTH16_WITNESS_BACKEND=cpp \
cargo run --release -p ag-cli -- demo lightning \
  --profile cut-and-choose-batched \
  --out-dir artifacts/lightning
```

By default this runs three HTLC rounds over one channel. The dealer reuses one
`Y_win`, precomputes a fresh `z_i` for each ticket payment, and sets the final
round as the winning guess. Use
`--lightning-rounds N --winning-round K` to change that shape; for example,
a ten-guess run is `--lightning-rounds 10 --winning-round 10`.

Environment switches:

```bash
AG_LN_LINK_GROTH16_WITNESS_BACKEND=cpp   # require native C++ witness generation
AG_LN_LINK_GROTH16_WITNESS_BACKEND=wasm  # force ark-circom WASM witness generation
AG_LN_LINK_CPP_OPT_LEVEL=-O2             # optional slower build for optimized witness benchmarks
CIRCOM_ECDSA_REV=<git-sha>               # override pinned circuit dependency
NLOHMANN_JSON_REV=<git-sha>              # override pinned C++ JSON dependency
```

## Benchmarks

The raw numbers reported in the paper are shown in `benchmarks/`
as CSV and JSON files.

Bulletproof relation microbenchmark:

```bash
RAYON_NUM_THREADS=16 cargo run --release -p ag-rwin-bulletproof \
  --example groth_det_step_bench -- \
  --ell 8,16,32,64,96,128
```

Workspace benchmark:

```bash
cargo run --release -p ag-bench -- \
  --profile groth-det-bp,cut-and-choose,cut-and-choose-batched \
  --ell 8,12,16 \
  --lambda-win 80 \
  --out-dir artifacts/paper
```

Package paper tables from a winning and losing artifact:

```bash
cargo run -p ag-cli -- artifact package \
  --winning-artifact artifacts/regtest-winning/winning-artifact.json \
  --losing-artifact artifacts/regtest-losing/losing-artifact.json \
  --out-dir artifacts/paper
```
