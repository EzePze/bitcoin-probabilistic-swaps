REGTEST_RPC_URL ?= http://127.0.0.1:18443
REGTEST_RPC_USER ?= user
REGTEST_RPC_PASS ?= pass
REGTEST_WALLET ?= ag-faucet
TESTNET4_RPC_URL ?= http://127.0.0.1:48332
TESTNET4_RPC_USER ?= user
TESTNET4_RPC_PASS ?= pass
PROFILE ?= cut-and-choose-batched

.PHONY: regtest-up regtest-down testnet4-up testnet4-down testnet4-node simulate-win simulate-lose simulate-timeout regtest-win regtest-lose regtest-timeout bench lightning-artifacts lightning-demo artifact-verify

regtest-up:
	docker compose up -d bitcoind

regtest-down:
	docker compose down

testnet4-up:
	docker compose up -d bitcoind-testnet4

testnet4-down:
	docker compose stop bitcoind-testnet4

testnet4-node:
	./scripts/start-bitcoin-core-testnet4.sh

simulate-win:
	cargo run --release -p ag-cli -- demo simulate --scenario winning --profile $(PROFILE) --out-dir artifacts/simulated-winning

simulate-lose:
	cargo run --release -p ag-cli -- demo simulate --scenario losing --profile $(PROFILE) --out-dir artifacts/simulated-losing

simulate-timeout:
	cargo run --release -p ag-cli -- demo simulate --scenario dealer-never-claims --profile $(PROFILE) --out-dir artifacts/simulated-timeout

regtest-win:
	cargo run --release -p ag-cli -- demo regtest --scenario winning --profile $(PROFILE) --out-dir artifacts/regtest-winning --rpc-url $(REGTEST_RPC_URL) --rpc-user $(REGTEST_RPC_USER) --rpc-pass $(REGTEST_RPC_PASS) --wallet-name $(REGTEST_WALLET)

regtest-lose:
	cargo run --release -p ag-cli -- demo regtest --scenario losing --profile $(PROFILE) --out-dir artifacts/regtest-losing --rpc-url $(REGTEST_RPC_URL) --rpc-user $(REGTEST_RPC_USER) --rpc-pass $(REGTEST_RPC_PASS) --wallet-name $(REGTEST_WALLET)

regtest-timeout:
	cargo run --release -p ag-cli -- demo regtest --scenario dealer-never-claims --profile $(PROFILE) --out-dir artifacts/regtest-timeout --rpc-url $(REGTEST_RPC_URL) --rpc-user $(REGTEST_RPC_USER) --rpc-pass $(REGTEST_RPC_PASS) --wallet-name $(REGTEST_WALLET)

bench:
	cargo run --release -p ag-bench -- --profile groth-det-bp,cut-and-choose,cut-and-choose-batched --ell 8,12,16 --lambda-win 80 --out-dir artifacts/paper

lightning-artifacts:
	crates/ag-ln-link-groth16/scripts/build_artifacts.sh

lightning-demo:
	AG_LN_LINK_GROTH16_WITNESS_BACKEND=cpp cargo run --release -p ag-cli -- demo lightning --profile $(PROFILE) --out-dir artifacts/lightning --rpc-url $(REGTEST_RPC_URL) --rpc-user $(REGTEST_RPC_USER) --rpc-pass $(REGTEST_RPC_PASS) --wallet-name $(REGTEST_WALLET)

artifact-verify:
	cargo fmt --check
	cargo check --workspace
	cargo test --workspace
	crates/ag-ln-link-groth16/scripts/build_artifacts.sh
	AG_LN_LINK_GROTH16_WITNESS_BACKEND=cpp cargo test -p ag-proof --release lightning_link_groth16_wrapper_roundtrip -- --ignored --test-threads=1
	cargo run --release -p ag-cli -- demo simulate --scenario winning --profile $(PROFILE) --out-dir artifacts/verify-winning
	cargo run --release -p ag-cli -- demo simulate --scenario losing --profile $(PROFILE) --out-dir artifacts/verify-losing
