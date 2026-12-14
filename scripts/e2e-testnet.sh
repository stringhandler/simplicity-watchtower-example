#!/bin/sh
# price_floor end to end on Liquid testnet: lock a vault, claim it with a stale price, and
# wait for the watchtower daemon, run with no terminal, to broadcast its cancel. Takes a few
# minutes of testnet blocks and about 6,500 sat a run.
#
# The first run creates target/e2e-testnet/wallet.json and stops with the address to fund
# from https://liquidtestnet.com/faucet. Set E2E_WALLET to use a funded wallet of your own,
# E2E_DIR to keep the wallets and runs elsewhere, and E2E_ESPLORA for another Esplora.
set -eu
cd "$(dirname "$0")/.."
exec cargo test -p watchtower --test e2e_testnet -- --ignored --nocapture
