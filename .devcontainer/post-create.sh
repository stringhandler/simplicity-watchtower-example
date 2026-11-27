#!/bin/sh
# Runs once, when the container is created: fetch the workspace's crates, build the
# watchtower, and install tx-manifest-wallet, set up for Liquid testnet.
set -eu

cargo fetch
cargo build -p watchtower

# The same commit of txmanifest-wallet as the workspace's tx-manifest-lib (Cargo.toml):
# keep the two in step. Its own target directory, in a volume, so a rebuilt container
# doesn't start from nothing.
cargo install --locked --git https://github.com/stringhandler/txmanifest-wallet \
    --rev 467fb4e841b432700ff5df6fe8c26847b47e4ded tx-manifest-wallet --target-dir /cache/txmanifest-target
# `txw`, the short name the examples' READMEs use. A link, not a shell alias, so scripts
# and every shell see it.
ln -sf tx-manifest-wallet "$(dirname "$(command -v tx-manifest-wallet)")/txw"
tx-manifest-wallet config default_network testnet
tx-manifest-wallet config default_backend esplora
tx-manifest-wallet config default_esplora https://liquid.network/liquidtestnet/api
echo "post-create: $(command -v tx-manifest-wallet), also as txw, set up for Liquid testnet"
