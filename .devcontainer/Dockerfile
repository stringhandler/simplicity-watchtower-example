# Development: the Rust toolchain the workspace builds with, sqlite3 for looking into a
# watchtower's store, and jj, which this repository is managed with. post-create.sh adds
# tx-manifest-wallet, built from the commit of txmanifest-wallet the workspace pins.
FROM rust:1.92-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends sqlite3 \
 && rm -rf /var/lib/apt/lists/* \
 && rustup component add clippy rustfmt
# Built from source: a few minutes, once per image.
RUN cargo install --locked jj-cli@0.44.0 && rm -rf /usr/local/cargo/registry
