#!/bin/sh
# Store the lending_v4 README's testnet transactions as test fixtures: real Simplicity
# spends for watchtower-announce's routing test, and the legacy daemon's regression test.
set -eu
ESPLORA=${ESPLORA:-https://blockstream.info/liquidtestnet/api}
cd "$(dirname "$0")/../crates/watchtower-announce/tests/fixtures"
for t in \
  88ed904ddca2a64f8a718ddb43ebd445f060c93ce2cf7409dd8df586a4a4579f \
  6ceb7f96e8f6f75f340aac7f2f82adf492f843885f390557534a121cf61f75e7 \
  74948e4f5f8fc15f1de44a1d2a7d9c0044ac923b1bf7b37e63552aedb72f29bb \
  8259dd1aaee8e81bfff44f19e21f43ae56e294269d1688acba4a69e440961b9d \
  73cd23e7399ab9b80c862fb9078a1273efbedf2ceb19d3158bf16d1bf481293f
do
  curl -sSf "$ESPLORA/tx/$t/hex" -o "$t.hex"
  echo "stored $t"
done
