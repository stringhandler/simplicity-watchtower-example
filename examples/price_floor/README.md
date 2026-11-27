# price_floor example

The smallest contract the watchtower can protect, for trying it end to end. A **vault** of
L-BTC pays a beneficiary once BTC/USD falls below a floor, through a challenge window:

| Action | Spends | Creates | The covenant checks |
|---|---|---|---|
| `Lock` | your L-BTC | the locked vault (output 0) | nothing: no program runs |
| `Claim` | the locked vault | the claimed vault (output 0), the claim's announcement (1), the vault's terms (2, 3), the watchtower's fee (4) | a certified attestation below `FLOOR_PRICE`, not dated more than `MAX_FUTURE_SECONDS` ahead (the lock time); the three announcements; the fee |
| `Cancel` | the claimed vault | the locked vault | a certified attestation **newer** than the claim, at or above `FLOOR_PRICE` |
| `Payout` | the claimed vault | `AMOUNT` to the beneficiary | that `WINDOW_BLOCKS` have passed since the claim confirmed |

Anyone may claim, cancel or pay out. The attack is a claim with an old, low price: unless
someone cancels it in time, the beneficiary is paid although the price has recovered. The
watchtower is that someone.

There is one program in two states, and only L-BTC: no factory, NFTs or second asset, and
four transactions for a whole run.

| | |
|---|---|
| [`contract/price_floor.simf`](contract/price_floor.simf) | the covenant |
| [`contract/txmanifest.json`](contract/txmanifest.json) | the manifest: the two states and four actions |
| [`contract/txmanifest.watch.json`](contract/txmanifest.watch.json) | the watch extension: track the vault, read the claim and the vault's terms from it, answer it with `Cancel` |
| [`watchtower.toml`](watchtower.toml) | the watchtower's config: the test oracle's attestations, and an open watch for every vault that pays it |

## How the watchtower sees it

The watchtower is never told about a vault. Its only link with the vault's owner is its fee
address, which the owner puts in the vault as `WATCHTOWER_ADDRESS`, and everything else it
learns from the chain.

The state lives in a storage leaf beside the program in the taproot tree, so both states
run the same program and only the address changes. A locked vault's leaf is all zero; a
claimed vault's is `CLAIM_TIMESTAMP ‖ CLAIM_PRICE ‖ 0 ‖ 1`, so every claim has its own
address.

1. **The claim wakes it.** Every claim pays the watchtower's fee address (output 4). The
   watchtower's watch is open: an extension and that address, with no instance file.
2. **It reads the vault from the claim.** Output 1 announces the claim's timestamp and
   price. Outputs 2 and 3 announce the vault's terms: every param the program compiles in
   but the watchtower's own script hash, which it knows already. The watchtower rebuilds the
   claimed address from all of them and believes them only if it matches output 0. Then it
   starts a watch for that vault (`watch-discovered`), named after the vault's program
   leaf, which handles every later claim on it. The covenant requires all three
   announcements, so a claimant can't hide a claim by leaving them out. They take three
   outputs because Liquid relays at most 80 bytes of OP_RETURN data in each, though it
   relays several per transaction.
3. **The covenant decides.** For each new attestation, the watchtower builds `Cancel` with
   the newest one and dry-runs it. If the covenant accepts, it broadcasts, paying the network
   fee from the claim's fee output. If not, the claim stands (`claim-upheld`).

A watchtower can also be given one vault's instance file, as `instance` in its
`[[watches]]` entry, with an address of its own. It then watches that vault from the start,
and doesn't need the terms announcements.

## Without a chain

```sh
cargo test -p watchtower-txmanifest --test price_floor
```

This runs every path through the real covenant in the wallet library's dry run, with
addresses from the manifest, and checks that the manifest writes the announcements the
extension reads. It also finalizes each path as the wallet does before a broadcast, which
checks the program's cost against the budget its witness buys, with a chain of one
certificate and of two, and checks that a chain with a key in the wrong role is refused.
It also runs the engine against the covenant: an open watch discovers a vault from its
claim, tells two vaults apart, and ignores false terms; a newer price still below the floor
leaves the claim standing; and a recovered price produces a cancel the covenant accepts.

## On Liquid testnet

The quickest way in is the repository's [devcontainer](../../.devcontainer). It has the
toolchain and `tx-manifest-wallet`. Open the repository in it and run everything below from
this directory. Without it, you need `tx-manifest-wallet`, installed from the commit of
[txmanifest-wallet](https://github.com/stringhandler/txmanifest-wallet) that the workspace's
[`Cargo.toml`](../../Cargo.toml) pins.

Either way, you need two wallets: yours, which plays owner, claimant and beneficiary, and the
watchtower's. Prices come from the
[test oracle](https://stringhandler.github.io/simplicity-test-oracle/#price), a page that
signs attestations and certificates in your browser with the oracle specifications' public
test keys: testnet only.

```sh
txw() { tx-manifest-wallet --config wallet-config.json "$@"; }   # testnet, via liquid.network
wt() { cargo run -q --manifest-path ../../Cargo.toml -p watchtower -- "$@"; }
mkdir -p params attestations
```

**1. Wallets and addresses.** Fund `wallet.json` from the [faucet](https://liquidtestnet.com/faucet)
with about 20,000 sat of L-BTC. Give the watchtower's wallet a few thousand sat: each
claim's fee output funds its cancel, but it falls back to its own coins.

```sh
txw create-wallet --out wallet.json
txw create-wallet --out watchtower-wallet.json
txw info --wallet wallet.json               # your receive address: the beneficiary
txw info --wallet watchtower-wallet.json    # the watchtower's: WATCHTOWER_ADDRESS
wt script-hash <your address>               # BENEFICIARY_SCRIPT_HASH
wt script-hash <the watchtower's address>   # WATCHTOWER_SCRIPT_HASH
txw sync --wallet wallet.json
```

Put the watchtower's address in `watchtower.toml` as `fee_address`. That is all the
watchtower is told: it never sees the vault's instance file.

**2. Lock a vault.** Write `params/lock.json` with every param, since `run` asks for any
that are missing. Here the vault holds 5,000 sat, with a floor of $70,000.00:

```json
{
  "AMOUNT": "5000",
  "FLOOR_PRICE": "7000000",
  "BENEFICIARY_ADDRESS": "<your address>",
  "BENEFICIARY_SCRIPT_HASH": "<its script hash>",
  "WATCHTOWER_ADDRESS": "<the watchtower's address>",
  "WATCHTOWER_SCRIPT_HASH": "<its script hash>",
  "WATCHTOWER_FEE": "1000",
  "ROOT_KEY": "02690003b8eb4acc4d85df482b63a0e84e065927f77b38043df17ef1561bfad4",
  "MAX_FUTURE_SECONDS": "300",
  "WINDOW_BLOCKS": "6",
  "FEE_ASSET_ID": "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49",
  "fee_rate": "0.2"
}
```

```sh
txw run contract/txmanifest.json Lock --wallet wallet.json --params params/lock.json \
  --instance-out vault.instance.json --state-out vault.state.1.json
```

`ROOT_KEY` is the test root key, the one the test oracle certifies with.

**3. Publish a price and start the watchtower.** On the test oracle's
[Get a price](https://stringhandler.github.io/simplicity-test-oracle/#price) tab, choose *it
holds a root key, which certifies the oracle's key*, leave the price at 84231.50, dated 0
minutes ago, and click **Sign**. That is a current price above the floor. Under the result,
the page shows what it signed:

- copy **The attestation** into `attestations/now.json`. Every file in `attestations/` is the
  feed the watchtower reads, so saving one there publishes it;
- copy **The chain** into `cert.json`. It is the test root key's certificate for the oracle's
  key, covering attestations from an hour before this one for 30 days.

Then check and run the watchtower, and leave it running, in another terminal. It could as
well have started before the lock: it knows nothing of the vault until its first claim.

```sh
wt check
wt run
```

To put a delegate between the root and the oracle, as a committee would, choose the page's
two-layer option instead: the chain is then both certificates, still in the one `cert.json`.

**4. Claim with a stale price.** On the same tab, set the price to 60000.00, dated 60
minutes ago. Under **Options**, merge in `{"fee_rate": "0.2"}`. Click **Sign**, and save the
params as `params/claim.json`: they are the `ATTESTATION` and `CHAIN` witnesses and the fee
rate. The claim also takes the attestation's price and time as params of their own, so add
them from **The attestation**, its `value` and `time`, both as strings:

```json
  "CLAIM_PRICE": "6000000",
  "CLAIM_TIMESTAMP": "<the attestation's time>"
```

Don't save this attestation into `attestations/`: the watchtower's feed doesn't know about
it, so as far as it knows the price is still $84,231.50.

```sh
txw run contract/txmanifest.json Claim --wallet wallet.json --params params/claim.json \
  --instance vault.instance.json --state vault.state.1.json --state-out vault.state.2.json
```

The watchtower raises `watch-discovered`: the claim named a vault, under a new watch
`vaults/<program leaf>`. Then `window-opened`. Its cancel passes the dry run but is held
until the claim confirms (`response-held`), then goes out (`response-broadcast`) and
confirms (`response-confirmed`, `state-tracked`): the vault is locked again, and that watch
tracks it.

**5. An honest claim, paid out.** Sign 60000.00 again, dated 0 minutes ago, with the same
merged fee rate. This time publish it: copy **The attestation** into
`attestations/crash.json`, so the watchtower's newest attestation agrees with the claim.
Save the params as `params/claim2.json`, add `CLAIM_PRICE` and `CLAIM_TIMESTAMP` as before,
and claim with it, from the cancel's output, which your state file doesn't know about:

```sh
txw sync --wallet wallet.json
txw run contract/txmanifest.json Claim --wallet wallet.json --params params/claim2.json \
  --instance vault.instance.json --input vault_in=<the cancel's txid>:0 --state-out vault.state.3.json
```

The watchtower raises `claim-upheld` and stands aside. Six blocks after the claim
confirms, pay out. Any earlier, and the node refuses it as non-BIP68-final:

```sh
txw run contract/txmanifest.json Payout --wallet wallet.json --params params/claim2.json \
  --instance vault.instance.json --state vault.state.3.json --state-out vault.state.4.json
```

The page's Download button saves the params; in Chrome and Edge, **Choose a folder to save
into** under *Keys and settings* lets it write `params/claim.json` here directly.

## In Docker

[`docker-compose.yml`](docker-compose.yml) runs the watchtower image with this directory as
its working directory, so it reads the same config, contract, attestations and wallet, and
writes its store and alerts here. Use it in place of `wt` in steps 1 and 3:

```sh
docker compose run --rm watchtower script-hash <address>
docker compose run --rm watchtower check
docker compose up
```
