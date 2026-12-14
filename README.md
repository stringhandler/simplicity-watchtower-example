# watchtower

A generic watchtower for challenge-window contracts on Liquid.

> **Caution.** Much of this repository, code and documentation, was generated with AI
> assistance. Treat it with caution: it is a demonstration, it has only run on Liquid
> testnet, and it has not been audited. Review it yourself before relying on it for
> anything of value.

Many covenants settle a claim through a challenge window. A claim moves a contract into
a pending state, anyone may challenge it with a newer oracle attestation, and if nobody
does within a number of blocks the claimant finalises. A liquidation at a stale price, a
mint at a false one: each is safe only if someone challenges in time. A watchtower is that
someone, for contracts it was told about.

This one knows no contract. A contract becomes watchable by following three small
standards and shipping a **watch extension** beside its txmanifest. The extension says
which states to track, which are window states (a claim is pending), and which manifest
action responds. The
covenant itself decides whether a response is justified: the watchtower builds it and
dry-runs the program, and never reimplements contract rules. The design is
[spec v0.2](docs/watchtower-spec-v0.2.md); the terms are in the [glossary](docs/glossary.md).

## Status

| | |
|---|---|
| Standards: oracle witnesses, announcements, the watchtower fee | specified and implemented in the library crates; a reference contract, [price_floor](examples/price_floor), follows them |
| The engine | built, and tested against a mock contract and against price_floor's covenant |
| The reference deriver and builder on the wallet library | built (`watchtower-txmanifest`), on [txmanifest-wallet](https://github.com/stringhandler/txmanifest-wallet)'s `tx-manifest-lib` |
| Plugins (Rhai) for contracts that can't announce | to do |
| The daemon | `watchtower check`, and `watchtower run` in `esplora` mode; `rpc` and `lwk` modes to do |

## Layout

```
crates/
  watchtower-oracle/     oracle attestations and key certificates, in the oracle attestation
                         format v1 (spec section 3); http and dir sources
  watchtower-announce/   the announcement OP_RETURN and program-leaf routing (section 4), and
                         the covenant reference in SimplicityHL (standards/announce.simf)
  watchtower-core/       watch extensions and the sans-IO engine (sections 6 and 7)
  watchtower-store/      the daemon's state and outbox, in SQLite or Postgres (section 10.1)
  watchtower-txmanifest/ the reference deriver and response builder, on the wallet library
  watchtower/            the daemon
docs/
  watchtower-spec-v0.2.md
  glossary.md            every term, and its name in the code
schemas/
  watch-extension-v1.schema.json
                         the watch extension's shape; the source of truth
examples/
  price_floor/           the smallest watchable contract, with its covenant, manifest and
                         extension: start here to try the watchtower on testnet
```

Nothing under `crates/` knows about any contract. Contract-specific material, configs and
containers live under `examples/`.

## Making a contract watchable

Spec section 2 is the checklist. In short:

1. Its response action takes oracle attestations as the section 3 witnesses.
2. Each window state declares its params (closed scope), so its address can be
   derived from the instance plus a few state values.
3. Every transition into a window state carries an announcement of those values,
   and pays the watchtower a fee; the covenant enforces both.
4. A watch extension, `<manifest>.watch.json`, describes it.

[examples/price_floor](examples/price_floor) is the smallest contract that does all four,
in under 350 lines of SimplicityHL, with only L-BTC. Spec section 11 walks through the
changes that make a full contract, a lending loan, watchable.

## Embedding in an indexer

An indexer that already sees every transaction can add challenging with
`watchtower-core`. The engine does no IO: feed it transactions, tips and oracle
attestations, and carry out the effects it returns (broadcasts, alerts, wake-ups). Address
derivation and building are traits the host supplies. See spec section 9.2.

## Running the daemon

```sh
cargo run -p watchtower -- --config watchtower.toml check
```

`check` checks each watch's extension, manifest and instance, its fee address and
deadline, and each oracle provider's latest attestations and certificates. The config is
spec section 10.3's; [examples/price_floor/watchtower.toml](examples/price_floor/watchtower.toml)
is one. The image in [`Dockerfile`](Dockerfile) runs the daemon; each example's
`docker-compose.yml` runs it with that example's config.

## Development

```sh
cargo test --workspace
```

The tests use no network. Two read lending_v5's own manifest and extension, which aren't in
this repository, and skip unless `LENDING_V5_DIR` names its directory.
`scripts/fetch-fixtures.sh` refreshes the testnet transactions the routing tests use.

One test does use the network, and is ignored unless asked for. `scripts/e2e-testnet.sh` runs
price_floor end to end on Liquid testnet: it locks a vault, claims it with a stale price, and
waits for the daemon, started with no terminal and only an open watch, to broadcast its
cancel. The first run creates a wallet under `target/e2e-testnet/` and stops with the
address to fund from the [faucet](https://liquidtestnet.com/faucet). A run takes a few
minutes of testnet blocks and about 6,500 sat.

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs the offline tests and
clippy on every push to `main` and every pull request.

[`.devcontainer/`](.devcontainer) is a development container with the Rust toolchain, jj,
and `tx-manifest-wallet` (also as `txw`), installed when the container is created. It is set
up to run [examples/price_floor](examples/price_floor) on Liquid testnet.

`tx-manifest-lib`, the wallet library, is a git dependency on
[txmanifest-wallet](https://github.com/stringhandler/txmanifest-wallet), pinned to a commit
in [`Cargo.toml`](Cargo.toml). The devcontainer installs `tx-manifest-wallet` from the same
commit.

Test prices come from the [test oracle](https://stringhandler.github.io/simplicity-test-oracle/),
a page that signs attestations and certificates in the browser with the oracle
specifications' public test keys.
