# Glossary

The words this project uses, what each means, and the code names that go with it. Code,
spec and docs use these terms and no others; to change a term, change it here first.

## The story in one paragraph

A **contract**, such as a lending_v5 loan, sits in a UTXO whose **state** changes over time.
A **claimant**, such as the lender, makes a **claim**: a transaction that moves the contract
into a **window state**, backed by an **attestation**. During the **challenge window**,
anyone may **challenge** the claim with a newer attestation. The watchtower is that
challenger. It **tracks** each registered contract through its **tracked states**, and when
a claim opens a window, it builds a **response**, dry-runs it against the covenant, and
broadcasts it if the covenant accepts.

## The contract

| Term | Meaning | In code |
|---|---|---|
| Contract | A covenant-locked UTXO and the manifest template that spends it, such as a lending_v5 loan. | |
| Instance | One contract's parameters and mutable fields (such as `CURRENT_DEBT`), from the instance file the wallet writes when the contract is created. | `Watch::instance`, `Fields` |
| State | The `utxo_type` a contract's UTXO is in, and the values its address commits to: its **state params**, such as `CLAIM_PRICE`. | `Position::state` |
| Tracked state | A state the contract rests in between claims, such as `lending_collateral_active`. The watchtower tracks it so it can see the next claim, but never responds to it. | extension `track[]`, `Track`, `Phase::Tracking` |
| Claim | A transaction by the claimant that moves the contract into a window state, such as the lender's `StartLiquidation`. | `ResponseRequest::claim`, `Response::claim` |
| Window state | A state in which a claim is pending and its challenge window is open, such as `lending_collateral_liquidating`. | extension `windows[]`, `Window`, `Phase::WindowOpen` |
| Challenge window | The blocks after a claim confirms in which anyone may challenge it. After them, the claimant can finalise. | `deadline_blocks` |
| Challenge | To answer a claim with a newer attestation. A verb only: the claim is never "a challenge". | |
| Response | The transaction the watchtower builds to challenge a claim, from the manifest action `respond.action`, such as `CancelLiquidation`. | `Response`, `ResponseBuilder` |
| Announcement | The OP_RETURN a transaction carries to publish a new UTXO's state params, tagged with the extension entry it belongs to. | `Announcement`, `tag` |
| Instance updates | Announced values written over instance fields, such as the new `CURRENT_DEBT` after a partial repayment. | extension `instance_updates`, `Position::instance_updates`, `Watch::current_instance()` |
| Instance announcement | An announcement of a contract's fixed terms, its instance fields, so a watchtower never given the instance file can learn it from a transaction. price_floor's claim carries two. | extension `instance_announcements`, `WatchExtension::announced_instance()` |
| Watchtower fee | What a claim must pay the watchtower, at a fixed output. It funds the response, and it wakes the watchtower: a claim paying a watch's fee address opens its window even when the watch doesn't know the contract's UTXO. | `fee_output`, `fee_script` |

## Oracles

| Term | Meaning | In code |
|---|---|---|
| Attestation | An oracle's signed value at a time, in the oracle attestation format v1: a feed, a value, a time, `info` (the hash of the oracle's method) and a nonce, under a BIP-340 signature. Never "statement". **Public** when its nonce is zero; only public ones answer claims. | `Attestation`, `RawAttestation` |
| Feed | What a value measures, named `BASE/QUOTE:DECIMALS`: `BTC/USD:2` is US cents per BTC. Its 32-byte feed id is the name, zero-padded. | `ProviderConfig::feed`, `attestation::feed_id` |
| Root key, certificate, chain | A contract commits to a root key. A certificate is a key's signature vouching for another key, in a role (1 signs attestations, 2 signs certificates), for a feed, over a range of attestation times. A chain is the root's certificate for the oracle key, or the root's for a delegate and the delegate's for the oracle key, so oracle keys can change without the contract changing. | `Certificate`, `Chain`, `CertStore` |
| `ATTESTATION`, `CHAIN` | The witnesses a covenant checks an attestation with: the value, time, info and signature; and the chain. | `witness::attestation_params` |

## The watchtower

| Term | Meaning | In code |
|---|---|---|
| Watch | One registered contract, and everything the engine knows about it. | `Watch`, `WatchId` |
| Open watch | A watch registered with a fee address and no instance. It follows no contract itself: a claim that pays its address and announces its contract's terms starts a **discovered watch** for that contract, named `<open watch>/<program leaf>`. | `Phase::Discovering`, `Watch::discovered_by` |
| Watch extension | The JSON file beside a manifest that says which states to track, which are window states, and how to respond. Its shape is `schemas/watch-extension-v1.schema.json`. | `WatchExtension`, `ExtensionId` |
| Phase | Where a watch is: `Unlocated` (its UTXO not found yet), `Tracking`, `WindowOpen`, or `Ended`; or `Discovering`, for an open watch. | `Phase` |
| Position | A watch's phase, its current UTXO, and that UTXO's state. | `Position` |
| Verdict | The covenant's answer when a response is dry-run. **Rejected** means the attestation doesn't justify a response, and is remembered so it isn't tried again. "Rejected" is only ever the covenant's verdict. | `BuildError::Rejected`, `Snapshot::rejected` |
| Engine | The core that decides. It does no IO and reads no clock: it is fed events and returns effects. | `Engine` |
| Host | What feeds the engine and carries out its effects. The daemon's `run` is one. | `Host` |
| Transaction filter | What the host must report to the engine: transactions spending watched outpoints, paying watched scripts, running watched programs, or carrying an announcement. | `TxFilter`, `Engine::tx_filter()` |
| Effect | What the engine asks the host to do: broadcast, alert, wake it up, or fetch attestation history. | `Effect` |
| Address deriver | Computes a state's address and program leaf from the manifest. | `AddressDeriver` |
| Program leaf | The taproot leaf hash of a covenant program, which a spend reveals. | `program_leaves` |
| Store, outbox | Durable engine state, and the effects committed with it but not yet delivered. | `Store`, `StoreUrl` |

## Alerts

| Alert | When |
|---|---|
| `window-opened` | A claim opened a challenge window. |
| `response-built`, `response-held`, `response-broadcast`, `response-confirmed` | The response's progress. Held means it waits for the claim to confirm or its lock time. |
| `claim-upheld` | The covenant rejected a response with the newest usable attestation: the claim stands. |
| `broadcast-failed` | The node refused a response. It is retried. |
| `build-failed` | A response couldn't be built, for a reason that isn't the covenant's verdict. It is retried. |
| `deadline` | Blocks left before the claimant can finalise, escalating as the window closes. |
| `window-repeated` | More windows opened in a day than `max_windows_per_day`. |
| `state-tracked` | The contract moved to a tracked state, for example when a response returned it. |
| `watch-located`, `watch-ended` | An unlocated watch's UTXO was found; the contract left every state the extension knows. |
| `watch-discovered` | An open watch found a new contract from its claim, and started a watch for it. |
| `claim-unknown`, `announce-mismatch`, `fee-output-missing` | A claim the engine couldn't read, an announcement that didn't re-derive, or a claim that didn't pay the fee. |
| `attestation-invalid`, `cert-missing` | An attestation that failed verification, or one no certificate covers. |
| `window-too-short`, `chain-reorg` | A window shorter than the watchtower can safely answer in; blocks it had seen were replaced. |
