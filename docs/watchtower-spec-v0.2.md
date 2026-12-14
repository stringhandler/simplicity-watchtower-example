# Generic watchtower for challenge-window contracts on Liquid

**Specification v0.2. Status: draft.**

The watchtower is generic: no contract's rules are written into it. A contract becomes watchable by following three small standards and shipping a watch extension file beside its manifest; the watchtower needs no code for it. Contracts that can't follow the standards are to be handled by a policy plugin (section 8, not implemented yet).

"MUST", "SHOULD" and "MAY" have their RFC 2119 meanings. Who should read what:

- **Contract authors:** sections 1, 2 to 6, and 11 (lending_v5, a worked example). [examples/price_floor](../examples/price_floor) is the smallest contract that follows them, and the one in this repository.
- **Indexer integrators:** sections 1, 7 and 9.
- **Implementers:** everything.

---

## 1. Model

### 1.1 The pattern

A **claim** moves a contract UTXO into a pending state. Anyone may **challenge** it with a newer oracle attestation before the claimant **finalises** after a window of blocks. The watchtower is the party that challenges. It makes no assumption about what the claim is (a liquidation, a mint, a settlement). The watchtower only needs to know which states are **window states**, where a claim is pending and open to challenge, and which manifest action responds to them.

### 1.2 Terms

[`glossary.md`](glossary.md) has every term this spec uses, with its name in the code. The main ones:

| Term | Meaning |
|---|---|
| Contract instance | One manifest template plus one instance file (compile params and mutable fields such as `CURRENT_DEBT`). |
| Tracked state | A `utxo_type` a contract rests in between claims, which the watchtower tracks without acting on, such as `lending_collateral_active`. The extension lists them under `track`. |
| Window state | A `utxo_type` whose appearance means a claim was made and its challenge window is open, such as `lending_collateral_liquidating`. The extension lists them under `windows`. |
| State params | The values a UTXO's address commits to beyond the instance: the utxo_type's declared `params`, such as `CLAIM_TIMESTAMP`. |
| Response | The manifest action that challenges, such as `CancelLiquidation`. |
| Announcement | An OP_RETURN that publishes a new UTXO's state params (section 4). |
| Watch extension | A JSON file beside the manifest that tells the watchtower which states to track, which are window states, and how to respond (section 6). |
| Watch | One registered contract instance, plus the engine's state for it. |

### 1.3 Principles

1. **Watch states, not actions.** A claimant does not have to use our manifest. They can build any transaction the covenant permits. So the trigger is "a UTXO of a window state appeared". The manifest action describes only the response.
2. **The covenant decides.** Whether an attestation contradicts a claim is answered by building the response and dry-running the covenant program. The watchtower never reimplements contract arithmetic to make the decision.
3. **Re-derive, never trust.** An announcement is believed only after the watchtower re-derives the announced output's address from it.
4. **Enforce what you depend on.** Anything the watchtower relies on being in a claimant's transaction (the announcement, the fee output) MUST be enforced by the covenant. A dishonest claimant is exactly the party who would leave it out.
5. **No IO in the core.** The engine takes events and returns effects. Finding transactions, fetching attestations and broadcasting are the host's job.

### 1.4 Scope

In scope: the three standards; the engine; the reference daemon; plugins; price_floor on Liquid testnet.

Out of scope for v0.2: M-of-N oracles, bonds and challenger rewards, watching a contract that wasn't registered and doesn't name the watchtower (an open watch, section 7.2, does watch unregistered contracts that pay its fee address and announce their terms), the binary attestation format (reserved as a second codec, section 3.4), confidential fee outputs, mainnet. v0.2 runs on Liquid testnet only.

---

## 2. Making a contract watchtower-compatible

A contract author does the following. Each item points to its section.

1. **Oracle witnesses.** Name the response action's attestation and certificate witnesses as in section 3, and verify them with the reference SimplicityHL.
2. **Closed-scope params.** Each window state, and each tracked state that announces, declares `params` in the manifest (the schema's closed scope), so its whole address interface is explicit. Its **state params** are the values that vary over the contract's life: every param without a default, plus defaulted ones that can change, such as `CURRENT_DEBT`. In a closed scope, compile params resolve only against the type's own params, and an unmatched name is taken as a literal. So every compile param must be redeclared as a type param defaulting to its instance field (`"default": "instance.X"`). lending_v5 shows how (section 11.2).
3. **Announcement.** Every covenant path that creates a window state's UTXO asserts an announcement at a fixed output index (section 4.3). Paths that change a tracked state's params SHOULD announce too (section 4.5). Each such action declares the OP_RETURN output in the manifest (section 4.6).
4. **Watchtower fee.** Every path that creates a window state's UTXO asserts the fee output (section 5), with `WATCHTOWER_SCRIPT_HASH`, `WATCHTOWER_FEE` and `FEE_ASSET_ID` as compile params.
5. **Watch extension.** Write `<manifest>.watch.json` (section 6).
6. **Check.** Run `watchtower check` with a config that lists the extension as a watch (section 6.4). It confirms that the manifest, the extension and the instance agree.
7. **Plugin (only if needed).** If the contract can't announce, or the default policy doesn't fit, add a plugin (section 8).

The manifest schema is unchanged. Everything above is manifest *content* or the extension file.

---

## 3. Oracle witness standard v1

Attestations are in the **oracle attestation format v1**, and oracle keys are trusted through the **oracle key certificates v1**. Both are separate specifications; the `watchtower-oracle` crate implements them and is tested against their test vectors. This section fixes how a certified attestation reaches a covenant, and what the watchtower checks before it uses one. Revocations, which the certificate specification also defines, aren't used yet.

```text
attestation  digest = SHA256(tag ‖ tag ‖ feed_id ‖ value ‖ time ‖ info ‖ nonce)        tag  = SHA256("simplicity-oracle/attestation/v1")
certificate  digest = SHA256(ctag ‖ ctag ‖ subject ‖ role ‖ feed_id ‖ valid_from ‖ valid_until)   ctag = SHA256("simplicity-oracle/certificate/v1")
```

Each is a BIP-340 signature over the digest: the oracle's, and the issuer's. `feed_id` is the feed's name, such as `BTC/USD:2` (US cents per BTC), zero-padded to 32 bytes. `value` is 8 bytes and `time` 4, big-endian. `info` is the SHA-256 of the oracle's published description of its method, and `nonce` is zero for a public attestation. A contract commits to a **root key**, which certifies an oracle key (role 1), or certifies a delegate (role 2) that certifies it; each certificate covers a range of attestation times, for one feed or all.

### 3.1 Names

A response action takes one **attestation group** as action params of the same names, which the manifest passes on as witnesses. The default group has no prefix:

| Name | SimplicityHL type | Value |
|---|---|---|
| `ATTESTATION` | `(u64, u32, u256, Signature)` | the value, the time, `info`, and the oracle's signature |
| `CHAIN` | `Either<Certificate, (Certificate, Certificate)>` | the root key's certificate for the oracle key, or the root key's for a delegate and the delegate's for the oracle key |

`Certificate` is `(Pubkey, u256, u32, u32, Signature)`: the subject, the feed id (zero for any feed), the range, and the signature. The feed id and the root key are the contract's own constants, the nonce is zero, and each certificate's role is fixed by its place in the chain, so none of them is in the witness. An action that takes more than one attestation gives each extra group a prefix: `<P>_ATTESTATION`, `<P>_CHAIN`. The extension's `oracle.prefix` says which group the watchtower fills. `watchtower_oracle::witness::attestation_params(prefix, attestation, chain)` produces a group, and the [test oracle](https://stringhandler.github.io/simplicity-test-oracle/) page writes the same strings.

### 3.2 Verification in the covenant

Contracts SHOULD copy `verify_certificate`, `oracle_key` and `verify_attestation` from price_floor's `price_floor.simf`: the certificate specification's functions, with the feed as a constant. A contract MAY implement its own, provided it accepts exactly the values in 3.1.

Checking an attestation is one tagged hash of fixed-width fields and one `jet::bip_0340_verify`, plus a hash and a verify per certificate. Nothing is parsed, so cost doesn't grow with the oracle's text, and every price_floor path fits its budget unpadded with a chain of two.

### 3.3 What the watchtower checks before using an attestation

An attestation is **usable** to answer a claim when all of these hold, checked in this order:

1. Its signature verifies.
2. It is public: its nonce is zero. One tied to another use by its nonce isn't for this contract.
3. A chain of one or two certificates under the extension's `oracle.root_key` lets its key sign for its feed at its time.
4. Its time is at most `oracle.max_future_seconds + clock_skew_tolerance_secs` ahead of the local clock.
5. Its time is strictly greater than `oracle.newer_than`, when the extension sets it.
6. The covenant has not already rejected it for this claim (section 7.4).

The checks exist so that a dry-run failure can be read as "the claim is honest" and not as "we passed garbage" (section 7.4).

### 3.4 Codecs

`oracle.codec` is `simplicity-oracle-v1`, the only codec. An attestation's feed is its feed id's name, and the engine answers a claim only with attestations whose feed is the extension's `oracle.feed`, since the covenant hashes its own feed id.

A source serves JSON: one attestation, an array, or `{"attestations": [...]}`, each as the attestation format publishes it, `{key, feed, value, time, info, nonce, sig}`, with bytes in lower-case hex and `value` a decimal string. Certificates are files in the certificate format's JSON, `{issuer, subject, role, feed, valid_from, valid_until, sig}`, with `feed` null for any feed; `issuer` only tells a reader which key to check against.

### 3.5 Providers: Mycelia Signal

Mycelia Signal serves `BTC/USD:2` attestations in this format at `https://api.myceliasignal.com/v1/attestation/btc/usd`. Its production v1 key is `a19642375ea138ad1996a79b8f7277ca0e253b73e1c114246adab7d3339a8f47` (BIP-340), published at `https://api.myceliasignal.com/v1/key`.

The attestation saved in `crates/watchtower-oracle/tests/fixtures/mycelia_btcusd_2.json` is a format vector only. Its key, `fea24e2d…708e`, is a test key: its private key is derived from a fixed phrase in Mycelia's test signer's source, so treat it as public. Never certify it.

A paid feed's credential, such as an L402 token (`Authorization: L402 <macaroon>:<preimage>`), goes in the provider's `authorization_file` or `authorization_env` (section 10), never in the config itself, and 401 and 402 are reported as a refused or missing credential. Mycelia doesn't issue certificates: whoever holds a contract's root key certifies Mycelia's key, as the test oracle page does for a subject key set under its *Keys and settings*.

---

## 4. Announcement standard v1

Defined in the `watchtower-announce` crate (`crates/watchtower-announce`), with the covenant side in its `standards/announce.simf`.

### 4.1 Payload

| Offset | Bytes | Field |
|---|---|---|
| 0 | 3 | magic `WTA` (`57 54 41`) |
| 3 | 1 | version, `01` |
| 4 | 1 | `vout`: index of the announced output in this transaction |
| 5 | 1 | `tag`: which window or track entry of the extension this is (1 to 255; 0 is reserved) |
| 6 | n | the state params, in the order the extension lists them |

Field types are fixed width: `u8`, `u16`, `u32`, `u64` big-endian, and `bytes32` exactly as the program holds the value (an asset id in internal byte order, the reverse of its display form). The payload MUST NOT exceed 75 bytes, so it always fits one immediate push. That leaves 69 bytes for params: eight `u64`, or two `bytes32` and a `u8`.

lending_v5's pending liquidation is 30 bytes: header, then `CLAIM_TIMESTAMP`, `CLAIM_PRICE`, `CURRENT_DEBT` as `u64`.

### 4.2 The output

The announcement is a zero-value, explicit OP_RETURN output, `OP_RETURN <payload>`. Readers take the **first** push after `OP_RETURN`, whatever push opcode it uses, and ignore anything after it. A transaction MAY carry several announcements, one per announced output.

Liquid relays at most 80 bytes of OP_RETURN data in an output, and several such outputs in a transaction: price_floor's claim carries three announcements, and was relayed and mined on Liquid testnet.

### 4.3 What the covenant MUST check

On every path that creates a UTXO of a window state, the covenant asserts that a fixed output carries the announcement for that UTXO. The announced params MUST be the same values the covenant uses to compute that UTXO's address. If they came from separate witnesses, a claimant could announce anything, and the watchtower would be blind even though the announcement was present.

The reference functions are in `crates/watchtower-announce/standards/announce.simf`:

```rust
fn announcement_ctx(vout: u8, tag: u8) -> Ctx8          // SHA-256 of "WTA" ‖ 01 ‖ vout ‖ tag, open
fn ensure_announcement(index: u32, payload_hash: u256)   // via jet::output_null_datum(index, 0)
```

A contract adds its params to the context with `sha_256_ctx_8_add_*` (big-endian, as the jets write them), finalizes, and calls `ensure_announcement`. `output_null_datum` returns the SHA-256 of the pushed data and the push kind. The reference ignores the push kind and any later entries, matching section 4.2.

`crates/watchtower-announce/tests/covenant.rs` runs the reference against transactions built with the Rust encoder, through the wallet library's dry run:

- An exact announcement passes.
- A changed price, a swapped output and a bare OP_RETURN fail.
- A non-minimal `OP_PUSHDATA1` push with trailing data passes.

The check costs one SHA-256 block for payloads up to 55 bytes. Its effect on a contract's budget is measured per contract (section 11.4).

### 4.4 What a reader MUST do

For each announcement in a transaction it is shown:

1. Find the watch the transaction belongs to, by any of these:
   - **Program leaf.** A Simplicity input's witness is `[witness, program, cmr, control_block]`, and `TapLeafHash(cmr, 0xbe)` is the program leaf of the contract instance that input spends. The watchtower computes each watch's leaf at registration. This needs no outpoint and nothing from the contract, so it also works for a reader that registered late, scans history or lost track. `watchtower_announce::simplicity_program_leaf` implements it; `crates/watchtower-announce/tests/routing.rs` checks it against the lending_v4 testnet transactions, where each leaf is committed in the output it spends, and one loan's start, cancel, restart and finish share one leaf.
   - **Outpoint.** It spends a watched outpoint.
   - **Fee address.** It pays a watch's fee address (lwk mode).

   Then look up `tag` in that watch's extension. Routing by program leaf fails only when the announcing transaction spends no UTXO of the same instance, for example a factory that creates a contract directly in a window state. Such a contract would need an explicit id in the announcement, which a later announcement version can add (section 4.1's version byte).
2. Decode the body with that entry's layout. A length mismatch means the announcement is not for this watch.
3. Derive the address of the entry's `utxo_type` for the instance, with the decoded values bound to the type's `params`, and compare it with `tx.output[vout].script_pubkey`.
4. On a match, the decoded values are the UTXO's state params. On a mismatch, raise `announce-mismatch`, ignore the announcement, and fall back to the plugin's `recover_state` if there is one.

Address derivation MUST be the wallet library's own site resolution, so the watchtower derives exactly the address the wallet would. The reference deriver uses `tx_manifest_lib::lifecycle::UtxoDeriver`: it checks the manifest's program pins once when it loads, and `derive(utxo_type, instance, args)` returns the address and the program leaf.

### 4.5 Which transitions announce

- **MUST:** every path into a window state.
- **SHOULD:** every path into a tracked state whose state params change, such as a partial repayment that changes `CURRENT_DEBT`. Without one, a watchtower that finds transactions by following outpoints loses the contract at that point (section 7.3).
- **Not needed:** paths whose resulting params the watchtower already knows, such as a cancel that returns the loan to its previous active address.
- **MAY:** the contract's fixed terms, its instance fields, as instance announcements beside the window's own, on every path into a window state. Then a watchtower that was never given the instance file learns the contract from its claim, which is what an open watch does (section 7.2). Each instance announcement is an ordinary announcement whose `vout` names the claimed output; several can share a transaction, since one push holds at most 69 bytes of params. A contract that announces its terms MUST make the covenant require them, or a claimant could leave them out and go unwatched. The covenant needs no new logic: its compile params are constants, hashed like any other announced value. price_floor's claim announces everything its program compiles in but `WATCHTOWER_SCRIPT_HASH`, which the watchtower knows: it is the hash of the address it was paid at.

### 4.6 Declaring it in the manifest

The schema already supports the output, and lending_v3's `creation_op_return` is a precedent. lending_v5's `StartLiquidation` declares:

```json
{
  "id": "watchtower_announcement",
  "description": "Output 2: watchtower announcement (watchtower-spec v0.2 section 4). WTA v1, vout 0, tag 1, then CLAIM_TIMESTAMP, CLAIM_PRICE, CURRENT_DEBT, u64 big-endian.",
  "destination": { "type": "op_return" },
  "asset": "lbtc",
  "amount_sat": 0,
  "confidential": false,
  "required_index": 2,
  "data": { "parts": [
    { "type": "bytes", "value": "0x57544101" },
    { "type": "u8", "value": "0" },
    { "type": "u8", "value": "1" },
    { "type": "u64", "endian": "be", "value": "params.CLAIM_TIMESTAMP" },
    { "type": "u64", "endian": "be", "value": "params.CLAIM_PRICE" },
    { "type": "u64", "endian": "be", "value": "instance.CURRENT_DEBT" }
  ] }
}
```

**Trap:** integer parts in `data.parts` default to **little-endian**. Every integer part of an announcement MUST say `"endian": "be"`. A test that compares the manifest's bytes with the encoder's catches a part that doesn't, as price_floor's does (section 6.4).

---

## 5. Watchtower fee output

### 5.1 The rule

On every path that creates a window state's UTXO, the covenant asserts that a fixed output pays **at least** `WATCHTOWER_FEE` of `FEE_ASSET_ID`, **explicit**, to the script whose SHA-256 is `WATCHTOWER_SCRIPT_HASH`. All three are compile params, set when the instance is created. The reference is `ensure_watchtower_fee(index)` in `crates/watchtower-announce/standards/announce.simf`, tested in `crates/watchtower-announce/tests/covenant.rs`: exact and overpaid fees pass; one sat short, another script, or another asset fails.

`FEE_ASSET_ID` is a param because `jet::lbtc_asset()` returns the **mainnet** L-BTC id on every network (it is a constant in libsimplicity). A testnet contract using that jet would reject every claim.

### 5.2 What it is for

- **Detection without a node.** The claim pays an address in the watchtower's own wallet, so an lwk wallet sync finds the claim, mempool included. This is the daemon's lwk mode (section 9.3).
- **Funding the response.** The fee output is an L-BTC UTXO the watchtower owns, confirmed together with the claim's UTXO. The builder SHOULD use it as the response's fee input. The fee wallet then covers only fee bumps.
- **Payment.** The claimant pays per claim, which is when the watchtower works.

### 5.3 Addresses and amounts

- A registered contract gets a **fresh address** from the watchtower's wallet, which its operator puts in the watch's `fee_address`. That keeps watched contracts unlinkable by address, and the address maps a claim to its watch. The watchtower MUST keep every handed-out address within its wallet's scan range (gap limit).
- `WATCHTOWER_FEE` SHOULD cover a response at the configured `max_fee_rate`. A lending cancel is 2 to 3 kvB, so at 2 sat/vB that is about 6,000 sat. It MUST be above the dust threshold for an explicit output.
- The amount is explicit because a covenant can't practically check a confidential amount.

### 5.4 Consequences

The instance is bound to one watchtower when it is created. Switching watchtower needs a new instance, or a future contract path that rotates the address (section 13). An honest claimant pays the fee too, as a cost of making a claim.

---

## 6. Watch extension file

### 6.1 Shape

`<manifest name>.watch.json`, beside the manifest. Its shape is defined by the JSON Schema [`schemas/watch-extension-v1.schema.json`](../schemas/watch-extension-v1.schema.json), which is normative: where this section and the schema disagree, the schema wins. This section says what the fields mean. Example, lending_v5:

```json
{
  "watch_version": 1,
  "manifest": { "path": "txmanifest.json", "sha256": "…" },
  "template": "lending_contract",
  "track": [
    {
      "utxo_type": "lending_collateral_active",
      "tag": 2,
      "announce": [ { "name": "CURRENT_DEBT", "type": "u64" } ],
      "instance_updates": { "CURRENT_DEBT": "state.CURRENT_DEBT" }
    }
  ],
  "windows": [
    {
      "tag": 1,
      "utxo_type": "lending_collateral_liquidating",
      "announce": [
        { "name": "CLAIM_TIMESTAMP", "type": "u64" },
        { "name": "CLAIM_PRICE", "type": "u64" },
        { "name": "CURRENT_DEBT", "type": "u64" }
      ],
      "respond": {
        "action": "CancelLiquidation",
        "params": { "CLAIM_TIMESTAMP": "state.CLAIM_TIMESTAMP", "CLAIM_PRICE": "state.CLAIM_PRICE" },
        "instance_updates": { "CURRENT_DEBT": "state.CURRENT_DEBT" }
      },
      "oracle": {
        "codec": "simplicity-oracle-v1",
        "feed": "BTC/USD:2",
        "prefix": "",
        "root_key": "instance.ROOT_KEY",
        "newer_than": "state.CLAIM_TIMESTAMP",
        "max_future_seconds": "instance.MAX_FUTURE_SECONDS"
      },
      "deadline_blocks": "instance.WINDOW_BLOCKS",
      "fee_output": { "script_hash": "instance.WATCHTOWER_SCRIPT_HASH" },
      "plugin": null,
      "plugin_may_veto": false
    }
  ]
}
```

### 6.2 Fields

| Field | Meaning |
|---|---|
| `watch_version` | `1`. |
| `$comment` | Free text for people. Ignored. |
| `manifest.path`, `manifest.sha256` | The manifest this extension describes, relative to the extension, pinned by the SHA-256 of its bytes (hex, optionally prefixed `sha256:`). A mismatch is a load error. |
| `template` | The contract template in the manifest. |
| `track[]` | Tracked states. `tag`, `announce` and `instance_updates` are present only when the type announces (section 4.5). |
| `track[].instance_updates` | Instance fields the type's announcement updates, such as `CURRENT_DEBT`: each field name maps to the value it takes, usually `state.X`. |
| `windows[]` | The window states. At least one. |
| `windows[].tag` | The announcement tag, 1 to 255, unique across `track` and `windows`. Omitted only when the type doesn't announce, and then `plugin` is required (section 8.1, tier 2). |
| `windows[].utxo_type` | The window state's type. |
| `announce[]` | Layout: the type's **state params** (section 2, item 2), each with a type from section 4.1. The order is the payload order. A reader binds these from the announcement and every other param from its default. |
| `respond.action` | The response action in `template`. Its first covenant input MUST spend `utxo_type`. |
| `respond.params` | Action params, beyond the oracle group, that the watchtower supplies. |
| `respond.instance_updates` | Instance fields updated for this build. The instance file's copy of a mutable field may be stale; the announced value is not. |
| `oracle.*` | Section 3. `codec` is `simplicity-oracle-v1`, `feed` a feed's name such as `BTC/USD:2`, and `root_key` the key the contract trusts for oracle keys. `prefix` is the attestation group (empty string, the default, for the default group). `newer_than` is optional. |
| `deadline_blocks` | Blocks after the claim's UTXO confirms before the claimant can finalise: the window's length. |
| `fee_output.script_hash` | The section 5 param. Omit for a contract without a fee output. |
| `plugin` | Path to a plugin (section 8), relative to the extension, or `null`. |
| `plugin_may_veto` | Whether the plugin's "honest" verdict may stop a response the covenant would accept (section 8.3). Default `false`. |
| `instance_announcements[]` | Instance announcements (section 4.5): each a `tag`, unique across the whole extension, and an `announce` layout whose names are instance fields. An instance field is announced at most once. Types may include `asset_id`: 32 bytes as the program sees them, written in display order, the bytes reversed, as instance files write asset ids. |

Optional fields may be omitted. Those without a default (`tag`, `oracle.newer_than`, `fee_output`, `plugin`) may also be `null`, which means the same. An unknown field is a load error.

Loading also checks what the schema can't express: the manifest's pin; that tags are unique, and `announce` names unique within an entry; that an announcement fits one push (section 4.1); that each `state.X` names an announced param, unless the window has a plugin; and that no type is both tracked and a window state.

### 6.3 Values

Every value in an extension is a **reference** or a **literal**. There is no arithmetic. Arithmetic belongs in the covenant (which decides) or a plugin (which advises), so the extension never has to define numeric semantics.

| Form | Meaning |
|---|---|
| `instance.X` | Instance field `X`, with any `instance_updates` applied. |
| `state.X` | State param `X` of the UTXO being handled, from its announcement or `recover_state`. |
| a decimal or `0x` hex literal | itself |

### 6.4 `watchtower check`

`watchtower check` reads the daemon's config (section 10.3) and checks everything that can be checked before watching. It doesn't read the chain; it fetches each oracle provider's latest attestations. For each watch:

1. The extension loads, its manifest matches the pin, and the template has the extension's types and actions.
2. With an instance: the instance is of the extension's template and has every value the extension reads. Without one (an open watch, section 7.2): there is a `fee_address`, and the extension's instance announcements carry every instance field the watch needs.
3. Each window's `deadline_blocks` leaves slack to respond in. The slack is `(deadline_blocks − 1) × 60 − 60 − 60 − poll_secs` seconds. The response must be mined before the claimant can finalise, `deadline_blocks − 1` block intervals after the claim confirms; from that it loses up to a poll interval noticing the claim, a block waiting for the chain's median time to pass its lock time, and a block to confirm. Less than two blocks (120 s) of slack is a warning.
4. An `[[oracles]]` entry serves each window's feed, and the window's `oracle.root_key` and `oracle.max_future_seconds` resolve.
5. The watch's `fee_address` hashes to the instance's `fee_output.script_hash`.

For each oracle provider: its certificate files load; its latest attestations verify and are for its feed; and for each watch on that feed, a chain under the watch's root key certifies a public attestation and hasn't expired.

Two checks are still to do in `check`, and until then belong in a contract's own tests, as in price_floor's (`crates/watchtower-txmanifest/tests/price_floor.rs`):

- **The manifest's encoding.** For every action with an output of a window state or an announcing tracked state, there is an OP_RETURN output whose `data.parts` evaluate (with `txmanifest_core::eval::eval_op_return_data` on sample values) to exactly the bytes `watchtower-announce` encodes for that entry. This catches the little-endian default, a wrong order and a wrong tag.
- **A negative dry run.** Build each such action, remove the announcement output, and dry-run the covenant: it MUST fail. The same with the fee output removed, or paid one sat short. This proves the covenant enforces sections 4.3 and 5.

---

## 7. The engine

Defined in the `watchtower-core` crate.

### 7.1 Interface

The engine does no network IO and reads no clock. The host feeds it events and carries out the effects it returns. Deriving addresses and building responses go through the `AddressDeriver` and `ResponseBuilder` traits (section 7.5), which the host supplies and which MAY do IO, such as syncing the fee wallet. `watchtower-txmanifest` implements both on the wallet library; the engine itself doesn't depend on it.

```rust
impl Engine {
    pub fn new(cfg: EngineConfig, deriver: Box<dyn AddressDeriver>, builder: Box<dyn ResponseBuilder>,
               policy: Box<dyn PolicyHost>) -> Engine;
    pub fn restore(cfg: EngineConfig, snapshot: Snapshot, …) -> Result<Engine>;  // then load the extensions again
    pub fn snapshot(&self) -> Snapshot;                         // serde: everything, for export and tests
    pub fn take_changes(&mut self) -> Changes;                  // what changed since the last take; persist after every call

    pub fn load_extension(&mut self, ext: WatchExtension) -> ExtensionId;   // the SHA-256 of the extension file
    pub fn set_certificates(&mut self, feed: &str, certs: CertStore);
    pub fn watch(&mut self, req: WatchRequest) -> Result<Vec<Effect>>;
    pub fn unwatch(&mut self, id: &str);
    pub fn tx_filter(&self) -> TxFilter;                        // what the host must look for

    pub fn on_tx(&mut self, tx: &Transaction, seen: Seen) -> Vec<Effect>;
    pub fn on_tip(&mut self, tip: Tip) -> Vec<Effect>;           // height, hash, mediantime
    pub fn on_reorg(&mut self, fork_height: u32) -> Vec<Effect>;
    pub fn on_attestation(&mut self, feed: &str, raw: RawAttestation) -> Vec<Effect>;
    pub fn on_broadcast(&mut self, txid: Txid, result: Result<(), BroadcastError>) -> Vec<Effect>;
    pub fn tick(&mut self, now: u64) -> Vec<Effect>;             // re-evaluate held responses, retries
}

pub enum Seen { Mempool, Block { height: u32, time: u64 } }

pub struct TxFilter {
    pub outpoints: Vec<OutPoint>,   // watched UTXOs: report any transaction spending them
    pub scripts: Vec<Script>,       // fee addresses, and the tracked states' addresses of unlocated watches
    pub program_leaves: Vec<[u8; 32]>, // watched instances: report any transaction with a Simplicity input running one
    pub magic: [u8; 3],             // b"WTA": report any transaction carrying an announcement
}

pub enum Effect {
    Broadcast { watch: WatchId, tx: Transaction },
    Alert(Alert),
    WakeAt(u64),                    // call tick() no later than this
    FetchHistory { feed: String, from: u64, to: u64 },  // feed these attestations via on_attestation (section 8.2)
}
```

`TxFilter::matches(&tx)` applies all four tests, for a host without its own indexes. The host MUST report every transaction matching `tx_filter()`. That includes transactions confirmed while it was down: on restart it MUST replay from the snapshot's tip height. It MUST call `on_tip` on every new block, and `tick` at least every `poll_secs` and by every `WakeAt`.

After every call the host MUST persist the call's changes and its effects together, atomically, before delivering any effect (section 10.1). On restart it delivers whatever was persisted but not delivered, so effects are delivered at least once. Two rules make that safe. A node's answer that a transaction is already in its mempool or chain counts as a successful broadcast. And `restore` sends every response still `Sent` again on the next `tick`, since its broadcast may not have gone out.

### 7.2 Registration

```rust
pub struct WatchRequest {
    pub id: WatchId,
    pub ext: ExtensionId,
    pub instance: BTreeMap<String, String>,   // the instance file's fields; empty for an open watch
    pub utxo: Option<Utxo>,                   // the live UTXO: outpoint, script_pubkey, height
    pub fee_script: Option<Script>,           // this watch's fee address (section 5.3)
    pub label: Option<String>,                // for alerts
}
```

With an empty `instance` the watch is **open** (`Phase::Discovering`). It needs a `fee_script`, and an extension with instance announcements. It follows no contract itself; its instance is only `fee_output.script_hash`'s field, set to `sha256(fee_script)`. When a transaction pays its fee script and carries a window announcement, the open watch reads the instance announcements naming the same output, adds its own field, and derives the window type's program leaf from the result. It then registers a watch `<open id>/<first 6 bytes of the leaf, hex>` with that instance, no `utxo`, the same `fee_script`, and `discovered_by` set, and wakes it with the transaction as a fee payment would (section 7.3). If that opens a window, it raises `watch-discovered`; if not, the announced terms don't derive the claimed output, and it drops the new watch and raises `announce-mismatch`. A discovered watch shares its fee address with every contract the open watch found, so it isn't woken by fee payments; the open watch, which sees each transaction after the other watches, routes a payment to the contract it names. A contract discovered before, whose watch has ended, gets a new watch. Unwatching an open watch unwatches what it discovered.

A discovered watch's instance holds only the announced fields and the open watch's own. A field that isn't announced stays unset, such as the address behind a script hash: an announcement carries the hash, not the address. A window's response action therefore MUST NOT read an unannounced field. price_floor's Cancel reads neither `BENEFICIARY_ADDRESS` nor `WATCHTOWER_ADDRESS`; only Payout and Claim do.

On `watch` with an instance, the engine:

- checks that the instance's `WATCHTOWER_SCRIPT_HASH` equals `sha256(fee_script)` when both are present;
- computes each type's program leaf, and derives the tracked states' addresses;
- with a `utxo`, checks it is at one of those addresses (the type comes from which). Without one, the watch is `Unlocated`, and its tracked addresses join `tx_filter().scripts` until a transaction pays one. A contract whose window is already open is registered without a `utxo`: the claim pays its fee address, which opens the window (section 7.3);
- computes each window's slack (section 6.4, item 3), raising `window-too-short` if it is under two blocks.

### 7.3 Tracking a contract

```
Located ─▶ Tracking(type, outpoint, state)
Tracking ── spend ──▶ classify:
    a. verified announcement for a window tag      ─▶ WindowOpen(type, outpoint, state, height)
    b. verified announcement for a track tag       ─▶ Tracking(new outpoint, new state)
    c. an output re-derives as a tracked state with known params ─▶ Tracking(new outpoint)
    d. plugin recover_state succeeds               ─▶ (a) or (b) with the recovered state
    e. otherwise                                   ─▶ Ended(spending txid)   [alert watch-ended]
WindowOpen ── spend ──▶ classify the same way; our own response confirming is case (c)
any phase but Ended ── a claim paying the fee address, spending no UTXO the watch knows ──▶ classify; only (a) is taken
```

`Ended` is terminal: the contract has left every type the watchtower knows about, through a repayment, a finished claim or an expiry. A plugin's `describe` hook MAY name the cause in the alert (section 8.2).

A transition happens when its transaction is first seen, in the mempool or a block, and records the position it left. Its confirmation only sets heights. Until it confirms, the UTXO it spent stays in `tx_filter()`. A different transaction spending that UTXO (a replacement, or a conflict mined instead) rolls the transition back and is classified in its place. A reorg (`on_reorg`) marks everything confirmed above the fork unconfirmed again, and the host's replay from the fork confirms it again. The fee payment wakes a watch that doesn't know the contract's UTXO: one registered without a `utxo`, or one that lost the contract through a transition that didn't announce. It opens a window only on a verified window announcement, so a payment that isn't a claim changes nothing. The claim's input that runs the watch's program leaf is recorded as the UTXO it spent, so a conflicting claim still rolls it back. A tracked state's params are read from the instance: each announced param takes the instance field its `instance_updates` map writes it to, or the field of the same name.

### 7.4 Deciding and responding

For each watch whose window is open (`WindowOpen`), on every new attestation for its feed, every tip, and every tick:

1. **Pick the attestation.** Take the newest **usable** attestation (section 3.3); call it `S`. If none is usable, do nothing and keep the deadline alerts running. An older attestation is never used once a newer usable one exists.
2. **Consult the policy.** If the extension has a plugin with `decide`, call it (section 8).
3. **Build and dry-run** the response with `S`, `respond.params`, `respond.instance_updates` and the oracle group.
4. **Read the outcome:**
   - The builder's `Rejected` (the covenant program failed) is the covenant's verdict: `S` does not justify a response. Record the verdict for `(claim outpoint, S)` so it is not rebuilt, and raise `claim-upheld`, with the plugin's `describe` text if there is one.
   - A successful build is the verdict that `S` justifies a response. Continue to 7.5.
   - Any other build error (funds, budget, wallet) is not a verdict. Alert and retry.
5. **Reconcile with the policy** as section 8.3 describes.

A held response (section 7.5) stays valid while the newest usable attestation's verdict is "justified". It is dropped as soon as a newer attestation is rejected by the covenant.

### 7.5 Building, holding and broadcasting

```rust
pub trait ResponseBuilder {
    fn build(&self, req: &ResponseRequest) -> Result<BuiltResponse, BuildError>;
}
pub struct ResponseRequest<'a> {
    pub ext: &'a WatchExtension, pub action: &'a str,
    pub instance: &'a BTreeMap<String, String>,   // with respond.instance_updates applied
    pub params: &'a BTreeMap<String, String>,     // respond.params + oracle group
    pub claim: OutPoint,
    pub fee_input: Option<OutPoint>,              // the section 5 fee output, if it pays us
    pub fee_rate: &'a str,
}
pub enum BuildError { Rejected { input: u32, detail: String }, Budget(String), Funds(String), Other(String) }

pub trait AddressDeriver {
    // utxo_type's scriptPubKey for this instance, with `state` bound to its params (section 4.4)
    fn derive(&self, ext: &WatchExtension, utxo_type: &str, instance: &Fields, state: &Fields) -> Result<Script>;
    fn program_leaf(&self, ext: &WatchExtension, utxo_type: &str, instance: &Fields) -> Result<[u8; 32]>;
}
```

A response is not rebuilt while one for the same claim is out or awaiting a broadcast retry, nor with an attestation the covenant already rejected for it. A response that can't be mined yet (its lock time, or an unconfirmed parent) is held and sent from a later tip without rebuilding.

The reference builder (`watchtower-txmanifest`) wraps the wallet library's headless `run`. It MUST return `Rejected` from the library's structured dry-run result (`DryRunFailed::rejected()` names the input whose program refused, as distinct from one that couldn't run). It MUST:

- prefer `fee_input`, falling back to the wallet's own coins if that build fails for any reason but the covenant's refusal;
- leave nothing in the transaction that the manifest doesn't declare.

The lock time is whatever the response action's `lock_time` evaluates to. A response that spends an unconfirmed claim UTXO is broadcast only when `allow_unconfirmed_parent` is set. A broadcast the node refuses is retried after `retry_secs` as the same transaction; bumping the fee after a min-relay-fee refusal is to do.

### 7.6 Deadlines and repeats

- **Deadline.** For a claim UTXO confirmed at height `H`, the claimant can finalise at `H + deadline_blocks`. The `deadline` alert is raised once per block remaining, and escalates: info with three or more blocks left, high with two, critical with one or none.
- **Repeats.** The engine counts windows opened per watch and raises `window-repeated` above `max_windows_per_day`.

---

## 8. Policy plugins

Plugins are not implemented yet. The engine has the `PolicyHost` trait and `NoPlugins`, which leaves every decision to the covenant; the Rhai host this section specifies, `watchtower-rhai`, is to do, and so are the alerts `claim-recovered`, `policy-disagreement` and `plugin-error`.

### 8.1 Tiers

| Tier | What | When |
|---|---|---|
| 0 | Nothing: the covenant decides | A contract that follows sections 3 to 5. lending_v5 is tier 0. |
| 1 | Extension values (section 6.3) | Mapping state to params, oracle filters, deadlines. Every contract uses this. |
| 2 | A plugin | No announcements, custom policy, or richer alerts. A contract that doesn't announce its claims needs one to recover them. |

### 8.2 Hooks

A plugin is one Rhai script (section 8.4) that defines any of these functions. Each receives `ctx`, an object map:

| `ctx` field | Content |
|---|---|
| `instance` | instance fields, with announced updates applied (types: section 8.3) |
| `state` | state params of the UTXO in hand; absent in `recover_state` |
| `attestation` | `#{feed, price, timestamp, id}` of the attestation being considered, where there is one |
| `window` | `#{outpoint, utxo_type, tag, height}`, once a window is open |
| `tx` | in `recover_state` and `describe(ctx, "watch-ended")`: `#{txid, time, outputs: [#{script, asset, value}]}`. Scripts and assets are hex; `time` is the block time, or `now` if unconfirmed. |
| `deadline` | `#{height, blocks_remaining}` |
| `tip` | `#{height, mediantime}` |
| `now` | the engine's clock (from `tick`); a plugin has no other clock |
| `oversized` | names of integer fields left out because they exceed `i64::MAX` (section 8.3) |

| Function | Returns | Purpose |
|---|---|---|
| `decide(ctx)` | `"respond"`, `"abstain"`, or `#{verdict: "honest", reason: "…"}` | Policy before the dry run. |
| `recover_state(ctx)` | `#{vout, utxo_type, state}`, or `()` | For contracts that don't announce: find the new UTXO in `ctx.tx` and its state params. |
| `params(ctx)` | a map | Extra or overridden action params. |
| `describe(ctx, event)` | a string, `#{message, details}`, or `()` for the default text | Alert text for `claim-upheld`, `watch-ended` and similar, such as the price below which a claim is justified. |

Host functions available to every hook:

| Function | Returns |
|---|---|
| `derive(utxo_type, state)` | the hex scriptPubKey of `utxo_type` for this instance, with `state` bound to its params (section 4.4's derivation) |
| `oracle_history(feed, from, to)` | the engine's cached attestations in the range, newest first, as `#{price, timestamp, id}`. If the cache doesn't cover the range, the engine emits `Effect::FetchHistory` after the hook returns, and calls the hook again once the host has fed those attestations in. The engine itself still does no IO. |

### 8.3 Rules

1. **The covenant has the last word.**
   - A plugin's `respond` never broadcasts something the covenant rejects. A disagreement raises `policy-disagreement` (medium).
   - A plugin's `honest` when the covenant would accept the response raises `policy-disagreement` (high), and the watchtower responds anyway, unless the extension sets `plugin_may_veto: true`. A buggy plugin must not silently cost a borrower their collateral.
2. **Numbers.** Rhai's integer is a signed 64-bit `INT` with checked arithmetic: overflow and division by zero are errors, as `safe_multiply_64` aborts a covenant.
   - Integer-typed fields (manifest types `u8` to `u64`, and announcement fields) arrive as `INT`, converted by the host with a checked conversion.
   - They MUST NOT arrive as Rhai `u64`, which doesn't mix with literals: `price * 100` fails with "Function not found: * (u64, i64)".
   - The host MUST NOT convert with Rhai's `to_int`, which wraps: `to_int(u64::MAX)` is `-1`.
   - A value above `i64::MAX` is left out of `ctx` and named in `ctx.oversized`, so any use of it fails loudly. No lending value comes near that.
   - An intermediate result between `2^63` and `2^64` raises an error where the covenant's `u64` wouldn't. That makes the hook fail, never the watchtower wrong, because plugins advise and the covenant decides (rule 1).
   - `bytes32` values, asset ids and other non-integer fields arrive as strings, as do fields the manifest doesn't type; convert those with `parse_int`.
   - Never mix strings and integers: Rhai evaluates `"123" + 1` to `"1231"` and `"123" < 5` to `false`, without an error.
3. **Errors.** A hook error, including an overflow or a hit limit, counts as `"abstain"` (or `()` for `recover_state`) and raises `plugin-error`. It is never read as `false`.
4. **Sandbox.** The host's Rhai engine MUST be configured as below. Each setting was checked against Rhai 1.27.0.

   | Setting | Effect |
   |---|---|
   | feature `no_time` | no `timestamp()`; the only clock is `ctx.now` |
   | never feature `unchecked` | that feature removes the overflow checks **and** every limit below |
   | `set_module_resolver(DummyModuleResolver)` | `import` fails |
   | `disable_symbol("eval")` | no evaluating strings as code |
   | `set_strict_variables(true)` | an undefined variable is an error when the plugin loads |
   | `set_fail_on_invalid_map_property(true)` | a misspelt field (`ctx.instance.COLATERAL_AMOUNT`) is an error, not `()` |
   | `set_max_operations(1_000_000)`, per call | stops runaway loops |
   | `set_max_call_levels(32)`, `set_max_expr_depths(64, 32)` | stops runaway recursion |
   | `set_max_string_size(65_536)`, `set_max_array_size(10_000)`, `set_max_map_size(10_000)` | bounds memory |
   | `on_progress` | enforces a wall-clock limit per call (default 100 ms) |
   | `on_print`, `on_debug` | send output to the log, never stdout |

   Given `ctx`, a plugin is deterministic, and the host functions are its only way out.

### 8.4 Rhai

Plugins are [Rhai](https://rhai.rs) scripts (`*.rhai`), to be run by a `watchtower-rhai` crate on Rhai 1.x. Rhai is pure Rust, so the daemon gains no C dependency, and checked arithmetic and execution limits are built in.

The host compiles each plugin once, when its extension loads. `watchtower check` compiles it as well, so syntax errors and undefined variables surface before deployment.

A plugin for a lending contract that doesn't announce its claims, as an example of tier 2:

```rhai
// The claim isn't announced: find the attestation whose (timestamp, price) reproduces
// output 0's address.
fn recover_state(ctx) {
    let pending = ctx.tx.outputs[0].script;
    let from = ctx.tx.time - 24 * 3600;
    let to = ctx.tx.time + ctx.instance.MAX_FUTURE_SECONDS;
    for s in oracle_history("BTC/USD:2", from, to) {
        let state = #{ CLAIM_TIMESTAMP: s.timestamp, CLAIM_PRICE: s.price, CURRENT_DEBT: ctx.instance.CURRENT_DEBT };
        if derive("lending_collateral_liquidating", state) == pending {
            return #{ vout: 0, utxo_type: "lending_collateral_liquidating", state: state };
        }
    }
    ()
}

// Advice only: the covenant decides (section 8.3, rule 1).
fn decide(ctx) {
    let value = ctx.instance.COLLATERAL_AMOUNT * ctx.attestation.price / 100;
    if value * ctx.instance.LIQUIDATION_LTV_BPS < ctx.state.CURRENT_DEBT * 10000 {
        #{ verdict: "honest", reason: `${ctx.attestation.price} cents is below the liquidation threshold` }
    } else {
        "respond"
    }
}
```

The `decide` function above was run under the section 8.3 settings, for a loan whose threshold is 6,312,500 cents:

- 6,312,500 cents returns `"respond"`.
- 6,312,499 cents returns the `"honest"` verdict.
- A price near `i64::MAX / 2` fails with "Multiplication overflow".

---

## 9. Crates and integration

### 9.1 Crates

The repository is a Cargo workspace, generic first: the crates below are in `crates/`, and contract-specific material is in `examples/`.

| Crate | Contents |
|---|---|
| `watchtower-oracle` | attestation and certificate types, the codec, sources (`http`, `dir`), section 3 |
| `watchtower-announce` | section 4 codec and layouts; `standards/announce.simf` |
| `watchtower-core` | extension loading, the engine, state machine, deadlines, the `AddressDeriver`, `ResponseBuilder` and `PolicyHost` traits |
| `watchtower-store` | the daemon's durable state and outbox, in SQLite or Postgres (section 10.1) |
| `watchtower-txmanifest` | the reference `AddressDeriver` and `ResponseBuilder` on `tx-manifest-lib`, a git dependency on [txmanifest-wallet](https://github.com/stringhandler/txmanifest-wallet) pinned to a commit |
| `watchtower` | the daemon: config, the Esplora host, alerts, CLI (`check`, `run` in `esplora` mode, `script-hash`) |
| `watchtower-rhai` | to do: the Rhai plugin host (section 8), behind the daemon's `rhai` feature |

The dependencies point one way: `oracle` and `announce` depend on nothing internal, `core` depends on both, and `store`, `txmanifest` and the daemon depend on `core`. An indexer that builds transactions its own way depends on `core`, `oracle` and `announce` only.

### 9.2 Embedding in an indexer

```rust
let mut engine = Engine::new(cfg, Box::new(deriver), Box::new(builder), Box::new(NoPlugins));
let ext = engine.load_extension(WatchExtension::load("contract/txmanifest.watch.json")?);
engine.set_certificates("BTC/USD:2", certs);
handle(engine.watch(WatchRequest { id: "loan-1".into(), ext, instance, utxo: Some(utxo), fee_script: None, label: None })?);

// In the indexer's block and mempool loops:
if engine.tx_filter().matches(&tx) {       // or test the filter's fields against its own indexes
    handle(engine.on_tx(&tx, seen));
}
handle(engine.on_tip(tip));
// In its oracle feed handler:
handle(engine.on_attestation("BTC/USD:2", raw));

fn handle(fx: Vec<Effect>) { /* persist take_changes() with fx, then: Broadcast → send; Alert → route; WakeAt → schedule tick */ }
```

`deriver` and `builder` are the host's `AddressDeriver` and `ResponseBuilder`: `watchtower-txmanifest`'s `TxManifestDeriver` and `TxManifestBuilder`, or the indexer's own. The persistence and restart rules are in sections 7.1 and 10.1.

### 9.3 The reference daemon

The daemon is a host with three ways to find transactions, chosen in config:

| Mode | Finds transactions by | Needs |
|---|---|---|
| `rpc` | polling outspends of `tx_filter().outpoints` and the mempool | an Elements node (and optionally Esplora) |
| `esplora` | the same, over Esplora's `outspend` endpoint | Esplora only |
| `lwk` | syncing its own wallet, which the fee outputs pay | an Electrum or Esplora server; contracts with a fee output |

In `lwk` mode a watch without a fee output is refused at registration. The daemon also polls the configured oracle providers and feeds `on_attestation`.

`watchtower run` implements `esplora` mode; `rpc` and `lwk` are to do. On start it opens the store, restores the engine or makes a new one, loads each watch's extension and each feed's certificates, delivers what the outbox still holds, ticks, and registers the configured watches (section 10.1). Then, every `poll_secs`, or sooner for a `WakeAt`, it does a round:

1. **The tip.** If a block it saw is no longer on the chain, it finds the highest one that is, calls `on_reorg`, and reports every transaction again. Then `on_tip`.
2. **Transactions.** For each of `tx_filter().outpoints`, it reports the transaction that made it once that confirms, and the one spending it. For each of `tx_filter().scripts` (fee addresses, and the addresses of watches not yet located), it reports Esplora's recent transactions for the script. Each transaction is reported once in the mempool and once confirmed.
3. **Oracles.** Each feed's latest attestations, every feed `poll_secs`, go to `on_attestation`.
4. **`tick`.**

Every engine call is committed with its effects, then the outbox is delivered: a broadcast's result goes to `on_broadcast`, and an alert goes to stdout, `alert_file` and the webhook. Chain and oracle errors are logged and retried next round; a store error stops the daemon. `program_leaves` and the announcement magic in `tx_filter()` aren't searched for: Esplora can't, and following outpoints finds the same transactions.

The deriver and builder are `watchtower-txmanifest`'s, on the wallet library. The builder signs from the `[wallet]`, a tx-manifest-wallet wallet file, and spends the claim's fee output as its fee input, falling back to the wallet's own choice if that build fails for any reason but the covenant's refusal. Each build's wallet log goes to `<wallet data_dir>/runs/`.

---

## 10. Persistence, alerts and configuration

### 10.1 Persistence

The engine never writes its state; the host does, after every call. The engine offers it two ways:

- **`snapshot()`**: everything, as below. For tests, export and small hosts. Its cost grows with the engine's whole history, so a host shouldn't write it on every call.
- **`take_changes()`**: what the calls since the last take changed. That means each changed or removed watch in full, each feed whose attestations changed with its whole list, and the verdicts and once-only alert keys added. It also carries the tip and clock. Applying it to the state at the last take (`Snapshot::apply`) gives `snapshot()`; the engine tests check this after every call.

The daemon keeps its state in `watchtower-store`, chosen by the `store` setting (section 10.3):

| Backend | `store` | For |
|---|---|---|
| SQLite | `sqlite://state.db` (the default; relative to the config file) | one file, no server. WAL mode, synced on every commit |
| Postgres | `postgres://user:password@host/db` | an existing Postgres server. One watchtower per database; no standby |

Both have the same tables, created and migrated on open from SQL files embedded in the crate, with a `schema_version` table. `meta` holds the tip and clock. `watches` has one row per watch: the engine's `Watch` as JSON (`jsonb` in Postgres), plus copies of its phase, type, outpoint and label for querying. Then come `attestations` (one JSON list per feed), `rejected`, `alerted`, and `outbox`.

A host persists one call like this:

1. Commit the call's `take_changes()` and its effects in one transaction. Every effect goes in `outbox` except `WakeAt`, which the next `tick` recomputes.
2. Deliver each outbox entry in order, broadcasting or alerting, and delete it once delivered.

On start it loads the state, restores the engine (which requeues `Sent` responses; section 7.1), ticks, and delivers what is left in the outbox. A crash between steps 1 and 2 repeats a delivery but never loses one.

Watch registrations stay in the config file (`[[watches]]`, section 10.3), not the store. The config is the registry: on start the daemon registers each configured watch the store doesn't have, and unwatches any the config no longer lists. A watch an open watch discovered is the store's, not the config's: it stays while its open watch is listed, and goes with it.

The snapshot (`Snapshot`, version 2) serializes with serde. Its fields:

| Field | Content |
|---|---|
| `version` | `2` |
| `tip`, `now` | the last tip (`height`, `hash`, `mediantime`) and the engine's clock |
| `watches` | by id, each `Watch`: its extension id, instance, fee script, program leaves, position (phase, type, outpoint, height, state and its source, instance updates, the claim's fee outpoint, tracked addresses), the transitions it can still roll back, the times its windows opened, its responses (transaction, claim, attestation, status, retry time), and the open watch that discovered it |
| `rejected` | by claim outpoint, the attestations the covenant rejected for it |
| `attestations` | by feed, the attestations kept, newest first |
| `alerted` | keys of the once-only alerts already raised |

### 10.2 Alerts

An alert has a `severity` (`info`, `medium`, `high` or `critical`), a `rule`, the `watch` it concerns, a `message` and `details`. The engine has no clock, so the host adds the `time` when it delivers the alert. The daemon writes each one as a line on stdout and a JSON line in `alert_file`, and POSTs it to `webhook_url` when that is set, at most 20 a minute.

| Rule | Severity | When |
|---|---|---|
| `window-opened` | high | a claim opened a challenge window |
| `response-built`, `response-held` | medium | a response was built; held means it waits for the claim to confirm or for its lock time |
| `response-broadcast` | medium | the response is in the mempool |
| `response-confirmed` | info | the response confirmed |
| `claim-upheld` | high | the covenant rejected a response with the newest usable attestation, so the claim stands |
| `broadcast-failed` | medium or high | the node refused a response; it is retried |
| `build-failed` | high | a response couldn't be built, for a reason that isn't the covenant's verdict; it is retried |
| `deadline` | info, high or critical | blocks left before the claimant can finalise (section 7.6) |
| `window-repeated` | medium | more windows opened in a day than `max_windows_per_day` |
| `state-tracked` | info | the contract moved to a tracked state, for example when a response returned it |
| `watch-located` | info | an unlocated watch's UTXO was found |
| `watch-ended` | critical or info | the contract left every state the extension knows; critical when it left a window state |
| `watch-discovered` | info | an open watch found a contract from its claim and started a watch for it (section 7.2) |
| `claim-unknown` | high | a spend the engine couldn't read: no valid announcement and no recovery |
| `announce-mismatch` | high | an announcement failed re-derivation (section 4.4), or a claim paid an open watch but its announced terms named no contract it can watch (section 7.2) |
| `fee-output-missing` | high | a claim arrived without the watchtower's fee output; an enforcing covenant makes this impossible, so it indicates a contract or registration bug |
| `attestation-invalid` | medium | an attestation failed verification |
| `cert-missing` | high | no certificate chain covers an attestation |
| `window-too-short` | high | a window leaves less than two blocks of slack (section 6.4) |
| `chain-reorg` | medium | blocks the watchtower had seen were replaced |

### 10.3 Daemon configuration

```toml
network = "liquidtestnet"
poll_secs = 5
store = "sqlite://state.db"        # or postgres://user:password@host/db (section 10.1)
alert_file = "alerts.jsonl"
webhook_url = ""

[chain]                            # esplora mode, so far the only one
esplora_url = "https://blockstream.info/liquidtestnet/api"   # the default for the network

[wallet]                           # the fee wallet; `run` needs it
path = "watchtower-wallet.json"    # a tx-manifest-wallet wallet file
# config = "config.json"           # the wallet library's config; default: beside the wallet
data_dir = "wallet-data"           # its sync cache, and each build's log
fee_rate = "0.2"                   # sat/vB; a lending cancel is 2 to 3 kvB

[limits]
max_windows_per_day = 3
clock_skew_tolerance_secs = 60
allow_unconfirmed_parent = false
retry_secs = 30

[[oracles]]                        # providers, one per feed
feed = "BTC/USD:2"
kind = "http"
url = "https://oracle.example/attestations/btc/usd"   # serves the oracle attestation format v1
authorization_file = "oracle.l402"  # a paid feed's "L402 <macaroon>:<preimage>", chmod 600; or authorization_env
# history_url = "https://…/history"   # answers Effect::FetchHistory
certificates = ["data/root-to-oracle.json"]   # the chain from each contract's root key to the oracle key
heartbeat_secs = 60

[[watches]]
id = "loan-1"
extension = "contract/txmanifest.watch.json"
instance = "data/loan-1.instance.json"
outpoint = "…:5"                   # optional
fee_address = "tlq1…"              # optional; give each registered watch its own

[[watches]]                         # an open watch: no instance (section 7.2)
id = "vaults"
extension = "examples/price_floor/contract/txmanifest.watch.json"
fee_address = "tlq1…"              # required: every vault that names it is watched
```

A watch an open watch discovered isn't listed: it stays as long as its open watch is.

---

## 11. lending_v5

lending_v5 is a lending loan made watchable: lending_v4 with the changes below and nothing else. This section is a worked example of those changes for a full contract. lending_v5 itself isn't published: it isn't in this repository or in txmanifest-wallet's `main`. This repository keeps a copy of its watch extension as a test fixture, `crates/watchtower-core/tests/fixtures/lending_v5.watch.json`, and two tests read its manifest when `LENDING_V5_DIR` names a checkout of it. As in lending_v4, the indexer constants are kept: `LENDING_PROGRAM_ID` stays lending_v3's tag.

### 11.1 Compile params

New instance fields, set at `CreateOffer` by the borrower (whose collateral the watchtower protects) and visible to the lender before acceptance:

| Field | Type | Meaning |
|---|---|---|
| `WATCHTOWER_SCRIPT_HASH` | `bytes32` | SHA-256 of the watchtower's fee scriptPubKey |
| `WATCHTOWER_FEE` | `u64` | minimum fee, section 5.3 |
| `FEE_ASSET_ID` | `liquid.asset_id` | L-BTC on the contract's network |
| `WATCHTOWER_ADDRESS` | `string` | the same script as an address, for the wallet; an instance field, not a compile param (section 11.4) |

All three compile params are added to every `utxo_type` that compiles `lending.simf`, and to the `LENDING_COV_SCRIPT_HASH` tapleaf computed at `CreateOffer`. That tapleaf compiles the same program, and must match it.

### 11.2 Types

`lending_collateral_active` and `lending_collateral_liquidating` declare `params` (closed scope):

- every compile param, defaulting to its instance field;
- `CURRENT_DEBT: u64`, defaulting to `instance.CURRENT_DEBT`;
- for the pending type only, `CLAIM_TIMESTAMP: u64` and `CLAIM_PRICE: u64`, with no default.

Their debt leaf reads `params.CURRENT_DEBT`. The four sites of the pending type (`StartLiquidation` output 0, and the covenant inputs of `CancelLiquidation`, `FinishLiquidation` and `RepayDuringLiquidation`) bind the claim with `args` from the action's params. The offer type, `lending_collateral`, keeps the legacy scope.

### 11.3 Covenant

Three changes:

- **Attestations** are in the oracle attestation format v1 (section 3): `verify_attestation` rebuilds the tagged digest of the feed id `BTC/USD:2`, the value, the time, `info` and a zero nonce, and checks it with `jet::bip_0340_verify` under the key `oracle_key` returns, which follows a chain of one or two certificates from `ROOT_KEY` (lending_v4's `COLD_PUBKEY`). lending_v4's text parsing, its ECDSA, and the `BUDGET_PAD` padding they needed, are gone.

- **`start_liquidation`**, after its existing checks:

  ```rust
  ensure_announcement(2, liquidation_announcement_hash(timestamp, price, current_debt));
  ensure_watchtower_fee(3);
  ```

- **`partial_repay_offer`**, after computing `new_debt`, asserts an announcement at output 4: vout 1, tag 2, `new_debt` as `u64`.

The functions are copied from `crates/watchtower-announce/standards/announce.simf`. One difference: `ensure_watchtower_fee` reuses lending's own helpers (`ensure_output_script_hash`, `get_explicit_asset_and_amount`, `check_assets_eq`), which do the same checks.

### 11.4 Manifest

- **`StartLiquidation`** gains output 2 (section 4.6) and output 3:

  ```json
  { "id": "watchtower_fee", "destination": "instance.WATCHTOWER_ADDRESS", "asset": "lbtc",
    "amount_sat": "instance.WATCHTOWER_FEE", "confidential": false, "required_index": 3 }
  ```

  The covenant holds a script hash, but the wallet needs an address. The instance therefore carries `WATCHTOWER_ADDRESS` too, as a plain instance field rather than a compile param. `check` verifies that it hashes to `WATCHTOWER_SCRIPT_HASH`.
- **Partial repayment.** The manifest has no partial-repayment action; `RepayLoan` repays in full. The tag 2 announcement therefore lives only in the covenant, and binds anyone who builds a partial repayment by hand.
- **`ATTESTATION` and `CHAIN`** in `StartLiquidation` and `CancelLiquidation` are `string` params, SimplicityHL literals bound as `(u64, u32, u256, [u8; 64])` and `Either<Certificate, (Certificate, Certificate)>`, in place of lending_v4's eleven `STATEMENT_*` and `CERT_*` witnesses. The other actions mark both `unused`.
- **No `BUDGET_PAD`.** The announcement costs one SHA-256 block (30 bytes) and the fee check a few jets; the fee check hashes nothing, because `output_script_hash` is precomputed. An attestation's fields are fixed width, so nothing is parsed and the cost doesn't depend on the oracle's text. Every path fits its budget unpadded: the start, the cancel (also with a chain of two, and with Mycelia's attestation), the finish and a partial repayment. All of these were checked by finalizing, which enforces the budget.

### 11.5 Extension

The extension in section 6.1, pinned to the manifest's SHA-256.

---

## 12. Tests

| Area | Tests |
|---|---|
| Announcement codec | Round trip, any push opcode, wrong magic or version, layout limits. `watchtower-announce`'s unit tests, 5. |
| Covenant reference | Section 4.3 and 5.1 cases through the wallet library's dry run. `crates/watchtower-announce/tests/covenant.rs`, 5 tests. |
| Routing | Program leaves read from real witnesses. `crates/watchtower-announce/tests/routing.rs`, 2 tests, against lending_v4 testnet transactions kept as fixtures. |
| Oracle codec | The oracle attestation format's and the key certificates' test vectors: both attestation vectors and certificates C1 to C3 verify, with their digests; chains of one (C1) and two (C2 then C3) accept vector 1, and the vectors' failures fail (C1 as a link, C2 as the last certificate, a time after `valid_until`); a changed field is refused; a non-zero nonce isn't a witness; an attestation from Mycelia's test signer verifies; a certificate file may hold a whole chain. `crates/watchtower-oracle/tests/spec_vectors.rs`, 7 tests. |
| Extension | The schema and the parser agree on a table of valid and invalid extensions. `crates/watchtower-core/tests/schema.rs`, 2 tests. |
| Engine | `crates/watchtower-core/tests/engine.rs`, 19 tests, with a mock deriver and builder and real signatures: a stale claim cancelled with the claim's fee input, confirmed back to active; an honest claim's verdict kept, never answered with an older attestation, then a newer one acted on; uncertified, stale, too-new and forged attestations refused; held for parent and lock time, then sent without a rebuild; a build error retried, not read as a verdict; a refused broadcast retried as the same transaction; a partial repayment's announced debt tracked into the next claim and cancel; a false announcement ignored; a conflicting transaction undoing an unconfirmed claim; a reorg and replay; deadline escalation; registration checks; locating by address; a claim's fee payment waking a watch that is unlocated or lost the contract; snapshot and restore, and a `Sent` response sent again; change sets merging between takes; extension validation; lending_v5's own extension, when `LENDING_V5_DIR` is set. |
| price_floor | `crates/watchtower-txmanifest/tests/price_floor.rs`, 13 tests, on the real covenant through the wallet library: both states share one program; a claim below the floor passes and a bad one is refused; a newer price at or above the floor cancels; the payout waits for the window; every path fits its budget; a delegated chain certifies the oracle; the manifest writes the announcements the extension reads; the engine cancels a stale claim; an open watch discovers a vault from its claim, tells two vaults apart, ignores false terms, and needs a fee address. |
| Deriver | `crates/watchtower-txmanifest/tests/derive.rs`: lending_v5's addresses, when `LENDING_V5_DIR` is set. |
| Store | `crates/watchtower-store/tests/store.rs`, one scenario per backend. Commits load back as `Snapshot::apply` says; the outbox keeps effects in order until delivered, and drops `WakeAt`; state and outbox survive reopening; a newer schema is refused. Postgres runs when `WATCHTOWER_TEST_POSTGRES` names a database the test may wipe. |
| `check` | `crates/watchtower/tests/check.rs`, 3 tests: a good setup passes; faults are reported; an open watch must learn every field it needs. |
| Daemon | `crates/watchtower/tests/host.rs`, 5 tests: a spend ends the watch once across restarts; committed effects survive a crash; a reorg is noticed; an open watch keeps what it discovered; the config is the registry. |
| End to end, testnet | price_floor's walkthrough in [its README](../examples/price_floor/README.md), in `esplora` mode: a stale claim cancelled from the claim's fee output, then an honest claim upheld and paid out. |

Not tested yet, because not built yet: plugins (section 8: recovery, disagreement in both directions, `plugin_may_veto`, hook errors, each sandbox setting, the `FetchHistory` round trip), the `rpc` and `lwk` modes, and fee bumping.

---

## 13. Open questions

1. **Watchtower rotation.** A contract path that changes `WATCHTOWER_SCRIPT_HASH`, authorised by the borrower.
2. **Fee asset and confidentiality.** v0.2 requires an explicit fee output. Is the privacy cost acceptable for mainnet?

---

## Appendix A: references

- `crates/watchtower-announce`: the section 4 and 5 reference (`src/lib.rs`, `standards/announce.simf`) and its tests.
- lending_v4: `stringhandler/txmanifest-wallet`, branch `st-oracle-lending`, `examples/lending_v4/` (`lending.simf`: `verify_attestation`, `verify_certificate`, `start_liquidation`, `partial_repay_offer`).
- lending_v3's `creation_op_return`: precedent for indexer OP_RETURNs in a manifest.
- tx-manifest-lib: `lifecycle::UtxoDeriver`, `lifecycle::run_headless` and `lifecycle::DryRunFailed`; in `txmanifest-core`, `covenant::dry_run_covenant`, `covenant::compute_covenant_address` and `eval::eval_op_return_data`.
- SimplicityHL jet docs: `output_null_datum`, `output_script_hash`, `output_amount`, `lbtc_asset`.
- Rhai: https://rhai.rs, crate `rhai`. Section 8.3's settings were checked against 1.27.0.
