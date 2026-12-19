# AOTrust Confidential Receipts (AOT-CR1)

AOT-CR1 is a portable receipt for a private payment made through NEAR Intents (1Click). The receipt commits 17 fields of a payment into a Merkle tree, has the root notarized by the AOTrust notary, and anchors the notarized commitment in the NEAR mainnet transparency log. The owner can disclose a chosen subset of fields with Merkle proofs (Selective View) or the entire receipt for auditing (Full Audit View). All views refer to one anchored root, so a receipt cannot be presented with different values to different parties.

## Modes: commit now, escalate on dispute

The receipt has two disclosure modes, and they are meant to be used together:

- **Selective View (commit now).** The owner keeps a notarized, timestamped commitment to the payment fields and shows only what is needed (for example: date, amounts, status). Each revealed value comes with a Merkle proof to the anchored root. Hidden fields stay as hashes. A Selective View is a *self-attested commitment*: it proves the value was committed to the anchored root, not who issued the underlying payment data.
- **Full Audit View (escalate on dispute).** The whole receipt is disclosed, and the verifier additionally checks the 1Click Ed25519 signature over the quote payload (slot 15) and cross-checks the slots against the raw quote and status.

Typical use: a normal disclosure is a Selective View (minimal fields). If the counterparty, an accountant or an arbitrator disputes the claim, the owner escalates to the Full Audit View and proves the payment with the provider's signature. Because the root was anchored before the dispute, nobody can swap the receipt for a different one afterwards. The verifier states the signature status honestly in every mode: `1CLICK SIG: NOT CHECKED (slot 15 hidden)` in a Selective View, `1CLICK SIG: VALID` in a Full Audit View.

## Blind root notary

AOTrust works as a blind root notary. The server receives a 32-byte Merkle root and never sees the plaintext receipt: not the amounts, not the addresses, not the counterparties. Checking the 1Click signature on the AOTrust side would require revealing the quote to the notary, which would weaken privacy before the notary itself. So the architecture is: a blind commitment now, and a trustless provider check at escalation time (Full Audit View, where the 1Click signature is verified in the browser).

## Repository contents

- `src/aot_cr.py`: standard-library receipt primitives (canonical JSON, leaf hashing, Merkle tree, proofs, schema validation).
- `bundle.py`: CLI for building receipts and selective/full views.
- `verify.html`: self-contained offline verifier (inline Ed25519, no CDN, optional NEAR RPC check by button).
- `aot_cr.js`: shared JavaScript module (canonical JSON, leaf/node hashing, Merkle proofs, receipt/view/full builders); cross-language tested against the Python implementation.
- `builder.html`: browser receipt builder (load a 1Click quote, pick revealed slots, download receipt/view/full).
- `video.html`: demo video page (75 s, current; embeds `video/aotrust_confidential_receipts_v2_2026-12-19.mp4`).
- `index.html`: landing page for GitHub Pages.
- `examples/2026-12-19/`: current live example based on a real NEAR Intents swap (shield `bc863884`, anchor 125), including receipt, selective view, full audit view, PDR and anchor proof.
- `examples/2026-12-17/`: first live example (shield `88f40035`, anchor 124), kept for reference.
- `tests/test_aot_cr.py`: pytest suite.

## Receipt schema

The schema `aot-cr1` has exactly 17 fixed slots. Extra or missing slots are invalid.

| idx | key | value |
|---|---|---|
| 0 | `schemaVersion` | `"aot-cr1"` |
| 1 | `createdAt` | ISO-8601 UTC build time |
| 2 | `quoteTimestamp` | timestamp from the 1Click quote response |
| 3 | `originChain` | origin chain slug (for example `base` or `bsc`) |
| 4 | `destinationChain` | destination chain slug |
| 5 | `amountIn` | integer units as a decimal string |
| 6 | `amountOut` | integer units as a decimal string |
| 7 | `originAsset` | `nep141:...` asset id |
| 8 | `destinationAsset` | `nep141:...` asset id |
| 9 | `recipient` | destination chain recipient address |
| 10 | `depositAddress` | deposit address from the non-dry quote |
| 11 | `status` | status string from `/v0/status` |
| 12 | `originTxHashes` | array of origin chain transaction hashes |
| 13 | `destinationTxHashes` | array of destination chain transaction hashes |
| 14 | `nearTxHashes` | array of NEAR transaction hashes |
| 15 | `raw_1click_quote` | full `/v0/quote` response object, including signature |
| 16 | `raw_1click_status` | full `/v0/status` response object (may be `null` when built without status) |

## Canonical JSON and number rules

- Canonical JSON: keys sorted, no whitespace (`json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`), UTF-8 kept as is (no `\uXXXX` escaping of non-ASCII text).
- Numbers: only integers and strings are allowed inside values. Floats and integers above 2^53-1 are rejected by the canonicalizer, because JavaScript `JSON.parse` silently rounds them. Amounts are decimal strings (slots 5 and 6). The 1Click responses used by the live example contain no floats.
- `salt` is 16 random bytes encoded as 32 lowercase hex characters.
- `leaf = SHA256_hex("AOT-CR1:leaf:" + idx + ":" + key + ":" + canonicalJSON(value) + ":" + salt)`
- `node = SHA256_hex("AOT-CR1:node:" + left_hex + right_hex)` (both operands are lowercase hex strings)
- An unpaired last node moves up without hashing.
- `root` is 64 lowercase hex characters.

## Two formats: AOT-CR1 and the hourly log

There are two hashing formats in play, and they are different on purpose:

- **AOT-CR1 (strings, lowercase hex).** As above: string prefixes and lowercase hex digests.
- **AOTrust hourly log (binary, raw bytes).** The log that gets anchored to NEAR mainnet is a binary Merkle log: `leaf = SHA256(0x00 || leaf_data)`, internal node = `SHA256(0x01 || left_bytes || right_bytes)`, digests are 32 raw bytes. The log leaf carries the receipt root as its work hash: `work_hash = leaf_data[73:105]` (32 bytes) equals `merkle.root` decoded from hex.

So the anchor chain is two-tier: receipt root `55878ee6...` (AOT-CR1) -> the commitment leaf at index 299 in the hourly log -> log root `615d4408c79d04592a04494cfb855fd9ab745bcdbdf446b95985fe11fa4c4362` (tree size 300) -> anchored on NEAR mainnet at sequence 125. `get_root(125)` on `notary-node.near` returns that log root.

## Quickstart

Build a receipt in the browser: open `builder.html`, press Load sample quote, pick the fields to reveal, and download `receipt.aot.json`, `view.json` or `full.json`. A browser-built receipt is a local draft (no PDR, no anchor): `verify.html` shows `ANCHOR: DRAFT` until you notarize the root and add the anchor.

Or build from the command line. Build a receipt from the original `/v0/quote` response and the `/v0/status` response. Slot 15 (`raw_1click_quote`) must be the original quote response, so pass it with `--quote`:

```bash
python3 bundle.py build \
  --quote examples/2026-12-19/swap1_quote.json \
  --status examples/2026-12-19/swap1_status.json \
  --out receipt.aot.json
```

If only `--status` is supplied, `bundle.py` falls back to the `quoteResponse` embedded in the status response. `/v0/status` returns a `quoteResponse` whose `quoteRequest` may omit optional request fields such as `quoteWaitingTimeMs`, which are covered by the 1Click signature, so use the original `/v0/quote` response for strict verification.

To reproduce the exact example commitment from `examples/2026-12-19/receipt.aot.json` (same salts and `createdAt`):

```bash
python3 bundle.py build \
  --quote examples/2026-12-19/swap1_quote.json \
  --status examples/2026-12-19/swap1_status.json \
  --salts-from examples/2026-12-19/receipt.aot.json \
  --out /tmp/receipt.aot.json
```

In normal use, salts are generated with `secrets.token_hex(16)` for every build. Random salts are required so that hidden values cannot be guessed by recomputing leaves.

Create a Selective View (here revealing slots 0, 1, 5, 6, 11):

```bash
python3 bundle.py view examples/2026-12-19/receipt.aot.json \
  --fields 0,1,5,6,11 \
  --anchor examples/2026-12-19/pdr_swap1.json \
  --ledger examples/2026-12-19/anchor_proof_293.json \
  --out examples/2026-12-19/view.json
```

Create a Full Audit View:

```bash
python3 bundle.py full examples/2026-12-19/receipt.aot.json \
  --anchor examples/2026-12-19/pdr_swap1.json \
  --ledger examples/2026-12-19/anchor_proof_293.json \
  --out examples/2026-12-19/full.json
```

Slot 15 (`raw_1click_quote`) holds the original `/v0/quote` response, including its 1Click signature, so the verifier reconstructs the signed payload directly from the committed slot. The signed payload is `stringify({ ...quoteRequest, ...quoteResponse, timestamp })` per the 1Click SDK (`defuse-protocol/one-click-sdk-typescript/src/quote-signature.ts`). The `/v0/status` response embeds a `quoteResponse` whose `quoteRequest` may omit optional fields such as `quoteWaitingTimeMs`; those fields are part of the signed payload, so the original `/v0/quote` response is required for the strict 1Click signature check. The verifier keeps a `quote_context` fallback for older bundles whose slot 15 came from `/v0/status`, but it is not needed when the receipt is built with `--quote`.

## Verification

Open `verify.html` from a local HTTP server (for example `python3 -m http.server`) and drop `view.json` or `full.json` into the page. Everything except the optional NEAR RPC check runs offline in the browser.

Checks performed, as four separate status badges:

1. MERKLE: recompute leaves for revealed slots, verify Merkle proofs to `merkle.root`, and confirm there are 17 leaves with indexes 0..16 without gaps. For `full.json`, recompute all 17 leaves and the root from the slots. Status: `VALID` or `INVALID`.
2. PDR (notary signature): decode `anchor.pdr_b64` (base64url, 239 bytes), check version `0x03`, split the 175-byte payload and 64-byte signature, verify Ed25519 over `u32le(2147484061) || u32le(175) || payload` with notary public key `490f51f23b993eacaff54fc977d9a7689ab7d4ae91504dc6cbdeadb2dbf1f462`, and check that `payload_hash` equals `merkle.root`. Status: `VALID` or `INVALID`.
3. 1CLICK SIG: `VALID` (Full Audit View: signature verified over the reconstructed payload), `NOT CHECKED (slot 15 hidden)` (Selective View), or `INVALID`.
4. ANCHOR: compute `leaf = SHA256(0x00 || leaf_data)`, check `work_hash = leaf_data[73:105]` equals `merkle.root`, verify RFC 9162 inclusion with the anchor path and `anchor_root`. Status: `VERIFIED LIVE` (after querying `get_root(anchor_seq)` on NEAR mainnet via `notary-node.near`, RPC `rpc.fastnear.com` falling back to `near.drpc.org`), `OFFLINE-SUPPLIED` (an anchor proof pasted by hand, not compared against live RPC), `PENDING` (PDR is valid, the anchor transaction has not happened yet), or `DRAFT` (a receipt built locally, not notarized and not anchored).

A pasted offline anchor proof is never shown as a green anchored badge: it is labeled `OFFLINE-SUPPLIED`, because anyone can supply any root by hand.

The Tamper button changes one character in the first revealed value, shows the resulting INVALID state, and restores the original document on the next click.

Tests:

```bash
python3 -m pytest tests/ -q
```

The test suite uses `cryptography` as the only development dependency.

## What it proves and what it does not prove

Proves:

- A receipt with the shown Merkle root existed before the NEAR anchor block was committed.
- Revealed fields match the committed leaves, and every view of the receipt points to the same root.
- The notary signature is valid over the payload containing the root.
- In a full audit view, the 1Click quote signature is valid and the receipt slots match the raw 1Click quote and status data.

Does not prove:

- A Selective View does not prove source authenticity. Without `raw_1click_quote` and `raw_1click_status`, the verifier cannot prove who issued the underlying payment data. Source authenticity requires the Full Audit View.
- It does not prove that no other payments exist, or that the payment is the only activity of the address.
- It does not hide deposit or payout transactions from public chains. Public chain data, including deposit and payout transactions, remains visible per the 1Click terms (ToS 7.1).
- The `confidentiality` field in the 1Click quote request is not covered by the 1Click signature. It is included in `raw_1click_quote` as a request copy, but the SDK's signed payload construction does not include that field.
- The example receipt commits the original `/v0/quote` response as slot 15, because the `/v0/status` response omits `quoteWaitingTimeMs` from its embedded `quoteRequest` and that field is covered by the 1Click signature.

## Trust model and limits

- **Blind notary.** AOTrust sees only the 32-byte Merkle root at notarization time and never sees the plaintext receipt.
- **Single operator.** The anchor contract `notary-node.near` is operated by AOTrust. Only the operator key can send `anchor(root)`. After a root is anchored, append-only behavior of the log prevents rewriting that root; before anchoring, the receipt relies on the operator not to backdate or equivocate.
- **Timing and size correlation.** Deposit and payout transactions are public on chain (1Click ToS 7.1). Revealing `createdAt`, `amountIn`, `amountOut` or a chain name lets an observer correlate the Base and BSC legs of a swap. If correlation matters, reveal fewer fields or use amounts that do not identify the swap.
- **RPC metadata.** The live anchor check in `verify.html` calls a public NEAR RPC (`get_root`). The RPC provider learns the viewer's IP address and the sequence number being checked. The check is optional; without it the page verifies locally from the supplied anchor proof.
- **Pinned provider key.** The 1Click quote signing key `ed25519:reYaWhvwu8Jzo3WUM3zhn6VrhuMEF4eADL17qtRVifc` is pinned in the verifier as of 2026-12. If 1Click rotates the key, the verifier must be updated.
- **Confidentiality mode.** The live example used `confidentiality: "basic"`, which is not covered by the 1Click signature. The receipt cannot cryptographically distinguish a basic swap from a public swap by itself; the claim is limited to what the anchored commitment states.

## Target user

A B2B contractor, vendor or DAO payout recipient who pays or gets paid in stablecoins across chains and must prove the payment to accounting, a counterparty or an arbitrator without revealing the rest of the quote (counterparty, deposit address, exact amounts). BNB Smart Chain is the payout rail: USDC (BEP-20) settlements are the daily B2B case, and the live example lands on BSC.

## BNB Smart Chain as a payout rail

The live example is a real 2 USDC swap: Base USDC to BSC USDC through NEAR Intents (`confidentiality: "basic"`). The BSC payout transaction and the Base deposit transaction appear in the Full Audit View, and the receipt carries `destinationChain` and `destinationTxHashes` as committed slots. BNB Smart Chain is a B2B stablecoin rail; the receipt lets a recipient prove the BSC payout without disclosing the whole quote.

## Built for the BNB Privacy Hackathon vs pre-existing AOTrust infrastructure

Pre-existing AOTrust infrastructure (before 2026-12-15): the notary (PDR receipts, x402, $0.01 on Base), the anchor contract `notary-node.near` (`anchor(root)`, `get_root(seq)`, `sequence()`), the hourly log, the notary public key.

Built during the BNB Privacy Hackathon (2026-12-15 to 2027-01-15): the AOT-CR1 receipt format and its 17-slot schema, the Python builder (`src/aot_cr.py`, `bundle.py`), the single-file browser verifier (`verify.html`), the live example receipt (real swaps; shields `88f40035` and `bc863884`; anchors 124 and 125), the video, and the README.

## Comparison

- NEAR Agent API receipts: TEE-backed logs with all-or-nothing disclosure and a custodial trust model.
- VeilGrade: mock implementation.
- ShadeVault: testnet / view-key dashboard.
- AOTrust Confidential Receipts: public L1 anchor on NEAR mainnet, field-level selective disclosure via Merkle proofs, and non-equivocation through a single anchored root.

## Issuing your own receipt

1. Request a quote from 1Click `/v0/quote` (use `confidentiality: "basic"` for the Confidential Intents track).
2. Execute the swap and keep the quote response.
3. Fetch `/v0/status` (it contains `swapDetails` and a `quoteResponse` copy).
4. Build `receipt.aot.json` with `bundle.py build --quote quote.json --status status.json`.
5. Notarize the root with AOTrust (`POST /notarize`, x402, $0.01 on Base) to obtain the PDR.
6. Wait for the anchor and obtain the anchor proof (`anchor_proof`, `pdr_verify`).
7. Create `view.json` or `full.json` with `bundle.py` and share it with your counterparty or auditor.

## Links

- Repository: https://github.com/GitSerge-crypto/aotrust-confidential-receipts
- Verifier: `verify.html` (GitHub Pages)
- Builder: `builder.html` (GitHub Pages)
- Video demo: `video.html` (75 s, GitHub Pages)
- Live example verification: https://verify.aotrust.link/s/bc863884
- Example folder: `examples/2026-12-19/`
- Notary public key: https://api.aotrust.link/v1/notary/pubkey
- 1Click quote signature SDK: `defuse-protocol/one-click-sdk-typescript/src/quote-signature.ts`
- NEAR mainnet anchor transaction: https://nearblocks.io/txns/8p6UmPg9iugKGLchPD4oQpNKEAMhdPGvGq7ziRbChuaX