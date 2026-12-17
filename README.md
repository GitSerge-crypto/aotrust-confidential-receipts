# AOTrust Confidential Receipts (AOT-CR1)

AOT-CR1 is a portable receipt for a private payment made through NEAR Intents (1Click). The receipt commits 17 fields of a payment into a Merkle tree, has the root notarized by the AOTrust notary, and anchors the notarized commitment in the NEAR mainnet transparency log. The owner can disclose a chosen subset of fields with Merkle proofs (Selective View) or the entire receipt for auditing (Full Audit View). All views refer to one anchored root, so a receipt cannot be presented with different values to different parties.

## Repository contents

- `src/aot_cr.py`: standard-library receipt primitives (canonical JSON, leaf hashing, Merkle tree, proofs, schema validation).
- `bundle.py`: CLI for building receipts and selective/full views.
- `verify.html`: self-contained offline verifier (inline Ed25519, no CDN, optional NEAR RPC check by button).
- `index.html`: landing page for GitHub Pages.
- `examples/2026-12-17/`: live example based on a real NEAR Intents swap, including receipt, selective view, full audit view, PDR and anchor proof.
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
| 16 | `raw_1click_status` | full `/v0/status` response object |

Hashes:

- `leaf = SHA256_hex("AOT-CR1:leaf:" + idx + ":" + key + ":" + canonicalJSON(value) + ":" + salt)`
- `salt` is 16 random bytes encoded as 32 hex characters.
- `node = SHA256_hex("AOT-CR1:node:" + left_hex + right_hex)`
- An unpaired last node moves up without hashing.
- `root` is 64 lowercase hex characters.

## Quickstart

Build a receipt from the original `/v0/quote` response and the `/v0/status` response. Slot 15 (`raw_1click_quote`) must be the original quote response, so pass it with `--quote`:

```bash
python3 bundle.py build \
  --quote examples/2026-12-17/swap1_quote.json \
  --status examples/2026-12-17/swap1_status.json \
  --out receipt.aot.json
```

If only `--status` is supplied, `bundle.py` falls back to the `quoteResponse` embedded in the status response. `/v0/status` returns a `quoteResponse` whose `quoteRequest` may omit optional request fields such as `quoteWaitingTimeMs`, which are covered by the 1Click signature, so use the original `/v0/quote` response for strict verification.

To reproduce the exact example commitment from `examples/2026-12-17/receipt.aot.json` (same salts and `createdAt`):

```bash
python3 bundle.py build \
  --quote examples/2026-12-17/swap1_quote.json \
  --status examples/2026-12-17/swap1_status.json \
  --salts-from examples/2026-12-17/receipt.aot.json \
  --out /tmp/receipt.aot.json
```

In normal use, salts are generated with `secrets.token_hex(16)` for every build. Random salts are required so that hidden values cannot be guessed by recomputing leaves.

Create a Selective View (here revealing slots 0, 1, 5, 6, 11):

```bash
python3 bundle.py view examples/2026-12-17/receipt.aot.json \
  --fields 0,1,5,6,11 \
  --anchor examples/2026-12-17/pdr_swap1.json \
  --ledger examples/2026-12-17/anchor_proof_292.json \
  --out examples/2026-12-17/view.json
```

Create a Full Audit View:

```bash
python3 bundle.py full examples/2026-12-17/receipt.aot.json \
  --anchor examples/2026-12-17/pdr_swap1.json \
  --ledger examples/2026-12-17/anchor_proof_292.json \
  --out examples/2026-12-17/full.json
```

Slot 15 (`raw_1click_quote`) holds the original `/v0/quote` response, including its 1Click signature, so the verifier reconstructs the signed payload directly from the committed slot. The `/v0/status` response embeds a `quoteResponse` whose `quoteRequest` may omit optional fields such as `quoteWaitingTimeMs`; those fields are part of the signed payload, so the original `/v0/quote` response is required for the strict 1Click signature check. The verifier keeps a `quote_context` fallback for older bundles whose slot 15 came from `/v0/status`, but it is not needed when the receipt is built with `--quote`.

## Verification

Open `verify.html` from a local HTTP server (for example `python3 -m http.server`) and drop `view.json` or `full.json` into the page. Everything except the optional NEAR RPC check runs offline in the browser.

Checks performed:

1. MERKLE: recompute leaves for revealed slots, verify Merkle proofs to `merkle.root`, and confirm there are 17 leaves with indexes 0..16 without gaps. For `full.json`, recompute all 17 leaves and the root from the slots.
2. PDR: decode `anchor.pdr_b64` (base64url, 239 bytes), check version `0x03`, split the 175-byte payload and 64-byte signature, verify Ed25519 over `u32le(2147484061) || u32le(175) || payload` with notary public key `490f51f23b993eacaff54fc977d9a7689ab7d4ae91504dc6cbdeadb2dbf1f462`, and check that `payload_hash` equals `merkle.root`.
3. ANCHOR: compute `leaf = SHA256(0x00 || leaf_data)`, check `work_hash = leaf_data[73:105]` equals `merkle.root`, verify RFC 9162 inclusion with the anchor path and `anchor_root`, and optionally query `get_root(anchor_seq)` on NEAR mainnet (`notary-node.near` via `rpc.fastnear.com`, falling back to `near.drpc.org`).
4. FULL: verify the 1Click quote signature with public key `ed25519:reYaWhvwu8Jzo3WUM3zhn6VrhuMEF4eADL17qtRVifc`, and compare slots 2..14 with `raw_1click_quote` and `raw_1click_status`.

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
- Live example verification: https://verify.aotrust.link/s/88f40035
- Example folder: `examples/2026-12-17/`
- Notary public key: https://api.aotrust.link/v1/notary/pubkey
- 1Click quote signature SDK: `defuse-protocol/one-click-sdk-typescript/src/quote-signature.ts`
