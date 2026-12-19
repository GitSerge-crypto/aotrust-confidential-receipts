"""AOT-CR1: portable confidential payment receipt primitives.

Standard library only. The receipt commits 17 fixed slots in a Merkle tree.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "aot-cr1"
SLOT_KEYS = [
    "schemaVersion",
    "createdAt",
    "quoteTimestamp",
    "originChain",
    "destinationChain",
    "amountIn",
    "amountOut",
    "originAsset",
    "destinationAsset",
    "recipient",
    "depositAddress",
    "status",
    "originTxHashes",
    "destinationTxHashes",
    "nearTxHashes",
    "raw_1click_quote",
    "raw_1click_status",
]
SLOT_COUNT = len(SLOT_KEYS)
MAX_SAFE_INT = 9007199254740991
_SALT_RE = re.compile(r"[0-9a-f]{32}")

_CHAIN_ALIASES = {
    "bnb": "bsc",
    "bsc": "bsc",
    "eth": "ethereum",
    "ethereum": "ethereum",
    "base": "base",
    "arb": "arbitrum",
    "arbitrum": "arbitrum",
    "op": "optimism",
    "optimism": "optimism",
    "avax": "avalanche",
    "avalanche": "avalanche",
    "poly": "polygon",
    "polygon": "polygon",
    "matic": "polygon",
    "near": "near",
    "sol": "solana",
    "solana": "solana",
    "btc": "bitcoin",
    "bitcoin": "bitcoin",
    "tron": "tron",
}


def _validate_canon(v: Any) -> None:
    if v is None or isinstance(v, (bool, str)):
        return
    if isinstance(v, int):
        if abs(v) > MAX_SAFE_INT:
            raise ValueError(f"integer outside JSON safe range: {v}")
        return
    if isinstance(v, float):
        raise ValueError(f"floats are not allowed in canonical JSON: {v!r}")
    if isinstance(v, list):
        for item in v:
            _validate_canon(item)
        return
    if isinstance(v, dict):
        for key, value in v.items():
            if not isinstance(key, str):
                raise ValueError("object keys must be strings")
            _validate_canon(value)
        return
    raise ValueError(f"unsupported value type in canonical JSON: {type(v).__name__}")


def canon(v: Any) -> str:
    _validate_canon(v)
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def validate_salt(salt: Any) -> str:
    if not isinstance(salt, str) or not _SALT_RE.fullmatch(salt):
        raise ValueError("salt must be 32 lowercase hex characters (16 bytes)")
    return salt


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def leaf_hash(idx: int, key: str, value: Any, salt: str) -> str:
    validate_salt(salt)
    payload = f"AOT-CR1:leaf:{idx}:{key}:{canon(value)}:{salt}"
    return sha256_hex(payload)


def node_hash(left_hex: str, right_hex: str) -> str:
    return sha256_hex(f"AOT-CR1:node:{left_hex}{right_hex}")


def merkle_root(leaves: list[str]) -> str:
    if not leaves:
        raise ValueError("merkle tree needs at least one leaf")
    level = list(leaves)
    while len(level) > 1:
        nxt: list[str] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(node_hash(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
    root = level[0]
    if len(root) != 64:
        raise ValueError("merkle root must be 64 hex characters")
    return root


def make_proof(leaves: list[str], i: int) -> list[dict[str, str]]:
    if i < 0 or i >= len(leaves):
        raise ValueError("leaf index out of range")
    level = list(leaves)
    idx = i
    proof: list[dict[str, str]] = []
    while len(level) > 1:
        nxt: list[str] = []
        for j in range(0, len(level), 2):
            if j + 1 < len(level):
                if j == idx:
                    proof.append({"side": "R", "hash": level[j + 1]})
                elif j + 1 == idx:
                    proof.append({"side": "L", "hash": level[j]})
                nxt.append(node_hash(level[j], level[j + 1]))
            else:
                if j == idx:
                    pass
                nxt.append(level[j])
        idx //= 2
        level = nxt
    return proof


def verify_proof(leaf_hex: str, proof: list[dict[str, str]], root_hex: str) -> bool:
    cur = leaf_hex
    for step in proof:
        side = step.get("side")
        h = step.get("hash")
        if not isinstance(h, str) or len(h) != 64:
            return False
        if side == "L":
            cur = node_hash(h, cur)
        elif side == "R":
            cur = node_hash(cur, h)
        else:
            return False
    return cur == root_hex


def derive_chain(asset: str | None) -> str | None:
    if not isinstance(asset, str) or not asset:
        return None
    raw = asset
    if raw.startswith("nep141:"):
        raw = raw[len("nep141:"):]
    head = raw.split("-", 1)[0].split(".", 1)[0].lower()
    return _CHAIN_ALIASES.get(head, head)


def _tx_hashes(items: Any) -> list[str]:
    out: list[str] = []
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict) and "hash" in item:
                out.append(item["hash"])
            elif isinstance(item, str):
                out.append(item)
    return out


def _normalize_inputs(
    quote_or_status_json: dict[str, Any],
    status_json: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if status_json is not None:
        quote = quote_or_status_json
        if "quoteResponse" in quote:
            quote = quote["quoteResponse"]
        return quote, status_json
    data = quote_or_status_json
    if "quoteResponse" in data:
        return data["quoteResponse"], data
    if "quote" in data and "quoteRequest" in data:
        return data, None
    if "swapDetails" in data and "quote" in data:
        return data, data
    return data, None


def build_receipt(
    quote_or_status_json: dict[str, Any],
    status_json: dict[str, Any] | None = None,
    *,
    created_at: str | None = None,
    salts: list[str] | None = None,
    salt_factory=None,
) -> dict[str, Any]:
    quote, status = _normalize_inputs(quote_or_status_json, status_json)
    if not isinstance(quote, dict) or not isinstance(quote.get("quoteRequest"), dict):
        raise ValueError("input must contain quoteResponse with quoteRequest/quote")
    qr = quote["quoteRequest"]
    qt = quote.get("quote") or {}
    sd = (status or {}).get("swapDetails") or {}
    if not isinstance(sd, dict):
        sd = {}

    if created_at is None:
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    values: list[Any] = [
        SCHEMA_VERSION,
        created_at,
        quote.get("timestamp"),
        derive_chain(qr.get("originAsset")),
        derive_chain(qr.get("destinationAsset")),
        qr.get("amount"),
        sd.get("amountOut", qt.get("amountOut")),
        qr.get("originAsset"),
        qr.get("destinationAsset"),
        qr.get("recipient"),
        qt.get("depositAddress"),
        (status or {}).get("status"),
        _tx_hashes(sd.get("originChainTxHashes")),
        _tx_hashes(sd.get("destinationChainTxHashes")),
        list(sd.get("nearTxHashes") or []),
        quote,
        status,
    ]

    salt_values: list[str]
    if salts is not None:
        if isinstance(salts, dict):
            salt_values = [salts[i] if i in salts else salts[str(i)] for i in range(SLOT_COUNT)]
        else:
            salt_values = list(salts)
        if len(salt_values) != SLOT_COUNT:
            raise ValueError(f"expected {SLOT_COUNT} salts, got {len(salt_values)}")
    else:
        factory = salt_factory or (lambda: secrets.token_hex(16))
        salt_values = [factory() for _ in range(SLOT_COUNT)]

    slots: list[dict[str, Any]] = []
    for i, key in enumerate(SLOT_KEYS):
        value = values[i]
        salt = salt_values[i]
        slots.append({
            "index": i,
            "key": key,
            "value": value,
            "salt": salt,
            "leaf": leaf_hash(i, key, value, salt),
        })
    leaves = [s["leaf"] for s in slots]
    root = merkle_root(leaves)
    return {
        "schema": SCHEMA_VERSION,
        "slots": slots,
        "merkle": {
            "algo": SCHEMA_VERSION,
            "root": root,
            "leaves": leaves,
        },
    }


def validate_receipt(receipt: dict[str, Any]) -> None:
    if not isinstance(receipt, dict):
        raise ValueError("receipt must be an object")
    if receipt.get("schema") != SCHEMA_VERSION:
        raise ValueError(f"unsupported schema: {receipt.get('schema')!r}")
    slots = receipt.get("slots")
    if not isinstance(slots, list) or len(slots) != SLOT_COUNT:
        raise ValueError(f"receipt must contain exactly {SLOT_COUNT} slots")
    seen: dict[int, dict[str, Any]] = {}
    for slot in slots:
        if not isinstance(slot, dict):
            raise ValueError("slot must be an object")
        idx = slot.get("index")
        key = slot.get("key")
        if not isinstance(idx, int) or idx < 0 or idx >= SLOT_COUNT:
            raise ValueError(f"slot index out of range: {idx!r}")
        if idx in seen:
            raise ValueError(f"duplicate slot index: {idx}")
        if key != SLOT_KEYS[idx]:
            raise ValueError(f"slot {idx} must be {SLOT_KEYS[idx]!r}, got {key!r}")
        for field in ("value", "salt", "leaf"):
            if field not in slot:
                raise ValueError(f"slot {idx} missing {field}")
        expected_leaf = leaf_hash(idx, key, slot["value"], slot["salt"])
        if expected_leaf != slot["leaf"]:
            raise ValueError(f"slot {idx} leaf mismatch")
        seen[idx] = slot
    missing = [i for i in range(SLOT_COUNT) if i not in seen]
    if missing:
        raise ValueError(f"missing slots: {missing}")
    leaves = [seen[i]["leaf"] for i in range(SLOT_COUNT)]
    root = merkle_root(leaves)
    merkle = receipt.get("merkle")
    if not isinstance(merkle, dict):
        raise ValueError("receipt missing merkle section")
    if merkle.get("root") != root:
        raise ValueError("merkle root mismatch")
    if merkle.get("leaves") != leaves:
        raise ValueError("merkle leaves mismatch")
