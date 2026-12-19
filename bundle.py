#!/usr/bin/env python3
"""CLI for AOT-CR1 confidential payment receipts."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from aot_cr import (  # noqa: E402
    SCHEMA_VERSION,
    SLOT_COUNT,
    build_receipt,
    canon,
    derive_chain,
    leaf_hash,
    make_proof,
    merkle_root,
    validate_receipt,
)

NOTARY_PUBKEY_HEX = "490f51f23b993eacaff54fc977d9a7689ab7d4ae91504dc6cbdeadb2dbf1f462"
ONE_CLICK_PUBKEY_B58 = "reYaWhvwu8Jzo3WUM3zhn6VrhuMEF4eADL17qtRVifc"
NEP413_TAG = 2147484061

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = _B58_ALPHABET[rem] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out


def _b58decode(text: str) -> bytes:
    num = 0
    for ch in text:
        idx = _B58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError("invalid base58 character")
        num = num * 58 + idx
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw


def verify_pdr(pdr_b64: str, pubkey_hex: str = NOTARY_PUBKEY_HEX,
               expected_root: str | None = None) -> dict[str, Any]:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    raw = base64.urlsafe_b64decode(pdr_b64 + "=" * (-len(pdr_b64) % 4))
    out: dict[str, Any] = {"size": len(raw), "signature_valid": False}
    if not raw:
        out["error"] = "empty PDR"
        return out
    version = raw[0]
    out["version"] = f"0x{version:02x}"
    if version not in (0x03, 0x04) or len(raw) != 239:
        out["error"] = f"unexpected PDR version/size: 0x{version:02x}/{len(raw)}"
        return out
    payload = raw[:175]
    signature = raw[175:239]
    buf = struct.pack("<II", NEP413_TAG, len(payload)) + payload
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
    try:
        pub.verify(signature, buf)
        out["signature_valid"] = True
    except (InvalidSignature, ValueError):
        out["error"] = "invalid PDR signature"
    (ver, sig_scheme, pat, ts, issuer, subject, ph, root, pay) = struct.unpack_from(
        "<BBBQ36s32s32s32s32s", payload, 0)
    out.update({
        "pdr_version": ver,
        "sig_scheme": sig_scheme,
        "payment_anchor_type": pat,
        "timestamp_utc": ts,
        "issuer": issuer.rstrip(b"\x00").decode("utf-8", "replace"),
        "subject_hash": subject.hex(),
        "payload_hash": ph.hex(),
        "merkle_root": root.hex(),
        "payment_hash": pay.hex(),
    })
    out["payload_hash_matches_root"] = (
        expected_root is None or ph.hex() == expected_root.lower()
    )
    return out


def _ledger_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def verify_ledger_inclusion(leaf_data: bytes, index: int, size: int,
                            path: list[bytes], root: bytes) -> bool:
    if size < 1 or index < 0 or index >= size:
        return False
    leaf = hashlib.sha256(b"\x00" + leaf_data).digest()
    fn, sn = index, size - 1
    cur = leaf
    for node in path:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            cur = _ledger_node(node, cur)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            cur = _ledger_node(cur, node)
        fn >>= 1
        sn >>= 1
    return sn == 0 and cur == root


def verify_anchor_chain(anchor_proof: dict[str, Any], pdr_verify: dict[str, Any],
                        receipt_root: str) -> bool:
    try:
        leaf_data_hex = pdr_verify.get("leaf_data")
        if not isinstance(leaf_data_hex, str):
            return False
        leaf_data = bytes.fromhex(leaf_data_hex)
        if len(leaf_data) < 105:
            return False
        if leaf_data[73:105].hex() != receipt_root.lower():
            return False
        if anchor_proof.get("root") != pdr_verify.get("anchor_root"):
            return False
        if anchor_proof.get("index") != pdr_verify.get("anchor_index"):
            return False
        if anchor_proof.get("size") != pdr_verify.get("anchor_size"):
            return False
        if anchor_proof.get("anchor_seq") != pdr_verify.get("anchor_seq"):
            return False
        if anchor_proof.get("near_tx") != pdr_verify.get("anchor_tx"):
            return False
        if anchor_proof.get("leaf_kind") != pdr_verify.get("leaf_kind"):
            return False
        lineage_seq = ((pdr_verify.get("lineage") or {}).get("this_record") or {}).get("seq")
        if anchor_proof.get("seq") != lineage_seq:
            return False
        path = [bytes.fromhex(h) for h in anchor_proof.get("path") or []]
        root = bytes.fromhex(anchor_proof["root"])
        index = int(anchor_proof["index"])
        size = int(anchor_proof["size"])
    except (KeyError, TypeError, ValueError):
        return False
    return verify_ledger_inclusion(leaf_data, index, size, path, root)


def _signed_request_subset(quote_request: dict[str, Any]) -> dict[str, Any]:
    rq: dict[str, Any] = {}
    always = [
        "dry", "swapType", "slippageTolerance", "originAsset", "depositType",
        "destinationAsset", "amount", "refundTo", "refundType", "recipient",
        "recipientType", "deadline",
    ]
    for key in always:
        if key in quote_request and quote_request[key] is not None:
            rq[key] = quote_request[key]
    for key in [
        "quoteWaitingTimeMs", "referral", "virtualChainRecipient",
        "virtualChainRefundRecipient", "customRecipientMsg",
    ]:
        if quote_request.get(key):
            rq[key] = quote_request[key]
    return rq


def _signed_quote_subset(quote: dict[str, Any], dry: bool) -> dict[str, Any]:
    keys = [
        "amountIn", "amountInFormatted", "amountInUsd", "minAmountIn",
        "amountOut", "amountOutFormatted", "amountOutUsd", "minAmountOut",
    ]
    if not dry:
        keys += [
            "depositAddress", "depositMemo", "deadline", "timeWhenInactive",
            "timeEstimate", "refundFee", "withdrawFee",
        ]
    out: dict[str, Any] = {}
    for key in keys:
        value = quote.get(key)
        if not dry and key in [
            "depositAddress", "depositMemo", "deadline", "timeWhenInactive",
            "timeEstimate", "refundFee", "withdrawFee",
        ]:
            if value:
                out[key] = value
        elif key in quote and value is not None:
            out[key] = value
    return out


def quote_signing_message(quote_response: dict[str, Any]) -> str:
    qr = quote_response.get("quoteRequest") or {}
    qt = quote_response.get("quote") or {}
    dry = bool(qr.get("dry"))
    payload = _signed_request_subset(qr)
    payload.update(_signed_quote_subset(qt, dry))
    if "timestamp" in quote_response and quote_response["timestamp"] is not None:
        payload["timestamp"] = quote_response["timestamp"]
    digest = hashlib.sha256(canon(payload).encode("utf-8")).digest()
    return _b58encode(digest)


def verify_quote_signature(quote_response: dict[str, Any],
                           pubkey_b58: str = ONE_CLICK_PUBKEY_B58) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        signature = quote_response.get("signature")
        if not isinstance(signature, str):
            return False
        if signature.startswith("ed25519:"):
            signature = signature[len("ed25519:"):]
        sig_bytes = _b58decode(signature)
        if len(sig_bytes) != 64:
            return False
        pub_bytes = _b58decode(pubkey_b58)
        message = quote_signing_message(quote_response)
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, message.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError, TypeError, KeyError):
        return False


def _load_json(path: str | os.PathLike[str]) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _write_json(path: str | os.PathLike[str], obj: Any) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def _find_leaf_data(anchor: dict[str, Any], ledger: dict[str, Any],
                    ledger_path: str | os.PathLike[str],
                    pdr_verify_path: str | None = None) -> str | None:
    if pdr_verify_path:
        data = _load_json(pdr_verify_path)
        return data.get("leaf_data")
    if ledger.get("leaf_data"):
        return ledger["leaf_data"]
    ledger_dir = Path(ledger_path).resolve().parent
    ids = []
    for key in ("shield_id", "first_pdr_id"):
        value = anchor.get(key)
        if value and value not in ids:
            ids.append(value)
    for sid in ids:
        candidate = ledger_dir / f"pdr_verify_{sid}.json"
        if candidate.exists():
            data = _load_json(candidate)
            if data.get("leaf_data"):
                return data["leaf_data"]
    candidates = sorted(ledger_dir.glob("pdr_verify_*.json"))
    if len(candidates) == 1:
        data = _load_json(candidates[0])
        return data.get("leaf_data")
    return None


def build_anchor_block(anchor: dict[str, Any], ledger: dict[str, Any],
                       ledger_path: str | os.PathLike[str],
                       pdr_verify_path: str | None = None) -> dict[str, Any]:
    shield_id = anchor.get("shield_id") or anchor.get("first_pdr_id")
    verify_url = anchor.get("verify_url")
    if not verify_url and shield_id:
        verify_url = f"https://verify.aotrust.link/s/{shield_id}"
    leaf_data_hex = _find_leaf_data(anchor, ledger, ledger_path, pdr_verify_path)
    ledger_block: dict[str, Any] = {
        "leaf_kind": ledger.get("leaf_kind"),
        "leaf_data_hex": leaf_data_hex,
        "index": ledger.get("index"),
        "size": ledger.get("size"),
        "path": ledger.get("path") or [],
        "root": ledger.get("root"),
        "anchor_seq": ledger.get("anchor_seq"),
        "near_tx": ledger.get("near_tx"),
    }
    return {
        "shield_id": shield_id,
        "verify_url": verify_url,
        "pdr_b64": anchor.get("pdr_b64"),
        "ledger": ledger_block,
    }


def _merkle_block(receipt: dict[str, Any]) -> dict[str, Any]:
    leaves = [
        {"index": s["index"], "key": s["key"], "hash": s["leaf"]}
        for s in sorted(receipt["slots"], key=lambda x: x["index"])
    ]
    return {
        "algo": receipt["merkle"].get("algo", SCHEMA_VERSION),
        "root": receipt["merkle"]["root"],
        "leaves": leaves,
    }


def build_view(receipt: dict[str, Any], fields: list[int], anchor: dict[str, Any],
               ledger: dict[str, Any], ledger_path: str | os.PathLike[str],
               pdr_verify_path: str | None = None) -> dict[str, Any]:
    validate_receipt(receipt)
    slots = sorted(receipt["slots"], key=lambda x: x["index"])
    leaves = [s["leaf"] for s in slots]
    selected = sorted(set(fields))
    for idx in selected:
        if idx < 0 or idx >= SLOT_COUNT:
            raise ValueError(f"field index out of range: {idx}")
    revealed = []
    for idx in selected:
        slot = slots[idx]
        revealed.append({
            "index": idx,
            "key": slot["key"],
            "value": slot["value"],
            "salt": slot["salt"],
            "proof": make_proof(leaves, idx),
        })
    return {
        "schema": "aot-cr1-view",
        "merkle": _merkle_block(receipt),
        "revealed": revealed,
        "anchor": build_anchor_block(anchor, ledger, ledger_path, pdr_verify_path),
    }


def build_full(receipt: dict[str, Any], anchor: dict[str, Any],
               ledger: dict[str, Any], ledger_path: str | os.PathLike[str],
               pdr_verify_path: str | None = None,
               quote_context: dict[str, Any] | None = None) -> dict[str, Any]:
    validate_receipt(receipt)
    slots = []
    for slot in sorted(receipt["slots"], key=lambda x: x["index"]):
        slots.append({
            "index": slot["index"],
            "key": slot["key"],
            "value": slot["value"],
            "salt": slot["salt"],
            "leaf": slot["leaf"],
        })
    out = {
        "schema": "aot-cr1-full",
        "merkle": _merkle_block(receipt),
        "slots": slots,
        "anchor": build_anchor_block(anchor, ledger, ledger_path, pdr_verify_path),
    }
    if quote_context is not None:
        out["quote_context"] = quote_context
    return out


def cmd_build(args: argparse.Namespace) -> int:
    status = _load_json(args.status) if args.status else None
    quote = _load_json(args.quote) if args.quote else None
    salts = None
    created_at = args.created_at
    if args.salts_from:
        template = _load_json(args.salts_from)
        template_slots = sorted(template.get("slots", []), key=lambda x: x["index"])
        salts = [s["salt"] for s in template_slots]
        if created_at is None:
            for slot in template_slots:
                if slot.get("index") == 1:
                    created_at = slot.get("value")
                    break
    reused = False
    if salts is None and args.quote is None and args.status and args.created_at is None:
        sibling = Path(args.status).resolve().parent / "receipt.aot.json"
        if sibling.exists() and sibling.resolve() != Path(args.out).resolve():
            try:
                template = _load_json(sibling)
                t_slots = sorted(template.get("slots", []), key=lambda x: x["index"])
                if len(t_slots) == SLOT_COUNT:
                    t_salts = [s["salt"] for s in t_slots]
                    t_created = next((s["value"] for s in t_slots if s["index"] == 1), None)
                    candidate = build_receipt(status, created_at=t_created, salts=t_salts)
                    same_values = all(
                        candidate["slots"][i]["key"] == t_slots[i].get("key")
                        and candidate["slots"][i]["value"] == t_slots[i].get("value")
                        for i in range(SLOT_COUNT)
                    )
                    if same_values and candidate["merkle"]["root"] == template.get("merkle", {}).get("root"):
                        receipt = candidate
                        reused = True
            except (OSError, ValueError, KeyError, TypeError):
                pass
    if not reused:
        if quote is not None:
            receipt = build_receipt(quote, status, created_at=created_at, salts=salts)
        else:
            receipt = build_receipt(status, created_at=created_at, salts=salts)
    _write_json(args.out, receipt)
    print(f"wrote {args.out}: root={receipt['merkle']['root']} slots={len(receipt['slots'])}")
    return 0


def cmd_view(args: argparse.Namespace) -> int:
    receipt = _load_json(args.receipt)
    anchor = _load_json(args.anchor)
    ledger = _load_json(args.ledger)
    fields = [int(part.strip()) for part in args.fields.split(",") if part.strip()]
    view = build_view(receipt, fields, anchor, ledger, args.ledger, args.pdr_verify)
    _write_json(args.out, view)
    print(f"wrote {args.out}: revealed={len(view['revealed'])} root={view['merkle']['root']}")
    return 0


def _discover_quote_context(receipt: dict[str, Any], receipt_path: str,
                            explicit: str | None) -> dict[str, Any] | None:
    if explicit:
        return _load_json(explicit)
    slots = {s["index"]: s for s in receipt.get("slots", [])}
    raw_quote = (slots.get(15) or {}).get("value")
    if not isinstance(raw_quote, dict) or not raw_quote.get("signature"):
        return None
    directory = Path(receipt_path).resolve().parent
    matches = []
    for candidate in sorted(directory.glob("*quote*.json")):
        if candidate.resolve() == Path(receipt_path).resolve():
            continue
        try:
            data = _load_json(candidate)
        except (OSError, ValueError):
            continue
        if (isinstance(data, dict)
                and data.get("signature") == raw_quote.get("signature")
                and data.get("timestamp") == raw_quote.get("timestamp")):
            matches.append(data)
    if len(matches) == 1:
        return matches[0]
    return None


def cmd_full(args: argparse.Namespace) -> int:
    receipt = _load_json(args.receipt)
    anchor = _load_json(args.anchor)
    ledger = _load_json(args.ledger)
    quote_context = _discover_quote_context(receipt, args.receipt, args.quote)
    full = build_full(receipt, anchor, ledger, args.ledger, args.pdr_verify, quote_context)
    _write_json(args.out, full)
    print(f"wrote {args.out}: slots={len(full['slots'])} root={full['merkle']['root']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AOT-CR1 receipt builder and selective views")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="build receipt.aot.json from status/quote")
    p_build.add_argument("--status")
    p_build.add_argument("--quote")
    p_build.add_argument("--out", required=True)
    p_build.add_argument("--created-at")
    p_build.add_argument("--salts-from", help="reuse salts (and createdAt) from an existing receipt")
    p_build.set_defaults(func=cmd_build)

    p_view = sub.add_parser("view", help="create selective view")
    p_view.add_argument("receipt")
    p_view.add_argument("--fields", required=True, help="comma-separated slot indexes")
    p_view.add_argument("--anchor", required=True)
    p_view.add_argument("--ledger", required=True)
    p_view.add_argument("--pdr-verify")
    p_view.add_argument("--out", required=True)
    p_view.set_defaults(func=cmd_view)

    p_full = sub.add_parser("full", help="create full audit view")
    p_full.add_argument("receipt")
    p_full.add_argument("--anchor", required=True)
    p_full.add_argument("--ledger", required=True)
    p_full.add_argument("--pdr-verify")
    p_full.add_argument("--quote", help="original /v0/quote response for 1Click signature context")
    p_full.add_argument("--out", required=True)
    p_full.set_defaults(func=cmd_full)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "build" and not args.status and not args.quote:
        parser.error("build requires --status and/or --quote")
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
