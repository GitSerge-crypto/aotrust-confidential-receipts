import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import bundle  # noqa: E402
from aot_cr import (  # noqa: E402
    SLOT_KEYS,
    build_receipt,
    leaf_hash,
    make_proof,
    verify_proof,
    validate_receipt,
)

EX = ROOT / "examples" / "2026-12-17"


def load(name):
    with open(EX / name, "r", encoding="utf-8") as fh:
        return json.load(fh)


def test_build_from_status_reproduces_example():
    status = load("swap1_status.json")
    example = load("receipt.aot.json")
    salts = [s["salt"] for s in sorted(example["slots"], key=lambda s: s["index"])]
    created_at = next(s["value"] for s in example["slots"] if s["index"] == 1)
    receipt = build_receipt(status, created_at=created_at, salts=salts)
    assert len(receipt["slots"]) == 17
    assert [s["key"] for s in receipt["slots"]] == SLOT_KEYS
    assert receipt["merkle"]["root"] == "d266758560499eaab5d3147b16453e8b918c18817202ef7921c96a2bbcadcf07"
    assert receipt == example
    validate_receipt(receipt)


def test_build_random_salts_has_17_slots():
    status = load("swap1_status.json")
    receipt = build_receipt(status)
    assert len(receipt["slots"]) == 17
    assert [s["index"] for s in receipt["slots"]] == list(range(17))
    assert len(receipt["merkle"]["root"]) == 64
    validate_receipt(receipt)


def test_proofs_for_every_leaf():
    receipt = load("receipt.aot.json")
    leaves = receipt["merkle"]["leaves"]
    root = receipt["merkle"]["root"]
    for i in range(17):
        proof = make_proof(leaves, i)
        assert verify_proof(leaves[i], proof, root)
        assert not verify_proof("00" * 32, proof, root)
    slot = receipt["slots"][5]
    tampered = leaf_hash(slot["index"], slot["key"], "9999999", slot["salt"])
    assert not verify_proof(tampered, make_proof(leaves, 5), root)
    assert not verify_proof(leaves[5], make_proof(leaves, 5), "11" * 32)


def test_missing_or_tampered_slot_is_schema_error():
    receipt = load("receipt.aot.json")
    broken = copy.deepcopy(receipt)
    broken["slots"].pop(3)
    with pytest.raises(ValueError):
        validate_receipt(broken)

    broken = copy.deepcopy(receipt)
    broken["slots"][4]["value"] = "tampered"
    with pytest.raises(ValueError):
        validate_receipt(broken)

    broken = copy.deepcopy(receipt)
    broken["slots"][4]["index"] = 3
    with pytest.raises(ValueError):
        validate_receipt(broken)


def test_pdr_signature_and_payload_hash():
    pdr = load("pdr_swap1.json")
    receipt = load("receipt.aot.json")
    result = bundle.verify_pdr(pdr["pdr_b64"], expected_root=receipt["merkle"]["root"])
    assert result["signature_valid"] is True
    assert result["payload_hash_matches_root"] is True
    assert result["payload_hash"] == receipt["merkle"]["root"]
    assert result["issuer"] == "notary-node.near"
    assert result["timestamp_utc"] == 1797537579
    tampered = pdr["pdr_b64"][:-4] + ("AAAA" if not pdr["pdr_b64"].endswith("AAAA") else "BBBB")
    assert bundle.verify_pdr(tampered)["signature_valid"] is False


def test_ledger_inclusion():
    proof = load("anchor_proof_291.json")
    verify = load("pdr_verify_40dc8754.json")
    receipt = load("receipt.aot.json")
    leaf_data = bytes.fromhex(verify["leaf_data"])
    assert len(leaf_data) == 145
    assert leaf_data[73:105].hex() == receipt["merkle"]["root"]
    path = [bytes.fromhex(h) for h in proof["path"]]
    root = bytes.fromhex(proof["root"])
    assert proof["root"] == "a1bbedc59f56a694292af7699ecc4586f845c724e35eee4f81692d466e61fb1c"
    assert bundle.verify_ledger_inclusion(leaf_data, proof["index"], proof["size"], path, root)
    bad = bytearray(leaf_data)
    bad[-1] ^= 1
    assert not bundle.verify_ledger_inclusion(bytes(bad), proof["index"], proof["size"], path, root)
    assert not bundle.verify_ledger_inclusion(leaf_data, proof["index"], proof["size"], path, b"\x00" * 32)


def test_quote_signature():
    q1 = load("swap1_quote.json")
    q2 = load("swap2_quote.json")
    assert bundle.verify_quote_signature(q1) is True
    assert bundle.verify_quote_signature(q2) is True
    tampered = copy.deepcopy(q1)
    tampered["quoteRequest"]["amount"] = "3000000"
    assert bundle.verify_quote_signature(tampered) is False
    tampered = copy.deepcopy(q1)
    tampered["quote"]["amountOut"] = "1"
    assert bundle.verify_quote_signature(tampered) is False
    status = load("swap1_status.json")
    # /v0/status strips quoteWaitingTimeMs from its embedded quoteResponse, so
    # the strict check on that copy fails while the original quote verifies.
    assert bundle.verify_quote_signature(status["quoteResponse"]) is False


def test_view_and_full():
    receipt = load("receipt.aot.json")
    anchor = load("pdr_swap1.json")
    ledger = load("anchor_proof_291.json")
    view = bundle.build_view(receipt, [0, 1, 5, 6, 11], anchor, ledger, EX / "anchor_proof_291.json")
    assert view["schema"] == "aot-cr1-view"
    assert [r["index"] for r in view["revealed"]] == [0, 1, 5, 6, 11]
    assert view["anchor"]["shield_id"] == "40dc8754"
    assert view["anchor"]["ledger"]["index"] == 297
    assert view["anchor"]["ledger"]["size"] == 298
    assert view["anchor"]["ledger"]["anchor_seq"] == 123
    assert len(view["merkle"]["leaves"]) == 17
    for item in view["revealed"]:
        leaf = leaf_hash(item["index"], item["key"], item["value"], item["salt"])
        assert leaf == view["merkle"]["leaves"][item["index"]]["hash"]
        assert verify_proof(leaf, item["proof"], view["merkle"]["root"])
    hidden = set(range(17)) - {0, 1, 5, 6, 11}
    assert hidden.isdisjoint({r["index"] for r in view["revealed"]})

    context = load("swap1_quote.json")
    full = bundle.build_full(receipt, anchor, ledger, EX / "anchor_proof_291.json",
                             quote_context=context)
    assert full["schema"] == "aot-cr1-full"
    assert len(full["slots"]) == 17
    assert [s["index"] for s in full["slots"]] == list(range(17))
    assert full["merkle"]["root"] == view["merkle"]["root"]
    assert full["anchor"] == view["anchor"]
    assert bundle.verify_quote_signature(full["slots"][15]["value"]) is False
    assert full["quote_context"]["signature"] == full["slots"][15]["value"]["signature"]
    assert bundle.verify_quote_signature(full["quote_context"]) is True
