import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import bundle  # noqa: E402
from aot_cr import (  # noqa: E402
    build_receipt,
    canon,
    leaf_hash,
    make_proof,
    validate_receipt,
    validate_salt,
    verify_proof,
)

EX = ROOT / "examples" / "2026-12-17"
ROOT_HEX = "ce738f9fb3b7413e011ca3a190cc50fadd30095f3d3a55cda171912a57db8174"
VALID_SALT = "0123456789abcdef0123456789abcdef"


def load(name):
    with open(EX / name, "r", encoding="utf-8") as fh:
        return json.load(fh)


def test_quote_signature_missing_optional_or_required_fields():
    quote = load("swap1_quote.json")
    assert bundle.verify_quote_signature(quote) is True

    missing_wait = copy.deepcopy(quote)
    del missing_wait["quoteRequest"]["quoteWaitingTimeMs"]
    assert bundle.verify_quote_signature(missing_wait) is False

    missing_timestamp = copy.deepcopy(quote)
    del missing_timestamp["timestamp"]
    assert bundle.verify_quote_signature(missing_timestamp) is False

    missing_amount = copy.deepcopy(quote)
    del missing_amount["quoteRequest"]["amount"]
    assert bundle.verify_quote_signature(missing_amount) is False


def test_canon_rejects_floats_and_unsafe_integers():
    with pytest.raises(ValueError):
        canon(1.0)
    with pytest.raises(ValueError):
        canon(-0.5)
    with pytest.raises(ValueError):
        canon({"nested": [1.5]})
    with pytest.raises(ValueError):
        canon(9007199254740993)
    with pytest.raises(ValueError):
        canon(-9007199254740993)
    with pytest.raises(ValueError):
        canon({"n": 9007199254740992})


def test_canon_allows_bools_safe_ints_and_strings():
    assert canon(1) == "1"
    assert canon(-9007199254740991) == "-9007199254740991"
    assert canon(9007199254740991) == "9007199254740991"
    assert canon("1") == '"1"'
    assert canon(True) == "true"
    assert canon(False) == "false"
    assert canon({"b": 1, "a": [None, {}, []]}) == '{"a":[null,{},[]],"b":1}'


@pytest.mark.parametrize("bad_salt", [
    "0123456789ABCDEF0123456789abcdef",
    "0123456789abcdef0123456789abcde",
    "g123456789abcdef0123456789abcdef",
    VALID_SALT + "\n",
    "",
])
def test_salt_must_be_32_lowercase_hex(bad_salt):
    with pytest.raises(ValueError):
        validate_salt(bad_salt)
    quote = load("swap1_quote.json")
    with pytest.raises(ValueError):
        build_receipt(quote, salts=[bad_salt] * 17)
    with pytest.raises(ValueError):
        leaf_hash(0, "schemaVersion", "aot-cr1", bad_salt)
    receipt = copy.deepcopy(load("receipt.aot.json"))
    receipt["slots"][0]["salt"] = bad_salt
    with pytest.raises(ValueError):
        validate_receipt(receipt)


def test_slot16_null_when_built_with_quote_only(tmp_path):
    quote = load("swap1_quote.json")
    status = load("swap1_status.json")
    example = load("receipt.aot.json")
    salts = [s["salt"] for s in sorted(example["slots"], key=lambda s: s["index"])]
    created_at = next(s["value"] for s in example["slots"] if s["index"] == 1)
    receipt = build_receipt(quote, created_at=created_at, salts=salts)
    validate_receipt(receipt)
    slots = {s["index"]: s["value"] for s in receipt["slots"]}
    assert slots[16] is None
    assert slots[15] == quote
    assert slots[11] is None
    assert slots[12] == []
    assert slots[13] == []
    assert slots[14] == []
    assert bundle.verify_quote_signature(slots[15]) is True

    out_receipt = tmp_path / "receipt.json"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "bundle.py"), "build",
         "--quote", str(EX / "swap1_quote.json"), "--out", str(out_receipt)],
        check=True, capture_output=True, text=True,
    )
    assert "slots=17" in proc.stdout
    cli_receipt = json.loads(out_receipt.read_text(encoding="utf-8"))
    validate_receipt(cli_receipt)
    assert cli_receipt["slots"][16]["value"] is None
    assert cli_receipt["slots"][11]["value"] is None
    assert cli_receipt["slots"][12]["value"] == []
    assert cli_receipt["slots"][13]["value"] == []
    assert cli_receipt["slots"][14]["value"] == []
    assert bundle.verify_quote_signature(cli_receipt["slots"][15]["value"]) is True

    anchor = load("pdr_swap1.json")
    ledger = load("anchor_proof_292.json")
    view = bundle.build_view(receipt, [0, 1, 5, 6, 15], anchor, ledger,
                             EX / "anchor_proof_292.json")
    full = bundle.build_full(receipt, anchor, ledger, EX / "anchor_proof_292.json")
    assert len(view["revealed"]) == 5
    assert len(full["slots"]) == 17
    assert full["slots"][16]["value"] is None
    assert full["slots"][11]["value"] is None
    assert full["slots"][12]["value"] == []
    assert full["slots"][13]["value"] == []
    assert full["slots"][14]["value"] == []
    assert bundle.verify_quote_signature(full["slots"][15]["value"]) is True
    assert status["status"] == "SUCCESS"


def test_swapped_merkle_leaves_and_foreign_proof():
    receipt = copy.deepcopy(load("receipt.aot.json"))
    validate_receipt(receipt)
    leaves = receipt["merkle"]["leaves"]
    swapped = copy.deepcopy(receipt)
    swapped["merkle"]["leaves"][0], swapped["merkle"]["leaves"][1] = (
        swapped["merkle"]["leaves"][1], swapped["merkle"]["leaves"][0]
    )
    with pytest.raises(ValueError):
        validate_receipt(swapped)

    proof0 = make_proof(leaves, 0)
    proof1 = make_proof(leaves, 1)
    root = receipt["merkle"]["root"]
    assert verify_proof(leaves[0], proof0, root)
    assert verify_proof(leaves[1], proof1, root)
    assert not verify_proof(leaves[1], proof0, root)
    assert not verify_proof(leaves[0], proof1, root)
    flipped = copy.deepcopy(proof0)
    flipped[0]["side"] = "L" if flipped[0]["side"] == "R" else "R"
    assert not verify_proof(leaves[0], flipped, root)


def test_wrong_anchor_root_seq_sibling_and_side():
    proof = load("anchor_proof_292.json")
    verify = load("pdr_verify_88f40035.json")
    assert bundle.verify_anchor_chain(proof, verify, ROOT_HEX) is True

    wrong_root = copy.deepcopy(proof)
    wrong_root["root"] = "00" * 32
    assert bundle.verify_anchor_chain(wrong_root, verify, ROOT_HEX) is False

    wrong_seq = copy.deepcopy(proof)
    wrong_seq["seq"] = 291
    assert bundle.verify_anchor_chain(wrong_seq, verify, ROOT_HEX) is False

    wrong_sibling = copy.deepcopy(proof)
    sibling = wrong_sibling["path"][0]
    wrong_sibling["path"][0] = ("00" if sibling[:2] != "00" else "ff") + sibling[2:]
    assert bundle.verify_anchor_chain(wrong_sibling, verify, ROOT_HEX) is False

    leaf_data = bytes.fromhex(verify["leaf_data"])
    path = [bytes.fromhex(h) for h in proof["path"]]
    root = bytes.fromhex(proof["root"])
    assert bundle.verify_ledger_inclusion(leaf_data, 298, 299, path, root)
    # Changing the index flips the derived left/right side in RFC 9162.
    assert not bundle.verify_ledger_inclusion(leaf_data, 297, 299, path, root)
    assert bundle.verify_anchor_chain(proof, verify, "00" * 32) is False
