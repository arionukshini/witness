"""The building blocks: canonical JSON, signatures, statuses and verdicts."""

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import crypto
from app.compare import onchain_verdict
from app.incidents import evidence_status, safe_file_name
from app.indicators import parse_pattern, stix_pattern
from app.jcs import canonicalize, checksum, same_checksum, sha256_hex
from app.redaction import leaf_of, split_lines

VECTOR = Path(__file__).resolve().parents[2] / "docs" / "jcs-test-vector.json"
REDACTION_VECTOR = VECTOR.with_name("redaction-test-vector.json")


def test_shared_jcs_vector():
    vector = json.loads(VECTOR.read_text(encoding="utf-8"))
    assert canonicalize(vector["input"]).decode("utf-8") == vector["canonical"]
    assert sha256_hex(canonicalize(vector["input"])) == vector["sha256"]


@pytest.mark.parametrize("value", [1.5, {"a": [0.0]}, 2**53, {"ë": 1}, {1: "a"}, (1, 2)])
def test_jcs_rejects_what_javascript_could_write_differently(value):
    with pytest.raises(ValueError):
        canonicalize(value)


def test_checksums_compare_case_insensitively():
    value = checksum({"a": 1})
    assert same_checksum(value, value.upper().replace("0X", "0x"))
    assert not same_checksum(value, checksum({"a": 2}))
    assert not same_checksum(None, None)


def test_signature_round_trip():
    key = Ed25519PrivateKey.generate()
    public = crypto.public_key_b64(key)
    record = crypto.sign({"seq": 1, "summary": "Prishtinë"}, "lumen", key)
    assert record["signature"]["orgId"] == "lumen"
    assert crypto.verify(record, public)
    assert crypto.verify(json.loads(canonicalize(record)), public)
    assert not crypto.verify({**record, "seq": 2}, public)
    assert not crypto.verify(record, crypto.public_key_b64(Ed25519PrivateKey.generate()))
    assert not crypto.verify({"seq": 1}, public)


def test_key_is_created_once(tmp_path):
    path = tmp_path / "keys" / "lumen.pem"
    first = crypto.public_key_b64(crypto.load_or_create_key(path))
    assert crypto.public_key_b64(crypto.load_or_create_key(path)) == first


@pytest.mark.parametrize(
    ("stored", "append_only", "status"),
    [
        ("aa", True, "verified"),
        ("aa", False, "source_modified"),
        ("bb", True, "copy_altered"),
        ("bb", False, "copy_altered"),
        (None, False, "missing"),
    ],
)
def test_evidence_status(stored, append_only, status):
    assert evidence_status("aa", stored, append_only) == status


def row(db="0xaa", registry="0xAA", chain="0xaa", anchored=True):
    return {"dbChecksum": db, "registryChecksum": registry, "chainChecksum": chain, "anchored": anchored}


@pytest.mark.parametrize(
    ("rows", "chain_total", "verdict"),
    [
        ([row()], 1, "consistent"),
        ([row(), row(db="0xbb")], 2, "db_tampered"),
        ([row(), row(registry="0xbb")], 2, "registry_mismatch"),
        ([row(), row(registry=None)], 2, "registry_mismatch"),
        ([row(db="0xbb", registry="0xcc")], 1, "db_tampered"),
        ([row()], 2, "chain_has_newer_versions"),
        # Claims to be anchored, but the chain has never seen it
        ([row(), row(chain=None)], 1, "db_tampered"),
        # Still on its way
        ([row(), row(registry=None, chain=None, anchored=False)], 1, "consistent"),
    ],
)
def test_onchain_verdict(rows, chain_total, verdict):
    assert onchain_verdict(rows, chain_total, len(rows)) == verdict


@pytest.mark.parametrize(
    ("name", "safe"),
    [("auth.log", "auth.log"), ("../../etc/passwd", "passwd"), ("C:\\x\\a b.log", "a_b.log"), ("dir/", "file")],
)
def test_file_names_cannot_leave_their_folder(name, safe):
    assert safe_file_name(name) == safe


def test_shared_redaction_vector():
    vector = json.loads(REDACTION_VECTOR.read_text(encoding="utf-8"))
    leaves = [
        bytes.fromhex(line["leaf"]) if "leaf" in line
        else leaf_of(bytes.fromhex(line["salt"]), line["text"].encode("utf-8"))
        for line in vector["lines"]
    ]
    assert len(leaves) == vector["count"] and sha256_hex(b"".join(leaves)) == vector["root"]


def test_lines_join_to_the_exact_file():
    for content in (b"a\nb\n", b"a", b"a\r\nb", "ë\n\n".encode()):
        assert b"\n".join(split_lines(content)) == content
    assert split_lines(b"") is None and split_lines(b"\xff\xfe") is None and split_lines(b"a\0b") is None


def test_patterns_survive_the_round_trip():
    for kind, value in (("ip", "185.220.101.7"), ("user", "o'neil\\x"), ("url", "http://example.com/a'b")):
        assert parse_pattern(stix_pattern(kind, value)) == (kind, value)
    assert parse_pattern("[ipv4-addr:value = '1.1.1.1'] AND [url:value = 'x']") is None
