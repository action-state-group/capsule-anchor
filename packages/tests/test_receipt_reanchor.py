"""capsule-anchor#201: re-anchoring an Ed25519-era record with an ML-DSA Receipt from this witness.

The Capsule and its Ed25519 Receipt are AAC's own vector (``vectors/aac-reanchor-ed25519-capsule.json``,
a byte copy of ``vectors/pq-mldsa/reanchor`` case ``pos-ed25519-to-mldsa65``). The witness registers
the vector's Re-anchor Statement (its JCS text, so the leaf entry is that text's SHA-256, the digest
AAC's checker expects) with the ML-DSA-65 opt-in; AAC's Go ``reanchor.Verify`` then walks the chain:
the new Receipt, the statement's subject, the Capsule's original Ed25519 Receipt.

The Go step runs when ``go`` and an agent-action-capsule checkout (``CAPSULE_ANCHOR_AAC_GO_DIR``,
its ``go/`` directory) are present, and is skipped otherwise.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import cbor2
import pytest
from capsule_anchor.signing_key import load_mldsa_receipt_keys
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from scitt_cose.receipt import verify_receipt

from .test_receipt_mldsa import ENV_65, SEED_65, client  # noqa: F401 - the fixture

HERE = Path(__file__).parent
CASE = json.loads((HERE / "vectors" / "aac-reanchor-ed25519-capsule.json").read_text())


def _register_statement(c: TestClient, headers: dict[str, str] | None = None):
    statement = base64.b64encode(CASE["statement"].encode()).decode()
    return c.post(
        "/transparency/register-statement",
        json={"signed_statement_b64": statement},
        headers=headers or {},
    )


def test_the_statement_leaf_is_the_sha256_of_its_jcs_text(client):  # noqa: F811
    resp = _register_statement(client, {"Receipt-Alg": "ML-DSA-65"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    digest = hashlib.sha256(CASE["statement"].encode()).hexdigest()
    assert body["entry_hash"] == digest
    key = load_mldsa_receipt_keys({ENV_65: SEED_65})[-49]
    pem = mldsa.MLDSA65PublicKey.from_public_bytes(key.public_key).public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )
    receipt = base64.b64decode(body["receipt_b64"])
    assert verify_receipt(receipt, leaf_entry_hex=digest, log_public_key_pem=pem).ok
    assert cbor2.loads(cbor2.loads(receipt).value[0])[4] == key.kid


@pytest.mark.skipif(shutil.which("go") is None, reason="needs go")
def test_the_aac_go_checker_verifies_the_re_anchor_chain(client, tmp_path):  # noqa: F811
    aac = os.environ.get("CAPSULE_ANCHOR_AAC_GO_DIR")
    if not aac or not (Path(aac) / "reanchor").is_dir():
        pytest.skip("set CAPSULE_ANCHOR_AAC_GO_DIR to agent-action-capsule's go/ directory")
    resp = _register_statement(client, {"Receipt-Alg": "ML-DSA-65"}).json()
    ours = cbor2.loads(client.get("/.well-known/scitt-keys").content)
    akp = next(k for k in ours if k[1] == 7 and k[3] == -49)
    chain = {
        "capsule": CASE["capsule"],
        "capsule_receipt_hex": CASE["capsule_receipt"],
        "statement": CASE["statement"],
        "statement_receipt_hex": base64.b64decode(resp["receipt_b64"]).hex(),
        "trusted_hex": [CASE["ed25519_trusted_key"], cbor2.dumps(akp).hex()],
    }

    def run(payload):
        work = tmp_path / "check"
        work.mkdir(exist_ok=True)
        shutil.copy(HERE / "reanchor_check" / "main.go", work / "main.go")
        (work / "go.mod").write_text(
            "module reanchorcheck\n\ngo 1.27\n\n"
            "require github.com/action-state-group/agent-action-capsule/go v0.0.0\n"
            f"replace github.com/action-state-group/agent-action-capsule/go => {aac}\n"
        )
        out = subprocess.run(
            ["go", "run", "."], cwd=work, input=json.dumps(payload), capture_output=True,
            text=True, timeout=300, env={**os.environ, "GOFLAGS": "-mod=mod"},
        )
        assert out.returncode == 0, out.stderr
        return json.loads(out.stdout)

    good = run(chain)
    assert good["ok"], good
    assert [h["kind"] for h in good["hops"]] == ["reanchor_statement", "capsule"]
    assert [h["alg"] for h in good["hops"]][0] == -49

    # A tampered signature and an untrusted ML-DSA key each break the chain at hop 0.
    receipt = bytearray.fromhex(chain["statement_receipt_hex"])
    receipt[-1] ^= 1
    bad = run({**chain, "statement_receipt_hex": receipt.hex()})
    assert not bad["ok"] and bad["findings"][0]["hop"] == 0
    untrusted = run({**chain, "trusted_hex": [CASE["ed25519_trusted_key"]]})
    assert not untrusted["ok"] and untrusted["findings"][0]["code"] == "receipt_key_unresolved"
