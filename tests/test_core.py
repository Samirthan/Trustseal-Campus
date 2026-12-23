import hashlib

import pytest
from fastapi.testclient import TestClient

from trustseal.api import create_app
from trustseal.cli import verify_receipt_offline
from trustseal.merkle import leaf_hash, merkle_proof, merkle_root, node_hash, verify_proof

KEY = "test-key"
AUTH = {"X-API-Key": KEY}


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


@pytest.fixture()
def client(tmp_path):
    return TestClient(create_app(data_dir=tmp_path, api_key=KEY))


# ---------- Merkle ----------
@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 9, 16, 17])
def test_every_leaf_proves(n):
    leaves = [leaf_hash(bytes([i])) for i in range(n)]
    root = merkle_root(leaves)
    for i in range(n):
        assert verify_proof(leaves[i], merkle_proof(leaves, i), root)


def test_tampered_leaf_fails():
    leaves = [leaf_hash(bytes([i])) for i in range(6)]
    root = merkle_root(leaves)
    proof = merkle_proof(leaves, 2)
    assert not verify_proof(leaf_hash(b"forged"), proof, root)


def test_leaf_and_node_domains_differ():
    a, b = leaf_hash(b"a"), leaf_hash(b"b")
    # An internal node must not be accepted as if it were a leaf hash input.
    assert leaf_hash(a + b) != node_hash(a, b)


def test_bad_side_label_rejected():
    leaves = [leaf_hash(bytes([i])) for i in range(2)]
    root = merkle_root(leaves)
    assert not verify_proof(leaves[0], [(leaves[1], "X")], root)


# ---------- API ----------
def test_issue_requires_key(client):
    r = client.post("/issue", json={"sha256": digest("a"), "issuer": "SLTC"})
    assert r.status_code == 401
    r = client.post("/issue", headers={"X-API-Key": "wrong"}, json={"sha256": digest("a"), "issuer": "SLTC"})
    assert r.status_code == 401


def test_full_flow_authentic(client):
    docs = [digest(f"cert-{i}") for i in range(5)]
    for d in docs:
        assert client.post("/issue", headers=AUTH, json={"sha256": d, "issuer": "SLTC", "title": "Cert"}).status_code == 200
    assert client.get(f"/verify/{docs[0]}").json()["status"] == "pending"
    assert client.post("/seal", headers=AUTH).status_code == 200
    for d in docs:
        r = client.get(f"/verify/{d}").json()
        assert r["status"] == "authentic"
        assert r["merkle_proof_ok"] and r["signature_check"]["ed25519"]


def test_unknown_file_not_recognised(client):
    assert client.get(f"/verify/{digest('never issued')}").json()["status"] == "unknown"


def test_one_character_change_is_detected(client):
    client.post("/issue", headers=AUTH, json={"sha256": digest("Grade: A"), "issuer": "SLTC"})
    client.post("/seal", headers=AUTH)
    assert client.get(f"/verify/{digest('Grade: A')}").json()["status"] == "authentic"
    assert client.get(f"/verify/{digest('Grade: B')}").json()["status"] == "unknown"


def test_revocation(client):
    d = digest("scholarship-letter")
    client.post("/issue", headers=AUTH, json={"sha256": d, "issuer": "NGO"})
    client.post("/seal", headers=AUTH)
    assert client.post("/revoke", headers=AUTH, json={"sha256": d}).status_code == 200
    assert client.get(f"/verify/{d}").json()["status"] == "revoked"


def test_input_validation(client):
    assert client.get("/verify/not-a-hash").status_code == 422
    r = client.post("/issue", headers=AUTH, json={"sha256": "xyz", "issuer": "SLTC"})
    assert r.status_code == 422


def test_seal_with_nothing_pending(client):
    assert client.post("/seal", headers=AUTH).status_code == 409


def test_duplicate_issue_is_idempotent(client):
    d = digest("dup")
    first = client.post("/issue", headers=AUTH, json={"sha256": d, "issuer": "A"}).json()
    second = client.post("/issue", headers=AUTH, json={"sha256": d, "issuer": "B"}).json()
    assert first["created"] and not second["created"]
    assert second["doc"]["issuer"] == "A"  # first issuer wins, cannot be overwritten


def test_no_api_key_configured_blocks_issuing(tmp_path, monkeypatch):
    monkeypatch.delenv("TRUSTSEAL_API_KEY", raising=False)
    c = TestClient(create_app(data_dir=tmp_path))
    r = c.post("/issue", headers={"X-API-Key": "anything"}, json={"sha256": digest("a"), "issuer": "x"})
    assert r.status_code == 503


def test_rate_limit(tmp_path):
    c = TestClient(create_app(data_dir=tmp_path, api_key=KEY, rate_limit=3))
    codes = [c.get(f"/verify/{digest(str(i))}").status_code for i in range(5)]
    assert codes[:3] == [200, 200, 200] and 429 in codes[3:]


# ---------- Transparency log ----------
def test_log_chain_and_tamper_detection(client):
    for batch in range(3):
        client.post("/issue", headers=AUTH, json={"sha256": digest(f"b{batch}"), "issuer": "SLTC"})
        client.post("/seal", headers=AUTH)
    assert client.get("/log/verify").json()["valid"] is True
    entries = client.get("/log").json()["entries"]
    assert len(entries) == 3 and entries[1]["prev"] == entries[0]["hash"]


def test_log_tampering_breaks_chain(tmp_path):
    app = create_app(data_dir=tmp_path, api_key=KEY)
    c = TestClient(app)
    for i in range(3):
        c.post("/issue", headers=AUTH, json={"sha256": digest(f"x{i}"), "issuer": "S"})
        c.post("/seal", headers=AUTH)
    # Reach the store through the route closure to simulate a rewritten history.
    store = next(r.endpoint for r in app.routes if getattr(r, "path", "") == "/log/verify").__closure__[0].cell_contents
    store.state["log"][1]["root"] = "f" * 64
    assert c.get("/log/verify").json() == {"valid": False, "broken_at": 1}


# ---------- Offline verification (do not trust the server) ----------
def test_offline_verification_and_forged_receipt(client):
    d = digest("diploma")
    client.post("/issue", headers=AUTH, json={"sha256": d, "issuer": "SLTC"})
    client.post("/issue", headers=AUTH, json={"sha256": digest("other"), "issuer": "SLTC"})
    client.post("/seal", headers=AUTH)
    receipt = client.get(f"/verify/{d}").json()["receipt"]
    public = client.get("/public-key").json()
    assert verify_receipt_offline(d, receipt, public)["authentic"]

    # Wrong file for this receipt.
    assert not verify_receipt_offline(digest("other"), receipt, public)["authentic"]

    # Attacker swaps in their own root: signature no longer matches.
    forged = {**receipt, "root": "00" * 32}
    assert not verify_receipt_offline(d, forged, public)["authentic"]

    # Attacker signs with their own key: published key rejects it.
    from trustseal.signing import Signer
    import tempfile, pathlib
    other = Signer(pathlib.Path(tempfile.mkdtemp()))
    assert not verify_receipt_offline(d, receipt, other.public_info())["authentic"]
