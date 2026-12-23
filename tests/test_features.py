import hashlib
import json
import time

import pytest
from fastapi.testclient import TestClient

from trustseal.api import create_app
from trustseal.cli import main as cli_main

KEY = "test-key"
AUTH = {"X-API-Key": KEY}


def digest(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


@pytest.fixture()
def client(tmp_path):
    return TestClient(create_app(data_dir=tmp_path, api_key=KEY))


def issue_and_seal(c, text="doc", **extra):
    d = digest(text)
    r = c.post("/issue", headers=AUTH, json={"sha256": d, "issuer": "SLTC", "title": "T", **extra})
    assert r.status_code == 200, r.text
    assert c.post("/seal", headers=AUTH).status_code == 200
    return d


def test_expiry_future_ok_then_expired(client, monkeypatch):
    d = issue_and_seal(client, "exp", expires_at=int(time.time()) + 100, doc_type="Certificate")
    r = client.get(f"/verify/{d}").json()
    assert r["status"] == "authentic" and r["doc_type"] == "Certificate"
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 10_000)
    assert client.get(f"/verify/{d}").json()["status"] == "expired"


def test_expiry_in_past_rejected(client):
    r = client.post("/issue", headers=AUTH, json={"sha256": digest("p"), "issuer": "S", "expires_at": 1})
    assert r.status_code == 422


def test_revoked_beats_expired(client, monkeypatch):
    d = issue_and_seal(client, "both", expires_at=int(time.time()) + 100)
    client.post("/revoke", headers=AUTH, json={"sha256": d})
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 10_000)
    assert client.get(f"/verify/{d}").json()["status"] == "revoked"


def test_report_flow_and_validation(client):
    d = digest("fake-offer")
    assert client.post("/report", json={"sha256": d, "reason": "scam"}).json() == {"reported": True}
    assert client.get(f"/verify/{d}").json()["reports"] == 1
    assert client.post("/report", json={"sha256": d, "reason": "<script>"}).status_code == 422
    assert client.post("/report", json={"sha256": "zz"}).status_code == 422
    assert client.get("/stats").json()["reports"] == 1


def test_report_rate_limited(client):
    codes = [client.post("/report", json={"sha256": digest(str(i))}).status_code for i in range(12)]
    assert codes[:10] == [200] * 10 and 429 in codes[10:]


def test_stats_and_batches(client):
    issue_and_seal(client, "one")
    s = client.get("/stats").json()
    assert s["issued"] == 1 and s["sealed"] == 1 and s["batches"] == 1 and s["log"]["valid"]
    b = client.get("/batches").json()
    assert b[0]["count"] == 1 and "leaves" not in b[0]  # fingerprints are not published


def test_issued_list_requires_key(client):
    issue_and_seal(client, "listed")
    assert client.get("/issued").status_code == 401
    docs = client.get("/issued", headers=AUTH).json()["docs"]
    assert len(docs) == 1 and docs[0]["batch_id"] == 0


def test_qr_svg_known_and_unknown(client):
    d = issue_and_seal(client, "qr")
    r = client.get(f"/qr/{d}.svg")
    assert r.status_code == 200 and r.headers["content-type"].startswith("image/svg+xml") and b"<svg" in r.content
    assert client.get(f"/qr/{digest('nope')}.svg").status_code == 404
    assert client.get("/qr/not-hex.svg").status_code == 422


def test_security_headers_and_csp(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "content-security-policy" not in client.get("/docs").headers  # Swagger needs its own scripts


@pytest.mark.parametrize("path", ["/", "/verify", "/wallet", "/console", "/transparency", "/learn", "/about", "/attack", "/evidence", "/static/evidence.json", "/static/common.js", "/static/style.css", "/static/favicon.svg"])
def test_pages_served(client, path):
    assert client.get(path).status_code == 200


def test_no_inline_scripts_styles_or_handlers_in_pages():
    # The CSP forbids them; keep the source honest.
    from pathlib import Path
    for f in list(Path("web").glob("*.html")) + list(Path("web").glob("*.js")):
        text = f.read_text()
        assert "<script>" not in text, f
        assert " onclick=" not in text, f
        assert 'style="' not in text and "style: '" not in text, f
        assert ".innerHTML" not in text and "insertAdjacentHTML" not in text, f


def test_cli_bundle_verification(client, tmp_path, capsys):
    f = tmp_path / "cert.txt"
    f.write_text("Certificate: Jane")
    d = hashlib.sha256(f.read_bytes()).hexdigest()
    issue_and_seal(client, "filler")
    client.post("/issue", headers=AUTH, json={"sha256": d, "issuer": "SLTC"})
    client.post("/seal", headers=AUTH)
    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps({"receipt": client.get(f"/verify/{d}").json()["receipt"], "public_key": client.get("/public-key").json()}))
    assert cli_main(["verify", str(f), str(bundle)]) == 0
    f.write_text("Certificate: Jane!")  # tampered
    assert cli_main(["verify", str(f), str(bundle)]) == 1


# ---------- Demo mode ----------
def test_demo_mode_seeds_every_verdict(tmp_path, monkeypatch):
    from pathlib import Path
    monkeypatch.setenv("TRUSTSEAL_DEMO", "1")
    c = TestClient(create_app(data_dir=tmp_path, api_key=KEY))
    expected = {
        "certificate-genuine.svg": "authentic",
        "certificate-tampered.svg": "unknown",      # one edited grade
        "scholarship-letter-revoked.svg": "revoked",
        "library-card-expired.svg": "expired",
        "job-offer-unregistered.svg": "unknown",
    }
    for name, status in expected.items():
        data = (Path("web/samples") / name).read_bytes()
        assert c.get(f"/verify/{hashlib.sha256(data).hexdigest()}").json()["status"] == status, name
    offer = hashlib.sha256((Path("web/samples") / "job-offer-unregistered.svg").read_bytes()).hexdigest()
    assert c.get(f"/verify/{offer}").json()["reports"] == 2
    assert c.get("/stats").json()["sealed"] == 3


def test_demo_seed_is_idempotent_and_samples_are_labelled(tmp_path, monkeypatch):
    from trustseal.demo import sample_files
    monkeypatch.setenv("TRUSTSEAL_DEMO", "1")
    create_app(data_dir=tmp_path, api_key=KEY)
    c = TestClient(create_app(data_dir=tmp_path, api_key=KEY))  # second start on same data
    assert c.get("/stats").json()["issued"] == 3
    for name, data in sample_files().items():
        assert b"SAMPLE - FICTIONAL" in data, name


def test_learn_page_served(client):
    assert client.get("/learn").status_code == 200


def test_old_qr_links_redirect_to_verify(client):
    d = digest("old-qr")
    r = client.get(f"/?h={d}", follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"] == f"/verify?h={d}"
    # junk values must not redirect anywhere
    assert client.get("/?h=https://evil.example", follow_redirects=False).status_code == 200


def test_qr_encodes_public_url_and_verify_path(tmp_path, monkeypatch):
    import segno
    seen = []
    real_make = segno.make
    monkeypatch.setattr("trustseal.api.segno.make", lambda content, **kw: (seen.append(content), real_make(content, **kw))[1])
    monkeypatch.setenv("TRUSTSEAL_PUBLIC_URL", "https://campus.example/")
    c = TestClient(create_app(data_dir=tmp_path, api_key=KEY))
    d = issue_and_seal(c, "qr-target")
    assert c.get(f"/qr/{d}.svg").status_code == 200
    # Built from the configured public URL, not from the request's Host header.
    assert seen == [f"https://campus.example/verify?h={d}"]


def test_wallet_page_makes_no_network_calls():
    from pathlib import Path
    text = Path("web/wallet.js").read_text()
    assert "fetch(" not in text and "XMLHttpRequest" not in text and "/static/common.js" in text
    # common.js helpers it imports must not fetch either when used offline
    assert "api(" not in text


def test_evidence_functions_catch_everything_small():
    from trustseal import evidence
    r = evidence.tamper_test(n_docs=30, batch=10)
    assert r["false_rejections"] == 0
    assert r["edits_caught"] == r["edits_tried"] > 0


def test_evidence_json_is_consistent():
    import json
    from pathlib import Path
    r = json.loads(Path("web/evidence.json").read_text())
    assert r["tamper"]["edits_caught"] == r["tamper"]["edits_tried"]
    assert r["tamper"]["false_rejections"] == 0
    assert r["log"]["edit_detected"] == r["log"]["edit_trials"]
