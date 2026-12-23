# TrustSeal Campus

Tamper-evident verification of student documents (certificates, result sheets, internship and scholarship letters), built for **Cosmo Hacks 2026** (theme: Tech for Student & Community Life).

**Division:** College/University

## The problem

Fake certificates and forged letters are common, and verifying one usually means a slow phone call or email to the issuer. Students lose opportunities to scammers and schools struggle to prove a document is genuine.

## What it does

1. An **issuer** (school, club, NGO) registers a document's SHA-256 fingerprint in the **issuer console**. The file itself is never uploaded.
2. Fingerprints are sealed into a **Merkle tree**; the root is **digitally signed** (Ed25519, plus optional ML-DSA post-quantum signature).
3. Each sealed batch is appended to a **hash-chained transparency log**, so history cannot be quietly rewritten.
4. Anyone can **verify** a file: drop it on the web page (hashed in the browser) or scan the **QR code** printed on the certificate. The page re-checks the Merkle proof and Ed25519 signature **in the visitor's browser** and draws the proof path. Results: `authentic`, `expired`, `revoked`, `pending`, `invalid` or `unknown`.
5. Change one character in a document and it no longer verifies.
6. Anyone can anonymously **report** an unrecognised file as suspicious; counts appear for issuers.

Pages: `/` home (project story, sources), `/verify` check a file, `/wallet` offline check with a saved receipt, `/console` issuer console, `/transparency` log, `/learn` hashing visual, `/docs` API.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
pytest -q

export TRUSTSEAL_API_KEY="choose-a-long-random-value"   # Windows: set TRUSTSEAL_API_KEY=...
uvicorn trustseal.api:create_app --factory --reload
# open http://127.0.0.1:8000  (API docs at /docs)
```

Issue and verify a document:

```bash
H=$(python -m trustseal.cli hash certificate.pdf)
curl -X POST localhost:8000/issue -H "X-API-Key: $TRUSTSEAL_API_KEY" \
     -H "content-type: application/json" \
     -d "{\"sha256\":\"$H\",\"issuer\":\"Example School\",\"title\":\"Certificate\"}"
curl -X POST localhost:8000/seal -H "X-API-Key: $TRUSTSEAL_API_KEY"
curl localhost:8000/verify/$H
```

Offline verification that does not trust the server: save the `receipt` from `/verify/<hash>` and `/public-key` as JSON files, then

```bash
python -m trustseal.cli verify certificate.pdf receipt.json public-key.json
```

## Demo mode (try every verdict in one click)

```bash
# Windows PowerShell
$env:TRUSTSEAL_DEMO = "1"
$env:TRUSTSEAL_API_KEY = "choose-a-long-random-value"
python -m uvicorn trustseal.api:create_app --factory --reload
```

Demo mode writes five clearly fictional sample documents to `web/samples/` and pre-registers three of them (genuine, revoked, expired). The home page then shows a **Try a sample** card, and `/learn` shows the one-letter-change fingerprint visual. Set `TRUSTSEAL_PUBLIC_URL` to your public address so QR codes point to the right place.

## Cryptography

| Purpose | Choice |
|---|---|
| Document fingerprint | SHA-256, computed client-side |
| Batching | RFC 6962-style Merkle tree (`0x00` leaf / `0x01` node prefixes) |
| Signatures | Ed25519 (required); ML-DSA via liboqs (optional, `TRUSTSEAL_PQC=1`) |
| Signed data | Domain-separated: label + batch id + timestamp + root |
| Issuer auth | API key, constant-time comparison |
| Log | Each entry hashes the previous one; `/log/verify` detects edits |

Not independently audited. Only well-known libraries are used and no primitives are hand-rolled. The post-quantum path is implemented but **has not yet been tested in CI**, so treat it as experimental until the tests cover it.

## Project status

Working today: issue, seal, revoke, expiry, verify, QR receipts, community reports, transparency log (checked in the browser), offline CLI verifier, three-page GUI with dark mode, strict Content-Security-Policy, 52 automated tests plus a real-browser end-to-end run, CI (tests, pip-audit, gitleaks, CodeQL), Dockerfile.

Planned (see `docs/ROADMAP.md` and `docs/FUTURE_CAMPUS.md`): Cloud KMS signing, Terraform, per-issuer keys, student wallet, AI forgery screening (advisory), multilingual UI.

Contest rules checklist: `docs/SUBMISSION_CHECKLIST.md`.

Security design is in `docs/THREAT_MODEL.md`.

## AI use disclosure

AI tools (Claude) were used to scaffold code, draft documentation and suggest tests. The author reviews and must be able to explain every part of the code. Update this section with exactly how AI was used as the project grows (for example, the planned forgery-screening feature is advisory only and never overrides the cryptographic result).

## Prior work disclosure

The author has an earlier personal project, AEGISSPHERE (digital-forensics evidence integrity, which also uses SHA-256). TrustSeal Campus is a separate codebase started on 20 December 2026 during the Cosmo Hacks build window and addresses a different problem (public verification of student documents). No AEGISSPHERE code is reused.

## Team

- Jeyaraj Samirthan (solo)

## Credits

FastAPI, Uvicorn, Pydantic, `cryptography`, segno (QR codes), pytest, GitHub Actions, CodeQL, gitleaks, Dependabot.

## License

Choose a license before the first public release (MIT is a common choice).

## v0.5 additions
- New Home page with a live embedded verifier, measured proof tiles and a short sourced "why".
- `/evidence` (measured results, reproducible with `python -m trustseal.evidence`) and `/about` (limits, sources, AI disclosure).
- `docs/DEPLOY.md`: put a public demo on Google Cloud Run.
