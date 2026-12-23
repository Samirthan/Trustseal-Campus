# Devpost submission draft (edit the [BRACKETS] before pasting)

Do not submit this text until every [BRACKET] is filled with something true. Delete any line you cannot back up.

**Project name:** TrustSeal Campus
**Tagline:** Prove a certificate is real in seconds, without ever uploading it.
**Division:** College/University
**Try it out:** [PUBLIC DEMO URL] · Code: [GITHUB REPO URL] · Video: [VIDEO URL]

## Inspiration
Forged certificates are a real local problem. In September 2026, Sri Lankan police reported raiding a house in Gampaha where fraudulent degree certificates were being printed. They said they seized 35 forged certificates, 51 official rubber stamps (including stamps of state universities) and embossing seals, and that the suspect sold fakes for Rs. 25,000 to 50,000 (Hiru News, 20 Sep 2026). Stamps, seals and paper can be copied. A digital signature cannot be produced without the issuer's secret key. Checking a certificate today usually means a phone call or email, so most people skip it.

## What it does
- Issuers (schools, clubs, NGOs) register a SHA-256 fingerprint of each document. The file is never uploaded.
- Fingerprints are sealed in a Merkle tree, the root is digitally signed (Ed25519, with an optional post-quantum ML-DSA signature), and each batch is added to a public hash-chained log.
- Anyone can check a file or scan the QR code on a certificate. The browser re-computes the Merkle proof and checks the signature itself, and draws the proof path.
- Results: authentic, expired, revoked, pending, invalid or not recognised. Anyone can anonymously report an unrecognised file as suspicious.
- An offline page checks a certificate against a saved receipt with the internet off.

## How we built it
Python and FastAPI back end; a plain HTML, CSS and JavaScript front end with no framework and no third-party scripts; the `cryptography` library for Ed25519; Web Crypto for in-browser checks; segno for QR codes. Merkle hashing follows the RFC 6962 leaf/node scheme. A strict Content-Security-Policy is enforced and tested. CI runs tests, pip-audit, gitleaks and CodeQL. [ADD: how you deployed it, e.g. Google Cloud Run, only if you did.]

## Challenges we ran into
- Tests behaved differently on another Windows PC (import path, and a leftover environment setting pre-filled data). We added `pytest.ini` and a fixture that clears all `TRUSTSEAL_*` settings.
- Our strict security policy blocked our own inline styles. We moved them to the stylesheet and added a test that forbids inline scripts, inline styles and `innerHTML`.
- QR codes built from the request's Host header could be pointed at a lookalike site. The public address now comes from configuration.
- The post-quantum signing path is not covered by automated tests yet, so we call it experimental.

## Accomplishments that we're proud of
52 automated tests (forged receipts, wrong keys, tampered logs, expiry, revocation); a real-browser run of the full flow with no console errors; verification that works offline; no front-end framework.

## What we learned
Why Merkle leaf and node hashes need different prefixes; why signed data needs a domain label, batch number and timestamp; and that a verifier must show which key it trusts, not just "valid".

## What's next for TrustSeal Campus
Cloud deployment with signing keys in Cloud KMS; per-school keys and sign-in; a phone-friendly wallet; Sinhala and Tamil interfaces (reviewed by native speakers); publishing the log head to a public repository; salted fingerprints; W3C Verifiable Credentials export; an accessibility audit and a measured evidence report.

## Honest limits
Not independently audited; demo-grade storage; a local development signing key today; a receipt carries its own public key, so users must compare its fingerprint with the school's published one; offline checks cannot see revocation; it proves a document is genuine, not who holds it.

## Evidence from real users
[ADD ONLY REAL FINDINGS: how many people you showed it to, what confused them, what you changed. Do not invent quotes.]

## Built with
Python, FastAPI, Uvicorn, Pydantic, cryptography, segno, pytest, Web Crypto API, GitHub Actions, CodeQL, gitleaks. [ADD Google Cloud services only if used.]

## AI use
Claude was used to scaffold code, write tests and draft documentation. I reviewed the code and can explain it. [ADD anything else you used AI for.]

## Prior work
My earlier personal project AEGISSPHERE (digital-forensics evidence integrity) also uses SHA-256. TrustSeal Campus is a separate codebase started on 20 December 2026, inside the build window, for a different problem. No AEGISSPHERE code is reused.

## Team
Jeyaraj Samirthan (solo)

## Sources
- Hiru News, "Police raid fake certificate printing racket in Gampaha; 27-year-old suspect arrested", 20 Sep 2026: https://hirunews.lk/en/489679/police-raid-fake-certificate-printing-racket-in-gampaha-27-year-old-suspect-arrested
- Wikipedia, Certificate Transparency: https://en.wikipedia.org/wiki/Certificate_Transparency · RFC 6962: https://www.rfc-editor.org/rfc/rfc6962
- Wikipedia, Merkle tree: https://en.wikipedia.org/wiki/Merkle_tree
- NIST FIPS 204 (ML-DSA), published 13 Aug 2024: https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf
