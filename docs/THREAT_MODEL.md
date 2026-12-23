# Threat model (STRIDE)

## Assets
- Issuer signing key (the root of trust)
- Integrity of registered fingerprints, batches and the transparency log
- Issuer API key
- Availability of the verify service
- Privacy of students (no document content or personal data is needed to verify)

## Actors
Honest issuer, honest verifier, student, forger (tries to pass off a fake document), malicious insider, network attacker.

## Data flow
Browser hashes file -> `GET /verify/<sha256>` -> service looks up record, recomputes Merkle proof, checks signature -> result + receipt.
Issuer -> `POST /issue`, `/seal`, `/revoke` with API key -> store -> signed batch -> log entry.

## STRIDE

| Threat | Example | Mitigation today | Gap / next step |
|---|---|---|---|
| **Spoofing** | Someone issues documents pretending to be a school | API key required, constant-time compare, 503 if no key configured | Per-issuer accounts and keys; issuer identity shown in the receipt and bound to the signature |
| **Spoofing** | Attacker signs a receipt with their own key | Verifier checks against the *published* public key | Publish key fingerprint out-of-band (school website, DNS TXT) |
| **Tampering** | Edit a document after issue | Hash no longer matches, result is `unknown` (tested) | none, inherent to hashing |
| **Tampering** | Swap the Merkle root in a receipt | Signature covers the root; forged root fails (tested) | none |
| **Tampering** | Pass an internal node off as a leaf | `0x00`/`0x01` domain-separation prefixes (tested) | none |
| **Tampering** | Server rewrites history | Hash-chained log, `/log/verify` detects edits (tested) | Publish the log head externally (GitHub, mirror) so rewrites are visible to third parties; today a full rewrite of the file and chain by someone with disk access is not detectable by outsiders |
| **Repudiation** | Issuer denies issuing a document | Signed batch with timestamp in the log | Signed, per-issuer audit trail |
| **Information disclosure** | Leak of student data | Only SHA-256 hashes, issuer and title are stored; file never leaves the browser | Titles may contain names: advise issuers to use neutral titles; add field-level guidance |
| **Information disclosure** | Guessing hashes of low-entropy documents | Documents with predictable content could be confirmed by hashing guesses | Issue documents containing a random nonce / serial number; document this requirement |
| **Information disclosure** | Signing key theft | Key file mode 0600, not committed (`.gitignore`) | Move to Cloud KMS / HSM so the key never exists in app memory or disk; this is the biggest gap |
| **Denial of service** | Flood `/verify` | In-memory sliding-window rate limit | Per-instance only; use Cloud Armor / API Gateway limits in production |
| **Elevation of privilege** | Unauthenticated seal or revoke | All state-changing routes require the key (tested) | Role separation (issue vs revoke) |
| **Injection / XSS** | Hostile issuer title shown to verifier | UI builds the DOM with `textContent`/text nodes only (a test forbids `innerHTML`); strict CSP (`script-src 'self'`, `style-src 'self'`, no inline code); `nosniff`, frame denial, no-referrer; inputs length-limited and validated | none known |
| **Abuse** | Spam reports to smear a genuine file or fill storage | Report endpoint rate-limited (10/min per IP) and capped at 10,000; reports only affect a count shown beside a verdict, never the verdict itself | Per-hash weighting, issuer dispute flow |
| **Spoofing** | QR code pointing to a lookalike site | QR URL comes from `TRUSTSEAL_PUBLIC_URL` when set, not only the request Host header; verify page shows the issuer key fingerprint | Set `TRUSTSEAL_PUBLIC_URL` in production |
| **Supply chain** | Malicious dependency | `pip-audit`, Dependabot, CodeQL, gitleaks in CI | Pin hashes, generate and sign an SBOM |

## Known limitations (stated honestly)
- Not independently audited; demo-grade storage (JSON file, single process).
- Post-quantum signing is optional and not yet covered by automated tests.
- Revocation is checked only against the live service. Offline verification proves a document was issued, not that it is still valid.
- A document that was genuinely issued can still be misused (for example, a real certificate shown by the wrong person). TrustSeal proves authenticity of the document, not identity of the holder.
