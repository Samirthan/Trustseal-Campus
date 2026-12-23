# Future campus: where TrustSeal goes next

One submission is allowed per person, so these are **modules of the same product**, not separate projects. Build them in this order and cut from the bottom if time runs short.

## Already built (Dec 20)
Verify page with in-browser proof check and proof diagram, issuer console, QR receipts, expiry dates, revocation, anonymous community reports, transparency log with in-browser chain check, offline CLI verifier, strict CSP.

## Next (high value, fits the build window)
1. **Student wallet (QR + receipt file).** Students keep their receipt bundle; employers verify without calling the school. Add a "share link" button and a printable certificate page with the QR.
2. **Event and club badges.** Verified micro-credentials for hackathons, volunteering and club roles. Same pipeline, new document type, lightweight issuer accounts for clubs.
3. **Scam-safe scholarship and internship letters.** Issuers add a "check this letter at ..." line with a QR. Pairs with the report button to build a campus scam map (counts only, no personal data).
4. **Per-issuer keys.** Each school gets its own signing key and public fingerprint; the verify page shows which issuer signed.
5. **Cloud deployment.** Cloud Run + Firestore + Cloud KMS signing + Terraform, so the key never exists on disk.

## Later (stretch / talking points for the video)
- **Post-quantum hybrid signatures** (ML-DSA via liboqs): written, needs CI coverage before you claim it.
- **W3C Verifiable Credentials export** so receipts work with standard wallets.
- **AI forgery screening** (advisory only): a vision model flags odd fonts or dates before issuing. Treat scanned text as hostile input (prompt-injection defences, OWASP LLM Top 10). The cryptography stays the source of truth.
- **Local-language UI** (Sinhala, Tamil, English): a real impact point for Sri Lanka.
- **Federation:** several schools publish log heads to each other so no single operator can rewrite history.
- **Privacy upgrade:** salted fingerprints (issuer adds a random serial to each document) so low-entropy documents cannot be guessed by hashing.

## Where the sponsor perks could help (verify terms on the Resources tab first)
Firecrawl for fetching issuer pages, n8n for revocation notices, MojoAuth/SSOJet for issuer login, Deployxa or Google Cloud for hosting. Only use what you genuinely need.
