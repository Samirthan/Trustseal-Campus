# Roadmap (Dec 20, 2026 to Jan 18, 2027)

Submission deadline: **Jan 18, 2027, 4:00 PM CST** (Jan 19, 3:30 AM Sri Lanka time). Aim to submit one day early.

## Done (Dec 20)
- [x] Merkle tree, Ed25519 signing, transparency log, API, web verifier, offline CLI
- [x] 26 tests, CI, CodeQL, Dependabot, Dockerfile
- [x] README (division, AI, prior-work disclosure), threat model
- [x] GUI: verify page with proof diagram, issuer console, transparency log, dark mode
- [x] QR receipts, expiry, community reports, strict CSP, 52 tests, browser end-to-end run
- [x] Demo mode with five sample documents, `/learn` hashing visual, competition notes (`docs/COMPETITION_NOTES.md`)
- [x] Home page (story, sourced facts, judge tour), offline wallet check, favicon, Devpost draft (`docs/DEVPOST_DRAFT.md`)
- [x] Rules checklist (`docs/SUBMISSION_CHECKLIST.md`), future plan (`docs/FUTURE_CAMPUS.md`)

## Week 1 (Dec 21-27)
- [ ] Create the public GitHub repo; commit in small steps with clear messages (history is reviewed)
- [ ] Deploy to Google Cloud Run (free tier), key from Secret Manager
- [ ] Test the PQC path with liboqs in CI or a Docker stage

## Week 2 (Dec 28-Jan 3)
- [ ] Cloud KMS signing (replace local key file); verify current KMS algorithm support first
- [ ] Persistent storage: Firestore instead of the JSON file
- [ ] Per-issuer accounts and keys
- [ ] Terraform for Cloud Run, KMS, Secret Manager, least-privilege IAM

## Week 3 (Jan 4-10)
- [ ] AI forgery screening (advisory only, clearly labelled), with prompt-injection defences for any text extracted from uploaded files
- [ ] Publish log head to a public place (GitHub Pages or a signed release)
- [ ] Content-Security-Policy and security headers
- [ ] Interview 5 to 10 students or staff about fake documents; keep short quotes

## Week 4 (Jan 11-17)
- [ ] Final testing, README polish, architecture diagram
- [ ] Demo video, 2 to 3 minutes. **First sentence: "College/University division."**
- [ ] Devpost page: problem, solution, tech, team, AI disclosure, prior-work disclosure
- [ ] Workshop attendance forms and recording takeaways (bonus points, due Jan 18, 4 PM CST)

## Demo script (about 2.5 minutes)
1. State division and the problem (20s)
2. Issue a certificate, seal the batch (30s)
3. Verify it: authentic (20s)
4. Change one letter in the document: not recognised (20s)
5. Revoke it: revoked (15s)
6. Show the transparency log and the offline verifier (30s)
7. Architecture, tests, CI, what is next (25s)
