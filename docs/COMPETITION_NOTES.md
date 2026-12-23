# Competition notes (checked 20 Dec 2026)

## What I could see
- The Cosmo Hacks **project gallery is not published yet** ("the hackathon managers haven't published this gallery"). So the field cannot be surveyed fully; re-check weekly.
- One early public submission, **Class Repost Check**, shows how high the polish bar already is: a hosted live demo anyone can try, a scripted guided round, a "proof" page with test results, a candid "what went wrong" section with measured numbers, named related projects and how it differs, accessibility testing, a private test with real roles, and a clear AI-use statement.
- 3,600+ participants registered. Expect many AI-study-helper and productivity apps; a cryptography project is already uncommon. Novelty is not the gap. **Polish, proof and a live demo are.**

## Where TrustSeal stood before this update
| Strength | Gap |
|---|---|
| Real cryptography, 52 tests, CI, threat model | Nothing deployed, so judges cannot click it |
| In-browser re-verification, proof diagram | First screen was empty (all zeros) |
| Honest limitations in the docs | No measured evidence page, no user feedback yet |

## What was added to stand out
- **Try a sample**: five fictional documents, one click each, covering every verdict (authentic, edited, revoked, expired, unregistered with reports). Demo mode: `TRUSTSEAL_DEMO=1`.
- **How hashing works** page: live 256-bit "avalanche" visual for the demo video.

## Still to do (in priority order)
1. **Deploy a public demo** (Cloud Run with `TRUSTSEAL_DEMO=1` and `TRUSTSEAL_PUBLIC_URL` set). Put the link at the top of the README and Devpost page.
2. **`docs/EVIDENCE.md`**: measured results, not claims. Examples: all N tampering tests detected (every one-character edit of M sample documents changed the verdict); proof size and verify time for batches of 1, 100, 10,000; browser accessibility check with axe; list of what is not covered.
3. **User feedback**: show 5 to 10 students or staff the sample page, record what confused them, fix it, and quote them. Do not invent quotes.
4. **Related work paragraph**: name two or three existing approaches (for example certificate-transparency-style logs, blockchain credential services, university verification portals) and say honestly how TrustSeal differs and where it is weaker.
5. **Captioned 2:30 demo video** starting with "College/University division".
6. Keep the **"what went wrong"** section in the Devpost text. Judges reward candour about limits.
