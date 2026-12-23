# Cosmo Hacks 2026: rules and rubric checklist

Source: the Devpost rules page and overview (checked 20 Dec 2026). Re-read the live rules before submitting, since organisers can update them.

## Hard requirements (miss one and you may be ineligible)
- [ ] Submitted on Devpost by **Jan 18, 2027, 4:00 PM CST** (Jan 19, 3:30 AM Sri Lanka). Plan to submit by Jan 17.
- [ ] **Public GitHub repo** with the project code.
- [ ] **Demo video, 2 to 3 minutes**: idea, how it was built, how it works.
- [ ] Video **starts by stating the division: "College/University"**. Without this the project is ineligible for prizes.
- [ ] Devpost text covers: the problem, what it does, technologies and tools, team members.
- [ ] Devpost registration questions list the right **division and country**; join the Discord.
- [ ] Built **during the build window** (Dec 19, 10:00 AM CST to Jan 18, 4:00 PM CST). Commit history is reviewed: commit often, with real messages, starting now.
- [ ] **One participant, one team, one final project.** Do not submit anything else here (see below).
- [ ] AI use disclosed, and you can explain every part of the code (README has an AI section; keep it accurate).
- [ ] Outside material credited (libraries below).
- [ ] Prior work disclosed (README: AEGISSPHERE, no code reused).

## Entering two hackathons with the same project
Reusing a substantially identical project from an *earlier* hackathon makes an entry ineligible for prizes. If you also enter ForgeHacks (Dec 20 to 27), use a **different project** there, or submit TrustSeal to only one of them.

## Rubric (20 points each, 100 base) and where TrustSeal earns them
| Criterion | Evidence to show |
|---|---|
| Creativity | Merkle proofs and a transparency log applied to student documents; proof diagram; community reports; offline CLI verifier |
| Functionality | Live demo: issue, seal, verify, tamper, revoke, expire. 52 automated tests plus a real-browser run |
| Technical implementation | RFC 6962-style Merkle tree, Ed25519 (+ optional ML-DSA), hash-chained log, strict CSP, CI with CodeQL/gitleaks/pip-audit, threat model |
| Impact and theme fit | Fake certificates and scholarship letters harm students; interview 5 to 10 students/staff and quote them; show a QR on a certificate |
| Presentation | Clear 2.5 min script (docs/ROADMAP.md), architecture diagram, README with screenshots |

## Workshop bonus (3 points each, up to 24)
Attend live and fill the attendance form, or if the time zone prevents it, explain on the form, watch the recording and submit a short takeaway. Forms are due Jan 18, 4:00 PM CST. Remaining Dec 20 workshops in Sri Lanka time: GradBuddy 12:00 AM (Dec 21), IMC FRC 4191 2:00 AM, Building with AI 3:30 AM, Doriax Engine 5:30 AM. Check the Resources tab for the exact form links.

## Credits to list in Devpost and the README
FastAPI, Uvicorn, Pydantic, `cryptography`, segno (QR codes), pytest, Playwright (testing), GitHub Actions, CodeQL, gitleaks, Dependabot. Add Google Cloud services and any sponsor tools you actually use. Do not list tools you did not use.

## Final-day checklist
- [ ] Fresh clone of the public repo runs: `pip install -r requirements.txt`, `pytest -q`, start server.
- [ ] No secrets in the repo history (`git log -p | grep -i key`), `data/` and `*.key` ignored.
- [ ] Demo video link works while logged out.
- [ ] Devpost page previewed on a phone.
