# Publish checklist (commands for Windows PowerShell)

## 1. GitHub (public repo)
Create an empty public repo named `trustseal-campus` on github.com/Samirthan first (no README, no license).

```powershell
cd "D:\my all competition\cosmo\trustseal-campus"
git init -b main
git config user.name "Jeyaraj Samirthan"
git config user.email "YOUR-GITHUB-EMAIL"
git status            # check: no data*, .venv, *.key, .env files are listed
git add .
git commit -m "TrustSeal Campus: tamper-evident verification of student documents"
git remote add origin https://github.com/Samirthan/trustseal-campus.git
git push -u origin main
```
Later changes: make small commits (`git add . ; git commit -m "what changed" ; git push`). Judges can review commit history.

## 2. Public demo on Google Cloud Run
Install the Google Cloud CLI, then:
```powershell
gcloud auth login
gcloud config set project YOUR-PROJECT-ID
gcloud services enable run.googleapis.com cloudbuild.googleapis.com secretmanager.googleapis.com artifactregistry.googleapis.com
$key = -join ((48..57)+(97..122) | Get-Random -Count 40 | % {[char]$_})
$key | gcloud secrets create trustseal-api-key --data-file=-
gcloud run deploy trustseal-campus --source . --region asia-south1 --allow-unauthenticated --max-instances 1 --set-env-vars TRUSTSEAL_DEMO=1 --set-secrets TRUSTSEAL_API_KEY=trustseal-api-key:latest
```
Cloud Run prints a URL. Then set the QR base URL and redeploy settings:
```powershell
gcloud run services update trustseal-campus --region asia-south1 --update-env-vars TRUSTSEAL_PUBLIC_URL=https://YOUR-SERVICE-URL
```
Open the URL, click every sample, and put it in Devpost "Try it out". Billing must be enabled on the project; set a budget alert.

## 3. Devpost
Text from `docs/DEVPOST_DRAFT.md`, screenshots from the screenshots zip, video link (YouTube unlisted), GitHub link, live-demo link, AI-use disclosure (see About page).

## 4. Video script (about 2:30, record your voice over the walkthrough)
1. (0:00) "This is TrustSeal Campus, my entry for the **College/University division** of Cosmo Hacks 2026." (say this first)
2. (0:10) Problem: fake certificates. Cite the Gampaha raid reported by Hiru News (20 Sep 2026). Stamps and seals can be copied.
3. (0:30) Home: drop the genuine sample. The browser makes a SHA-256 fingerprint, rebuilds the Merkle proof and checks the Ed25519 signature. The file never leaves the device.
4. (0:55) Edit one grade: fails. Revoked letter. Fake job offer: not recognised.
5. (1:20) Attack lab: six forgery attempts, all rejected.
6. (1:45) Evidence page: 1,000 of 1,000 edits caught, 0 false rejections, and the weaknesses we found ourselves.
7. (2:05) Offline check and transparency log in one sentence each.
8. (2:20) Honest limits and what's next. Thank the judges.
Keep captions on. Do not mention anything you did not build.
