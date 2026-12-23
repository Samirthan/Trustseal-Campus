# Deploying a public demo (Google Cloud Run)

A public link is the single biggest upgrade for judges: they can try it without installing anything.

```bash
gcloud run deploy trustseal-campus --source . --region asia-south1 --allow-unauthenticated \
  --max-instances 1 \
  --set-env-vars TRUSTSEAL_DEMO=1,TRUSTSEAL_PUBLIC_URL=https://YOUR-SERVICE-URL \
  --set-secrets TRUSTSEAL_API_KEY=trustseal-api-key:latest
```

- Create the secret first with a long random value (`openssl rand -hex 24`). Never commit it.
- Storage in Cloud Run is ephemeral: after a cold start the demo re-seeds and a **new signing key** is created. That is fine for a demo; production would use Cloud KMS.
- Keep `--max-instances 1` so all visitors see the same data.
- After deploying, open `/`, `/verify`, `/evidence` and click each sample. Put the URL in the Devpost "Try it out" field.
- Free tier usually covers a demo, but check current Cloud Run pricing and set a budget alert.
