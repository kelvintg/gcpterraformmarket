# SecurityOperationCenterFirst platform

Managed SOC on Google Cloud: one dedicated, CMEK-encrypted Google Cloud project per customer ("tenant"),
log ingestion from the customer's Google Cloud, on-premises and Microsoft estates, streaming + BigQuery
correlation + Vertex AI anomaly detection, Gemini-assisted triage, and an analyst portal behind Cloud
Load Balancing and Cloud Armor. Google AI models only. Any Google Cloud region.

![SecurityOperationCenterFirst platform architecture: tenancy and location of every component](docs/architecture.png)

| Layer (diagram) | What runs | Where |
| --- | --- | --- |
| Ingestion | Pub/Sub `raw-logs` → `raw-archive` (Cloud Storage subscription, Avro, 90-day retention lock) · Cloud Logging · Cloud Monitoring | `modules/tenant/ingestion.tf`, `observability.tf` |
| Backend | Cloud Run worker pools `pipeline-normalizer`, `pipeline-detector` · Cloud Functions `correlation-rules`, `anomaly-scoring`, `defender-pull`, `alert-triage`, `landing-loader` | `services/pipeline`, `services/functions`, `backend.tf` |
| Storage | BigQuery `soc_events.events` (partitioned, clustered, partition filter required) and `soc_detections.alerts` · Firestore (alerts, cases, users, audit; PITR + backups) | `bigquery.tf`, `data.tf` |
| AI/ML | Gemini on Vertex AI (`gemini-3.8-flash` triage/assistant, `gemini-4-argon` reports) · Vertex AI custom model (IsolationForest per-identity behaviour, weekly retrain) | `libs/socfirst_core/gemini.py`, `ml/anomaly` |
| Frontend | Cloud Run `soc-portal` (React web app + FastAPI on one origin) · Firebase Authentication (Identity Platform, TOTP MFA) | `services/portal`, `frontend.tf` |
| Security | Global external Application Load Balancer + Cloud Armor (OWASP CRS, rate limit, adaptive L7 DDoS, optional IP/geo allowlist) · IAM (one SA per component) · Cloud KMS CMEK · org-policy guardrails | `security.tf`, `iam.tf`, `kms.tf`, `bootstrap/` |

Data flows (numbers as in the diagram):

1. **Customer Google Cloud** – org-level aggregated Log Router sink → tenant `raw-logs` (cross-project IAM). `modules/customer-log-sink`.
2. **On-premises** – SecurityOperationCenterFirst Log Collector (`services/collector`) → Pub/Sub / Cloud Storage over HTTPS, Workload Identity Federation (X.509 or OIDC), no keys.
3. **Microsoft Defender XDR** – `defender-pull` → Graph Security API (Entra ID app; federated credential, no secret).
4. **SOC analysts** – HTTPS (TLS 1.2+, MODERN policy) → Cloud Load Balancing + Cloud Armor → `soc-portal`.

## Repository layout

```
bootstrap/                 one-time platform setup: folders, automation + shared projects, CI identities, org policies
modules/tenant/            one module call = one complete tenant (≈220 resources)
modules/customer-log-sink/ flow 1, applied in the CUSTOMER's organization
tenants/<name>/            one folder (own state) per customer; tenants/platform.env = bootstrap outputs
libs/socfirst_core/        shared Python: normalizers, rules engine, alert store, Gemini client, ML features
  detections/stream/       streaming rules (YAML, each with its own tests)
  detections/correlation/  BigQuery correlation rules (SQL)
services/pipeline/         worker pools (normalizer, streaming detector)
services/functions/        Cloud Functions (correlation, anomaly scoring, Defender pull, Gemini triage, bulk loader)
services/portal/           analyst portal: api/ (FastAPI) + web/ (React, Vite)
services/collector/        on-prem log collector (syslog/CEF/TLS/HTTP JSON → Pub/Sub, disk spool)
ml/anomaly/                weekly anomaly-model trainer (Cloud Run job → Vertex AI Model Registry + endpoint)
cloudbuild/                release-build, tenant-plan (PR), tenant-apply (manual, approval)
scripts/                   build-release, new-tenant, tenant-apply, create-portal-admin, validate-tenant, smoke-test
docs/                      operations, onboarding, security
```

## Quick start

```bash
# 0. once per organization (Organization Admin + Folder Admin + Org Policy Admin + Billing Admin)
ORG_ID=<org> BILLING_ACCOUNT=<billing> REGION=asia-east2 bootstrap/seed.sh
(cd bootstrap && terraform init && terraform apply)
scripts/platform-env.sh

# 1. build a release (Cloud Build in the shared project; tests run first)
scripts/build-release.sh 2026.11.3

# 2. provision a customer
scripts/new-tenant.sh acme "Acme Corp" <order-id|direct> <region> 2026.11.3
#    edit tenants/acme/terraform.tfvars (alert_emails, business_timezone, budget, data sources)
scripts/tenant-apply.sh acme plan && scripts/tenant-apply.sh acme apply     # ~25 min
scripts/create-portal-admin.sh acme admin@acme.com
scripts/validate-tenant.sh acme && scripts/smoke-test.sh acme
```

Release rollout: bump `release_version` in `tenants/<name>/terraform.tfvars`, open a PR (tenant-plan posts the
plan), merge, run `tenant-apply`. Releases are immutable (image tags and archives cannot be overwritten).

## Tests

```bash
python -m pytest libs/tests services/portal/api/tests     # parsers, every detection rule's own cases, API auth/RBAC/MFA/SQL safety
(cd services/portal/web && npm ci && npm run typecheck && npm run build)
terraform -chdir=tenants/_template validate
```

See [docs/operations.md](docs/operations.md), [docs/onboarding.md](docs/onboarding.md) and [docs/security.md](docs/security.md).
