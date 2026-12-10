# Operations runbook

All tenant changes go through Terraform as `tf-tenant-provisioner` (Cloud Build trigger `tenant-apply`
with approval, or `scripts/tenant-apply.sh` locally with impersonation). Nobody needs standing access to
customer data: the SRE group (`ops_members`) is read-only on infrastructure and cannot read Firestore
documents, BigQuery rows, Pub/Sub messages or archived logs.

## Health signals

| Signal | Where | Alert policy |
| --- | --- | --- |
| Portal reachable | Uptime check `/healthz` every 5 min | "SOC portal unreachable" (critical) |
| Normalizer / detector / BigQuery backlog | `oldest_unacked_message_age` | "backlog older than 10/15 minutes" |
| Dead-lettered messages | `dead-letter-hold` undelivered count | "messages in dead-letter" |
| Gemini triage failures, Defender pull failures, unparsed records | log-based metrics `socfirst/*` | warning policies |
| Spend | Budget per tenant (50/90/100% actual, 100% forecast) | email |

Dashboard: Cloud Monitoring → "SOCFirst <tenant>: pipeline health".

## Pipeline backlog

1. Logs Explorer: `resource.type="cloud_run_worker_pool" jsonPayload.event="pipeline_stats"`. Normalized events
   per minute and `publish_failures` show throughput and errors.
2. Throughput-bound → raise `sizing.normalizer_instances` (or `detector_instances`) and apply. Each normalizer
   instance runs one subscriber process per vCPU.
3. Errors (permissions, quota) → fix the cause; the backlog drains by itself (7-day retention on every subscription).

## Dead letter

Messages land in `dead-letter` after 10 failed deliveries (malformed BigQuery rows, poison messages).

```bash
gcloud pubsub subscriptions pull dead-letter-hold --project <p> --limit 5 --format=json   # inspect (does not ack)
```

The attribute `CloudPubSubDeadLetterSourceSubscription` tells which path failed. After fixing, republish the
payloads to `raw-logs` (they are re-normalized; event IDs are deterministic, so duplicates are harmless).

## Releases

```bash
scripts/build-release.sh 2026.12.1             # tests + images + functions archive (immutable)
# bump release_version in tenants/<name>/terraform.tfvars, PR, merge
gcloud builds triggers run tenant-apply --branch=main --substitutions=_TENANT=<name>,_RECORDS_BUCKET=<records-bucket>
scripts/validate-tenant.sh <name>
```

Rollback = set the previous `release_version` and apply. Cloud Run keeps old revisions; Firestore and
BigQuery schemas are additive only.

## Detection content

* Streaming rules: `libs/socfirst_core/detections/stream/*.yaml`. Every rule must ship `tests.match` and
  `tests.no_match`; the release build fails otherwise.
* Correlation rules: `detections/correlation/*.yaml` (BigQuery SQL, `@start` / `@end` partition filter
  mandatory, `maximum_bytes_billed` enforced).
* Tuning: raise thresholds in `params`, extend `suppress_minutes`, or add `not` clauses for known-good
  principals. Ship as a new release.

## Anomaly model

The `ml-trainer` Cloud Run job runs every Monday 03:00 UTC. It skips until `anomaly.min_training_days`
(default 7) of data exist, then registers `soc-anomaly-detector-<yyyymmddhh>` in the Vertex AI Model Registry
and (with `auto_deploy`) deploys it to endpoint `1001` on `n1-standard-2`, undeploying the previous version.
Scoring runs hourly and is a no-op while no model is deployed. Manual run:
`gcloud run jobs execute ml-trainer --region <region> --project <p>`.
The endpoint costs roughly US$70–100/month while a model is deployed; set `auto_deploy = false` to keep
training without serving.

## Backup and recovery

| Store | Protection | Recovery |
| --- | --- | --- |
| Firestore | PITR (7 days), daily backups 14 days, weekly 14 weeks, delete protection | `gcloud firestore databases restore` |
| BigQuery | 7-day time travel, table deletion protection | `FOR SYSTEM_TIME AS OF` / table snapshot |
| Raw archive (GCS) | Retention lock 90 days, soft delete 7 days, lifecycle to Coldline | replay files into `raw-logs` |
| Pub/Sub | 7-day retention on every subscription | seek to timestamp |
| Configuration | Terraform state (versioned GCS bucket) | `terraform apply` |

## Offboarding a customer

1. Delete their sink / collector / Entra app (customer side).
2. Export what the contract requires (BigQuery export, archive bucket copy).
3. Remove `deletion_policy = "PREVENT"` in a dedicated change, destroy the tenant, then delete the project
   (30-day soft delete). Crypto-shred by destroying the CMEK key versions if the contract requires it.

## Demo tenants

A showcase tenant runs every service on synthetic data: set `demo = { enabled = true }` in its
`terraform.tfvars`. The `demo-traffic` function then publishes realistic records for all sources
(Log Router sink, collector and Defender formats) every 5 minutes, and about twice an hour one attack
scenario that trips a specific detection, which Gemini then triages. Identities use the reserved
`.example` domain, public addresses the RFC 5737 documentation ranges, and every message carries the
Pub/Sub attribute `demo=true`. Never enable demo mode for a real customer.

Bring a demo tenant up (each infrastructure step shows its plan and asks first):

```bash
scripts/demo-up.sh <tenant> <release>        # bootstrap, release, apply, 14-day backfill, train model, status
scripts/demo-status.sh <tenant>              # read-only health check of every service
```

Expected steady state: 7 source types flowing, 14+ days of history, alerts created and triaged by
Gemini within minutes of each attack scenario, and the anomaly model deployed on the tenant endpoint.
Cost of demo mode itself is small (Pub/Sub, BigQuery and Gemini triage of ~50 alerts a day); the
always-on anomaly endpoint (n1-standard-2) is about US$95 a month.
