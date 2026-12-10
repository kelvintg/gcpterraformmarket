# ---------------------------------------------------------------------------
# Workload identities: one service account per component, least privilege, no keys
# (key creation is blocked by org policy on the Tenants folder).
# ---------------------------------------------------------------------------
locals {
  service_accounts = merge({
    normalizer       = { id = "wp-normalizer", name = "Worker pool: normalizer" }
    detector         = { id = "wp-detector", name = "Worker pool: streaming detector" }
    portal           = { id = "run-portal", name = "Cloud Run: soc-portal" }
    trainer          = { id = "ml-trainer", name = "Cloud Run job: anomaly model trainer" }
    "fn-build"       = { id = "fn-build", name = "Cloud Functions build" }
    "fn-correlation" = { id = "fn-correlation", name = "Function: correlation-rules" }
    "fn-anomaly"     = { id = "fn-anomaly", name = "Function: anomaly-scoring" }
    "fn-defender"    = { id = "fn-defender", name = "Function: defender-pull (flow 3)" }
    "fn-triage"      = { id = "fn-triage", name = "Function: alert-triage (Gemini)" }
    "fn-landing"     = { id = "fn-landing", name = "Function: landing-loader" }
    eventarc         = { id = "eventarc-trigger", name = "Eventarc triggers" }
    scheduler        = { id = "scheduler-invoker", name = "Cloud Scheduler invoker" }
    collector        = { id = "collector-ingest", name = "On-prem log collector (flow 2, WIF only)" }
    }, var.demo.enabled ? {
    "fn-demo" = { id = "fn-demo", name = "Function: demo-traffic (demo tenants only)" }
  } : {})
}

resource "google_service_account" "sa" {
  for_each = local.service_accounts

  project      = google_project.tenant.project_id
  account_id   = each.value.id
  display_name = each.value.name

  depends_on = [google_project_service.services]
}

# ---------------------------------------------------------------------------
# Project-level roles
# ---------------------------------------------------------------------------
locals {
  telemetry_roles = ["roles/logging.logWriter", "roles/monitoring.metricWriter"]

  runtime_roles = merge({
    normalizer       = local.telemetry_roles
    detector         = concat(local.telemetry_roles, ["roles/datastore.user"])
    portal           = concat(local.telemetry_roles, ["roles/datastore.user", "roles/bigquery.jobUser", "roles/aiplatform.user", "roles/firebaseauth.admin"])
    trainer          = concat(local.telemetry_roles, ["roles/bigquery.jobUser", "roles/aiplatform.user"])
    "fn-build"       = ["roles/cloudbuild.builds.builder"]
    "fn-correlation" = concat(local.telemetry_roles, ["roles/bigquery.jobUser", "roles/datastore.user"])
    "fn-anomaly"     = concat(local.telemetry_roles, ["roles/bigquery.jobUser", "roles/datastore.user", "roles/aiplatform.user"])
    "fn-defender"    = concat(local.telemetry_roles, ["roles/datastore.user"])
    "fn-triage"      = concat(local.telemetry_roles, ["roles/datastore.user", "roles/aiplatform.user", "roles/bigquery.jobUser"])
    "fn-landing"     = local.telemetry_roles
    eventarc         = ["roles/eventarc.eventReceiver"]
  }, var.demo.enabled ? { "fn-demo" = local.telemetry_roles } : {})

  runtime_bindings = merge([
    for sa, roles in local.runtime_roles : {
      for r in roles : "${sa}:${r}" => { member = google_service_account.sa[sa].member, role = r }
    }
  ]...)
}

resource "google_project_iam_member" "runtime" {
  for_each = local.runtime_bindings

  project = google_project.tenant.project_id
  role    = each.value.role
  member  = each.value.member
}

# Eventarc Cloud Storage triggers need the GCS service agent to publish to Pub/Sub.
resource "google_project_iam_member" "gcs_agent_pubsub" {
  project = google_project.tenant.project_id
  role    = "roles/pubsub.publisher"
  member  = local.agent.gcs

  depends_on = [data.google_storage_project_service_account.gcs]
}

# ---------------------------------------------------------------------------
# Pub/Sub
# ---------------------------------------------------------------------------
locals {
  topic_publishers = merge(
    {
      "normalized:normalizer"   = { topic = "normalized", member = google_service_account.sa["normalizer"].member }
      "alerts:detector"         = { topic = "alerts", member = google_service_account.sa["detector"].member }
      "alerts:portal"           = { topic = "alerts", member = google_service_account.sa["portal"].member }
      "alerts:fn-correlation"   = { topic = "alerts", member = google_service_account.sa["fn-correlation"].member }
      "alerts:fn-anomaly"       = { topic = "alerts", member = google_service_account.sa["fn-anomaly"].member }
      "alerts:fn-triage"        = { topic = "alerts", member = google_service_account.sa["fn-triage"].member }
      "raw_logs:fn-defender"    = { topic = "raw_logs", member = google_service_account.sa["fn-defender"].member }
      "raw_logs:fn-landing"     = { topic = "raw_logs", member = google_service_account.sa["fn-landing"].member }
      "raw_logs:collector"      = { topic = "raw_logs", member = google_service_account.sa["collector"].member }
      "dead_letter:pubsubagent" = { topic = "dead_letter", member = local.agent.pubsub }
    },
    # Flow 1: customer Log Router sinks (cross-project / cross-organization).
    { for w in var.log_sink_writer_identities : "raw_logs:sink:${w}" => { topic = "raw_logs", member = w } },
    # Demo tenants only: the synthetic traffic generator.
    var.demo.enabled ? { "raw_logs:fn-demo" = { topic = "raw_logs", member = google_service_account.sa["fn-demo"].member } } : {},
  )
}

resource "google_pubsub_topic_iam_member" "publishers" {
  for_each = local.topic_publishers

  project = google_project.tenant.project_id
  topic   = google_pubsub_topic.t[each.value.topic].name
  role    = "roles/pubsub.publisher"
  member  = each.value.member
}

resource "google_pubsub_subscription_iam_member" "workers" {
  for_each = {
    normalizer = google_pubsub_subscription.raw_normalizer.name
    detector   = google_pubsub_subscription.detection_stream.name
  }

  project      = google_project.tenant.project_id
  subscription = each.value
  role         = "roles/pubsub.subscriber"
  member       = google_service_account.sa[each.key].member
}

# Pub/Sub moves failed messages to dead-letter: it must be able to ack them on the source subscription.
resource "google_pubsub_subscription_iam_member" "dead_letter_source" {
  for_each = {
    raw_normalizer     = google_pubsub_subscription.raw_normalizer.name
    detection_stream   = google_pubsub_subscription.detection_stream.name
    events_to_bigquery = google_pubsub_subscription.events_to_bigquery.name
    alerts_to_bigquery = google_pubsub_subscription.alerts_to_bigquery.name
  }

  project      = google_project.tenant.project_id
  subscription = each.value
  role         = "roles/pubsub.subscriber"
  member       = local.agent.pubsub
}

# ---------------------------------------------------------------------------
# BigQuery
# ---------------------------------------------------------------------------
resource "google_bigquery_dataset_iam_member" "pubsub_writer" {
  for_each = {
    events     = google_bigquery_dataset.events.dataset_id
    detections = google_bigquery_dataset.detections.dataset_id
  }

  project    = google_project.tenant.project_id
  dataset_id = each.value
  role       = "roles/bigquery.dataEditor"
  member     = local.agent.pubsub
}

resource "google_bigquery_dataset_iam_member" "readers" {
  for_each = {
    "events:portal"         = { ds = google_bigquery_dataset.events.dataset_id, sa = "portal" }
    "detections:portal"     = { ds = google_bigquery_dataset.detections.dataset_id, sa = "portal" }
    "events:fn-correlation" = { ds = google_bigquery_dataset.events.dataset_id, sa = "fn-correlation" }
    "events:fn-anomaly"     = { ds = google_bigquery_dataset.events.dataset_id, sa = "fn-anomaly" }
    "events:fn-triage"      = { ds = google_bigquery_dataset.events.dataset_id, sa = "fn-triage" }
    "events:trainer"        = { ds = google_bigquery_dataset.events.dataset_id, sa = "trainer" }
  }

  project    = google_project.tenant.project_id
  dataset_id = each.value.ds
  role       = "roles/bigquery.dataViewer"
  member     = google_service_account.sa[each.value.sa].member
}

# ---------------------------------------------------------------------------
# Cloud Storage
# ---------------------------------------------------------------------------
resource "google_storage_bucket_iam_member" "pubsub_archive" {
  for_each = toset(["roles/storage.objectCreator", "roles/storage.legacyBucketReader"])

  bucket = google_storage_bucket.raw_archive.name
  role   = each.value
  member = local.agent.pubsub
}

resource "google_storage_bucket_iam_member" "tenant_buckets" {
  for_each = {
    "landing:fn-landing" = { bucket = google_storage_bucket.landing.name, role = "roles/storage.objectAdmin", member = google_service_account.sa["fn-landing"].member }
    "landing:collector"  = { bucket = google_storage_bucket.landing.name, role = "roles/storage.objectCreator", member = google_service_account.sa["collector"].member }
    "models:trainer"     = { bucket = google_storage_bucket.models.name, role = "roles/storage.objectAdmin", member = google_service_account.sa["trainer"].member }
    "models:vertex"      = { bucket = google_storage_bucket.models.name, role = "roles/storage.objectViewer", member = local.agent.aiplatform }
  }

  bucket = each.value.bucket
  role   = each.value.role
  member = each.value.member
}

# ---------------------------------------------------------------------------
# Shared platform: images and function sources
# ---------------------------------------------------------------------------
resource "google_artifact_registry_repository_iam_member" "run_agent_pull" {
  project    = var.shared.project
  location   = local.registry_location
  repository = var.shared.registry_repo
  role       = "roles/artifactregistry.reader"
  member     = local.agent.run
}

resource "google_storage_bucket_iam_member" "release_read" {
  for_each = {
    gcf_agent = local.agent.gcf
    fn_build  = google_service_account.sa["fn-build"].member
  }

  bucket = var.shared.release_bucket
  role   = "roles/storage.objectViewer"
  member = each.value
}

# ---------------------------------------------------------------------------
# Invokers
# ---------------------------------------------------------------------------
resource "google_cloud_run_v2_service_iam_member" "fn_invokers" {
  for_each = merge({
    "correlation-rules" = "scheduler"
    "anomaly-scoring"   = "scheduler"
    "defender-pull"     = "scheduler"
    "alert-triage"      = "eventarc"
    "landing-loader"    = "eventarc"
  }, var.demo.enabled ? { "demo-traffic" = "scheduler" } : {})

  project  = google_project.tenant.project_id
  location = var.region
  name     = google_cloudfunctions2_function.fn[each.key].name
  role     = "roles/run.invoker"
  member   = google_service_account.sa[each.value].member
}

resource "google_cloud_run_v2_job_iam_member" "trainer_invoker" {
  project  = google_project.tenant.project_id
  location = var.region
  name     = google_cloud_run_v2_job.trainer.name
  role     = "roles/run.invoker"
  member   = google_service_account.sa["scheduler"].member
}

# ---------------------------------------------------------------------------
# Flow 2: Workload Identity Federation for the on-prem collector (no service account keys).
# ---------------------------------------------------------------------------
resource "google_iam_workload_identity_pool" "collectors" {
  project                   = google_project.tenant.project_id
  workload_identity_pool_id = "collectors"
  display_name              = "On-prem log collectors"
  description               = "SecurityOperationCenterFirst Log Collectors in ${var.customer_display_name} data centers"

  depends_on = [google_project_service.services]
}

resource "google_iam_workload_identity_pool_provider" "x509" {
  count = length(var.collector_federation.x509_trust_anchors_pem) > 0 ? 1 : 0

  project                            = google_project.tenant.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.collectors.workload_identity_pool_id
  workload_identity_pool_provider_id = "x509-ca"
  display_name                       = "Customer CA (mTLS)"
  attribute_mapping = {
    "google.subject" = "assertion.subject.dn.cn"
  }

  x509 {
    trust_store {
      dynamic "trust_anchors" {
        for_each = var.collector_federation.x509_trust_anchors_pem
        content {
          pem_certificate = trust_anchors.value
        }
      }
    }
  }
}

resource "google_iam_workload_identity_pool_provider" "oidc" {
  count = var.collector_federation.oidc_issuer_uri != "" ? 1 : 0

  project                            = google_project.tenant.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.collectors.workload_identity_pool_id
  workload_identity_pool_provider_id = "oidc"
  display_name                       = "Customer IdP (OIDC)"
  attribute_mapping = {
    "google.subject" = "assertion.sub"
  }

  oidc {
    issuer_uri        = var.collector_federation.oidc_issuer_uri
    allowed_audiences = var.collector_federation.oidc_allowed_audiences
  }
}

resource "google_service_account_iam_member" "collector_wif" {
  service_account_id = google_service_account.sa["collector"].name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.collectors.name}/*"
}

# ---------------------------------------------------------------------------
# SecurityOperationCenterFirst SRE: infrastructure read-only, no access to customer data
# (no Firestore documents, BigQuery rows, Pub/Sub messages or Cloud Storage objects).
# ---------------------------------------------------------------------------
locals {
  ops_roles = [
    "roles/browser",
    "roles/monitoring.viewer",
    "roles/logging.viewer",
    "roles/run.viewer",
    "roles/cloudfunctions.viewer",
    "roles/pubsub.viewer",
    "roles/cloudscheduler.viewer",
    "roles/compute.viewer",
    "roles/bigquery.metadataViewer",
    "roles/aiplatform.viewer",
    "roles/cloudkms.viewer",
  ]
}

resource "google_project_iam_member" "ops" {
  for_each = { for p in setproduct(var.ops_members, local.ops_roles) : "${p[0]}|${p[1]}" => { member = p[0], role = p[1] } }

  project = google_project.tenant.project_id
  role    = each.value.role
  member  = each.value.member
}
