output "project_id" {
  description = "Tenant project ID."
  value       = google_project.tenant.project_id
}

output "project_number" {
  description = "Tenant project number."
  value       = google_project.tenant.number
}

output "billing_account" {
  description = "Billing account the project is linked to."
  value       = google_project.tenant.billing_account
}

output "region" {
  description = "Region of every regional resource (customer data at rest stays here)."
  value       = var.region
}

output "release_version" {
  description = "Platform release deployed to this tenant."
  value       = var.release_version
}

output "portal_url" {
  description = "SOC portal URL (web app and API, behind Cloud Load Balancing + Cloud Armor)."
  value       = "https://${local.hostname}"
}

output "portal_hostname" {
  description = "SOC portal hostname."
  value       = local.hostname
}

output "lb_ip" {
  description = "Global IP address of the load balancer."
  value       = google_compute_global_address.portal.address
}

output "ssl_certificate" {
  description = "Google-managed certificate name."
  value       = google_compute_managed_ssl_certificate.portal.name
}

output "armor_policy" {
  description = "Cloud Armor policy name."
  value       = google_compute_security_policy.edge.name
}

output "backend_service" {
  description = "Load balancer backend service name."
  value       = google_compute_backend_service.portal.name
}

output "raw_logs_topic" {
  description = "Pub/Sub topic every log source publishes to (flows 1-3)."
  value       = google_pubsub_topic.t["raw_logs"].id
}

output "normalized_topic" {
  description = "Pub/Sub topic of normalized events."
  value       = google_pubsub_topic.t["normalized"].id
}

output "alerts_topic" {
  description = "Pub/Sub topic of alert snapshots."
  value       = google_pubsub_topic.t["alerts"].id
}

output "functions" {
  description = "Cloud Functions deployed for this tenant."
  value       = [for f in google_cloudfunctions2_function.fn : f.name]
}

output "worker_pools" {
  description = "Cloud Run worker pools of the ingestion and detection pipeline."
  value       = [for w in google_cloud_run_v2_worker_pool.pipeline : w.name]
}

output "run_portal" {
  description = "Cloud Run service of the SOC portal."
  value       = google_cloud_run_v2_service.portal.name
}

output "firestore_database" {
  description = "Firestore database."
  value       = google_firestore_database.main.name
}

output "bq_events_table" {
  description = "BigQuery table of normalized events."
  value       = "${google_project.tenant.project_id}.${google_bigquery_dataset.events.dataset_id}.${google_bigquery_table.events.table_id}"
}

output "bq_alerts_table" {
  description = "BigQuery table of alert snapshots."
  value       = "${google_project.tenant.project_id}.${google_bigquery_dataset.detections.dataset_id}.${google_bigquery_table.alerts.table_id}"
}

output "raw_archive_bucket" {
  description = "Raw-log archive bucket."
  value       = google_storage_bucket.raw_archive.name
}

output "landing_bucket" {
  description = "Bulk upload bucket for the on-prem collector."
  value       = google_storage_bucket.landing.name
}

output "models_bucket" {
  description = "Anomaly model artifacts bucket."
  value       = google_storage_bucket.models.name
}

output "vertex_endpoint_id" {
  description = "Numeric Vertex AI endpoint ID."
  value       = google_vertex_ai_endpoint.anomaly.name
}

output "vertex_location" {
  description = "Region of the Vertex AI custom-model endpoint."
  value       = local.vertex_location
}

output "gemini" {
  description = "Gemini models and location."
  value = {
    model           = var.gemini_model
    reasoning_model = var.gemini_reasoning_model
    location        = var.gemini_location
  }
}

output "registry" {
  description = "Artifact Registry path the tenant pulls images from."
  value       = local.registry
}

output "firebase_web_app_id" {
  description = "Firebase web app ID."
  value       = google_firebase_web_app.portal.app_id
}

output "collector" {
  description = "Flow 2: what the on-prem collector needs (service account and WIF pool)."
  value = {
    service_account = google_service_account.sa["collector"].email
    wif_pool        = google_iam_workload_identity_pool.collectors.name
    x509_provider   = try(google_iam_workload_identity_pool_provider.x509[0].name, null)
    oidc_provider   = try(google_iam_workload_identity_pool_provider.oidc[0].name, null)
  }
}

output "defender" {
  description = "Flow 3: values the customer's Entra ID app registration federated credential needs."
  value = {
    google_service_account = google_service_account.sa["fn-defender"].email
    federated_subject      = google_service_account.sa["fn-defender"].unique_id
    federated_issuer       = "https://accounts.google.com"
    federated_audience     = "api://AzureADTokenExchange"
  }
}

output "kms_key_id" {
  description = "CMEK key used by Pub/Sub, Cloud Storage, BigQuery, Firestore and Secret Manager."
  value       = google_kms_crypto_key.cmek.id
}
