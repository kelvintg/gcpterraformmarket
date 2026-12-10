# ---------------------------------------------------------------------------
# Customer-managed encryption key (CMEK) dedicated to this tenant, in the tenant region.
# Encrypts every customer data store: Pub/Sub topics, Cloud Storage, BigQuery, Firestore, secrets.
# ---------------------------------------------------------------------------
resource "google_kms_key_ring" "tenant" {
  project  = google_project.tenant.project_id
  name     = "kr-${var.tenant_name}"
  location = var.region

  depends_on = [google_project_service.services]
}

resource "google_kms_crypto_key" "cmek" {
  name            = "cmek-${var.tenant_name}"
  key_ring        = google_kms_key_ring.tenant.id
  purpose         = "ENCRYPT_DECRYPT"
  rotation_period = "7776000s" # 90 days
  labels          = local.labels

  lifecycle {
    prevent_destroy = true
  }
}

# ---------------------------------------------------------------------------
# Google-managed service agents that encrypt/decrypt with the key
# ---------------------------------------------------------------------------
data "google_storage_project_service_account" "gcs" {
  project = google_project.tenant.project_id

  depends_on = [google_project_service.services]
}

data "google_bigquery_default_service_account" "bq" {
  project = google_project.tenant.project_id

  depends_on = [google_project_service.services]
}

resource "google_project_service_identity" "agents" {
  provider = google-beta
  for_each = toset([
    "aiplatform.googleapis.com",
    "cloudfunctions.googleapis.com",
    "firestore.googleapis.com",
    "pubsub.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
  ])

  project = google_project.tenant.project_id
  service = each.value

  depends_on = [google_project_service.services]
}

locals {
  agent = {
    # Derived from the project number (stable), not from the data sources: a deferred data-source read
    # would otherwise make these members unknown and force a destroy/create of the key grants.
    gcs           = "serviceAccount:service-${google_project.tenant.number}@gs-project-accounts.iam.gserviceaccount.com"
    bq            = "serviceAccount:bq-${google_project.tenant.number}@bigquery-encryption.iam.gserviceaccount.com"
    aiplatform    = google_project_service_identity.agents["aiplatform.googleapis.com"].member
    gcf           = google_project_service_identity.agents["cloudfunctions.googleapis.com"].member
    firestore     = google_project_service_identity.agents["firestore.googleapis.com"].member
    pubsub        = google_project_service_identity.agents["pubsub.googleapis.com"].member
    run           = google_project_service_identity.agents["run.googleapis.com"].member
    secretmanager = google_project_service_identity.agents["secretmanager.googleapis.com"].member
  }

  cmek_users = merge(
    {
      gcs           = local.agent.gcs
      bq            = local.agent.bq
      pubsub        = local.agent.pubsub
      secretmanager = local.agent.secretmanager
    },
    var.firestore_cmek ? { firestore = local.agent.firestore } : {},
  )
}

resource "google_kms_crypto_key_iam_member" "cmek_users" {
  for_each = local.cmek_users

  crypto_key_id = google_kms_crypto_key.cmek.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = each.value

  # The data sources make sure the Storage and BigQuery service agents exist before they are granted.
  depends_on = [data.google_storage_project_service_account.gcs, data.google_bigquery_default_service_account.bq]
}
