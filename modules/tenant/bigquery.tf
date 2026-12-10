# ---------------------------------------------------------------------------
# Storage: BigQuery (SIEM data lake), CMEK, in the tenant region
# ---------------------------------------------------------------------------
resource "google_bigquery_dataset" "events" {
  project                         = google_project.tenant.project_id
  dataset_id                      = "soc_events"
  friendly_name                   = "Normalized security events"
  description                     = "Normalized events for ${var.customer_display_name}. Searchable for ${var.hot_retention_days} days; raw logs are archived in Cloud Storage."
  location                        = var.region
  default_partition_expiration_ms = var.hot_retention_days * 86400000
  max_time_travel_hours           = 168
  delete_contents_on_destroy      = false
  labels                          = local.labels

  default_encryption_configuration {
    kms_key_name = google_kms_crypto_key.cmek.id
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_users]
}

resource "google_bigquery_dataset" "detections" {
  project                    = google_project.tenant.project_id
  dataset_id                 = "soc_detections"
  friendly_name              = "Detections and alert history"
  description                = "Alert history and analyst actions for ${var.customer_display_name}."
  location                   = var.region
  max_time_travel_hours      = 168
  delete_contents_on_destroy = false
  labels                     = local.labels

  default_encryption_configuration {
    kms_key_name = google_kms_crypto_key.cmek.id
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_users]
}

resource "google_bigquery_table" "events" {
  project             = google_project.tenant.project_id
  dataset_id          = google_bigquery_dataset.events.dataset_id
  table_id            = "events"
  description         = "Normalized events written by the events-to-bigquery Pub/Sub subscription."
  schema              = file("${path.module}/schemas/events.json")
  clustering          = ["source_type", "category", "principal_user", "src_ip"]
  deletion_protection = true
  labels              = local.labels

  encryption_configuration {
    kms_key_name = google_kms_crypto_key.cmek.id
  }

  time_partitioning {
    type          = "DAY"
    field         = "event_time"
    expiration_ms = var.hot_retention_days * 86400000
  }

  # Every query must name a time range: protects the tenant from accidental full scans.
  require_partition_filter = true
}

resource "google_bigquery_table" "alerts" {
  project             = google_project.tenant.project_id
  dataset_id          = google_bigquery_dataset.detections.dataset_id
  table_id            = "alerts"
  description         = "Append-only alert snapshots (every create, analyst update and AI triage)."
  schema              = file("${path.module}/schemas/alerts.json")
  clustering          = ["rule_id", "severity", "status"]
  deletion_protection = true
  labels              = local.labels

  encryption_configuration {
    kms_key_name = google_kms_crypto_key.cmek.id
  }

  time_partitioning {
    type  = "DAY"
    field = "updated_at"
  }
}

resource "google_bigquery_table" "alerts_current" {
  project             = google_project.tenant.project_id
  dataset_id          = google_bigquery_dataset.detections.dataset_id
  table_id            = "alerts_current"
  description         = "Latest snapshot of every alert from the last 400 days (reporting, MTTR metrics)."
  deletion_protection = false
  labels              = local.labels

  view {
    use_legacy_sql = false
    query          = <<-SQL
      SELECT * EXCEPT (rn)
      FROM (
        SELECT *, ROW_NUMBER() OVER (PARTITION BY alert_id ORDER BY updated_at DESC) AS rn
        FROM `${google_project.tenant.project_id}.${google_bigquery_dataset.detections.dataset_id}.${google_bigquery_table.alerts.table_id}`
        WHERE updated_at > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 400 DAY)
      )
      WHERE rn = 1
    SQL
  }
}
