# ---------------------------------------------------------------------------
# Ingestion: Cloud Pub/Sub
#
#   flow 1  customer Log Router sink ─┐
#   flow 2  on-prem Log Collector  ───┼─► raw-logs ─┬─► raw-archive        (GCS subscription, Avro, no compute)
#   flow 3  Defender pull function ───┘             └─► raw-normalizer     (pull) ─► normalizer worker pool
#                                                                                        │
#                         normalized-events ◄────────────────────────────────────────────┘
#                           ├─► events-to-bigquery (BigQuery subscription → soc_events.events)
#                           └─► detection-stream   (pull, filtered) ─► detector worker pool ─► Firestore alerts
#                                                                                                   │
#                         alerts ◄──────────────────────────────────────────────────────────────────┘
#                           ├─► alerts-to-bigquery (BigQuery subscription → soc_detections.alerts)
#                           └─► alert-triage function (Gemini)
# ---------------------------------------------------------------------------
locals {
  topics = {
    # raw-logs receives from outside Google Cloud regions (customer Log Router sinks, on-prem collectors),
    # so it pins storage to the region without in-transit enforcement. Internal topics enforce both;
    # the platform's own clients use the regional endpoint (PUBSUB_ENDPOINT).
    raw_logs    = { name = "raw-logs", retention = "604800s", in_transit = false }
    normalized  = { name = "normalized-events", retention = "604800s", in_transit = true }
    alerts      = { name = "alerts", retention = "604800s", in_transit = true }
    dead_letter = { name = "dead-letter", retention = "", in_transit = true }
  }
}

resource "google_pubsub_topic" "t" {
  for_each = local.topics

  project                    = google_project.tenant.project_id
  name                       = each.value.name
  message_retention_duration = each.value.retention != "" ? each.value.retention : null
  kms_key_name               = google_kms_crypto_key.cmek.id
  labels                     = local.labels

  message_storage_policy {
    allowed_persistence_regions = [var.region]
    enforce_in_transit          = each.value.in_transit
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_users]
}

# ---------------------------------------------------------------------------
# Subscriptions
# ---------------------------------------------------------------------------
# Immutable raw archive: batched Avro files (data + attributes + publish time), no compute involved.
resource "google_pubsub_subscription" "raw_archive" {
  project = google_project.tenant.project_id
  name    = "raw-archive"
  topic   = google_pubsub_topic.t["raw_logs"].id
  labels  = local.labels

  cloud_storage_config {
    bucket                   = google_storage_bucket.raw_archive.name
    filename_prefix          = "raw/"
    filename_suffix          = ".avro"
    filename_datetime_format = "YYYY-MM-DD/hh_mm_ssZ"
    max_duration             = "300s"
    max_bytes                = 104857600

    avro_config {
      write_metadata = true
    }
  }

  message_retention_duration = "604800s"
  expiration_policy {
    ttl = ""
  }

  depends_on = [google_storage_bucket_iam_member.pubsub_archive]
}

resource "google_pubsub_subscription" "raw_normalizer" {
  project                    = google_project.tenant.project_id
  name                       = "raw-normalizer"
  topic                      = google_pubsub_topic.t["raw_logs"].id
  ack_deadline_seconds       = 60
  message_retention_duration = "604800s"
  labels                     = local.labels

  retry_policy {
    minimum_backoff = "10s"
    maximum_backoff = "600s"
  }

  dead_letter_policy {
    dead_letter_topic     = google_pubsub_topic.t["dead_letter"].id
    max_delivery_attempts = 10
  }

  expiration_policy {
    ttl = ""
  }
}

resource "google_pubsub_subscription" "events_to_bigquery" {
  project = google_project.tenant.project_id
  name    = "events-to-bigquery"
  topic   = google_pubsub_topic.t["normalized"].id
  labels  = local.labels

  bigquery_config {
    table               = "${google_project.tenant.project_id}.${google_bigquery_table.events.dataset_id}.${google_bigquery_table.events.table_id}"
    use_table_schema    = true
    drop_unknown_fields = true
  }

  dead_letter_policy {
    dead_letter_topic     = google_pubsub_topic.t["dead_letter"].id
    max_delivery_attempts = 10
  }

  message_retention_duration = "604800s"
  expiration_policy {
    ttl = ""
  }

  depends_on = [google_bigquery_dataset_iam_member.pubsub_writer]
}

resource "google_pubsub_subscription" "detection_stream" {
  project                    = google_project.tenant.project_id
  name                       = "detection-stream"
  topic                      = google_pubsub_topic.t["normalized"].id
  ack_deadline_seconds       = 60
  message_retention_duration = "604800s"
  filter                     = var.detection_stream_filter
  labels                     = local.labels

  retry_policy {
    minimum_backoff = "10s"
    maximum_backoff = "600s"
  }

  dead_letter_policy {
    dead_letter_topic     = google_pubsub_topic.t["dead_letter"].id
    max_delivery_attempts = 10
  }

  expiration_policy {
    ttl = ""
  }
}

resource "google_pubsub_subscription" "alerts_to_bigquery" {
  project = google_project.tenant.project_id
  name    = "alerts-to-bigquery"
  topic   = google_pubsub_topic.t["alerts"].id
  labels  = local.labels

  bigquery_config {
    table               = "${google_project.tenant.project_id}.${google_bigquery_table.alerts.dataset_id}.${google_bigquery_table.alerts.table_id}"
    use_table_schema    = true
    drop_unknown_fields = true
  }

  dead_letter_policy {
    dead_letter_topic     = google_pubsub_topic.t["dead_letter"].id
    max_delivery_attempts = 10
  }

  expiration_policy {
    ttl = ""
  }

  depends_on = [google_bigquery_dataset_iam_member.pubsub_writer]
}

# Holds undeliverable messages for SRE investigation and replay (scripts/replay-dead-letter.sh).
resource "google_pubsub_subscription" "dead_letter_hold" {
  project                    = google_project.tenant.project_id
  name                       = "dead-letter-hold"
  topic                      = google_pubsub_topic.t["dead_letter"].id
  message_retention_duration = "604800s"
  labels                     = local.labels

  expiration_policy {
    ttl = ""
  }
}

# ---------------------------------------------------------------------------
# Cloud Storage
# ---------------------------------------------------------------------------
# Raw-log archive. A 90-day retention policy makes recent evidence tamper-resistant
# (objects cannot be deleted or overwritten, even by project owners).
resource "google_storage_bucket" "raw_archive" {
  project                     = google_project.tenant.project_id
  name                        = "${local.project_id}-raw-archive"
  location                    = upper(var.region)
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  labels                      = local.labels

  encryption {
    default_kms_key_name = google_kms_crypto_key.cmek.id
  }

  retention_policy {
    retention_period = 7776000 # 90 days
    is_locked        = false
  }

  soft_delete_policy {
    retention_duration_seconds = 604800
  }

  lifecycle_rule {
    condition {
      age                   = 30
      matches_storage_class = ["STANDARD"]
    }
    action {
      type          = "SetStorageClass"
      storage_class = "NEARLINE"
    }
  }

  lifecycle_rule {
    condition {
      age                   = 90
      matches_storage_class = ["NEARLINE"]
    }
    action {
      type          = "SetStorageClass"
      storage_class = "COLDLINE"
    }
  }

  lifecycle_rule {
    condition {
      age = var.archive_retention_days
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_users]
}

# Landing zone for bulk uploads from the on-prem collector (flow 2: backfills, exported EVTX/JSON).
# Each finalized object is split into raw-logs messages by the landing-loader function.
resource "google_storage_bucket" "landing" {
  project                     = google_project.tenant.project_id
  name                        = "${local.project_id}-collector-landing"
  location                    = upper(var.region)
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  labels                      = local.labels

  encryption {
    default_kms_key_name = google_kms_crypto_key.cmek.id
  }

  lifecycle_rule {
    condition {
      age = 7
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_users]
}

# Vertex AI model artifacts trained on this tenant's data.
resource "google_storage_bucket" "models" {
  project                     = google_project.tenant.project_id
  name                        = "${local.project_id}-models"
  location                    = upper(var.region)
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  labels                      = local.labels

  versioning {
    enabled = true
  }

  encryption {
    default_kms_key_name = google_kms_crypto_key.cmek.id
  }

  lifecycle_rule {
    condition {
      num_newer_versions = 10
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_users]
}
