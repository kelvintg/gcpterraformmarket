# ---------------------------------------------------------------------------
# Backend: Cloud Run worker pools (high-volume, pull-based, instance-billed: no per-request fees)
#   pipeline-normalizer  raw-normalizer subscription  -> parse / normalize -> normalized-events
#   pipeline-detector    detection-stream subscription -> streaming rules -> Firestore alerts -> alerts topic
# Both run the same "pipeline" image with a different ROLE.
# ---------------------------------------------------------------------------
locals {
  common_env = {
    TENANT             = var.tenant_name
    GCP_PROJECT        = google_project.tenant.project_id
    REGION             = var.region
    RELEASE            = var.release_version
    BQ_EVENTS_TABLE    = "${google_project.tenant.project_id}.${google_bigquery_dataset.events.dataset_id}.${google_bigquery_table.events.table_id}"
    BQ_ALERTS_TABLE    = "${google_project.tenant.project_id}.${google_bigquery_dataset.detections.dataset_id}.${google_bigquery_table.alerts.table_id}"
    RAW_TOPIC          = google_pubsub_topic.t["raw_logs"].id
    NORMALIZED_TOPIC   = google_pubsub_topic.t["normalized"].id
    ALERTS_TOPIC       = google_pubsub_topic.t["alerts"].id
    GEMINI_MODEL       = var.gemini_model
    GEMINI_REASONING   = var.gemini_reasoning_model
    GEMINI_LOCATION    = var.gemini_location
    VERTEX_LOCATION    = local.vertex_location
    VERTEX_ENDPOINT_ID = google_vertex_ai_endpoint.anomaly.name
    BUSINESS_TIMEZONE  = var.business_timezone
    PUBSUB_ENDPOINT    = "${var.region}-pubsub.googleapis.com:443"
    LOG_FORMAT         = "json"
  }

  worker_pools = {
    normalizer = {
      sa           = google_service_account.sa["normalizer"].email
      instances    = var.sizing.normalizer_instances
      subscription = google_pubsub_subscription.raw_normalizer.id
    }
    detector = {
      sa           = google_service_account.sa["detector"].email
      instances    = var.sizing.detector_instances
      subscription = google_pubsub_subscription.detection_stream.id
    }
  }
}

resource "google_cloud_run_v2_worker_pool" "pipeline" {
  for_each = local.worker_pools

  project             = google_project.tenant.project_id
  name                = "pipeline-${each.key}"
  location            = var.region
  labels              = local.labels
  deletion_protection = false

  scaling {
    manual_instance_count = each.value.instances
  }

  template {
    service_account = each.value.sa
    labels          = local.labels

    containers {
      image = local.images.pipeline

      resources {
        limits = {
          cpu    = var.sizing.worker_cpu
          memory = var.sizing.worker_memory
        }
      }

      dynamic "env" {
        for_each = merge(local.common_env, {
          ROLE         = each.key
          SUBSCRIPTION = each.value.subscription
          WORKERS      = var.sizing.worker_cpu # one subscriber process per vCPU (os.cpu_count() sees the host)
        })
        content {
          name  = env.key
          value = env.value
        }
      }
    }
  }

  depends_on = [
    google_artifact_registry_repository_iam_member.run_agent_pull,
    google_project_iam_member.runtime,
    google_pubsub_subscription_iam_member.workers,
  ]
}

# ---------------------------------------------------------------------------
# Backend: Cloud Functions (2nd gen) - event-driven and scheduled tasks. One source archive per
# release (functions/soc-functions/<release>.zip in the shared release bucket), one entry point each.
# ---------------------------------------------------------------------------
locals {
  # Demo tenants only: synthetic traffic generator (see variable "demo").
  demo_functions = var.demo.enabled ? {
    "demo-traffic" = {
      entry   = "demo_traffic"
      sa      = "fn-demo"
      trigger = "http"
      memory  = "1Gi"
      cpu     = "1"
      timeout = 540 # a 14-day backfill publishes ~30k records in one call
      max     = 1
      env = {
        DEMO_EVERY_MINUTES      = tostring(var.demo.every_minutes)
        DEMO_ATTACK_PROBABILITY = tostring(var.demo.attack_probability)
      }
    }
  } : {}

  functions = merge({
    "correlation-rules" = {
      entry   = "correlation_rules"
      sa      = "fn-correlation"
      trigger = "http"
      memory  = "1Gi"
      cpu     = "1"
      timeout = 540
      max     = 1
      env     = { LOOKBACK_MINUTES = "15", BQ_MAX_BYTES = tostring(50 * 1024 * 1024 * 1024) }
    }
    "anomaly-scoring" = {
      entry   = "anomaly_scoring"
      sa      = "fn-anomaly"
      trigger = "http"
      memory  = "1Gi"
      cpu     = "1"
      timeout = 540
      max     = 1
      env     = { BQ_MAX_BYTES = tostring(50 * 1024 * 1024 * 1024) }
    }
    "defender-pull" = {
      entry   = "defender_pull"
      sa      = "fn-defender"
      trigger = "http"
      memory  = "512Mi"
      cpu     = "1"
      timeout = 300
      max     = 1
      env = {
        DEFENDER_TENANT_ID = var.defender.entra_tenant_id
        DEFENDER_CLIENT_ID = var.defender.client_id
        DEFENDER_AUTH      = var.defender.auth
        DEFENDER_SECRET    = var.defender.auth == "secret" ? "projects/${google_project.tenant.project_id}/secrets/defender-client-secret/versions/latest" : ""
      }
    }
    "alert-triage" = {
      entry   = "alert_triage"
      sa      = "fn-triage"
      trigger = "alerts"
      memory  = "1Gi"
      cpu     = "1"
      timeout = 300
      max     = 5 # caps concurrent Gemini calls (and spend) during an alert storm
      env     = {}
    }
    "landing-loader" = {
      entry   = "landing_loader"
      sa      = "fn-landing"
      trigger = "landing"
      memory  = "1Gi"
      cpu     = "1"
      timeout = 540
      max     = 10
      env     = { LANDING_BUCKET = google_storage_bucket.landing.name }
    }
  }, local.demo_functions)
}

resource "google_cloudfunctions2_function" "fn" {
  for_each = local.functions

  project  = google_project.tenant.project_id
  name     = each.key
  location = var.region
  labels   = local.labels

  build_config {
    runtime         = "python312"
    entry_point     = each.value.entry
    service_account = google_service_account.sa["fn-build"].id

    source {
      storage_source {
        bucket = var.shared.release_bucket
        object = local.functions_source_object
      }
    }
  }

  service_config {
    available_memory                 = each.value.memory
    available_cpu                    = each.value.cpu
    timeout_seconds                  = each.value.timeout
    min_instance_count               = 0
    max_instance_count               = each.value.max
    max_instance_request_concurrency = 1
    ingress_settings                 = "ALLOW_INTERNAL_ONLY"
    all_traffic_on_latest_revision   = true
    service_account_email            = google_service_account.sa[each.value.sa].email
    environment_variables            = merge(local.common_env, each.value.env)
  }

  dynamic "event_trigger" {
    for_each = each.value.trigger == "alerts" ? [1] : []
    content {
      trigger_region        = var.region
      event_type            = "google.cloud.pubsub.topic.v1.messagePublished"
      pubsub_topic          = google_pubsub_topic.t["alerts"].id
      retry_policy          = "RETRY_POLICY_RETRY"
      service_account_email = google_service_account.sa["eventarc"].email
    }
  }

  dynamic "event_trigger" {
    for_each = each.value.trigger == "landing" ? [1] : []
    content {
      trigger_region        = var.region
      event_type            = "google.cloud.storage.object.v1.finalized"
      retry_policy          = "RETRY_POLICY_RETRY"
      service_account_email = google_service_account.sa["eventarc"].email

      event_filters {
        attribute = "bucket"
        value     = google_storage_bucket.landing.name
      }
    }
  }

  depends_on = [
    google_project_iam_member.runtime,
    google_storage_bucket_iam_member.release_read,
    google_project_iam_member.gcs_agent_pubsub,
  ]
}

# ---------------------------------------------------------------------------
# Schedules (Cloud Scheduler -> internal-only functions / job, OIDC or OAuth authenticated)
# ---------------------------------------------------------------------------
locals {
  function_schedules = merge(
    {
      "correlation-rules" = "*/5 * * * *" # BigQuery correlation rules over the last 15 minutes
      "anomaly-scoring"   = "10 * * * *"  # hourly; no-op until a model is deployed
    },
    var.defender.enabled ? { "defender-pull" = "*/${var.defender.poll_minutes} * * * *" } : {},
    var.demo.enabled ? { "demo-traffic" = "*/${var.demo.every_minutes} * * * *" } : {},
  )
}

resource "google_cloud_scheduler_job" "fn" {
  for_each = local.function_schedules

  project          = google_project.tenant.project_id
  region           = var.region
  name             = each.key
  schedule         = each.value
  time_zone        = "Etc/UTC"
  attempt_deadline = "${local.functions[each.key].timeout}s"

  retry_config {
    retry_count = 0 # the next tick re-covers the window (watermark-based)
  }

  http_target {
    http_method = "POST"
    uri         = google_cloudfunctions2_function.fn[each.key].service_config[0].uri
    body        = base64encode("{}")
    headers = {
      "Content-Type" = "application/json"
    }

    oidc_token {
      service_account_email = google_service_account.sa["scheduler"].email
      audience              = google_cloudfunctions2_function.fn[each.key].service_config[0].uri
    }
  }
}

# Demo tenants only: one-off history backfill for the anomaly model. Functions accept internal
# traffic only, so it runs through Scheduler: gcloud scheduler jobs run demo-backfill (the yearly
# schedule is a placeholder; nothing depends on it firing).
resource "google_cloud_scheduler_job" "demo_backfill" {
  count = var.demo.enabled ? 1 : 0

  project          = google_project.tenant.project_id
  region           = var.region
  name             = "demo-backfill"
  description      = "Run manually: publishes 14 days of synthetic baseline history for the anomaly model"
  schedule         = "0 0 1 1 *"
  time_zone        = "Etc/UTC"
  attempt_deadline = "540s"

  retry_config {
    retry_count = 0
  }

  http_target {
    http_method = "POST"
    uri         = google_cloudfunctions2_function.fn["demo-traffic"].service_config[0].uri
    body        = base64encode(jsonencode({ backfill_days = 14 }))
    headers = {
      "Content-Type" = "application/json"
    }

    oidc_token {
      service_account_email = google_service_account.sa["scheduler"].email
      audience              = google_cloudfunctions2_function.fn["demo-traffic"].service_config[0].uri
    }
  }
}

# ---------------------------------------------------------------------------
# AI/ML: weekly anomaly-model training (Cloud Run job). Builds per-principal hourly features from
# BigQuery, trains an IsolationForest, registers it in the Vertex AI Model Registry and, once enough
# data exists, deploys it to the tenant endpoint.
# ---------------------------------------------------------------------------
resource "google_cloud_run_v2_job" "trainer" {
  project             = google_project.tenant.project_id
  name                = "ml-trainer"
  location            = var.region
  labels              = local.labels
  deletion_protection = false

  template {
    task_count = 1

    template {
      service_account = google_service_account.sa["trainer"].email
      timeout         = "3600s"
      max_retries     = 1

      containers {
        image = local.images.trainer

        resources {
          limits = {
            cpu    = "2"
            memory = "4Gi"
          }
        }

        dynamic "env" {
          for_each = merge(local.common_env, {
            MODEL_BUCKET      = google_storage_bucket.models.name
            MIN_TRAINING_DAYS = tostring(var.anomaly.min_training_days)
            AUTO_DEPLOY       = tostring(var.anomaly.auto_deploy)
            MACHINE_TYPE      = var.anomaly.machine_type
            SERVING_IMAGE     = "${local.registry_location}-docker.pkg.dev/vertex-ai/prediction/sklearn-cpu.1-6:latest"
            BQ_MAX_BYTES      = tostring(200 * 1024 * 1024 * 1024)
          })
          content {
            name  = env.key
            value = env.value
          }
        }
      }
    }
  }

  depends_on = [google_artifact_registry_repository_iam_member.run_agent_pull, google_project_iam_member.runtime]
}

resource "google_cloud_scheduler_job" "trainer" {
  project          = google_project.tenant.project_id
  region           = var.region
  name             = "ml-trainer-weekly"
  schedule         = "0 3 * * 1" # Mondays 03:00 UTC
  time_zone        = "Etc/UTC"
  attempt_deadline = "180s"

  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/projects/${google_project.tenant.project_id}/locations/${var.region}/jobs/${google_cloud_run_v2_job.trainer.name}:run"

    oauth_token {
      service_account_email = google_service_account.sa["scheduler"].email
      scope                 = "https://www.googleapis.com/auth/cloud-platform"
    }
  }
}
