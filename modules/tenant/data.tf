# ---------------------------------------------------------------------------
# Storage: Firestore (alerts, cases, analyst workflow state, users, audit trail)
# Only the tenant's own service accounts can reach it: client SDK access is denied by rules.
# ---------------------------------------------------------------------------
resource "google_firestore_database" "main" {
  project                           = google_project.tenant.project_id
  name                              = "(default)"
  location_id                       = var.region
  type                              = "FIRESTORE_NATIVE"
  concurrency_mode                  = "OPTIMISTIC"
  app_engine_integration_mode       = "DISABLED"
  point_in_time_recovery_enablement = "POINT_IN_TIME_RECOVERY_ENABLED"
  delete_protection_state           = "DELETE_PROTECTION_ENABLED"
  deletion_policy                   = "ABANDON"

  dynamic "cmek_config" {
    for_each = var.firestore_cmek ? [1] : []
    content {
      kms_key_name = google_kms_crypto_key.cmek.id
    }
  }

  depends_on = [google_project_service.services, google_kms_crypto_key_iam_member.cmek_users]
}

resource "google_firestore_backup_schedule" "daily" {
  project   = google_project.tenant.project_id
  database  = google_firestore_database.main.name
  retention = "1209600s" # 14 days

  daily_recurrence {}
}

resource "google_firestore_backup_schedule" "weekly" {
  project   = google_project.tenant.project_id
  database  = google_firestore_database.main.name
  retention = "8467200s" # 14 weeks

  weekly_recurrence {
    day = "SUNDAY"
  }
}

locals {
  firestore_indexes = {
    alerts_status_last_seen = {
      collection = "alerts"
      fields     = [["status", "ASCENDING"], ["last_seen", "DESCENDING"]]
    }
    alerts_severity_last_seen = {
      collection = "alerts"
      fields     = [["severity", "ASCENDING"], ["last_seen", "DESCENDING"]]
    }
    alerts_status_severity_last_seen = {
      collection = "alerts"
      fields     = [["status", "ASCENDING"], ["severity", "ASCENDING"], ["last_seen", "DESCENDING"]]
    }
    alerts_assignee_last_seen = {
      collection = "alerts"
      fields     = [["assignee", "ASCENDING"], ["last_seen", "DESCENDING"]]
    }
    alerts_assignee_status_last_seen = {
      collection = "alerts"
      fields     = [["assignee", "ASCENDING"], ["status", "ASCENDING"], ["last_seen", "DESCENDING"]]
    }
    cases_status_updated = {
      collection = "cases"
      fields     = [["status", "ASCENDING"], ["updated_at", "DESCENDING"]]
    }
    audit_actor_ts = {
      collection = "audit"
      fields     = [["actor", "ASCENDING"], ["ts", "DESCENDING"]]
    }
  }
}

resource "google_firestore_index" "idx" {
  for_each = local.firestore_indexes

  project    = google_project.tenant.project_id
  database   = google_firestore_database.main.name
  collection = each.value.collection

  dynamic "fields" {
    for_each = each.value.fields
    content {
      field_path = fields.value[0]
      order      = fields.value[1]
    }
  }
}

# Deny-all security rules: browsers never talk to Firestore directly, only through soc-portal.
resource "google_firebaserules_ruleset" "firestore" {
  project = google_project.tenant.project_id

  source {
    files {
      name    = "firestore.rules"
      content = <<-RULES
        rules_version = '2';
        service cloud.firestore {
          match /databases/{database}/documents {
            match /{document=**} {
              allow read, write: if false;
            }
          }
        }
      RULES
    }
  }

  depends_on = [google_firestore_database.main]
}

resource "google_firebaserules_release" "firestore" {
  project      = google_project.tenant.project_id
  name         = "cloud.firestore"
  ruleset_name = google_firebaserules_ruleset.firestore.name

  lifecycle {
    replace_triggered_by = [google_firebaserules_ruleset.firestore]
  }
}

# ---------------------------------------------------------------------------
# AI/ML (Google models only)
# 1. Vertex AI endpoint for the tenant's anomaly model. The weekly ml-trainer job trains on this
#    tenant's own data and deploys to it once anomaly.min_training_days of data exist; until then
#    the endpoint has no deployed model and costs nothing.
# 2. Gemini on Vertex AI is a Google-managed publisher model: nothing to provision. Workloads call
#    it in var.gemini_location with their own service accounts; usage is billed to this project.
# ---------------------------------------------------------------------------
resource "google_vertex_ai_endpoint" "anomaly" {
  project      = google_project.tenant.project_id
  name         = "1001"
  display_name = "soc-anomaly-detector"
  description  = "Per-principal behaviour anomaly model for ${var.customer_display_name}"
  location     = local.vertex_location
  region       = local.vertex_location
  labels       = local.labels

  depends_on = [google_project_service.services]
}
