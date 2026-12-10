# ---------------------------------------------------------------------------
# Flow 3 fallback: Entra ID client secret for the Graph Security API, only when the customer
# cannot use federated credentials (defender.auth = "secret"). The secret VALUE is never in
# Terraform: the onboarding engineer adds it with
#   gcloud secrets versions add defender-client-secret --project <project> --data-file=-
# ---------------------------------------------------------------------------
resource "google_secret_manager_secret" "defender" {
  count = var.defender.auth == "secret" ? 1 : 0

  project   = google_project.tenant.project_id
  secret_id = "defender-client-secret"
  labels    = local.labels

  replication {
    user_managed {
      replicas {
        location = var.region
        customer_managed_encryption {
          kms_key_name = google_kms_crypto_key.cmek.id
        }
      }
    }
  }

  depends_on = [google_kms_crypto_key_iam_member.cmek_users]
}

resource "google_secret_manager_secret_iam_member" "defender" {
  count = var.defender.auth == "secret" ? 1 : 0

  project   = google_project.tenant.project_id
  secret_id = google_secret_manager_secret.defender[0].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.sa["fn-defender"].member
}
