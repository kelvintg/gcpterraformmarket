# ---------------------------------------------------------------------------
# Frontend: Cloud Run "soc-portal" serves the analyst web app AND its API on one origin.
# It has no public URL: default *.run.app URL disabled, ingress = load balancer only (flow 4:
# analysts -> Cloud Load Balancing + Cloud Armor -> soc-portal). Every API request is authenticated
# by the app itself with Firebase Authentication ID tokens (TOTP MFA enforced).
# ---------------------------------------------------------------------------
resource "google_cloud_run_v2_service" "portal" {
  project              = google_project.tenant.project_id
  name                 = "soc-portal"
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  invoker_iam_disabled = true # no allUsers binding needed; reachable only through the LB
  default_uri_disabled = true
  deletion_protection  = false
  labels               = local.labels

  template {
    service_account                  = google_service_account.sa["portal"].email
    max_instance_request_concurrency = 80
    timeout                          = "120s"
    labels                           = local.labels

    scaling {
      min_instance_count = var.sizing.portal_min_instances
      max_instance_count = var.sizing.portal_max_instances
    }

    containers {
      image = local.images.portal

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "1Gi"
        }
        cpu_idle          = true
        startup_cpu_boost = true
      }

      startup_probe {
        http_get {
          path = "/healthz"
        }
        period_seconds    = 3
        failure_threshold = 10
      }

      liveness_probe {
        http_get {
          path = "/healthz"
        }
        period_seconds = 30
      }

      dynamic "env" {
        for_each = merge(local.common_env, {
          PUBLIC_HOSTNAME      = local.hostname
          REQUIRE_MFA          = tostring(var.require_mfa)
          FIREBASE_API_KEY     = google_apikeys_key.portal.key_string
          FIREBASE_AUTH_DOMAIN = "${google_project.tenant.project_id}.firebaseapp.com"
          FIREBASE_APP_ID      = google_firebase_web_app.portal.app_id
          CUSTOMER_NAME        = var.customer_display_name
          BQ_MAX_BYTES         = tostring(20 * 1024 * 1024 * 1024)
        })
        content {
          name  = env.key
          value = env.value
        }
      }
    }
  }

  depends_on = [google_artifact_registry_repository_iam_member.run_agent_pull, google_project_iam_member.runtime]
}

# ---------------------------------------------------------------------------
# Firebase: Authentication (Identity Platform) for analyst sign-in.
#   - email + password, self sign-up disabled (admins invite analysts from the portal)
#   - TOTP second factor; the API rejects tokens without it when require_mfa = true
#   - customer SSO (SAML / OIDC with Entra ID or Google Workspace) is added during onboarding
# ---------------------------------------------------------------------------
resource "google_firebase_project" "tenant" {
  provider = google-beta
  project  = google_project.tenant.project_id

  depends_on = [google_project_service.services]
}

# Browser key restricted to the portal origin and the two Firebase Auth APIs.
resource "google_apikeys_key" "portal" {
  project      = google_project.tenant.project_id
  name         = "soc-portal-web"
  display_name = "SOC portal (browser, Firebase Auth only)"

  restrictions {
    browser_key_restrictions {
      allowed_referrers = [
        "https://${local.hostname}/*",
        "https://${google_project.tenant.project_id}.firebaseapp.com/*", # Firebase Auth email-action handler
      ]
    }
    api_targets {
      service = "identitytoolkit.googleapis.com"
    }
    api_targets {
      service = "securetoken.googleapis.com"
    }
  }

  depends_on = [google_project_service.services]
}

resource "google_firebase_web_app" "portal" {
  provider        = google-beta
  project         = google_project.tenant.project_id
  display_name    = "SOC portal (${var.tenant_name})"
  api_key_id      = google_apikeys_key.portal.uid
  deletion_policy = "DELETE"

  depends_on = [google_firebase_project.tenant]
}

resource "google_identity_platform_config" "auth" {
  project                    = google_project.tenant.project_id
  autodelete_anonymous_users = true
  authorized_domains = [
    local.hostname,
    "${google_project.tenant.project_id}.firebaseapp.com",
  ]

  sign_in {
    allow_duplicate_emails = false

    email {
      enabled           = true
      password_required = true
    }

    phone_number {
      enabled            = false
      test_phone_numbers = {}
    }
  }

  mfa {
    state = "ENABLED"

    provider_configs {
      state = "ENABLED"
      totp_provider_config {
        adjacent_intervals = 1
      }
    }
  }

  client {
    permissions {
      disabled_user_signup   = true
      disabled_user_deletion = true
    }
  }

  monitoring {
    request_logging {
      enabled = true
    }
  }

  depends_on = [google_firebase_project.tenant]
}
