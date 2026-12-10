locals {
  project_id = var.project_id != "" ? var.project_id : "customer-${var.tenant_name}-prod"

  labels = merge({
    tenant            = var.tenant_name
    env               = "prod"
    product           = "securityoperationcenterfirst"
    managed-by        = "terraform"
    marketplace-order = var.marketplace_order_id
  }, var.labels)

  # Pull images from the Artifact Registry multi-region nearest the tenant region.
  geography = split("-", var.region)[0]
  registry_location = var.shared.registry_location != "" ? var.shared.registry_location : lookup({
    us           = "us"
    northamerica = "us"
    southamerica = "us"
    europe       = "europe"
    me           = "europe"
    africa       = "europe"
    asia         = "asia"
    australia    = "asia"
  }, local.geography, "us")
  registry = "${local.registry_location}-docker.pkg.dev/${var.shared.project}/${var.shared.registry_repo}"

  images = {
    pipeline = "${local.registry}/pipeline:${var.release_version}"
    portal   = "${local.registry}/portal:${var.release_version}"
    trainer  = "${local.registry}/ml-trainer:${var.release_version}"
  }
  functions_source_object = "functions/soc-functions/${var.release_version}.zip"

  vertex_location = var.vertex_location != "" ? var.vertex_location : var.region

  # Portal hostname: soc.<tenant>.<base_domain>, or <tenant>.<a-b-c-d>.sslip.io when no domain is set.
  hostname = var.base_domain != "" ? "soc.${var.tenant_name}.${var.base_domain}" : "${var.tenant_name}.${replace(google_compute_global_address.portal.address, ".", "-")}.sslip.io"

  services = [
    "aiplatform.googleapis.com",
    "apikeys.googleapis.com",
    "artifactregistry.googleapis.com",
    "bigquery.googleapis.com",
    "bigquerystorage.googleapis.com",
    "cloudbuild.googleapis.com",
    "cloudfunctions.googleapis.com",
    "cloudkms.googleapis.com",
    "cloudscheduler.googleapis.com",
    "compute.googleapis.com",
    "eventarc.googleapis.com",
    "firebase.googleapis.com",
    "firebaserules.googleapis.com",
    "firestore.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "identitytoolkit.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "pubsub.googleapis.com",
    "run.googleapis.com",
    "secretmanager.googleapis.com",
    "securetoken.googleapis.com",
    "storage.googleapis.com",
    "sts.googleapis.com",
  ]
}

# One dedicated project per customer in SecurityOperationCenterFirst > Tenants > Production.
resource "google_project" "tenant" {
  project_id          = local.project_id
  name                = local.project_id
  folder_id           = var.tenants_folder_id
  billing_account     = var.billing_account
  auto_create_network = false
  labels              = local.labels
  deletion_policy     = "PREVENT"
}

resource "google_project_service" "services" {
  for_each = toset(local.services)

  project                    = google_project.tenant.project_id
  service                    = each.value
  disable_on_destroy         = false
  disable_dependent_services = false
}

# Admin Activity is always on; add admin reads everywhere and data reads for secrets and keys.
resource "google_project_iam_audit_config" "all" {
  project = google_project.tenant.project_id
  service = "allServices"

  audit_log_config {
    log_type = "ADMIN_READ"
  }
}

resource "google_project_iam_audit_config" "secrets" {
  project = google_project.tenant.project_id
  service = "secretmanager.googleapis.com"

  audit_log_config {
    log_type = "DATA_READ"
  }
}
