# ---------------------------------------------------------------------------
# CI identities
#   tf-tenant-provisioner  creates and manages tenant projects (impersonated by Cloud Build and by
#                          platform admins for local runs; no keys exist for it)
#   release-builder        builds images and release artifacts in the shared project
# ---------------------------------------------------------------------------
resource "google_service_account" "provisioner" {
  project      = google_project.automation.project_id
  account_id   = "tf-tenant-provisioner"
  display_name = "Terraform tenant provisioner"
  description  = "Creates SecurityOperationCenterFirst tenant projects. Impersonation only, no keys."
}

resource "google_service_account" "release_builder" {
  project      = google_project.shared.project_id
  account_id   = "release-builder"
  display_name = "Release builder"
  description  = "Cloud Build identity that builds and publishes platform releases."

  depends_on = [google_project_service.shared]
}

# --- provisioner: full control inside Tenants > Production only ---
resource "google_folder_iam_member" "provisioner" {
  for_each = toset([
    "roles/owner",
    "roles/resourcemanager.projectCreator",
    "roles/resourcemanager.projectDeleter",
    "roles/firebase.admin",
  ])

  folder = google_folder.tenants_prod.name
  role   = each.value
  member = google_service_account.provisioner.member
}

resource "google_billing_account_iam_member" "provisioner" {
  for_each = toset([
    "roles/billing.user",         # link tenant projects to the billing account
    "roles/billing.costsManager", # per-tenant budgets
  ])

  billing_account_id = var.billing_account
  role               = each.value
  member             = google_service_account.provisioner.member
}

resource "google_project_iam_member" "provisioner_automation" {
  for_each = toset([
    "roles/serviceusage.serviceUsageConsumer", # quota project for client-based APIs
    "roles/cloudbuild.builds.builder",
    "roles/logging.logWriter",
  ])

  project = google_project.automation.project_id
  role    = each.value
  member  = google_service_account.provisioner.member
}

resource "google_storage_bucket_iam_member" "provisioner_state" {
  for_each = {
    state   = google_storage_bucket.state.name
    records = google_storage_bucket.records.name
  }

  bucket = each.value
  role   = "roles/storage.objectAdmin"
  member = google_service_account.provisioner.member
}

# Tenant projects grant their own service agents read access to images and function sources.
resource "google_artifact_registry_repository_iam_member" "provisioner" {
  for_each = google_artifact_registry_repository.images

  project    = each.value.project
  location   = each.value.location
  repository = each.value.repository_id
  role       = "roles/artifactregistry.admin"
  member     = google_service_account.provisioner.member
}

resource "google_storage_bucket_iam_member" "provisioner_releases" {
  bucket = google_storage_bucket.releases.name
  role   = "roles/storage.admin"
  member = google_service_account.provisioner.member
}

# --- release builder ---
resource "google_project_iam_member" "release_builder" {
  for_each = toset([
    "roles/cloudbuild.builds.builder",
    "roles/logging.logWriter",
  ])

  project = google_project.shared.project_id
  role    = each.value
  member  = google_service_account.release_builder.member
}

resource "google_artifact_registry_repository_iam_member" "release_builder" {
  for_each = google_artifact_registry_repository.images

  project    = each.value.project
  location   = each.value.location
  repository = each.value.repository_id
  role       = "roles/artifactregistry.writer"
  member     = google_service_account.release_builder.member
}

resource "google_storage_bucket_iam_member" "release_builder" {
  bucket = google_storage_bucket.releases.name
  role   = "roles/storage.objectAdmin"
  member = google_service_account.release_builder.member
}

# --- platform admins: impersonate the CI identities, run release builds ---
resource "google_service_account_iam_member" "admins_impersonate_provisioner" {
  for_each = toset(var.platform_admins)

  service_account_id = google_service_account.provisioner.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = each.value
}

resource "google_service_account_iam_member" "admins_use_release_builder" {
  for_each = toset(var.platform_admins)

  service_account_id = google_service_account.release_builder.name
  role               = "roles/iam.serviceAccountUser"
  member             = each.value
}

resource "google_project_iam_member" "admins_shared" {
  for_each = { for p in setproduct(var.platform_admins, ["roles/cloudbuild.builds.editor", "roles/serviceusage.serviceUsageConsumer", "roles/viewer"]) : "${p[0]}|${p[1]}" => { member = p[0], role = p[1] } }

  project = google_project.shared.project_id
  role    = each.value.role
  member  = each.value.member
}
