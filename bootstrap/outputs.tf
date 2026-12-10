output "platform" {
  description = "Values every tenant configuration needs (scripts/platform-env.sh turns these into tenants/platform.env)."
  value = {
    org_id             = var.org_id
    billing_account    = var.billing_account
    tenants_folder_id  = google_folder.tenants_prod.folder_id
    automation_project = google_project.automation.project_id
    shared_project     = google_project.shared.project_id
    state_bucket       = google_storage_bucket.state.name
    records_bucket     = google_storage_bucket.records.name
    release_bucket     = google_storage_bucket.releases.name
    registry_repo      = "socfirst"
    registry_locations = var.registry_locations
    provisioner_sa     = google_service_account.provisioner.email
    release_builder_sa = google_service_account.release_builder.email
  }
}
