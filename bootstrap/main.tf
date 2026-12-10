# ---------------------------------------------------------------------------
# SecurityOperationCenterFirst platform bootstrap (run once per organization).
#
#   Organization
#   └── SecurityOperationCenterFirst
#       ├── Platform              socf-automation-<sfx> (CI identity, state), socf-shared-<sfx> (images, releases)
#       └── Tenants
#           └── Production        customer-<name>-prod, one project per customer (tenant module)
#
# Prerequisite: bootstrap/seed.sh (creates the automation project and the state bucket).
# ---------------------------------------------------------------------------
terraform {
  required_version = ">= 1.7.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
  }
}

provider "google" {
  region                = var.region
  billing_project       = var.automation_project
  user_project_override = true
}

locals {
  shared_project = "${var.prefix}-shared-${var.suffix}"
  labels = {
    product    = "securityoperationcenterfirst"
    managed-by = "terraform"
    env        = "platform"
  }
}

# ---------------------------------------------------------------------------
# Folders
# ---------------------------------------------------------------------------
resource "google_folder" "root" {
  display_name        = "SecurityOperationCenterFirst"
  parent              = "organizations/${var.org_id}"
  deletion_protection = true
}

resource "google_folder" "platform" {
  display_name        = "Platform"
  parent              = google_folder.root.name
  deletion_protection = true
}

resource "google_folder" "tenants" {
  display_name        = "Tenants"
  parent              = google_folder.root.name
  deletion_protection = true
}

resource "google_folder" "tenants_prod" {
  display_name        = "Production"
  parent              = google_folder.tenants.name
  deletion_protection = true
}

# ---------------------------------------------------------------------------
# Projects. The automation project and state bucket come from seed.sh and are adopted here.
# ---------------------------------------------------------------------------
import {
  to = google_project.automation
  id = var.automation_project
}

import {
  to = google_storage_bucket.state
  id = "${var.automation_project}/${var.state_bucket}"
}

resource "google_project" "automation" {
  project_id          = var.automation_project
  name                = "SOCFirst automation"
  folder_id           = google_folder.platform.folder_id
  billing_account     = var.billing_account
  auto_create_network = false
  labels              = local.labels
  deletion_policy     = "PREVENT"
}

resource "google_project" "shared" {
  project_id          = local.shared_project
  name                = "SOCFirst shared"
  folder_id           = google_folder.platform.folder_id
  billing_account     = var.billing_account
  auto_create_network = false
  labels              = local.labels
  deletion_policy     = "PREVENT"
}

resource "google_project_service" "shared" {
  for_each = toset([
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com",
    "containerscanning.googleapis.com",
    "iam.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "storage.googleapis.com",
  ])

  project            = google_project.shared.project_id
  service            = each.value
  disable_on_destroy = false
}

# ---------------------------------------------------------------------------
# Terraform state (adopted) and provisioning records
# ---------------------------------------------------------------------------
resource "google_storage_bucket" "state" {
  project                     = google_project.automation.project_id
  name                        = var.state_bucket
  location                    = upper(var.region)
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  labels                      = local.labels

  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition {
      num_newer_versions = 20
      with_state         = "ARCHIVED"
    }
    action {
      type = "Delete"
    }
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_storage_bucket" "records" {
  project                     = google_project.automation.project_id
  name                        = "${var.prefix}-provisioning-records-${var.suffix}"
  location                    = upper(var.region)
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  labels                      = local.labels

  versioning {
    enabled = true
  }
}

# ---------------------------------------------------------------------------
# Shared release artifacts: container images and the release bucket
# ---------------------------------------------------------------------------
resource "google_artifact_registry_repository" "images" {
  for_each = toset(var.registry_locations)

  project       = google_project.shared.project_id
  location      = each.value
  repository_id = "socfirst"
  description   = "SecurityOperationCenterFirst release images (pipeline, portal, ml-trainer, collector)"
  format        = "DOCKER"
  labels        = local.labels

  docker_config {
    immutable_tags = true
  }

  cleanup_policy_dry_run = false
  cleanup_policies {
    id     = "keep-recent-releases"
    action = "KEEP"
    most_recent_versions {
      keep_count = 20
    }
  }
  cleanup_policies {
    id     = "delete-untagged"
    action = "DELETE"
    condition {
      tag_state  = "UNTAGGED"
      older_than = "604800s"
    }
  }

  depends_on = [google_project_service.shared]
}

resource "google_storage_bucket" "releases" {
  project                     = google_project.shared.project_id
  name                        = "${var.prefix}-shared-releases-${var.suffix}"
  location                    = var.release_bucket_location
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  labels                      = local.labels

  versioning {
    enabled = true
  }

  depends_on = [google_project_service.shared]
}

# ---------------------------------------------------------------------------
# Platform budget (shared + automation projects)
# ---------------------------------------------------------------------------
resource "google_billing_budget" "platform" {
  billing_account = var.billing_account
  display_name    = "SOCFirst platform (shared + automation)"

  budget_filter {
    projects = [
      "projects/${google_project.shared.number}",
      "projects/${google_project.automation.number}",
    ]
  }

  amount {
    specified_amount {
      # Currency is the billing account's own currency.
      units = tostring(var.platform_budget_amount)
    }
  }

  threshold_rules {
    threshold_percent = 0.5
  }
  threshold_rules {
    threshold_percent = 0.9
  }
  threshold_rules {
    threshold_percent = 1.0
  }
}
