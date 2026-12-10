# Values from seed.sh (bootstrap/seed.auto.tfvars)
variable "org_id" {
  description = "Numeric organization ID."
  type        = string
}

variable "billing_account" {
  description = "Billing account for platform and tenant projects."
  type        = string
}

variable "region" {
  description = "Default region for platform resources (state and records buckets)."
  type        = string
}

variable "prefix" {
  description = "Short prefix for platform resource names."
  type        = string
}

variable "suffix" {
  description = "Random suffix that keeps global names unique (from seed.sh)."
  type        = string
}

variable "automation_project" {
  description = "Automation project created by seed.sh."
  type        = string
}

variable "state_bucket" {
  description = "Terraform state bucket created by seed.sh."
  type        = string
}

# Operator inputs (bootstrap/terraform.tfvars)
variable "platform_admins" {
  description = "IAM members who operate the platform: impersonate the provisioner, run release builds."
  type        = list(string)

  validation {
    condition     = alltrue([for m in var.platform_admins : can(regex("^(user|group):.+@.+$", m))])
    error_message = "platform_admins entries must be user:<email> or group:<email>."
  }
}

variable "registry_locations" {
  description = "Artifact Registry multi-regions for release images. Tenants pull from the one nearest their region."
  type        = list(string)
  default     = ["asia"]

  validation {
    condition     = alltrue([for l in var.registry_locations : contains(["asia", "europe", "us"], l)])
    error_message = "registry_locations entries must be asia, europe or us."
  }
}

variable "release_bucket_location" {
  description = "Location of the release bucket (function sources, model artifacts)."
  type        = string
  default     = "ASIA"
}

variable "platform_budget_amount" {
  description = "Monthly budget alert for the shared + automation projects, in the billing account currency."
  type        = number
  default     = 800
}
