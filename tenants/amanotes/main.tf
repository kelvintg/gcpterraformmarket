# Root configuration for ONE SecurityOperationCenterFirst tenant.
# Generated from tenants/_template by scripts/new-tenant.sh. Edit only terraform.tfvars in generated copies.

terraform {
  required_version = ">= 1.7.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 8.12"
    }
  }
}

# Credentials: always the tf-tenant-provisioner service account (Cloud Build runs as it; for a local
# run set GOOGLE_IMPERSONATE_SERVICE_ACCOUNT to it). Its home project (automation) is the quota project.
provider "google" {
  region = var.region
}

provider "google-beta" {
  region = var.region
}

variable "tenant_name" { type = string }
variable "project_id" {
  type    = string
  default = ""
}
variable "customer_display_name" { type = string }
variable "marketplace_order_id" { type = string }
variable "billing_account" { type = string }
variable "tenants_folder_id" { type = string }
variable "region" { type = string }
variable "release_version" { type = string }
variable "shared" {
  type = object({
    project           = string
    registry_repo     = optional(string, "socfirst")
    registry_location = optional(string, "")
    release_bucket    = string
  })
}
variable "base_domain" {
  type    = string
  default = ""
}
variable "dns_zone" {
  type = object({
    project = string
    name    = string
  })
  default = null
}
variable "business_timezone" {
  type    = string
  default = "UTC"
}
variable "monthly_budget_amount" {
  type    = number
  default = 0
}
variable "gemini_model" {
  type    = string
  default = "gemini-3.8-flash"
}
variable "gemini_reasoning_model" {
  type    = string
  default = "gemini-4-argon"
}
variable "gemini_location" {
  type    = string
  default = "global"
}
variable "vertex_location" {
  type    = string
  default = ""
}
variable "anomaly" {
  type    = any
  default = {}
}
variable "demo" {
  type    = any
  default = {}
}
variable "hot_retention_days" {
  type    = number
  default = 90
}
variable "archive_retention_days" {
  type    = number
  default = 365
}
variable "sizing" {
  type    = any
  default = {}
}
variable "allowed_source_ranges" {
  type    = list(string)
  default = []
}
variable "allowed_countries" {
  type    = list(string)
  default = []
}
variable "require_mfa" {
  type    = bool
  default = true
}
variable "log_sink_writer_identities" {
  type    = list(string)
  default = []
}
variable "collector_federation" {
  type    = any
  default = {}
}
variable "defender" {
  type    = any
  default = {}
}
variable "ops_members" {
  type    = list(string)
  default = []
}
variable "alert_emails" {
  type    = list(string)
  default = []
}
variable "notification_channels" {
  type    = list(string)
  default = []
}

module "tenant" {
  source = "../../modules/tenant"

  tenant_name           = var.tenant_name
  project_id            = var.project_id
  customer_display_name = var.customer_display_name
  marketplace_order_id  = var.marketplace_order_id
  billing_account       = var.billing_account
  tenants_folder_id     = var.tenants_folder_id
  region                = var.region
  release_version       = var.release_version
  shared                = var.shared
  base_domain           = var.base_domain
  dns_zone              = var.dns_zone
  monthly_budget_amount = var.monthly_budget_amount
  business_timezone     = var.business_timezone

  gemini_model           = var.gemini_model
  gemini_reasoning_model = var.gemini_reasoning_model
  gemini_location        = var.gemini_location
  vertex_location        = var.vertex_location
  anomaly                = var.anomaly
  demo                   = var.demo

  hot_retention_days     = var.hot_retention_days
  archive_retention_days = var.archive_retention_days
  sizing                 = var.sizing
  allowed_source_ranges  = var.allowed_source_ranges
  allowed_countries      = var.allowed_countries
  require_mfa            = var.require_mfa

  log_sink_writer_identities = var.log_sink_writer_identities
  collector_federation       = var.collector_federation
  defender                   = var.defender

  ops_members           = var.ops_members
  alert_emails          = var.alert_emails
  notification_channels = var.notification_channels
}

output "tenant" {
  description = "Everything the release pipeline, validation and the tenant register need."
  value = {
    project_id         = module.tenant.project_id
    project_number     = module.tenant.project_number
    billing_account    = module.tenant.billing_account
    region             = module.tenant.region
    release_version    = module.tenant.release_version
    portal_url         = module.tenant.portal_url
    portal_hostname    = module.tenant.portal_hostname
    lb_ip              = module.tenant.lb_ip
    ssl_certificate    = module.tenant.ssl_certificate
    armor_policy       = module.tenant.armor_policy
    backend_service    = module.tenant.backend_service
    raw_logs_topic     = module.tenant.raw_logs_topic
    normalized_topic   = module.tenant.normalized_topic
    alerts_topic       = module.tenant.alerts_topic
    functions          = module.tenant.functions
    worker_pools       = module.tenant.worker_pools
    run_portal         = module.tenant.run_portal
    firestore_database = module.tenant.firestore_database
    bq_events_table    = module.tenant.bq_events_table
    bq_alerts_table    = module.tenant.bq_alerts_table
    raw_archive_bucket = module.tenant.raw_archive_bucket
    landing_bucket     = module.tenant.landing_bucket
    models_bucket      = module.tenant.models_bucket
    vertex_endpoint_id = module.tenant.vertex_endpoint_id
    vertex_location    = module.tenant.vertex_location
    gemini             = module.tenant.gemini
    registry           = module.tenant.registry
    collector          = module.tenant.collector
    defender           = module.tenant.defender
    kms_key_id         = module.tenant.kms_key_id
  }
}
