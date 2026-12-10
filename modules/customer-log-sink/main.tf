# ---------------------------------------------------------------------------
# Flow 1 (runs in the CUSTOMER's organization, applied by the customer or with their delegated access):
# an aggregated organization-level Log Router sink that publishes security-relevant logs from every
# project to the tenant's raw-logs topic in the SecurityOperationCenterFirst partner tenant.
#
# After apply, send the `writer_identity` output to SecurityOperationCenterFirst; it is added to the
# tenant's log_sink_writer_identities so the sink may publish (cross-project IAM on the topic).
# ---------------------------------------------------------------------------
terraform {
  required_version = ">= 1.7.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0"
    }
  }
}

variable "organization_id" {
  description = "Customer organization ID (numeric)."
  type        = string
}

variable "destination_topic" {
  description = "Tenant raw-logs topic, e.g. projects/customer-acme-prod/topics/raw-logs."
  type        = string

  validation {
    condition     = can(regex("^projects/[a-z][a-z0-9-]+/topics/raw-logs$", var.destination_topic))
    error_message = "destination_topic must look like projects/<tenant-project>/topics/raw-logs."
  }
}

variable "sink_name" {
  description = "Sink name in the customer organization."
  type        = string
  default     = "securityoperationcenterfirst-siem"
}

variable "filter" {
  description = "Which logs are sent. Default: every Cloud Audit log, VPC Flow, firewall, Cloud NAT and load balancer request logs, and Cloud SQL warnings."
  type        = string
  default     = <<-EOT
    log_id("cloudaudit.googleapis.com/activity")
    OR log_id("cloudaudit.googleapis.com/data_access")
    OR log_id("cloudaudit.googleapis.com/system_event")
    OR log_id("cloudaudit.googleapis.com/policy")
    OR log_id("compute.googleapis.com/vpc_flows")
    OR log_id("compute.googleapis.com/firewall")
    OR log_id("compute.googleapis.com/nat_flows")
    OR log_id("requests")
    OR (resource.type="cloudsql_database" AND severity>=WARNING)
  EOT
}

variable "exclusions" {
  description = <<-EOT
    High-volume, low-signal entries dropped before export (saves Pub/Sub, BigQuery and storage cost).
    Review with the customer: every exclusion is a blind spot.
  EOT
  type = map(object({
    description = string
    filter      = string
  }))
  default = {
    gke-system-reads = {
      description = "Kubernetes get/list/watch calls made by system components"
      filter      = "protoPayload.serviceName=\"k8s.io\" AND protoPayload.methodName=~\"\\.(get|list|watch)$\" AND protoPayload.authenticationInfo.principalEmail=~\"^system:\""
    }
    monitoring-reads = {
      description = "Cloud Monitoring / Logging read APIs (dashboards, agents)"
      filter      = "log_id(\"cloudaudit.googleapis.com/data_access\") AND protoPayload.serviceName=(\"monitoring.googleapis.com\" OR \"logging.googleapis.com\") AND protoPayload.methodName=~\"(List|Get|Query|Read)\""
    }
    bigquery-job-polling = {
      description = "BigQuery job status polling and table metadata reads by service accounts"
      filter      = "log_id(\"cloudaudit.googleapis.com/data_access\") AND protoPayload.serviceName=\"bigquery.googleapis.com\" AND protoPayload.methodName=(\"jobservice.getqueryresults\" OR \"google.cloud.bigquery.v2.JobService.GetQueryResults\" OR \"google.cloud.bigquery.v2.TableService.GetTable\") AND protoPayload.authenticationInfo.principalEmail=~\"gserviceaccount\\.com$\""
    }
  }
}

resource "google_logging_organization_sink" "siem" {
  name             = var.sink_name
  org_id           = var.organization_id
  destination      = "pubsub.googleapis.com/${var.destination_topic}"
  filter           = trimspace(var.filter)
  include_children = true
  description      = "Security logs exported to SecurityOperationCenterFirst"

  dynamic "exclusions" {
    for_each = var.exclusions
    content {
      name        = exclusions.key
      description = exclusions.value.description
      filter      = exclusions.value.filter
    }
  }
}

output "writer_identity" {
  description = "Send this to SecurityOperationCenterFirst (tenant log_sink_writer_identities)."
  value       = google_logging_organization_sink.siem.writer_identity
}
