# ---------------------------------------------------------------------------
# Tenant identity
# ---------------------------------------------------------------------------
variable "tenant_name" {
  description = "Short customer slug used in every resource name. Project ID defaults to customer-<tenant_name>-prod."
  type        = string

  validation {
    # customer- (9) + name + -prod (5) must fit the 30-character project ID limit.
    condition     = can(regex("^[a-z][a-z0-9-]{1,14}[a-z0-9]$", var.tenant_name))
    error_message = "tenant_name must be 3-16 characters, start with a letter, end with a letter or digit, and use only lowercase letters, digits and hyphens."
  }
}

variable "project_id" {
  description = "Override for the tenant project ID, used only when customer-<tenant_name>-prod is already taken globally."
  type        = string
  default     = ""

  validation {
    condition     = var.project_id == "" || can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid 6-30 character project ID."
  }
}

variable "customer_display_name" {
  description = "Customer's legal or display name, for descriptions only."
  type        = string
}

variable "marketplace_order_id" {
  description = "Google Cloud Marketplace order / entitlement ID (or 'direct'). Stored as a label for billing reconciliation."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9_-]{1,63}$", var.marketplace_order_id))
    error_message = "marketplace_order_id must be 1-63 lowercase letters, digits, hyphens or underscores (GCP label rules)."
  }
}

# ---------------------------------------------------------------------------
# Placement and billing
# ---------------------------------------------------------------------------
variable "billing_account" {
  description = "Billing account the tenant project is created under."
  type        = string

  validation {
    condition     = can(regex("^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}$", var.billing_account))
    error_message = "billing_account must look like XXXXXX-XXXXXX-XXXXXX."
  }
}

variable "tenants_folder_id" {
  description = "Numeric ID of the folder SecurityOperationCenterFirst > Tenants > Production."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{6,20}$", var.tenants_folder_id))
    error_message = "tenants_folder_id must be the numeric folder ID (without the folders/ prefix)."
  }
}

variable "region" {
  description = "Google Cloud region chosen by the customer for every regional resource. Customer data at rest stays in this region."
  type        = string
  default     = "asia-southeast1"

  validation {
    condition     = can(regex("^[a-z]+(-[a-z]+)+[0-9]+$", var.region))
    error_message = "region must be a Google Cloud region name such as asia-east2, europe-west1 or us-central1."
  }
}

variable "business_timezone" {
  description = "Customer's main IANA time zone, used for off-hours behaviour features (e.g. Asia/Ho_Chi_Minh)."
  type        = string
  default     = "UTC"
}

variable "monthly_budget_amount" {
  description = "Monthly budget alert for this tenant project, in the billing account currency. 0 disables the budget."
  type        = number
  default     = 0
}

# ---------------------------------------------------------------------------
# AI: Google models only (Gemini on Vertex AI + Vertex AI custom models)
# ---------------------------------------------------------------------------
variable "gemini_model" {
  description = "Gemini model for alert triage and the analyst assistant."
  type        = string
  default     = "gemini-3.8-flash"
}

variable "gemini_reasoning_model" {
  description = "Gemini model for incident reports and deep investigations."
  type        = string
  default     = "gemini-4-argon"
}

variable "gemini_location" {
  description = "Vertex AI location that serves Gemini: global (default), us, eu, or a region when the customer requires in-region ML processing."
  type        = string
  default     = "global"

  validation {
    condition     = contains(["global", "us", "eu"], var.gemini_location) || can(regex("^[a-z]+(-[a-z]+)+[0-9]+$", var.gemini_location))
    error_message = "gemini_location must be global, us, eu or a region name."
  }
}

variable "vertex_location" {
  description = "Region for the Vertex AI custom-model endpoint. Empty = tenant region."
  type        = string
  default     = ""
}

variable "demo" {
  description = <<-EOT
    Showcase mode for demo tenants. A scheduled function publishes realistic synthetic traffic for every
    source (Log Router sink, collector and Defender formats) to raw-logs, so every service runs end to end:
    normalizer, streaming and correlation rules, Gemini triage, anomaly scoring and the analyst portal.
    Data is clearly synthetic: .example identities, RFC 5737 addresses, Pub/Sub attribute demo=true.
      enabled            - deploy the demo-traffic function and its schedule
      every_minutes      - schedule interval (minutes, 1-30)
      attack_probability - chance that a run adds one attack scenario (each trips a specific detection)
    Never enable it for a real customer: synthetic alerts would mix with real ones.
  EOT
  type = object({
    enabled            = optional(bool, false)
    every_minutes      = optional(number, 5)
    attack_probability = optional(number, 0.15)
  })
  default = {}

  validation {
    condition     = var.demo.every_minutes >= 1 && var.demo.every_minutes <= 30 && var.demo.attack_probability >= 0 && var.demo.attack_probability <= 1
    error_message = "demo.every_minutes must be 1-30 and demo.attack_probability 0-1."
  }
}

variable "anomaly" {
  description = <<-EOT
    Vertex AI anomaly model (per-principal behaviour, IsolationForest).
      min_training_days   - days of tenant data required before the weekly trainer deploys a model
      machine_type        - online prediction machine type
      auto_deploy         - let the weekly trainer deploy new model versions to the endpoint
  EOT
  type = object({
    min_training_days = optional(number, 7)
    machine_type      = optional(string, "n1-standard-2")
    auto_deploy       = optional(bool, true)
  })
  default = {}
}

# ---------------------------------------------------------------------------
# Release and shared platform resources
# ---------------------------------------------------------------------------
variable "release_version" {
  description = "Platform release deployed to this tenant (container image tag and artifact folder)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{4}\\.[0-9]{1,2}\\.[0-9]+$", var.release_version))
    error_message = "release_version must look like 2026.11.3."
  }
}

variable "shared" {
  description = "Shared platform resources (bootstrap outputs). registry_location empty = nearest of asia/europe/us to the tenant region."
  type = object({
    project           = string
    registry_repo     = optional(string, "socfirst")
    registry_location = optional(string, "")
    release_bucket    = string
  })
}

# ---------------------------------------------------------------------------
# Portal hostname and edge security
# ---------------------------------------------------------------------------
variable "base_domain" {
  description = "Public DNS domain. The portal becomes soc.<tenant>.<base_domain>. Empty = <tenant>.<lb-ip-dashed>.sslip.io (no DNS needed)."
  type        = string
  default     = ""

  validation {
    condition     = var.base_domain == "" || can(regex("^([a-z0-9-]+\\.)+[a-z]{2,}$", var.base_domain))
    error_message = "base_domain must be empty or a lowercase DNS name such as soc.example.com."
  }
}

variable "dns_zone" {
  description = "Optional Cloud DNS managed zone for base_domain ({project, name}). When set, the A record is created there."
  type = object({
    project = string
    name    = string
  })
  default = null
}

variable "allowed_source_ranges" {
  description = "If non-empty, Cloud Armor only admits these CIDR ranges (customer offices / VPN egress)."
  type        = list(string)
  default     = []

  validation {
    # One Cloud Armor expression may contain at most 5 subexpressions.
    condition     = length(var.allowed_source_ranges) <= 5
    error_message = "allowed_source_ranges supports at most 5 CIDR ranges; summarise ranges if you need more."
  }
}

variable "allowed_countries" {
  description = "If non-empty, Cloud Armor only admits clients from these ISO 3166-1 alpha-2 country codes."
  type        = list(string)
  default     = []

  validation {
    condition     = length(var.allowed_countries) <= 5
    error_message = "allowed_countries supports at most 5 country codes."
  }
}

variable "require_mfa" {
  description = "Require a TOTP second factor for every portal user (recommended)."
  type        = bool
  default     = true
}

# ---------------------------------------------------------------------------
# Data retention and sizing
# ---------------------------------------------------------------------------
variable "hot_retention_days" {
  description = "Days normalized events stay searchable in BigQuery."
  type        = number
  default     = 90
}

variable "archive_retention_days" {
  description = "Days raw logs are kept in the Cloud Storage archive (compliance)."
  type        = number
  default     = 365

  validation {
    condition     = var.archive_retention_days >= 90
    error_message = "archive_retention_days must be at least 90 (the archive has a 90-day retention lock)."
  }
}

variable "sizing" {
  description = "Instance counts. One normalizer instance handles roughly 1,500 events/s; detector instances scale with alert-rule volume."
  type = object({
    normalizer_instances = optional(number, 1)
    detector_instances   = optional(number, 1)
    worker_cpu           = optional(string, "2")
    worker_memory        = optional(string, "2Gi")
    portal_min_instances = optional(number, 1)
    portal_max_instances = optional(number, 10)
  })
  default = {}
}

variable "detection_stream_filter" {
  description = "Pub/Sub filter on normalized events sent to the streaming detector. High-volume flow logs are analysed by the BigQuery correlation rules instead."
  type        = string
  default     = "attributes.source_type != \"gcp_vpc_flow\" AND attributes.source_type != \"gcp_nat\""
}

variable "firestore_cmek" {
  description = <<-EOT
    Encrypt Firestore with the tenant CMEK key. Firestore CMEK must first be allowlisted by Google for the
    project (request form linked in the API error). Can only be chosen when the database is created.
    Default false: Firestore holds alert/case metadata only; event data in BigQuery, Pub/Sub and Cloud
    Storage is always CMEK-encrypted.
  EOT
  type        = bool
  default     = false
}

# ---------------------------------------------------------------------------
# Data sources (architecture flows 1-3)
# ---------------------------------------------------------------------------
variable "log_sink_writer_identities" {
  description = "Flow 1: writer identities of the customer's Log Router sinks (serviceAccount:...), allowed to publish to raw-logs."
  type        = list(string)
  default     = []
}

variable "collector_federation" {
  description = <<-EOT
    Flow 2: Workload Identity Federation for the on-prem SecurityOperationCenterFirst Log Collector.
      x509_trust_anchors_pem   - customer CA certificate(s); collectors authenticate with client certificates
      oidc_issuer_uri          - alternatively an OIDC issuer (e.g. AD FS or Entra ID) that issues collector tokens
      oidc_allowed_audiences   - audiences accepted from that issuer
  EOT
  type = object({
    x509_trust_anchors_pem = optional(list(string), [])
    oidc_issuer_uri        = optional(string, "")
    oidc_allowed_audiences = optional(list(string), [])
  })
  default = {}
}

variable "defender" {
  description = <<-EOT
    Flow 3: Microsoft Defender XDR alerts via the Graph Security API.
      enabled          - create the polling schedule
      entra_tenant_id  - customer's Entra ID tenant ID
      client_id        - app registration (application) ID in the customer's tenant
      auth             - "federated" (recommended: Entra trusts this tenant's Google service account, no secret)
                         or "secret" (client secret stored in Secret Manager)
      poll_minutes     - polling interval
  EOT
  type = object({
    enabled         = optional(bool, false)
    entra_tenant_id = optional(string, "")
    client_id       = optional(string, "")
    auth            = optional(string, "federated")
    poll_minutes    = optional(number, 5)
  })
  default = {}

  validation {
    condition     = contains(["federated", "secret"], var.defender.auth)
    error_message = "defender.auth must be federated or secret."
  }
}

# ---------------------------------------------------------------------------
# Access and alerting
# ---------------------------------------------------------------------------
variable "ops_members" {
  description = "SecurityOperationCenterFirst SRE principals (user:/group:). Read-only on infrastructure; no access to customer data stores."
  type        = list(string)
  default     = []
}

variable "alert_emails" {
  description = "Emails that receive platform health alerts and budget alerts for this tenant."
  type        = list(string)
  default     = []
}

variable "notification_channels" {
  description = "Extra existing Cloud Monitoring notification channel IDs."
  type        = list(string)
  default     = []
}

variable "labels" {
  description = "Extra labels merged into the standard tenant labels."
  type        = map(string)
  default     = {}
}
