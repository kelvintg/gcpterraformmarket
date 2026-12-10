# ---- Per-tenant values (filled in by scripts/new-tenant.sh) ----
tenant_name           = "__TENANT__"
customer_display_name = "__DISPLAY_NAME__"
marketplace_order_id  = "__ORDER_ID__"
region                = "__REGION__" # customer data at rest stays in this region
business_timezone     = "UTC"        # IANA zone for business-hours features, e.g. Asia/Ho_Chi_Minh

# ---- Platform values (from bootstrap outputs, tenants/platform.env) ----
billing_account   = "__BILLING_ACCOUNT__"
tenants_folder_id = "__TENANTS_FOLDER_ID__"
shared = {
  project        = "__SHARED_PROJECT__"
  release_bucket = "__RELEASE_BUCKET__"
}

# Current platform release; bump when a new release ships (scripts/build-release.sh).
release_version = "__RELEASE__"

# ---- Portal hostname ----
# Empty = <tenant>.<lb-ip>.sslip.io (works without DNS). For a real domain set base_domain and,
# if the zone is in Cloud DNS, dns_zone = { project = "...", name = "..." }.
base_domain = ""

# ---- AI: Google models only ----
gemini_model           = "gemini-3.8-flash"
gemini_reasoning_model = "gemini-4-argon"
gemini_location        = "global"
vertex_location        = ""

# ---- Retention and sizing ----
hot_retention_days     = 90
archive_retention_days = 365
sizing = {
  normalizer_instances = 1
  detector_instances   = 1
  portal_min_instances = 1
}
monthly_budget_amount = 4000 # in the billing account currency; alerts at 50/90/100% and forecast

# ---- Data sources ----
log_sink_writer_identities = [] # flow 1: writer_identity output of modules/customer-log-sink
collector_federation       = {} # flow 2: { x509_trust_anchors_pem = [file("ca.pem")] } or OIDC
defender                   = {} # flow 3: { enabled = true, entra_tenant_id = "...", client_id = "..." }

# ---- Demo mode ----
demo = {
  enabled            = false # true only for showcase tenants, never for a real customer
  every_minutes      = 5
  attack_probability = 0.15 # ~2 attack scenarios per hour, each triaged by Gemini
}

# ---- Access and alerting ----
ops_members  = [] # e.g. ["group:socfirst-sre@<your-domain>"]
alert_emails = [] # budget and health alert recipients
