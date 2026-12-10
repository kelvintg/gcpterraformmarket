# ---------------------------------------------------------------------------
# Security: Cloud Armor (WAF, rate limiting, adaptive L7 DDoS protection, optional allowlists)
# ---------------------------------------------------------------------------
locals {
  # Analysts legitimately search for and discuss attack strings (SQL injection payloads, <script>
  # tags, ../ paths) in hunts, the assistant and case notes. These authenticated endpoints use
  # parameterised queries and output encoding, so the signature rules skip them.
  waf_exempt_paths = "request.path.matches('^/api/v1/(?:search|assistant|cases|alerts/[^/]+/notes)')"

  waf_rules = {
    1000 = { name = "sqli-v33-stable", desc = "OWASP CRS: SQL injection" }
    1001 = { name = "xss-v33-stable", desc = "OWASP CRS: cross-site scripting" }
    1002 = { name = "lfi-v33-stable", desc = "OWASP CRS: local file inclusion" }
    1003 = { name = "rce-v33-stable", desc = "OWASP CRS: remote code execution" }
    1004 = { name = "protocolattack-v33-stable", desc = "OWASP CRS: protocol attacks" }
    1005 = { name = "scannerdetection-v33-stable", desc = "OWASP CRS: scanner detection" }
  }
}

resource "google_compute_security_policy" "edge" {
  project     = google_project.tenant.project_id
  name        = "armor-${var.tenant_name}"
  description = "Edge policy for the ${var.tenant_name} SOC portal"
  type        = "CLOUD_ARMOR"

  adaptive_protection_config {
    layer_7_ddos_defense_config {
      enable = true
    }
  }

  advanced_options_config {
    log_level    = "VERBOSE"
    json_parsing = "STANDARD"
  }

  # Optional network allowlist (customer offices / VPN). Everything else is denied.
  dynamic "rule" {
    for_each = length(var.allowed_source_ranges) > 0 ? [1] : []
    content {
      action      = "deny(403)"
      priority    = 100
      description = "Only allowlisted source ranges"
      match {
        expr {
          expression = "!(${join(" || ", [for r in var.allowed_source_ranges : "inIpRange(origin.ip, '${r}')"])})"
        }
      }
    }
  }

  # Optional country allowlist.
  dynamic "rule" {
    for_each = length(var.allowed_countries) > 0 ? [1] : []
    content {
      action      = "deny(403)"
      priority    = 110
      description = "Only allowlisted countries"
      match {
        expr {
          expression = "!(${join(" || ", [for c in var.allowed_countries : "origin.region_code == '${upper(c)}'"])})"
        }
      }
    }
  }

  dynamic "rule" {
    for_each = local.waf_rules
    content {
      action      = "deny(403)"
      priority    = rule.key
      description = rule.value.desc
      match {
        expr {
          expression = "evaluatePreconfiguredWaf('${rule.value.name}', {'sensitivity': 1}) && !${local.waf_exempt_paths}"
        }
      }
    }
  }

  rule {
    action      = "throttle"
    priority    = 2000
    description = "600 requests per minute per client IP"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = 600
        interval_sec = 60
      }
    }
  }

  rule {
    action      = "allow"
    priority    = 2147483647
    description = "Default allow"
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }

  depends_on = [google_project_service.services]
}

# ---------------------------------------------------------------------------
# Cloud Load Balancing: global external Application Load Balancer
# https://<hostname>  ->  Cloud Armor  ->  serverless NEG  ->  soc-portal (web app + API)
# http://<hostname>   ->  301 to https
# ---------------------------------------------------------------------------
resource "google_compute_global_address" "portal" {
  project = google_project.tenant.project_id
  name    = "lb-ip-${var.tenant_name}"

  depends_on = [google_project_service.services]
}

resource "google_compute_region_network_endpoint_group" "portal" {
  project               = google_project.tenant.project_id
  name                  = "neg-soc-portal"
  region                = var.region
  network_endpoint_type = "SERVERLESS"

  cloud_run {
    service = google_cloud_run_v2_service.portal.name
  }
}

resource "google_compute_backend_service" "portal" {
  project               = google_project.tenant.project_id
  name                  = "bes-soc-portal"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  protocol              = "HTTPS"
  security_policy       = google_compute_security_policy.edge.id

  # Static web-app assets are cached at the edge; the API sends Cache-Control: no-store.
  enable_cdn = true
  cdn_policy {
    cache_mode  = "USE_ORIGIN_HEADERS"
    default_ttl = 0
    max_ttl     = 0 # USE_ORIGIN_HEADERS: the origin's Cache-Control decides (the API stores 0)

    cache_key_policy {
      include_host         = true
      include_protocol     = true
      include_query_string = true
    }
  }

  custom_response_headers = [
    "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
  ]

  backend {
    group = google_compute_region_network_endpoint_group.portal.id
  }

  log_config {
    enable      = true
    sample_rate = 1.0
  }
}

resource "google_compute_url_map" "portal" {
  project         = google_project.tenant.project_id
  name            = "urlmap-${var.tenant_name}"
  default_service = google_compute_backend_service.portal.id
}

resource "google_compute_managed_ssl_certificate" "portal" {
  project = google_project.tenant.project_id
  name    = "cert-portal-${var.tenant_name}-${substr(sha1(local.hostname), 0, 6)}"

  managed {
    domains = [local.hostname]
  }

  lifecycle {
    create_before_destroy = true
  }

  depends_on = [google_project_service.services]
}

resource "google_compute_ssl_policy" "modern" {
  project         = google_project.tenant.project_id
  name            = "tls12-modern"
  profile         = "MODERN"
  min_tls_version = "TLS_1_2"

  depends_on = [google_project_service.services]
}

resource "google_compute_target_https_proxy" "portal" {
  project          = google_project.tenant.project_id
  name             = "https-proxy-${var.tenant_name}"
  url_map          = google_compute_url_map.portal.id
  ssl_certificates = [google_compute_managed_ssl_certificate.portal.id]
  ssl_policy       = google_compute_ssl_policy.modern.id
}

resource "google_compute_global_forwarding_rule" "https" {
  project               = google_project.tenant.project_id
  name                  = "fr-https-${var.tenant_name}"
  ip_address            = google_compute_global_address.portal.id
  ip_protocol           = "TCP"
  port_range            = "443"
  target                = google_compute_target_https_proxy.portal.id
  load_balancing_scheme = "EXTERNAL_MANAGED"
  labels                = local.labels
}

resource "google_compute_url_map" "http_redirect" {
  project = google_project.tenant.project_id
  name    = "urlmap-${var.tenant_name}-http-redirect"

  default_url_redirect {
    https_redirect         = true
    redirect_response_code = "MOVED_PERMANENTLY_DEFAULT"
    strip_query            = false
  }
}

resource "google_compute_target_http_proxy" "redirect" {
  project = google_project.tenant.project_id
  name    = "http-proxy-${var.tenant_name}"
  url_map = google_compute_url_map.http_redirect.id
}

resource "google_compute_global_forwarding_rule" "http" {
  project               = google_project.tenant.project_id
  name                  = "fr-http-${var.tenant_name}"
  ip_address            = google_compute_global_address.portal.id
  ip_protocol           = "TCP"
  port_range            = "80"
  target                = google_compute_target_http_proxy.redirect.id
  load_balancing_scheme = "EXTERNAL_MANAGED"
  labels                = local.labels
}

# Optional DNS record when a managed zone is used instead of sslip.io.
resource "google_dns_record_set" "portal" {
  count = var.dns_zone != null && var.base_domain != "" ? 1 : 0

  project      = var.dns_zone.project
  managed_zone = var.dns_zone.name
  name         = "${local.hostname}."
  type         = "A"
  ttl          = 300
  rrdatas      = [google_compute_global_address.portal.address]
}
