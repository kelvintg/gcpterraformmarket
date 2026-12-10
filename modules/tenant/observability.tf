# ---------------------------------------------------------------------------
# Cloud Logging: keep the tenant's platform logs 90 days (default is 30).
# ---------------------------------------------------------------------------
resource "google_logging_project_bucket_config" "default" {
  project        = google_project.tenant.project_id
  location       = "global"
  bucket_id      = "_Default"
  retention_days = 90

  depends_on = [google_project_service.services]
}

# Structured log lines emitted by the pipeline and functions (see libs/socfirst_core/log.py).
resource "google_logging_metric" "m" {
  for_each = {
    normalizer_parse_failures = {
      desc   = "Raw records the normalizer could not parse (stored as source_type=unparsed)."
      filter = "jsonPayload.event=\"parse_failure\""
    }
    alerts_created = {
      desc   = "New alerts created (stream, correlation, anomaly)."
      filter = "jsonPayload.event=\"alert_created\""
    }
    triage_failures = {
      desc   = "Gemini triage attempts that failed."
      filter = "jsonPayload.event=\"triage_failed\""
    }
    defender_pull_failures = {
      desc   = "Microsoft Defender XDR pulls that failed (flow 3)."
      filter = "jsonPayload.event=\"defender_pull_failed\""
    }
  }

  project     = google_project.tenant.project_id
  name        = "socfirst/${each.key}"
  description = each.value.desc
  filter      = "resource.labels.project_id=\"${google_project.tenant.project_id}\" AND ${each.value.filter}"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }

  depends_on = [google_project_service.services]
}

# ---------------------------------------------------------------------------
# Notification channels
# ---------------------------------------------------------------------------
resource "google_monitoring_notification_channel" "email" {
  for_each = toset(var.alert_emails)

  project      = google_project.tenant.project_id
  display_name = "SOCFirst ${var.tenant_name}: ${each.value}"
  type         = "email"
  labels = {
    email_address = each.value
  }

  depends_on = [google_project_service.services]
}

locals {
  channels = concat([for c in google_monitoring_notification_channel.email : c.id], var.notification_channels)
}

# ---------------------------------------------------------------------------
# Uptime and alert policies
# ---------------------------------------------------------------------------
resource "google_monitoring_uptime_check_config" "portal" {
  project      = google_project.tenant.project_id
  display_name = "${var.tenant_name} portal /healthz"
  timeout      = "10s"
  period       = "300s"

  http_check {
    path         = "/healthz"
    port         = 443
    use_ssl      = true
    validate_ssl = true
  }

  monitored_resource {
    type = "uptime_url"
    labels = {
      project_id = google_project.tenant.project_id
      host       = local.hostname
    }
  }

  depends_on = [google_project_service.services]
}

locals {
  backlog_policies = {
    normalizer = { sub = google_pubsub_subscription.raw_normalizer.name, max_age = 600, what = "Normalizer backlog older than 10 minutes" }
    detector   = { sub = google_pubsub_subscription.detection_stream.name, max_age = 600, what = "Streaming detection backlog older than 10 minutes" }
    bigquery   = { sub = google_pubsub_subscription.events_to_bigquery.name, max_age = 900, what = "BigQuery event writes delayed more than 15 minutes" }
  }
}

resource "google_monitoring_alert_policy" "backlog" {
  for_each = local.backlog_policies

  project      = google_project.tenant.project_id
  display_name = "${var.tenant_name}: ${each.value.what}"
  combiner     = "OR"
  severity     = "ERROR"

  conditions {
    display_name = "oldest_unacked_message_age on ${each.value.sub} > ${each.value.max_age}s"

    condition_threshold {
      filter          = "resource.type = \"pubsub_subscription\" AND resource.labels.subscription_id = \"${each.value.sub}\" AND metric.type = \"pubsub.googleapis.com/subscription/oldest_unacked_message_age\""
      comparison      = "COMPARISON_GT"
      threshold_value = each.value.max_age
      duration        = "300s"

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MAX"
      }
    }
  }

  documentation {
    content   = "Runbook: docs/operations.md#pipeline-backlog. Check the pipeline worker pool logs and raise sizing.*_instances if throughput is the cause."
    mime_type = "text/markdown"
  }

  notification_channels = local.channels
  user_labels           = local.labels
}

resource "google_monitoring_alert_policy" "dead_letter" {
  project      = google_project.tenant.project_id
  display_name = "${var.tenant_name}: messages in dead-letter"
  combiner     = "OR"
  severity     = "WARNING"

  conditions {
    display_name = "dead-letter-hold has undelivered messages"

    condition_threshold {
      filter          = "resource.type = \"pubsub_subscription\" AND resource.labels.subscription_id = \"${google_pubsub_subscription.dead_letter_hold.name}\" AND metric.type = \"pubsub.googleapis.com/subscription/num_undelivered_messages\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "600s"

      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_MAX"
      }
    }
  }

  documentation {
    content   = "Runbook: docs/operations.md#dead-letter. Inspect with scripts/replay-dead-letter.sh --peek, fix the cause, then replay."
    mime_type = "text/markdown"
  }

  notification_channels = local.channels
  user_labels           = local.labels
}

resource "google_monitoring_alert_policy" "uptime" {
  project      = google_project.tenant.project_id
  display_name = "${var.tenant_name}: SOC portal unreachable"
  combiner     = "OR"
  severity     = "CRITICAL"

  conditions {
    display_name = "Uptime check failing"

    condition_threshold {
      filter          = "resource.type = \"uptime_url\" AND metric.type = \"monitoring.googleapis.com/uptime_check/check_passed\" AND metric.labels.check_id = \"${google_monitoring_uptime_check_config.portal.uptime_check_id}\""
      comparison      = "COMPARISON_GT"
      threshold_value = 1
      duration        = "600s"

      aggregations {
        alignment_period     = "300s"
        per_series_aligner   = "ALIGN_NEXT_OLDER"
        cross_series_reducer = "REDUCE_COUNT_FALSE"
        group_by_fields      = ["resource.label.project_id"]
      }
    }
  }

  notification_channels = local.channels
  user_labels           = local.labels
}

resource "google_monitoring_alert_policy" "log_metrics" {
  for_each = {
    triage_failures           = { threshold = 10, what = "Gemini triage failing" }
    defender_pull_failures    = { threshold = 2, what = "Microsoft Defender XDR pull failing (flow 3)" }
    normalizer_parse_failures = { threshold = 1000, what = "High rate of unparsed records" }
  }

  project      = google_project.tenant.project_id
  display_name = "${var.tenant_name}: ${each.value.what}"
  combiner     = "OR"
  severity     = "WARNING"

  conditions {
    display_name = "${each.key} > ${each.value.threshold} in 30 minutes"

    condition_threshold {
      filter          = "resource.type = \"global\" AND metric.type = \"logging.googleapis.com/user/${google_logging_metric.m[each.key].name}\""
      comparison      = "COMPARISON_GT"
      threshold_value = each.value.threshold
      duration        = "0s"

      aggregations {
        alignment_period     = "1800s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
      }
    }
  }

  notification_channels = local.channels
  user_labels           = local.labels
}

# ---------------------------------------------------------------------------
# Dashboard: ingestion, detection and portal health for this tenant
# ---------------------------------------------------------------------------
locals {
  dashboard_json = jsonencode({
    displayName = "SOCFirst ${var.tenant_name}: pipeline health"
    mosaicLayout = {
      columns = 12
      tiles = [
        for i, w in [
          { title = "Raw messages published / s", filter = "metric.type=\"pubsub.googleapis.com/topic/send_message_operation_count\" resource.type=\"pubsub_topic\" resource.label.topic_id=\"raw-logs\"", aligner = "ALIGN_RATE" },
          { title = "Normalized events / s", filter = "metric.type=\"pubsub.googleapis.com/topic/send_message_operation_count\" resource.type=\"pubsub_topic\" resource.label.topic_id=\"normalized-events\"", aligner = "ALIGN_RATE" },
          { title = "Backlog age (s) by subscription", filter = "metric.type=\"pubsub.googleapis.com/subscription/oldest_unacked_message_age\" resource.type=\"pubsub_subscription\"", aligner = "ALIGN_MAX" },
          { title = "Alerts created", filter = "metric.type=\"logging.googleapis.com/user/socfirst/alerts_created\"", aligner = "ALIGN_SUM" },
          { title = "Unparsed records", filter = "metric.type=\"logging.googleapis.com/user/socfirst/normalizer_parse_failures\"", aligner = "ALIGN_SUM" },
          { title = "Portal requests by response class", filter = "metric.type=\"run.googleapis.com/request_count\" resource.type=\"cloud_run_revision\" resource.label.service_name=\"soc-portal\"", aligner = "ALIGN_RATE" },
          ] : {
          xPos   = (i % 2) * 6
          yPos   = floor(i / 2) * 4
          width  = 6
          height = 4
          widget = {
            title = w.title
            xyChart = {
              dataSets = [{
                plotType = "LINE"
                timeSeriesQuery = {
                  timeSeriesFilter = {
                    filter      = w.filter
                    aggregation = { alignmentPeriod = "60s", perSeriesAligner = w.aligner }
                  }
                }
              }]
            }
          }
        }
      ]
    }
  })
}

# The Monitoring API rewrites dashboard JSON (adds defaults such as targetAxis, drops zero
# positions), so comparing it would show a change on every plan. Track a hash of our definition
# instead and replace the dashboard only when the definition really changes.
resource "terraform_data" "dashboard_definition" {
  input = sha256(local.dashboard_json)
}

resource "google_monitoring_dashboard" "tenant" {
  project        = google_project.tenant.project_id
  dashboard_json = local.dashboard_json

  lifecycle {
    ignore_changes       = [dashboard_json]
    replace_triggered_by = [terraform_data.dashboard_definition]
  }

  depends_on = [google_logging_metric.m]
}

# ---------------------------------------------------------------------------
# Budget alert for the tenant project (billing account currency)
# ---------------------------------------------------------------------------
resource "google_billing_budget" "tenant" {
  count = var.monthly_budget_amount > 0 ? 1 : 0

  billing_account = var.billing_account
  display_name    = "SOCFirst tenant ${var.tenant_name}"

  budget_filter {
    projects = ["projects/${google_project.tenant.number}"]
  }

  amount {
    specified_amount {
      units = tostring(var.monthly_budget_amount)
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
  threshold_rules {
    threshold_percent = 1.0
    spend_basis       = "FORECASTED_SPEND"
  }

  all_updates_rule {
    monitoring_notification_channels = slice(local.channels, 0, min(length(local.channels), 5))
    disable_default_iam_recipients   = false
  }
}
