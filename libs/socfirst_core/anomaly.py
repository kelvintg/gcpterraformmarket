"""Per-principal hourly behaviour features, shared by the ml-trainer job and the anomaly-scoring
function so training and serving can never drift apart.

Model: sklearn Pipeline(log1p -> StandardScaler -> IsolationForest) served by the Vertex AI prebuilt
scikit-learn container, whose predict() returns -1 for anomalies and 1 for inliers.
"""
from __future__ import annotations

FEATURES = [
    "events",
    "distinct_actions",
    "distinct_ips",
    "distinct_resources",
    "distinct_projects",
    "failures",
    "admin_actions",
    "data_access",
    "off_hours",
]

SOURCE_TYPES = ("gcp_audit", "windows", "defender", "paloalto", "cisco_asa", "gcp_cloudsql")

FEATURE_SQL = """
SELECT
  principal_user,
  TIMESTAMP_TRUNC(event_time, HOUR) AS hour,
  COUNT(*) AS events,
  COUNT(DISTINCT action) AS distinct_actions,
  COUNT(DISTINCT src_ip) AS distinct_ips,
  COUNT(DISTINCT target_resource) AS distinct_resources,
  COUNT(DISTINCT cloud_project) AS distinct_projects,
  COUNTIF(outcome = 'failure') AS failures,
  COUNTIF(category IN ('iam', 'configuration', 'policy')) AS admin_actions,
  COUNTIF(category = 'data_access') AS data_access,
  COUNTIF(EXTRACT(HOUR FROM event_time AT TIME ZONE @timezone) NOT BETWEEN 7 AND 20) AS off_hours,
  ARRAY_AGG(event_id ORDER BY event_time DESC LIMIT 10) AS sample_event_ids,
  ANY_VALUE(src_ip) AS src_ip
FROM {events}
WHERE event_time >= @start AND event_time < @end
  AND principal_user IS NOT NULL
  AND source_type IN UNNEST(@source_types)
  AND NOT STARTS_WITH(principal_user, 'system:')
GROUP BY principal_user, hour
"""


def vector(row) -> list[float]:
    return [float(row[f] or 0) for f in FEATURES]
