"""Weekly anomaly-model training for one tenant (Cloud Run job "ml-trainer").

1. Build per-principal hourly features from the tenant's own BigQuery events (last 28 days).
2. Skip if fewer than MIN_TRAINING_DAYS of data exist (new tenants).
3. Train Pipeline(log1p -> StandardScaler -> IsolationForest) and save model.joblib to the tenant
   models bucket (CMEK).
4. Register it in the Vertex AI Model Registry with the prebuilt scikit-learn serving container and,
   when AUTO_DEPLOY=true, deploy it to the tenant endpoint and undeploy previous versions.

Exit code 0 on success or "insufficient data"; non-zero on failure (Cloud Run retries once).
"""
from __future__ import annotations

import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

import joblib
import numpy as np
from google.cloud import aiplatform, bigquery, storage
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from socfirst_core import anomaly, log

logger = log.get("ml-trainer")
TRAINING_DAYS = 28


def main() -> int:
    project = os.environ["GCP_PROJECT"]
    events_table = os.environ["BQ_EVENTS_TABLE"]
    location = os.environ["VERTEX_LOCATION"]
    endpoint_id = os.environ["VERTEX_ENDPOINT_ID"]
    bucket = os.environ["MODEL_BUCKET"]
    min_days = int(os.environ.get("MIN_TRAINING_DAYS", "7"))
    auto_deploy = os.environ.get("AUTO_DEPLOY", "true").lower() == "true"

    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(days=TRAINING_DAYS)
    bq = bigquery.Client(project=project)
    config = bigquery.QueryJobConfig(
        query_parameters=[
            bigquery.ScalarQueryParameter("start", "TIMESTAMP", start),
            bigquery.ScalarQueryParameter("end", "TIMESTAMP", end),
            bigquery.ScalarQueryParameter("timezone", "STRING", os.environ.get("BUSINESS_TIMEZONE", "UTC")),
            bigquery.ArrayQueryParameter("source_types", "STRING", list(anomaly.SOURCE_TYPES)),
        ],
        maximum_bytes_billed=int(os.environ.get("BQ_MAX_BYTES", str(200 * 1024**3))),
        labels={"socfirst": "ml-trainer"},
    )
    rows = list(bq.query(anomaly.FEATURE_SQL.replace("{events}", f"`{events_table}`"), job_config=config).result())
    days = len({r["hour"].date() for r in rows})
    logger.info("feature rows=%d days=%d principals=%d", len(rows), days, len({r["principal_user"] for r in rows}))
    if days < min_days or len(rows) < 200:
        log.log_event("training_skipped", f"insufficient data: {days} days, {len(rows)} rows (need {min_days} days)", days=days, rows=len(rows))
        return 0

    X = np.array([anomaly.vector(r) for r in rows], dtype=float)
    model = Pipeline([
        ("log", FunctionTransformer(np.log1p)),
        ("scale", StandardScaler()),
        ("iforest", IsolationForest(n_estimators=300, contamination=0.002, max_samples=min(len(X), 4096), random_state=42, n_jobs=-1)),
    ])
    model.fit(X)
    outlier_rate = float((model.predict(X) == -1).mean())
    version = end.strftime("%Y%m%d%H")
    prefix = f"anomaly/{version}"

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "model.joblib")
        joblib.dump(model, path)
        storage.Client(project=project).bucket(bucket).blob(f"{prefix}/model.joblib").upload_from_filename(path)
    artifact_uri = f"gs://{bucket}/{prefix}/"
    logger.info("model saved to %s (training outlier rate %.4f)", artifact_uri, outlier_rate)

    aiplatform.init(project=project, location=location)
    uploaded = aiplatform.Model.upload(
        display_name=f"soc-anomaly-detector-{version}",
        artifact_uri=artifact_uri,
        serving_container_image_uri=os.environ["SERVING_IMAGE"],
        labels={"tenant": os.environ.get("TENANT", "")[:63], "trained-days": str(days), "socfirst": "anomaly"},
        description=f"IsolationForest on {len(rows)} principal-hours over {days} days; features: {', '.join(anomaly.FEATURES)}",
    )
    log.log_event("model_registered", f"registered {uploaded.resource_name}", model=uploaded.resource_name, rows=len(rows), days=days)

    if not auto_deploy:
        return 0
    endpoint = aiplatform.Endpoint(f"projects/{project}/locations/{location}/endpoints/{endpoint_id}")
    previous = [m.id for m in endpoint.list_models()]
    endpoint.deploy(
        model=uploaded,
        deployed_model_display_name=f"soc-anomaly-detector-{version}",
        machine_type=os.environ.get("MACHINE_TYPE", "n1-standard-2"),
        min_replica_count=1,
        max_replica_count=2,
        traffic_percentage=100,
        sync=True,
    )
    for deployed_id in previous:
        endpoint.undeploy(deployed_model_id=deployed_id, sync=True)
    log.log_event("model_deployed", f"deployed {uploaded.resource_name} to endpoint {endpoint_id}", undeployed=len(previous))
    return 0


if __name__ == "__main__":
    log.setup()
    try:
        sys.exit(main())
    except Exception:  # noqa: BLE001
        logger.exception("training failed")
        sys.exit(1)
