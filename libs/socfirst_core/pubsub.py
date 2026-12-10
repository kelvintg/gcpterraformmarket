"""Pub/Sub clients pinned to the tenant's regional endpoint.

Internal topics (normalized-events, alerts, dead-letter) enforce in-transit residency: Pub/Sub rejects
publish and subscribe calls served outside the tenant region. PUBSUB_ENDPOINT (set by Terraform to
"<region>-pubsub.googleapis.com:443") routes every call through the region's own servers.
"""
from __future__ import annotations

import os


def _client_options() -> dict | None:
    endpoint = os.environ.get("PUBSUB_ENDPOINT", "")
    return {"api_endpoint": endpoint} if endpoint else None


def publisher(**kwargs):
    from google.cloud import pubsub_v1

    return pubsub_v1.PublisherClient(client_options=_client_options(), **kwargs)


def subscriber(**kwargs):
    from google.cloud import pubsub_v1

    return pubsub_v1.SubscriberClient(client_options=_client_options(), **kwargs)
