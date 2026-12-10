from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    tenant: str = field(default_factory=lambda: os.environ.get("TENANT", "dev"))
    project: str = field(default_factory=lambda: os.environ.get("GCP_PROJECT", "dev-project"))
    region: str = field(default_factory=lambda: os.environ.get("REGION", ""))
    release: str = field(default_factory=lambda: os.environ.get("RELEASE", "dev"))
    customer_name: str = field(default_factory=lambda: os.environ.get("CUSTOMER_NAME", "Customer"))
    public_hostname: str = field(default_factory=lambda: os.environ.get("PUBLIC_HOSTNAME", "localhost"))
    require_mfa: bool = field(default_factory=lambda: os.environ.get("REQUIRE_MFA", "true").lower() == "true")
    firebase_api_key: str = field(default_factory=lambda: os.environ.get("FIREBASE_API_KEY", ""))
    firebase_auth_domain: str = field(default_factory=lambda: os.environ.get("FIREBASE_AUTH_DOMAIN", ""))
    firebase_app_id: str = field(default_factory=lambda: os.environ.get("FIREBASE_APP_ID", ""))
    events_table: str = field(default_factory=lambda: os.environ.get("BQ_EVENTS_TABLE", "p.soc_events.events"))
    alerts_table: str = field(default_factory=lambda: os.environ.get("BQ_ALERTS_TABLE", "p.soc_detections.alerts"))
    alerts_topic: str = field(default_factory=lambda: os.environ.get("ALERTS_TOPIC", ""))
    bq_max_bytes: int = field(default_factory=lambda: int(os.environ.get("BQ_MAX_BYTES", str(20 * 1024**3))))
    web_dir: Path = field(default_factory=lambda: Path(os.environ.get("WEB_DIR", Path(__file__).resolve().parents[1] / "web")))

    @property
    def origin(self) -> str:
        return f"https://{self.public_hostname}"


settings = Settings()
