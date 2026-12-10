"""API tests: authentication, RBAC, MFA enforcement, validation and query safety.
Google services are stubbed; no network access is needed."""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT.parents[2] / "libs"))

from fastapi.testclient import TestClient  # noqa: E402

from app import api, auth, bq, store  # noqa: E402
from app.main import app  # noqa: E402

TENANT = auth.settings.tenant


def claims(role="analyst", mfa=True, tenant=TENANT):
    c = {"uid": "u1", "sub": "u1", "email": "ana@example.com", "soc_role": role, "soc_tenant": tenant}
    if mfa:
        c["firebase"] = {"sign_in_second_factor": "totp"}
    return c


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(store, "upsert_user", lambda *a, **k: None)
    monkeypatch.setattr(store, "audit", lambda *a, **k: None)
    yield TestClient(app)
    app.dependency_overrides.clear()


def as_user(c):
    app.dependency_overrides[auth.verify_token] = lambda: c


def test_health_and_config_are_public(client):
    assert client.get("/healthz").json()["status"] == "ok"
    cfg = client.get("/config.json").json()
    assert set(cfg["firebase"]) == {"apiKey", "authDomain", "projectId", "appId"}


def test_security_headers(client):
    r = client.get("/healthz")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"


def test_missing_token_is_401(client):
    r = client.get("/api/v1/alerts")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"


def test_other_tenant_is_rejected(client):
    as_user(claims(tenant="someone-else"))
    r = client.get("/api/v1/me")
    assert r.status_code == 403 and r.json()["error"]["code"] == "not_provisioned"


def test_mfa_required_but_me_allowed(client, monkeypatch):
    monkeypatch.setattr(auth.settings.__class__, "require_mfa", property(lambda self: True), raising=False)
    as_user(claims(mfa=False))
    assert client.get("/api/v1/me").status_code == 200
    r = client.get("/api/v1/alerts")
    assert r.status_code == 403 and r.json()["error"]["code"] == "mfa_required"


def test_viewer_cannot_modify(client, monkeypatch):
    monkeypatch.setattr(store, "get_alert", lambda aid: {"alert_id": aid, "status": "new"})
    as_user(claims(role="viewer"))
    r = client.patch("/api/v1/alerts/abc", json={"status": "acknowledged"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"


def test_analyst_cannot_administer(client):
    as_user(claims(role="analyst"))
    assert client.get("/api/v1/admin/users").status_code == 403


def test_close_requires_disposition(client, monkeypatch):
    monkeypatch.setattr(store, "get_alert", lambda aid: {"alert_id": aid, "status": "new"})
    as_user(claims())
    r = client.patch("/api/v1/alerts/abc", json={"status": "closed"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "disposition_required"


def test_invalid_path_ids_rejected(client):
    as_user(claims())
    assert client.get("/api/v1/alerts/bad$id").status_code in (404, 422)
    assert client.get("/api/v1/events/not-hex?t=2026-11-28T00:00:00Z").status_code == 422


def test_search_validation(client):
    as_user(claims())
    now = datetime.now(timezone.utc)
    r = client.post("/api/v1/search", json={"start": (now - timedelta(days=40)).isoformat(), "end": now.isoformat()})
    assert r.status_code == 422
    r = client.post("/api/v1/search", json={"start": now.isoformat(), "end": (now - timedelta(hours=1)).isoformat()})
    assert r.status_code == 422
    r = client.post("/api/v1/search", json={"start": (now - timedelta(hours=1)).isoformat(), "end": now.isoformat(), "ip": "not-an-ip"})
    assert r.status_code == 422


def test_search_sql_is_parameterised():
    now = datetime.now(timezone.utc)
    evil = "x') OR 1=1; DROP TABLE t; --"
    req = bq.SearchRequest(start=now - timedelta(hours=1), end=now, principal=evil, text=evil, host=evil, action=evil, source_type="gcp_audit")
    sql, params = bq.build_search(req)
    assert evil not in sql
    assert "event_time BETWEEN @start AND @end" in sql
    values = {p.name: p.value for p in params}
    assert values["principal"] == evil and values["text"] == evil
    with pytest.raises(ValueError):
        bq.SearchRequest(start=now - timedelta(hours=1), end=now, source_type="gcp_audit' OR '1'='1")


def test_ai_rate_limit():
    limiter = api._RateLimiter(limit=2, window_s=60)
    limiter.check("u")
    limiter.check("u")
    with pytest.raises(Exception) as exc:
        limiter.check("u")
    assert exc.value.status_code == 429


def test_invite_links_use_portal_action_handler():
    fb = "https://p.firebaseapp.com/__/auth/action?mode=resetPassword&oobCode=AbC-12_x&apiKey=K&lang=en"
    link = api.portal_action_link(fb)
    assert link == f"{auth.settings.origin}/auth/action?mode=resetPassword&oobCode=AbC-12_x"
    assert "firebaseapp.com" not in link and "apiKey" not in link


def test_unknown_api_route_is_json_404(client):
    r = client.get("/api/v2/whatever")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
