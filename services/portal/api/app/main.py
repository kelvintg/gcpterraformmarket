"""SOC portal: analyst web app (static SPA) and REST API on one origin, behind Cloud Load Balancing
and Cloud Armor. Run with: uvicorn app.main:app --host 0.0.0.0 --port 8080"""
from __future__ import annotations

import time
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from socfirst_core import log

from .api import router
from .config import settings

log.setup()
logger = log.get("portal")

app = FastAPI(title="SecurityOperationCenterFirst SOC portal", version=settings.release, docs_url=None, redoc_url=None, openapi_url=None)

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
    "connect-src 'self' https://identitytoolkit.googleapis.com https://securetoken.googleapis.com; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


@app.middleware("http")
async def middleware(request: Request, call_next):
    request_id = request.headers.get("x-cloud-trace-context", "").split("/")[0] or uuid.uuid4().hex
    started = time.monotonic()
    try:
        response: Response = await call_next(request)
    except Exception:  # noqa: BLE001
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        response = JSONResponse({"error": {"code": "internal", "message": "Internal error", "request_id": request_id}}, status_code=500)
    path = request.url.path
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    if path.startswith("/assets/"):
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    else:
        response.headers["Cache-Control"] = "no-store"
    if path.startswith("/api/"):
        user = getattr(request.state, "user", None)
        log.log_event(
            "http_request", f"{request.method} {path} {response.status_code}", logger="portal.access",
            method=request.method, path=path, status=response.status_code, ms=round((time.monotonic() - started) * 1000),
            user=getattr(user, "email", None), request_id=request_id,
        )
    return response


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "error", "message": str(exc.detail)}
    return JSONResponse({"error": detail}, status_code=exc.status_code)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    errors = [{"field": ".".join(str(p) for p in e.get("loc", [])[1:]), "message": e.get("msg")} for e in exc.errors()]
    return JSONResponse({"error": {"code": "invalid_request", "message": "Invalid request", "fields": errors}}, status_code=422)


@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok", "release": settings.release}


@app.get("/config.json", include_in_schema=False)
def web_config():
    return {
        "tenant": settings.tenant,
        "customer": settings.customer_name,
        "release": settings.release,
        "requireMfa": settings.require_mfa,
        "firebase": {
            "apiKey": settings.firebase_api_key,
            "authDomain": settings.firebase_auth_domain,
            "projectId": settings.project,
            "appId": settings.firebase_app_id,
        },
    }


app.include_router(router)

# ---------------------------------------------------------------------------
# Static single-page app
# ---------------------------------------------------------------------------
_index = settings.web_dir / "index.html"
if (settings.web_dir / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=settings.web_dir / "assets"), name="assets")


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    if path.startswith("api/"):
        return JSONResponse({"error": {"code": "not_found", "message": "Unknown API route"}}, status_code=404)
    candidate = (settings.web_dir / path).resolve()
    if path and candidate.is_file() and settings.web_dir.resolve() in candidate.parents:
        return FileResponse(candidate)
    if _index.is_file():
        return FileResponse(_index)
    return JSONResponse({"error": {"code": "not_found", "message": "Web app not built"}}, status_code=404)
