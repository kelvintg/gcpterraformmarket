"""Structured JSON logging understood by Cloud Logging (severity, message, jsonPayload fields).

Log-based metrics key on the ``event`` field (see modules/tenant/observability.tf), so emit them with
``log_event("alert_created", ...)``. Never log raw customer event content.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time

_LEVELS = {
    logging.DEBUG: "DEBUG",
    logging.INFO: "INFO",
    logging.WARNING: "WARNING",
    logging.ERROR: "ERROR",
    logging.CRITICAL: "CRITICAL",
}


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "severity": _LEVELS.get(record.levelno, "DEFAULT"),
            "message": record.getMessage(),
            "logger": record.name,
            "time": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + f".{int(record.msecs):03d}Z",
        }
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):
            payload.update(fields)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


_configured = False


def setup(level: str | None = None) -> None:
    """Configure the root logger once (JSON on stdout when LOG_FORMAT=json)."""
    global _configured
    if _configured:
        return
    handler = logging.StreamHandler(sys.stdout)
    if os.environ.get("LOG_FORMAT", "json") == "json":
        handler.setFormatter(_JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level or os.environ.get("LOG_LEVEL", "INFO"))
    # Client libraries are chatty at INFO.
    for noisy in ("google", "urllib3", "grpc", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    _configured = True


def get(name: str) -> logging.Logger:
    setup()
    return logging.getLogger(name)


def log_event(event: str, message: str = "", level: int = logging.INFO, logger: str = "socfirst", **fields) -> None:
    """Emit a structured log line with an ``event`` field (used by log-based metrics)."""
    get(logger).log(level, message or event, extra={"fields": {"event": event, **fields}})
