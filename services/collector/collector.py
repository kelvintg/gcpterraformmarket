"""SecurityOperationCenterFirst Log Collector (flow 2), runs on a VM in the customer's data center.

Receives logs and forwards them to the tenant's raw-logs Pub/Sub topic over HTTPS (TLS 1.2+):
  udp/514 (configurable)   syslog RFC 3164 / 5424, CEF, Palo Alto, Cisco ASA
  tcp/514                  syslog with newline or octet-counting framing (RFC 6587)
  tls/6514                 syslog over TLS (RFC 5425) when a certificate is configured
  http/8088 POST /ingest   newline-delimited JSON (Winlogbeat / NXLog / Windows Event Forwarding relays),
                           bearer token required; GET /healthz and /metrics

Authentication to Google Cloud: Workload Identity Federation (X.509 client certificate or OIDC);
point GOOGLE_APPLICATION_CREDENTIALS at the credential configuration file. No service account keys.

Durability: if Pub/Sub is unreachable, messages are spooled to disk (bounded) and replayed.

Usage:
  python collector.py serve
  python collector.py upload <file> [--bucket <landing-bucket>]   # bulk backfill (gzip ok)
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import hmac
import json
import logging
import os
import signal
import ssl
import sys
import threading
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("collector")

TOPIC = os.environ.get("SOCFIRST_TOPIC", "")  # projects/<tenant-project>/topics/raw-logs
COLLECTOR_ID = os.environ.get("SOCFIRST_COLLECTOR_ID", os.uname().nodename if hasattr(os, "uname") else "collector")
UDP_PORT = int(os.environ.get("SOCFIRST_UDP_PORT", "514"))
TCP_PORT = int(os.environ.get("SOCFIRST_TCP_PORT", "514"))
TLS_PORT = int(os.environ.get("SOCFIRST_TLS_PORT", "6514"))
HTTP_PORT = int(os.environ.get("SOCFIRST_HTTP_PORT", "8088"))
TLS_CERT = os.environ.get("SOCFIRST_TLS_CERT", "")
TLS_KEY = os.environ.get("SOCFIRST_TLS_KEY", "")
HTTP_TOKEN = os.environ.get("SOCFIRST_HTTP_TOKEN", "")
SPOOL_DIR = Path(os.environ.get("SOCFIRST_SPOOL_DIR", "/var/spool/socfirst"))
SPOOL_MAX_MB = int(os.environ.get("SOCFIRST_SPOOL_MAX_MB", "10240"))
MAX_LINE = 1024 * 1024
METRICS: dict[str, int] = defaultdict(int)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Forwarder:
    """Batched Pub/Sub publisher with a disk spool for outages."""

    def __init__(self, topic: str):
        from google.cloud import pubsub_v1
        from google.cloud.pubsub_v1.types import BatchSettings, LimitExceededBehavior, PublisherOptions, PublishFlowControl

        self.topic = topic
        self.client = pubsub_v1.PublisherClient(
            batch_settings=BatchSettings(max_messages=1000, max_bytes=9 * 1024 * 1024, max_latency=0.2),
            publisher_options=PublisherOptions(
                flow_control=PublishFlowControl(message_limit=200_000, byte_limit=512 * 1024 * 1024, limit_exceeded_behavior=LimitExceededBehavior.BLOCK)
            ),
        )
        SPOOL_DIR.mkdir(parents=True, exist_ok=True)
        self.spool_lock = threading.Lock()
        self.spool_file = None
        self.spool_bytes = sum(p.stat().st_size for p in SPOOL_DIR.glob("*.jsonl"))

    def send(self, data: bytes, attrs: dict[str, str]) -> None:
        METRICS["received"] += 1
        fut = self.client.publish(self.topic, data, **attrs)
        fut.add_done_callback(lambda f: self._done(f, data, attrs))

    def _done(self, fut, data: bytes, attrs: dict[str, str]) -> None:
        if fut.exception() is None:
            METRICS["published"] += 1
            return
        METRICS["publish_errors"] += 1
        self._spool(data, attrs)

    def _spool(self, data: bytes, attrs: dict[str, str]) -> None:
        rec = (json.dumps({"d": base64.b64encode(data).decode(), "a": attrs}) + "\n").encode()
        with self.spool_lock:
            if self.spool_bytes + len(rec) > SPOOL_MAX_MB * 1024 * 1024:
                METRICS["dropped_spool_full"] += 1
                return
            if self.spool_file is None:
                self.spool_file = open(SPOOL_DIR / f"{int(time.time())}-{uuid.uuid4().hex[:8]}.jsonl", "ab")
            self.spool_file.write(rec)
            self.spool_file.flush()
            self.spool_bytes += len(rec)
            METRICS["spooled"] += 1

    def replay_forever(self, stop: threading.Event) -> None:
        while not stop.wait(30):
            with self.spool_lock:
                if self.spool_file is not None:
                    self.spool_file.close()
                    self.spool_file = None
            for path in sorted(SPOOL_DIR.glob("*.jsonl")):
                try:
                    futures = []
                    with open(path, "rb") as fh:
                        for line in fh:
                            rec = json.loads(line)
                            futures.append(self.client.publish(self.topic, base64.b64decode(rec["d"]), **rec["a"]))
                    for f in futures:
                        f.result(timeout=120)
                    size = path.stat().st_size
                    path.unlink()
                    with self.spool_lock:
                        self.spool_bytes -= size
                    METRICS["replayed"] += len(futures)
                    log.info("replayed %d spooled messages from %s", len(futures), path.name)
                except Exception as exc:  # noqa: BLE001 - still offline, try later
                    log.warning("spool replay deferred: %s", exc)
                    break


def attrs_for(transport: str, peer: str, content_type: str = "text") -> dict[str, str]:
    return {"source": "collector", "transport": transport, "peer": peer, "received_at": now_iso(), "collector_id": COLLECTOR_ID[:100], "content_type": content_type}


class SyslogUDP(asyncio.DatagramProtocol):
    def __init__(self, fwd: Forwarder):
        self.fwd = fwd

    def datagram_received(self, data: bytes, addr) -> None:
        for line in data.splitlines():
            if line.strip():
                self.fwd.send(line[:MAX_LINE], attrs_for("udp", addr[0]))


async def handle_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, fwd: Forwarder, transport: str) -> None:
    peer = (writer.get_extra_info("peername") or ("?",))[0]
    try:
        while True:
            first = await reader.read(1)
            if not first:
                break
            if first.isdigit():  # RFC 6587 octet counting: "<len> <msg>"
                digits = first + await reader.readuntil(b" ")
                length = int(digits[:-1])
                if length > MAX_LINE:
                    raise ValueError("frame too large")
                msg = await reader.readexactly(length)
            else:
                msg = first + await reader.readuntil(b"\n")
            msg = msg.rstrip(b"\r\n\x00")
            if msg:
                fwd.send(msg, attrs_for(transport, peer))
    except (asyncio.IncompleteReadError, ConnectionResetError):
        pass
    except Exception as exc:  # noqa: BLE001
        METRICS["stream_errors"] += 1
        log.warning("stream from %s closed: %s", peer, exc)
    finally:
        writer.close()


async def handle_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, fwd: Forwarder) -> None:
    """Minimal HTTP/1.1 endpoint (no framework dependency)."""
    peer = (writer.get_extra_info("peername") or ("?",))[0]

    async def respond(code: int, body: dict) -> None:
        payload = json.dumps(body).encode()
        writer.write(f"HTTP/1.1 {code} {'OK' if code < 400 else 'ERROR'}\r\nContent-Type: application/json\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode() + payload)
        await writer.drain()
        writer.close()

    try:
        request_line = (await reader.readuntil(b"\r\n")).decode(errors="replace").split()
        headers = {}
        while (line := await reader.readuntil(b"\r\n")) != b"\r\n":
            k, _, v = line.decode(errors="replace").partition(":")
            headers[k.strip().lower()] = v.strip()
        method, path = request_line[0], request_line[1]
        if method == "GET" and path == "/healthz":
            return await respond(200, {"status": "ok", "collector": COLLECTOR_ID})
        if method == "GET" and path == "/metrics":
            return await respond(200, dict(METRICS))
        if method != "POST" or path != "/ingest":
            return await respond(404, {"error": "not found"})
        token = headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not HTTP_TOKEN or not hmac.compare_digest(token, HTTP_TOKEN):
            return await respond(401, {"error": "unauthorized"})
        length = int(headers.get("content-length", "0"))
        if length > 64 * 1024 * 1024:
            return await respond(413, {"error": "payload too large"})
        body = await reader.readexactly(length)
        n = 0
        for line in body.splitlines():
            if line.strip():
                fwd.send(line[:MAX_LINE], attrs_for("http", peer, "json"))
                n += 1
        await respond(200, {"accepted": n})
    except Exception as exc:  # noqa: BLE001
        METRICS["http_errors"] += 1
        log.warning("http request from %s failed: %s", peer, exc)
        writer.close()


async def serve() -> None:
    if not TOPIC.startswith("projects/"):
        sys.exit("SOCFIRST_TOPIC must be projects/<tenant-project>/topics/raw-logs")
    fwd = Forwarder(TOPIC)
    stop = threading.Event()
    threading.Thread(target=fwd.replay_forever, args=(stop,), daemon=True).start()
    loop = asyncio.get_running_loop()

    await loop.create_datagram_endpoint(lambda: SyslogUDP(fwd), local_addr=("0.0.0.0", UDP_PORT))
    servers = [await asyncio.start_server(lambda r, w: handle_stream(r, w, fwd, "tcp"), "0.0.0.0", TCP_PORT, limit=MAX_LINE + 16)]
    if TLS_CERT and TLS_KEY:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(TLS_CERT, TLS_KEY)
        servers.append(await asyncio.start_server(lambda r, w: handle_stream(r, w, fwd, "tls"), "0.0.0.0", TLS_PORT, ssl=ctx, limit=MAX_LINE + 16))
    servers.append(await asyncio.start_server(lambda r, w: handle_http(r, w, fwd), "0.0.0.0", HTTP_PORT, limit=MAX_LINE + 16))
    log.info("collector %s forwarding to %s (udp/%d tcp/%d%s http/%d)", COLLECTOR_ID, TOPIC, UDP_PORT, TCP_PORT, f" tls/{TLS_PORT}" if TLS_CERT else "", HTTP_PORT)

    done = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, done.set)
        except NotImplementedError:  # Windows
            pass

    async def stats():
        while not done.is_set():
            await asyncio.sleep(60)
            log.info("metrics %s", json.dumps(dict(METRICS)))

    asyncio.create_task(stats())
    await done.wait()
    stop.set()
    for s in servers:
        s.close()
    fwd.client.stop()  # flushes pending batches


def upload(path: str, bucket: str) -> None:
    from google.cloud import storage

    name = f"uploads/{COLLECTOR_ID}/{datetime.now(timezone.utc):%Y/%m/%d}/{uuid.uuid4().hex[:8]}-{Path(path).name}"
    blob = storage.Client().bucket(bucket).blob(name)
    blob.metadata = {"collector_id": COLLECTOR_ID, "peer": "bulk-upload"}
    blob.upload_from_filename(path)
    print(f"uploaded gs://{bucket}/{name}")


def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    p = argparse.ArgumentParser(description="SecurityOperationCenterFirst Log Collector")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    up = sub.add_parser("upload")
    up.add_argument("file")
    up.add_argument("--bucket", default=os.environ.get("SOCFIRST_LANDING_BUCKET", ""))
    args = p.parse_args()
    if args.cmd == "serve":
        asyncio.run(serve())
    else:
        if not args.bucket:
            sys.exit("--bucket or SOCFIRST_LANDING_BUCKET required")
        upload(args.file, args.bucket)


if __name__ == "__main__":
    main()
