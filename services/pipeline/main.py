"""Cloud Run worker pool entry point for the ingestion and detection pipeline.

ROLE=normalizer   raw-normalizer subscription  -> normalize -> normalized-events topic
ROLE=detector     detection-stream subscription -> streaming rules -> Firestore alerts + alerts topic

Pull-based (streaming pull) with flow control; one subscriber process per vCPU because Python
callbacks are GIL-bound. Messages are acked only after their outputs are durably accepted
(publish futures resolved / alert transaction committed), so a crash never loses data; at-least-once
duplicates are harmless (deterministic event and alert IDs).
"""
from __future__ import annotations

import multiprocessing as mp
import os
import signal
import sys
import threading
import time
from collections import defaultdict

from socfirst_core import events, log, rules
from socfirst_core.normalize import normalize

logger = log.get("pipeline")
STATS_EVERY = 60


class Stats:
    def __init__(self, role: str):
        self.role = role
        self.lock = threading.Lock()
        self.counts: dict[str, int] = defaultdict(int)
        self.last = time.monotonic()

    def inc(self, key: str, n: int = 1) -> None:
        with self.lock:
            self.counts[key] += n

    def maybe_emit(self) -> None:
        now = time.monotonic()
        if now - self.last < STATS_EVERY:
            return
        with self.lock:
            counts, self.counts = dict(self.counts), defaultdict(int)
            elapsed, self.last = now - self.last, now
        log.log_event("pipeline_stats", f"{self.role} stats", role=self.role, pid=os.getpid(), seconds=round(elapsed), **counts)


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------
def run_normalizer(subscription: str, stop: threading.Event) -> None:
    from google.cloud.pubsub_v1.types import BatchSettings, FlowControl, PublisherOptions, PublishFlowControl, LimitExceededBehavior

    from socfirst_core import pubsub

    tenant = os.environ["TENANT"]
    topic = os.environ["NORMALIZED_TOPIC"]
    stats = Stats("normalizer")
    publisher = pubsub.publisher(
        batch_settings=BatchSettings(max_messages=500, max_bytes=8 * 1024 * 1024, max_latency=0.05),
        publisher_options=PublisherOptions(
            flow_control=PublishFlowControl(message_limit=20_000, byte_limit=256 * 1024 * 1024, limit_exceeded_behavior=LimitExceededBehavior.BLOCK)
        ),
    )

    def callback(message) -> None:
        attrs = dict(message.attributes)
        try:
            out = normalize(message.data, attrs, tenant)
        except Exception as exc:  # noqa: BLE001 - every record is kept, unparsed if necessary
            out = [events.unparsed(tenant, message.data, attrs, f"{type(exc).__name__}: {exc}")]
            stats.inc("parse_failures")
            log.log_event("parse_failure", "record kept as unparsed", level=30, error=type(exc).__name__, source=attrs.get("source", "sink"))
        if not out:
            message.ack()
            stats.inc("empty")
            return

        pending = {"n": len(out), "failed": False}
        lock = threading.Lock()

        def done(fut) -> None:
            with lock:
                if fut.exception() is not None:
                    pending["failed"] = True
                pending["n"] -= 1
                finished = pending["n"] == 0
            if finished:
                if pending["failed"]:
                    message.nack()
                    stats.inc("publish_failures")
                else:
                    message.ack()
                    stats.inc("normalized", len(out))

        for ev in out:
            data, ev_attrs = events.to_message(ev)
            publisher.publish(topic, data, **ev_attrs).add_done_callback(done)

    _consume(subscription, callback, stop, stats, FlowControl(max_messages=4000, max_bytes=200 * 1024 * 1024))
    publisher.stop()


# ---------------------------------------------------------------------------
# Streaming detector
# ---------------------------------------------------------------------------
class Detector:
    FLUSH_SECONDS = 2.0

    def __init__(self, store, ruleset: rules.RuleSet, stats: Stats):
        self.store = store
        self.ruleset = ruleset
        self.stats = stats
        self.lock = threading.Lock()
        self.pending: dict[str, dict] = {}
        self.messages: list = []

    def on_message(self, message) -> None:
        import json

        try:
            ev = json.loads(message.data)
        except ValueError:
            message.ack()
            self.stats.inc("bad_messages")
            return
        view, matched = self.ruleset.evaluate(ev)
        self.stats.inc("evaluated")
        if not matched:
            message.ack()
            return
        with self.lock:
            for rule in matched:
                aid = rule.alert_id(view)
                slot = self.pending.setdefault(aid, {"rule": rule, "events": [], "severity": rule.severity})
                if len(slot["events"]) < 200:
                    slot["events"].append(ev)
                slot["severity"] = events.severity_max(slot["severity"], rule.severity_for(ev))
            self.messages.append(message)
        self.stats.inc("matches", len(matched))

    def flush(self) -> None:
        with self.lock:
            pending, self.pending = self.pending, {}
            messages, self.messages = self.messages, []
        if not pending:
            return
        ok = True
        for aid, slot in pending.items():
            try:
                created, _doc = self.store.upsert(aid, slot["rule"].meta(), "stream", slot["events"], severity=slot["severity"])
                self.stats.inc("alerts_created" if created else "alerts_updated")
            except Exception:  # noqa: BLE001
                ok = False
                logger.exception("alert upsert failed for %s", aid)
        for m in messages:
            (m.ack if ok else m.nack)()
        if not ok:
            self.stats.inc("flush_failures")

    def run_flusher(self, stop: threading.Event) -> None:
        while not stop.is_set():
            stop.wait(self.FLUSH_SECONDS)
            try:
                self.flush()
            except Exception:  # noqa: BLE001
                logger.exception("flush failed")
        self.flush()


def run_detector(subscription: str, stop: threading.Event) -> None:
    from google.cloud.pubsub_v1.types import FlowControl

    from socfirst_core.alerts import AlertStore

    stats = Stats("detector")
    ruleset = rules.RuleSet(rules.load_stream_rules())
    logger.info("loaded %d streaming rules", len(ruleset.rules))
    detector = Detector(AlertStore(), ruleset, stats)
    flusher = threading.Thread(target=detector.run_flusher, args=(stop,), daemon=True)
    flusher.start()
    _consume(subscription, detector.on_message, stop, stats, FlowControl(max_messages=4000, max_bytes=200 * 1024 * 1024))
    flusher.join(timeout=20)


# ---------------------------------------------------------------------------
def _consume(subscription: str, callback, stop: threading.Event, stats: Stats, flow) -> None:
    from socfirst_core import pubsub

    subscriber = pubsub.subscriber()
    future = subscriber.subscribe(subscription, callback=callback, flow_control=flow, await_callbacks_on_shutdown=True)
    logger.info("pid %s consuming %s", os.getpid(), subscription)
    try:
        while not stop.is_set():
            stop.wait(5)
            stats.maybe_emit()
            if future.done():  # stream died (permissions, deleted subscription...): crash so Cloud Run restarts us
                future.result()
    finally:
        future.cancel()
        try:
            future.result(timeout=30)
        except Exception:  # noqa: BLE001
            pass
        subscriber.close()


def _child(role: str, subscription: str) -> None:
    log.setup()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    {"normalizer": run_normalizer, "detector": run_detector}[role](subscription, stop)


def main() -> int:
    log.setup()
    role = os.environ["ROLE"]
    subscription = os.environ["SUBSCRIPTION"]
    workers = int(os.environ.get("WORKERS", "0")) or max(1, os.cpu_count() or 1)
    if role == "detector":
        workers = min(workers, 2)  # alert writes, not CPU, bound the detector
    logger.info("starting %s with %d processes (release %s)", role, workers, os.environ.get("RELEASE", "dev"))

    ctx = mp.get_context("spawn")
    procs: list = []

    def start_one():
        p = ctx.Process(target=_child, args=(role, subscription), daemon=False)
        p.start()
        procs.append(p)

    for _ in range(workers):
        start_one()

    stopping = {"v": False}

    def terminate(*_):
        stopping["v"] = True
        for p in procs:
            if p.is_alive():
                p.terminate()  # SIGTERM -> graceful drain in the child

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)

    while not stopping["v"]:
        time.sleep(2)
        for p in list(procs):
            if not p.is_alive():
                procs.remove(p)
                if stopping["v"]:
                    continue
                logger.error("worker pid %s exited with %s; restarting", p.pid, p.exitcode)
                time.sleep(5)
                start_one()
    for p in procs:
        p.join(timeout=25)
    return 0


if __name__ == "__main__":
    sys.exit(main())
