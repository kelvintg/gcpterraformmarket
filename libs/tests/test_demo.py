"""The demo generator must exercise the real parsers and rules: baseline stays quiet, every attack
scenario trips exactly the detection it is built for, and backfill gives the anomaly model enough
history. Runs the production normalizers and the production rule pack, no mocks."""
import json
import random
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from zoneinfo import ZoneInfo

import pytest

from socfirst_core import anomaly, demo, rules
from socfirst_core.normalize import normalize

TZ = ZoneInfo("Asia/Ho_Chi_Minh")
# A Tuesday, 10:00 local (03:00 UTC): peak business activity.
PEAK = datetime(2026, 12, 8, 3, 0, tzinfo=timezone.utc)
STREAM = rules.RuleSet(rules.load_stream_rules())
CORRELATION = {r.id: r for r in rules.load_correlation_rules()}
EXPECTED_SOURCES = {"gcp_audit", "gcp_vpc_flow", "gcp_lb", "windows", "paloalto", "cisco_asa", "defender"}


def _normalize(msgs):
    out = []
    for data, attrs in msgs:
        out.extend(normalize(data, attrs, "demo"))
    return out


def _labels(ev):
    lab = ev.get("labels")
    return json.loads(lab) if isinstance(lab, str) else (lab or {})


def _stream_hits(events):
    hits = defaultdict(int)
    for ev in events:
        for rule in STREAM.evaluate(ev)[1]:
            hits[rule.id] += 1
    return dict(hits)


_EXCLUDED = [ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]


def _public(ip):
    """Same test as the data-exfiltration-volume SQL: anything outside RFC 1918 and CGNAT space."""
    try:
        addr = ip_address(ip)
    except ValueError:
        return False
    return not any(addr in net for net in _EXCLUDED)


def _correlation_groups(rule_id, events):
    """Python mirror of each correlation rule's GROUP BY / HAVING (thresholds from the rule pack)."""
    p = CORRELATION[rule_id].params
    groups = defaultdict(list)
    for ev in events:
        lab = _labels(ev)
        if rule_id == "brute-force-authentication" and ev.get("category") == "authentication" and ev.get("outcome") == "failure" and ev.get("src_ip"):
            groups[ev["src_ip"]].append(ev)
        elif rule_id == "password-spray" and ev.get("category") == "authentication" and ev.get("outcome") == "failure" and ev.get("src_ip") and ev.get("principal_user"):
            groups[ev["src_ip"]].append(ev)
        elif rule_id == "port-scan" and ev.get("category") == "network" and ev.get("src_ip") and ev.get("dst_port") is not None:
            groups[ev["src_ip"]].append(ev)
        elif rule_id == "gcp-permission-denied-burst" and ev.get("source_type") == "gcp_audit" and ev.get("outcome") == "failure" and str(lab.get("status_code")) == "7":
            groups[ev["principal_user"]].append(ev)
        elif rule_id == "gcp-mass-deletion" and ev.get("source_type") == "gcp_audit" and ev.get("outcome") == "success" and \
                re.search(r"(?i)(\.delete|\.Delete[A-Za-z]*|\.destroy|\.purge)$", ev.get("action") or ""):
            groups[ev["principal_user"]].append(ev)
        elif rule_id == "web-attack-burst" and ev.get("source_type") == "gcp_lb" and lab.get("armor_outcome") == "DENY":
            groups[ev["src_ip"]].append(ev)
        elif rule_id == "data-exfiltration-volume" and ev.get("category") == "network" and int(ev.get("network_bytes") or 0) > 0 and _public(ev.get("dst_ip") or ""):
            groups[ev["src_ip"]].append(ev)

    def fires(evs):
        if rule_id == "password-spray":
            return len({e["principal_user"] for e in evs}) >= p["threshold"]
        if rule_id == "port-scan":
            return len({e["dst_port"] for e in evs}) >= p["threshold"]
        if rule_id == "gcp-mass-deletion":
            return len({e["target_resource"] for e in evs}) >= p["threshold"]
        if rule_id == "data-exfiltration-volume":
            return sum(int(e["network_bytes"]) for e in evs) >= p["threshold_bytes"]
        return len(evs) >= p["threshold"]

    return {k for k, evs in groups.items() if fires(evs)}


def test_every_message_parses_to_a_known_source():
    rng = random.Random(1)
    msgs = demo.baseline(PEAK, 60, rng, TZ)
    for name in demo.SCENARIOS:
        msgs += demo.scenario(name, PEAK, rng)
    events = _normalize(msgs)
    assert len(events) == len(msgs)
    seen = {e["source_type"] for e in events}
    assert seen == EXPECTED_SOURCES, seen
    assert all(e["event_time"] for e in events)


def test_messages_are_marked_synthetic():
    rng = random.Random(2)
    for data, attrs in demo.baseline(PEAK, 30, rng, TZ) + demo.scenario("defender_alert", PEAK, rng):
        assert attrs.get("demo") == "true"
        text = data.decode()
        assert "@gmail" not in text and "socfirst.com" not in text


def test_a_full_day_of_baseline_triggers_nothing():
    rng = random.Random(3)
    day = PEAK.replace(hour=0)
    windows = [day + timedelta(minutes=5 * i) for i in range(288)]
    events = []
    for end in windows:
        events += _normalize(demo.baseline(end, 5, rng, TZ))
    assert len(events) > 3000  # a realistic volume, not a trickle
    assert _stream_hits(events) == {}
    # Correlation rules look back 15 minutes: check every 15-minute window of the busiest hours.
    for i in range(0, 288, 3):
        chunk = _normalize(demo.baseline(windows[i], 15, random.Random(i), TZ))
        for rule_id in demo.SCENARIO_RULES.values():
            if rule_id in CORRELATION:
                assert not _correlation_groups(rule_id, chunk), (rule_id, windows[i])


@pytest.mark.parametrize("name", sorted(demo.SCENARIOS))
def test_each_scenario_trips_its_detection(name):
    rule_id = demo.SCENARIO_RULES[name]
    events = _normalize(demo.scenario(name, PEAK, random.Random(4)))
    if rule_id in CORRELATION:
        assert _correlation_groups(rule_id, events), f"{name} does not reach the {rule_id} threshold"
    else:
        assert rule_id in _stream_hits(events), f"{name} does not match {rule_id}: {_stream_hits(events)}"


def test_tick_publishes_baseline_and_sometimes_one_attack():
    rng = random.Random(5)
    names = [demo.tick(PEAK + timedelta(minutes=5 * i), rng, TZ, attack_probability=0.15)[1] for i in range(400)]
    attacks = [n for n in names if n]
    assert 0.08 < len(attacks) / len(names) < 0.25
    assert len(set(attacks)) >= 8


def test_backfill_gives_the_anomaly_model_enough_history():
    rng = random.Random(6)
    end = PEAK
    rows, days, count = set(), set(), 0
    for hour, msgs in demo.backfill(end, 14, rng, TZ):
        assert hour < end
        for ev in _normalize(msgs):
            count += 1
            if ev.get("principal_user") and ev["source_type"] in anomaly.SOURCE_TYPES:
                ts = datetime.fromtimestamp(ev["event_time"] / 1_000_000, timezone.utc)
                rows.add((ev["principal_user"], ts.replace(minute=0, second=0, microsecond=0)))
                days.add(ts.date())
    assert len(days) >= 13          # trainer needs MIN_TRAINING_DAYS (7)
    assert len(rows) >= 1000        # and at least 200 principal-hour rows
    assert count < 60_000           # one function run can publish it comfortably
