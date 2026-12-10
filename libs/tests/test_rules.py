"""Every detection rule ships with test cases; this file executes all of them."""
import json
import re

import pytest

from socfirst_core import rules

STREAM = rules.load_stream_rules(include_disabled=True)
CORRELATION = rules.load_correlation_rules()


def _event(spec: dict) -> dict:
    ev = {"event_id": "t", "event_time": 1_764_000_000_000_000, **spec}
    for key in ("labels", "raw"):
        if isinstance(ev.get(key), (dict, list)):
            ev[key] = json.dumps(ev[key])
    return ev


def test_rule_pack_loaded():
    assert len(STREAM) >= 25
    assert len(CORRELATION) >= 8


@pytest.mark.parametrize("rule", STREAM, ids=lambda r: r.id)
def test_stream_rule_cases(rule):
    assert rule.tests.get("match"), f"{rule.id} needs at least one positive test"
    assert rule.tests.get("no_match"), f"{rule.id} needs at least one negative test"
    for case in rule.tests["match"]:
        assert rule.matches(rules.EventView(_event(case))), f"{rule.id} should match {case}"
    for case in rule.tests["no_match"]:
        assert not rule.matches(rules.EventView(_event(case))), f"{rule.id} should not match {case}"


@pytest.mark.parametrize("rule", STREAM, ids=lambda r: r.id)
def test_stream_rule_metadata(rule):
    assert re.fullmatch(r"[a-z0-9-]+", rule.id)
    assert rule.group_by, f"{rule.id} must group alerts"
    for m in rule.mitre:
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", m["technique_id"]), m


@pytest.mark.parametrize("rule", CORRELATION, ids=lambda r: r.id)
def test_correlation_rule_contract(rule):
    q = rule.query
    assert "{events}" in q
    assert "event_time BETWEEN @start AND @end" in q
    for col in ("group_key", "first_seen", "last_seen", "event_count", "principal_user", "src_ip", "host", "target_resource", "sample_event_ids", "details"):
        assert col in q, f"{rule.id} must return {col}"
    for name in rule.params:
        assert f"@{name}" in q, f"{rule.id}: param {name} unused"


def test_alert_id_is_deterministic_per_bucket():
    rule = next(r for r in STREAM if r.id == "gcp-sa-key-created")
    a = rules.EventView(_event({"source_type": "gcp_audit", "principal_user": "x", "target_resource": "y"}))
    b = rules.EventView(_event({"source_type": "gcp_audit", "principal_user": "x", "target_resource": "y", "event_time": 1_764_000_000_000_000 + 60_000_000}))
    c = rules.EventView(_event({"source_type": "gcp_audit", "principal_user": "x", "target_resource": "y", "event_time": 1_764_000_000_000_000 + 7_200_000_000}))
    assert rule.alert_id(a) == rule.alert_id(b)
    assert rule.alert_id(a) != rule.alert_id(c)


def test_ruleset_indexes_by_source():
    rs = rules.RuleSet(STREAM)
    _, matched = rs.evaluate(_event({"source_type": "windows", "action": "audit_policy_changed", "host": "DC1"}))
    assert [r.id for r in matched] == ["win-audit-policy-changed"]
    _, matched = rs.evaluate(_event({"source_type": "gcp_vpc_flow"}))
    assert matched == []


def test_operators():
    view = rules.EventView(_event({"src_ip": "10.1.2.3", "labels": {"n": 5, "items": [{"a": "X"}]}, "message": "Hello"}))
    cases = [
        ({"field": "src_ip", "op": "cidr", "value": ["10.0.0.0/8"]}, True),
        ({"field": "src_ip", "op": "not_cidr", "value": ["10.0.0.0/8"]}, False),
        ({"field": "labels.n", "op": "gte", "value": 5}, True),
        ({"field": "labels.n", "op": "lt", "value": 5}, False),
        ({"field": "labels.items", "op": "any_item", "value": {"field": "a", "op": "eq", "value": "x"}}, True),
        ({"field": "message", "op": "eq", "value": "hello", "case_sensitive": True}, False),
        ({"field": "message", "op": "eq", "value": "hello"}, True),
        ({"field": "missing", "op": "ne", "value": "x"}, True),
        ({"field": "missing", "op": "exists", "value": False}, True),
        ({"field": "labels", "op": "json_contains", "value": '"a":"x"'}, True),
    ]
    for spec, expected in cases:
        assert rules.compile_condition(spec)(view) is expected, spec


def test_severity_from_event():
    rule = next(r for r in STREAM if r.id == "defender-alert")
    assert rule.severity_for({"severity": "high"}) == "high"
    assert rule.severity_for({"severity": "info"}) == "low"
