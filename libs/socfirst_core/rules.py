"""Streaming detection rules (rules as code).

A rule is a YAML file in detections/stream/::

    id: gcp-sa-key-created
    title: Service account key created
    severity: medium
    mitre: [{tactic: Persistence, technique_id: T1098.001, technique: "Account Manipulation: Additional Cloud Credentials"}]
    source_types: [gcp_audit]
    match:
      all:
        - {field: action, op: endswith, value: CreateServiceAccountKey}
        - {field: outcome, op: eq, value: success}
    group_by: [principal_user]
    suppress_minutes: 60
    tests:
      match:    [{...normalized event...}]
      no_match: [{...}]

Conditions: {all: [...]}, {any: [...]}, {not: {...}} or a leaf {field, op, value}. Fields are event
columns or dotted paths into ``labels.*`` / ``raw.*`` (JSON parsed lazily, once per event).
String comparisons are case-insensitive unless the leaf sets ``case_sensitive: true``. When a field
resolves to a list, a leaf matches if any element matches.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from .events import SEVERITY_RANK

DETECTIONS_DIR = Path(os.environ.get("DETECTIONS_DIR", Path(__file__).parent / "detections"))
_MISSING = object()


class EventView:
    """Read-only accessor over a normalized event with lazy JSON parsing of labels/raw."""

    __slots__ = ("event", "_cache")

    def __init__(self, event: dict):
        self.event = event
        self._cache: dict[str, Any] = {}

    def _json(self, key: str) -> Any:
        if key not in self._cache:
            value = self.event.get(key)
            if isinstance(value, str):
                try:
                    value = json.loads(value)
                except ValueError:
                    value = None
            self._cache[key] = value
        return self._cache[key]

    def get(self, path: str) -> Any:
        head, _, rest = path.partition(".")
        if head in ("labels", "raw"):
            value = self._json(head)
        else:
            value = self.event.get(head, _MISSING)
        return _walk(value, rest) if rest else value


def _walk(value: Any, path: str) -> Any:
    for part in path.split("."):
        if value is _MISSING or value is None:
            return _MISSING
        if isinstance(value, dict):
            value = value.get(part, _MISSING)
        elif isinstance(value, list) and part.isdigit():
            idx = int(part)
            value = value[idx] if idx < len(value) else _MISSING
        else:
            return _MISSING
    return value


class _ItemView:
    """Accessor for any_item sub-conditions over list elements."""

    __slots__ = ("item",)

    def __init__(self, item: Any):
        self.item = item

    def get(self, path: str) -> Any:
        return _walk(self.item, path) if path else self.item


Predicate = Callable[[Any], bool]


def _norm(v: Any, cs: bool) -> Any:
    return v if cs or not isinstance(v, str) else v.lower()


def _scalar_op(op: str, value: Any, cs: bool) -> Callable[[Any], bool]:
    if op in ("eq", "ne"):
        target = _norm(value, cs)
        eq = lambda x: _norm(x, cs) == target or (isinstance(x, (int, float)) and str(x) == str(value))  # noqa: E731
        return eq if op == "eq" else (lambda x: not eq(x))
    if op in ("in", "not_in"):
        targets = {_norm(v, cs) for v in value}
        strs = {str(v) for v in value}
        isin = lambda x: _norm(x, cs) in targets or str(x) in strs  # noqa: E731
        return isin if op == "in" else (lambda x: not isin(x))
    if op in ("contains", "contains_any"):
        needles = [_norm(v, cs) for v in (value if isinstance(value, list) else [value])]
        return lambda x: isinstance(x, str) and any(n in _norm(x, cs) for n in needles)
    if op == "contains_all":
        needles = [_norm(v, cs) for v in value]
        return lambda x: isinstance(x, str) and all(n in _norm(x, cs) for n in needles)
    if op in ("startswith", "endswith"):
        needles = tuple(_norm(v, cs) for v in (value if isinstance(value, list) else [value]))
        meth = str.startswith if op == "startswith" else str.endswith
        return lambda x: isinstance(x, str) and meth(_norm(x, cs), needles)
    if op == "regex":
        rx = re.compile(value, 0 if cs else re.IGNORECASE)
        return lambda x: isinstance(x, str) and rx.search(x) is not None
    if op in ("cidr", "not_cidr"):
        nets = [ipaddress.ip_network(v, strict=False) for v in (value if isinstance(value, list) else [value])]

        def in_nets(x: Any) -> bool:
            try:
                ip = ipaddress.ip_address(x)
            except (TypeError, ValueError):
                return False
            return any(ip.version == n.version and ip in n for n in nets)

        return in_nets if op == "cidr" else (lambda x: x is not None and x is not _MISSING and not in_nets(x))
    if op in ("gt", "gte", "lt", "lte"):
        num = float(value)
        cmp = {"gt": float.__gt__, "gte": float.__ge__, "lt": float.__lt__, "lte": float.__le__}[op]

        def numeric(x: Any) -> bool:
            try:
                return cmp(float(x), num)
            except (TypeError, ValueError):
                return False

        return numeric
    raise ValueError(f"unknown operator {op!r}")


def compile_condition(spec: dict) -> Predicate:
    if not isinstance(spec, dict):
        raise ValueError(f"condition must be a mapping, got {spec!r}")
    if "all" in spec:
        parts = [compile_condition(s) for s in spec["all"]]
        return lambda v: all(p(v) for p in parts)
    if "any" in spec:
        parts = [compile_condition(s) for s in spec["any"]]
        return lambda v: any(p(v) for p in parts)
    if "not" in spec:
        inner = compile_condition(spec["not"])
        return lambda v: not inner(v)

    path, op = spec["field"], spec["op"]
    value = spec.get("value")
    cs = bool(spec.get("case_sensitive", False))

    if op == "exists":
        want = value is not False
        return lambda v: (v.get(path) not in (_MISSING, None, "", [])) == want
    if op == "any_item":
        inner = compile_condition(value)
        return lambda v: isinstance(lst := v.get(path), list) and any(inner(_ItemView(i)) for i in lst)
    if op == "json_contains":
        # Substring test on the JSON serialization of a nested value (request bodies, policies).
        needles = [_norm(n, cs) for n in (value if isinstance(value, list) else [value])]

        def json_leaf(v: Any) -> bool:
            x = v.get(path)
            if x is _MISSING or x is None:
                return False
            text = _norm(json.dumps(x, separators=(",", ":")) if not isinstance(x, str) else x, cs)
            return any(n in text for n in needles)

        return json_leaf

    test = _scalar_op(op, value, cs)
    negative = op in ("ne", "not_in", "not_cidr")

    def leaf(v: Any) -> bool:
        x = v.get(path)
        if x is _MISSING or x is None:
            return negative
        if isinstance(x, list):
            return all(test(i) for i in x) if negative else any(test(i) for i in x)
        return test(x)

    return leaf


@dataclass
class Rule:
    id: str
    title: str
    description: str
    severity: str
    source_types: frozenset[str] | None
    predicate: Predicate
    group_by: list[str]
    suppress_minutes: int
    mitre: list[dict] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)
    response: list[str] = field(default_factory=list)
    tests: dict = field(default_factory=dict)
    enabled: bool = True
    severity_from_event: bool = False  # pass-through rules (Defender, CEF) keep the source severity

    def severity_for(self, event: dict) -> str:
        if self.severity_from_event and event.get("severity") in SEVERITY_RANK:
            return max(self.severity, event["severity"], key=lambda s: SEVERITY_RANK[s])
        return self.severity

    def matches(self, view: EventView) -> bool:
        if self.source_types is not None and view.event.get("source_type") not in self.source_types:
            return False
        return self.predicate(view)

    def group_key(self, view: EventView) -> str:
        parts = []
        for f in self.group_by:
            v = view.get(f)
            parts.append("" if v in (_MISSING, None) else str(v))
        return "|".join(parts)

    def alert_id(self, view: EventView) -> str:
        bucket = int(view.event["event_time"]) // (self.suppress_minutes * 60 * 1_000_000)
        return alert_id(self.id, self.group_key(view), bucket)

    def meta(self) -> dict:
        return {
            "rule_id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "mitre": self.mitre,
            "tags": self.tags,
            "response": self.response,
        }


def alert_id(rule_id: str, key: str, bucket: int) -> str:
    return hashlib.sha256(f"{rule_id}|{key}|{bucket}".encode()).hexdigest()[:24]


def _load_rule(doc: dict, origin: str) -> Rule:
    for required in ("id", "title", "severity", "match"):
        if required not in doc:
            raise ValueError(f"{origin}: missing '{required}'")
    if doc["severity"] not in SEVERITY_RANK:
        raise ValueError(f"{origin}: invalid severity {doc['severity']!r}")
    st = doc.get("source_types")
    return Rule(
        id=doc["id"],
        title=doc["title"],
        description=(doc.get("description") or "").strip(),
        severity=doc["severity"],
        source_types=frozenset(st) if st else None,
        predicate=compile_condition(doc["match"]),
        group_by=list(doc.get("group_by") or []),
        suppress_minutes=int(doc.get("suppress_minutes", 60)),
        mitre=list(doc.get("mitre") or []),
        tags=list(doc.get("tags") or []),
        references=list(doc.get("references") or []),
        false_positives=list(doc.get("false_positives") or []),
        response=list(doc.get("response") or []),
        tests=dict(doc.get("tests") or {}),
        enabled=bool(doc.get("enabled", True)),
        severity_from_event=bool(doc.get("severity_from_event", False)),
    )


def load_stream_rules(directory: Path | None = None, include_disabled: bool = False) -> list[Rule]:
    directory = Path(directory or DETECTIONS_DIR / "stream")
    rules, seen = [], set()
    for path in sorted(directory.glob("*.yaml")):
        # One or more rules per file (YAML documents separated by ---).
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if not doc:
                continue
            rule = _load_rule(doc, f"{path.name}:{doc.get('id', '?')}")
            if rule.id in seen:
                raise ValueError(f"duplicate rule id {rule.id}")
            seen.add(rule.id)
            if rule.enabled or include_disabled:
                rules.append(rule)
    return rules


class RuleSet:
    """Rules indexed by source_type so each event is only tested against relevant rules."""

    def __init__(self, rules: list[Rule]):
        self.rules = rules
        self._by_source: dict[str, list[Rule]] = {}
        self._any: list[Rule] = [r for r in rules if r.source_types is None]
        for r in rules:
            for st in r.source_types or ():
                self._by_source.setdefault(st, []).append(r)

    def evaluate(self, event: dict) -> tuple[EventView, list[Rule]]:
        view = EventView(event)
        candidates = self._by_source.get(event.get("source_type", ""), []) + self._any
        return view, [r for r in candidates if r.predicate(view)]


@dataclass
class CorrelationRule:
    id: str
    title: str
    description: str
    severity: str
    query: str
    every_minutes: int
    lookback_minutes: int
    suppress_minutes: int
    params: dict
    mitre: list[dict]
    response: list[str]
    enabled: bool = True

    def meta(self) -> dict:
        return {
            "rule_id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "mitre": self.mitre,
            "tags": ["correlation"],
            "response": self.response,
        }


def load_correlation_rules(directory: Path | None = None) -> list[CorrelationRule]:
    directory = Path(directory or DETECTIONS_DIR / "correlation")
    out = []
    docs = [(p, d) for p in sorted(directory.glob("*.yaml")) for d in yaml.safe_load_all(p.read_text(encoding="utf-8")) if d]
    for path, d in docs:
        for required in ("id", "title", "severity", "query"):
            if required not in d:
                raise ValueError(f"{path.name}: missing '{required}'")
        if "@start" not in d["query"] or "@end" not in d["query"]:
            raise ValueError(f"{path.name}: query must filter event_time with @start and @end")
        rule = CorrelationRule(
            id=d["id"],
            title=d["title"],
            description=(d.get("description") or "").strip(),
            severity=d["severity"],
            query=d["query"],
            every_minutes=int(d.get("every_minutes", 5)),
            lookback_minutes=int(d.get("lookback_minutes", 15)),
            suppress_minutes=int(d.get("suppress_minutes", 60)),
            params=dict(d.get("params") or {}),
            mitre=list(d.get("mitre") or []),
            response=list(d.get("response") or []),
            enabled=bool(d.get("enabled", True)),
        )
        if rule.enabled:
            out.append(rule)
    return out
