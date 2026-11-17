"""
Entity- and time-based correlation of Elastic Security alerts into attack chains.

Why this module exists
----------------------
Grouping by ``kibana.alert.ancestors.id`` only collects alerts that were derived from
the *same source event*.  That is provenance, not attack progression: it cannot link a
phishing-spawned shell to the credential dump it launched an hour later, nor the same
intruder moving from one host to the next.

This module links alerts through evidence that actually describes progression:

``lineage``       process ancestry on the same host (``process.entity_id``,
                  ``process.parent.entity_id``, ``process.Ext.ancestry``)
``lateral``       a network hop to another *monitored* host followed shortly by an
                  alert on it (``destination.ip`` / ``source.ip`` vs ``host.ip``)
``host_session``  consecutive alerts on one host with no longer than ``host_gap`` of
                  silence in between (weak evidence, reported separately)

Alerts are nodes, links are edges, and every connected component is a chain.  Each chain
reports how many distinct links of every kind it contains (``evidence``), the links
themselves (``links``, oriented from the earlier alert to the later one), the host identity
of each alert (``host_keys``) and whether it rests on weak evidence alone (``weak_only``).

Guard rails worth knowing about
-------------------------------
* ``max_span`` is a soft limit: a long chain is cut at it, but alerts joined by strong
  evidence (lineage / lateral) are never separated, so a chain can run longer.
* Hubs (a domain controller that every client talks to) would glue unrelated hosts
  together, so a host tied to more than ``max_lateral_fan`` distinct other hosts through
  network evidence receives no lateral links, however many alerts it raises.
* After the ``max_span`` cut every chain is re-checked for connectivity, so a chain is
  always one connected set of alerts and its ``evidence`` counts only links inside it.
* A long-lived ancestor that itself alerts (``explorer.exe``) joins all of its alerting
  descendants inside ``lineage_window``; shorten that window if this proves noisy.
* The same machine is one host even if some alerts only carry ``host.name``, provided
  that name maps to exactly one ``host.id`` elsewhere in the data.

Everything here is pure Python: no I/O, deterministic for a given input, and unit-testable
without Elasticsearch.
"""
from __future__ import annotations

import bisect
import hashlib
import logging
import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

from cyber_attack_chain.config.constants import Evidence

# The readers live in ``utils.alert_fields`` so the SEPSes transformer interprets alerts
# exactly the way the correlator does; the private aliases keep this module's code (and
# its tests) unchanged.
from cyber_attack_chain.utils.alert_fields import (
    build_host_aliases,
    dig as _dig,
    extract_tactics as _extract_tactics,
    first_str as _first_str,
    ip_set as _ip_set,
    make_host_key,
    parse_ts as _parse_ts,
    read_host as _read_host,
    resolve_host_id,
    str_list as _str_list,
    usable_for_lateral as _usable_for_lateral,
)

logger = logging.getLogger(__name__)

REASON_LINEAGE = Evidence.LINEAGE
REASON_LATERAL = Evidence.LATERAL
REASON_HOST_SESSION = Evidence.HOST_SESSION
_STRONG_REASONS = (REASON_LINEAGE, REASON_LATERAL)


# --------------------------------------------------------------------------- config
@dataclass(frozen=True)
class CorrelationConfig:
    """Tunable correlation parameters (all durations are inclusive upper bounds)."""

    host_gap: timedelta = timedelta(minutes=30)
    lineage_window: timedelta = timedelta(hours=24)
    lateral_window: timedelta = timedelta(minutes=30)
    max_span: timedelta = timedelta(hours=72)
    min_chain_size: int = 2
    min_distinct_tactics: int = 0
    max_lateral_fan: int = 5
    enable_host_sessions: bool = True
    enable_lateral_movement: bool = True

    def __post_init__(self) -> None:
        for name in ("host_gap", "lineage_window", "lateral_window", "max_span"):
            if getattr(self, name) <= timedelta(0):
                raise ValueError(f"{name} must be a positive duration")
        if self.min_chain_size < 1:
            raise ValueError("min_chain_size must be >= 1")
        if self.max_lateral_fan < 1:
            raise ValueError("max_lateral_fan must be >= 1")
        if self.min_distinct_tactics < 0:
            raise ValueError("min_distinct_tactics must be >= 0")

    @classmethod
    def from_settings(cls, source: Any) -> "CorrelationConfig":
        """
        Build a config from an object exposing optional ``CHAIN_*`` attributes
        (e.g. the project's ``settings``).  Missing attributes fall back to defaults,
        so the pipeline works without touching ``settings.py``.
        """

        def pick(name: str, default: Any) -> Any:
            value = getattr(source, name, None)
            return default if value is None else value

        return cls(
            host_gap=timedelta(minutes=float(pick("CHAIN_HOST_GAP_MINUTES", 30))),
            lineage_window=timedelta(hours=float(pick("CHAIN_LINEAGE_WINDOW_HOURS", 24))),
            lateral_window=timedelta(minutes=float(pick("CHAIN_LATERAL_WINDOW_MINUTES", 30))),
            max_span=timedelta(hours=float(pick("CHAIN_MAX_SPAN_HOURS", 72))),
            min_chain_size=int(pick("CHAIN_MIN_SIZE", 2)),
            min_distinct_tactics=int(pick("CHAIN_MIN_TACTICS", 0)),
            max_lateral_fan=int(pick("CHAIN_MAX_LATERAL_FAN", 5)),
            enable_host_sessions=bool(pick("CHAIN_ENABLE_HOST_SESSIONS", True)),
            enable_lateral_movement=bool(pick("CHAIN_ENABLE_LATERAL", True)),
        )


# ---------------------------------------------------------------------- data model
@dataclass
class _Alert:
    idx: int
    hit: Dict[str, Any]
    doc_id: str
    ts: datetime
    host: str
    host_label: str
    host_ips: FrozenSet[str]
    user: Optional[str]
    entity_id: Optional[str]
    ancestors: Tuple[str, ...]
    src_ips: FrozenSet[str]
    dst_ips: FrozenSet[str]
    risk: float
    rule: str
    tactics: Tuple[str, ...]


@dataclass
class CorrelationStats:
    scanned: int = 0
    usable: int = 0
    skipped_invalid: int = 0
    skipped_duplicate: int = 0
    skipped_no_timestamp: int = 0
    skipped_no_host: int = 0
    components: int = 0
    split_by_span: int = 0
    dropped_too_small: int = 0
    dropped_few_tactics: int = 0
    returned: int = 0

    def as_dict(self) -> Dict[str, int]:
        return dict(self.__dict__)


@dataclass
class CorrelatedChain:
    """One reconstructed chain; ``hits`` are raw Elasticsearch hits in event-time order."""

    key: str
    hits: List[Dict[str, Any]]
    total_size: int
    truncated: bool
    first_ts: datetime
    last_ts: datetime
    hosts: List[str]
    users: List[str]
    tactics: List[str]
    max_risk: float
    evidence: Dict[str, int]
    split_by_span: bool = False
    # The links behind ``evidence`` whose two alerts are both in ``hits``, as
    # (earlier alert id, later alert id, reason), and the host identity of every alert in
    # ``hits`` (alert id -> host key).  The transformer turns them into graph edges and
    # host nodes, so the graph shows the same evidence and the same machines the
    # correlator saw.
    links: List[Tuple[str, str, str]] = field(default_factory=list)
    host_keys: Dict[str, str] = field(default_factory=dict)

    @property
    def strong_links(self) -> int:
        return sum(self.evidence.get(r, 0) for r in _STRONG_REASONS)

    def to_bucket(self) -> Dict[str, Any]:
        """
        Shape consumed by ``ElasticToSEPSesTransformer.transform_attack_chain`` (the
        former terms-aggregation bucket): ``key`` + ``alerts_in_chain.hits.hits``.
        Extra keys are additive and ignored by existing consumers.
        """
        return {
            "key": self.key,
            "doc_count": self.total_size,
            "alerts_in_chain": {
                "hits": {
                    "total": {"value": self.total_size, "relation": "eq"},
                    "hits": list(self.hits),
                }
            },
            "correlation": {
                "method": "entity_time",
                "first_event_time": self.first_ts.isoformat(),
                "last_event_time": self.last_ts.isoformat(),
                "hosts": list(self.hosts),
                "users": list(self.users),
                "tactics": list(self.tactics),
                "max_risk_score": self.max_risk,
                "evidence": dict(self.evidence),
                "strong_links": self.strong_links,
                "weak_only": self.strong_links == 0,
                "truncated": self.truncated,
                "split_by_span": self.split_by_span,
                "links": [
                    {"source": source, "target": target, "reason": reason}
                    for source, target, reason in self.links
                ],
                "host_keys": dict(self.host_keys),
            },
        }


class _DisjointSet:
    def __init__(self, n: int) -> None:
        self._parent = list(range(n))
        self._size = [1] * n

    def find(self, x: int) -> int:
        root = x
        while self._parent[root] != root:
            root = self._parent[root]
        while self._parent[x] != root:
            self._parent[x], x = root, self._parent[x]
        return root

    def union(self, a: int, b: int) -> bool:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return False
        if self._size[ra] < self._size[rb]:
            ra, rb = rb, ra
        self._parent[rb] = ra
        self._size[ra] += self._size[rb]
        return True


# ----------------------------------------------------------------------- correlator
class AttackChainCorrelator:
    """Turn a flat list of alert hits into ranked attack chains."""

    def __init__(self, config: Optional[CorrelationConfig] = None) -> None:
        self.config = config or CorrelationConfig()

    # public ---------------------------------------------------------------------
    def correlate(
        self,
        hits: Sequence[Dict[str, Any]],
        *,
        max_chains: int = 100,
        max_chain_size: int = 100,
    ) -> Tuple[List[CorrelatedChain], CorrelationStats]:
        if max_chains < 1 or max_chain_size < 1:
            raise ValueError("max_chains and max_chain_size must be >= 1")

        stats = CorrelationStats()
        alerts = self._normalise(hits, stats)
        stats.usable = len(alerts)
        if not alerts:
            return [], stats

        everything = _DisjointSet(len(alerts))  # all evidence
        strong = _DisjointSet(len(alerts))  # lineage + lateral only
        edges: Set[Tuple[int, int, str]] = set()

        def link(a: int, b: int, reason: str) -> None:
            if a == b:
                return
            edges.add((min(a, b), max(a, b), reason))
            everything.union(a, b)
            if reason in _STRONG_REASONS:
                strong.union(a, b)

        self._link_lineage(alerts, link)
        if self.config.enable_lateral_movement:
            self._link_lateral(alerts, link)
        if self.config.enable_host_sessions:
            self._link_host_sessions(alerts, link)

        members: Dict[int, List[_Alert]] = defaultdict(list)
        for alert in alerts:
            members[everything.find(alert.idx)].append(alert)  # alerts are already time-ordered
        stats.components = len(members)

        # 1. cut every component at max_span (alerts joined by strong evidence stay together)
        segment_of: Dict[int, int] = {}
        segment_count = 0
        for group in members.values():
            for segment in self._split_by_span(group, strong):
                for alert in segment:
                    segment_of[alert.idx] = segment_count
                segment_count += 1

        # 2. keep the links that survived the cut and read connectivity again: pulling a
        #    strong unit into an earlier segment can leave the rest of a segment without
        #    the alert that bridged it, and a chain must never be internally disconnected
        kept = [edge for edge in edges if segment_of[edge[0]] == segment_of[edge[1]]]
        linked = _DisjointSet(len(alerts))
        for a, b, _ in kept:
            linked.union(a, b)
        pieces: Dict[int, List[_Alert]] = defaultdict(list)
        for alert in alerts:
            pieces[linked.find(alert.idx)].append(alert)
        evidence: Dict[int, Counter] = defaultdict(Counter)
        kept_links: Dict[int, List[Tuple[int, int, str]]] = defaultdict(list)
        for a, b, reason in sorted(kept):  # alert indexes follow time order: earlier -> later
            evidence[linked.find(a)][reason] += 1
            kept_links[linked.find(a)].append((a, b, reason))
        pieces_per_component = Counter(everything.find(group[0].idx) for group in pieces.values())
        stats.split_by_span = sum(1 for count in pieces_per_component.values() if count > 1)

        chains: List[CorrelatedChain] = []
        for root, group in pieces.items():
            was_split = pieces_per_component[everything.find(group[0].idx)] > 1
            chain = self._build_chain(group, evidence[root], kept_links[root], max_chain_size, was_split)
            if chain.total_size < self.config.min_chain_size:
                stats.dropped_too_small += 1
            elif len(chain.tactics) < self.config.min_distinct_tactics:
                stats.dropped_few_tactics += 1
            else:
                chains.append(chain)

        chains.sort(
            key=lambda c: (
                len(c.tactics),
                1 if c.strong_links else 0,
                c.max_risk,
                c.total_size,
                c.last_ts,
                c.key,
            ),
            reverse=True,
        )
        chains = chains[:max_chains]
        stats.returned = len(chains)
        return chains, stats

    # normalisation --------------------------------------------------------------
    def _normalise(self, hits: Iterable[Dict[str, Any]], stats: CorrelationStats) -> List[_Alert]:
        seen: Set[str] = set()
        staged: List[Tuple[datetime, str, Dict[str, Any]]] = []
        for hit in hits:
            stats.scanned += 1
            if not isinstance(hit, dict):
                stats.skipped_invalid += 1
                continue
            doc_id = str(hit.get("_id") or "")
            if not doc_id:
                stats.skipped_invalid += 1
                continue
            if doc_id in seen:
                stats.skipped_duplicate += 1
                continue
            source = hit.get("_source") or {}
            # Event time, not alert-creation time: a rule's look-back means @timestamp
            # can be much later than the activity it describes.
            ts = _parse_ts(_dig(source, "kibana.alert.original_time")) or _parse_ts(
                _dig(source, "@timestamp")
            )
            if ts is None:
                stats.skipped_no_timestamp += 1
                continue
            seen.add(doc_id)
            staged.append((ts, doc_id, hit))

        staged.sort(key=lambda item: (item[0], item[1]))

        # Some sources only report host.name.  When a name belongs to exactly one host.id
        # elsewhere in the data it is the same machine, so key it by that id.
        aliases = build_host_aliases(_read_host(hit.get("_source") or {}) for _, _, hit in staged)

        alerts: List[_Alert] = []
        first_label: Dict[str, str] = {}
        reported_label: Dict[str, str] = {}  # name given next to the host's own id wins
        for ts, doc_id, hit in staged:
            source = hit.get("_source") or {}
            own_id, host_name = _read_host(source)
            host_id = resolve_host_id(own_id, host_name, aliases)
            host_key = make_host_key(host_id, host_name)
            if host_key is None:
                stats.skipped_no_host += 1
                continue
            label = host_name or host_id or host_key
            first_label.setdefault(host_key, label)
            if own_id and host_name:
                reported_label.setdefault(host_key, host_name)

            entity_id = _first_str(_dig(source, "process.entity_id"))
            lineage = _str_list(_dig(source, "process.parent.entity_id")) + _str_list(
                _dig(source, "process.Ext.ancestry")
            )
            ancestors = tuple(a for a in dict.fromkeys(lineage) if a != entity_id)

            try:
                risk = float(_dig(source, "kibana.alert.risk_score") or 0)
            except (TypeError, ValueError, OverflowError):
                risk = 0.0
            if not math.isfinite(risk):  # NaN would corrupt every ordering that uses it
                risk = 0.0

            alerts.append(
                _Alert(
                    idx=len(alerts),
                    hit=hit,
                    doc_id=doc_id,
                    ts=ts,
                    host=host_key,
                    host_label=label,
                    host_ips=_ip_set(_dig(source, "host.ip")),
                    user=_first_str(_dig(source, "user.name")),
                    entity_id=entity_id,
                    ancestors=ancestors,
                    src_ips=_ip_set(_dig(source, "source.ip")),
                    dst_ips=_ip_set(_dig(source, "destination.ip")),
                    risk=risk,
                    rule=_first_str(_dig(source, "kibana.alert.rule.name")) or "",
                    tactics=_extract_tactics(source),
                )
            )
        for alert in alerts:  # one machine, one display name
            alert.host_label = reported_label.get(alert.host) or first_label[alert.host]
        return alerts

    # linking --------------------------------------------------------------------
    def _link_lineage(self, alerts: Sequence[_Alert], link) -> None:
        window = self.config.lineage_window
        groups: Dict[Tuple[str, str], List[_Alert]] = defaultdict(list)
        for alert in alerts:
            if alert.entity_id:
                groups[(alert.host, alert.entity_id)].append(alert)
        times = {key: [a.ts for a in group] for key, group in groups.items()}

        # the same process raising several alerts
        for group in groups.values():
            for prev, cur in zip(group, group[1:]):
                if cur.ts - prev.ts <= window:
                    link(prev.idx, cur.idx, REASON_LINEAGE)

        # an alert on a descendant of a process that also alerted
        for alert in alerts:
            for ancestor in alert.ancestors:
                key = (alert.host, ancestor)
                ancestor_group = groups.get(key)
                if not ancestor_group:
                    continue
                pos = bisect.bisect_left(times[key], alert.ts)
                for cand in (pos - 1, pos):  # nearest neighbour on each side
                    if 0 <= cand < len(ancestor_group) and abs(ancestor_group[cand].ts - alert.ts) <= window:
                        link(alert.idx, ancestor_group[cand].idx, REASON_LINEAGE)

    def _link_lateral(self, alerts: Sequence[_Alert], link) -> None:
        window = self.config.lateral_window
        by_host: Dict[str, List[_Alert]] = defaultdict(list)
        ip_owners: Dict[str, Set[str]] = defaultdict(set)
        for alert in alerts:
            by_host[alert.host].append(alert)
            for ip in alert.host_ips:
                if _usable_for_lateral(ip):
                    ip_owners[ip].add(alert.host)
        times = {host: [a.ts for a in group] for host, group in by_host.items()}

        def sole_owner(ip: str) -> Optional[str]:
            owners = ip_owners.get(ip)  # NAT / reused addresses are ambiguous: ignore
            return next(iter(owners)) if owners and len(owners) == 1 else None

        candidates: Set[Tuple[int, int]] = set()
        for alert in alerts:
            # outbound: this alert's host connected to another monitored host, which
            # alerted shortly afterwards
            for ip in alert.dst_ips:
                target = sole_owner(ip)
                if target and target != alert.host:
                    group = by_host[target]
                    pos = bisect.bisect_left(times[target], alert.ts)
                    if pos < len(group) and group[pos].ts - alert.ts <= window:
                        candidates.add((alert.idx, group[pos].idx))
            # inbound: this alert's host was contacted by another monitored host that
            # alerted shortly before
            for ip in alert.src_ips:
                origin = sole_owner(ip)
                if origin and origin != alert.host:
                    group = by_host[origin]
                    pos = bisect.bisect_right(times[origin], alert.ts) - 1
                    if pos >= 0 and alert.ts - group[pos].ts <= window:
                        candidates.add((alert.idx, group[pos].idx))

        # Hub guard: a host that network evidence ties to many different hosts (a domain
        # controller, a proxy) is infrastructure, not a step of one intrusion.  Counted per
        # host, not per alert, so a hub that alerts often cannot slip through one alert at
        # a time.
        partners: Dict[str, Set[str]] = defaultdict(set)
        for a, b in candidates:
            partners[alerts[a].host].add(alerts[b].host)
            partners[alerts[b].host].add(alerts[a].host)
        fan = self.config.max_lateral_fan
        hubs = {host for host, others in partners.items() if len(others) > fan}
        for a, b in sorted(candidates):
            if alerts[a].host not in hubs and alerts[b].host not in hubs:
                link(a, b, REASON_LATERAL)

    def _link_host_sessions(self, alerts: Sequence[_Alert], link) -> None:
        gap = self.config.host_gap
        last: Dict[str, _Alert] = {}
        for alert in alerts:
            previous = last.get(alert.host)
            if previous is not None and alert.ts - previous.ts <= gap:
                link(previous.idx, alert.idx, REASON_HOST_SESSION)
            last[alert.host] = alert

    # chain assembly -------------------------------------------------------------
    def _split_by_span(self, group: List[_Alert], strong: _DisjointSet) -> List[List[_Alert]]:
        """
        Chains of gap-linked alerts can sprawl for weeks; cut them at ``max_span``.

        Alerts tied together by strong evidence form an indivisible unit that stays in the
        segment of its earliest member, so a cut never separates a process from its child
        or a host from the one it attacked.  ``group`` must be in time order.
        """
        segments: List[List[_Alert]] = []
        starts: List[datetime] = []
        segment_of_unit: Dict[int, int] = {}
        for alert in group:
            unit = strong.find(alert.idx)
            n = segment_of_unit.get(unit)
            if n is None:
                if not segments or alert.ts - starts[-1] > self.config.max_span:
                    segments.append([])
                    starts.append(alert.ts)
                n = len(segments) - 1
                segment_of_unit[unit] = n
            segments[n].append(alert)
        return segments

    def _build_chain(
        self,
        segment: List[_Alert],
        evidence: Counter,
        edges: List[Tuple[int, int, str]],
        max_chain_size: int,
        was_split: bool,
    ) -> CorrelatedChain:
        anchor = segment[0]
        # Keyed on the earliest alert so re-runs upsert the same chain as it grows.
        key = hashlib.sha256(anchor.doc_id.encode("utf-8")).hexdigest()[:16]
        tactics = list(dict.fromkeys(t for a in segment for t in a.tactics))
        selected = (
            segment if len(segment) <= max_chain_size else self._select_events(segment, max_chain_size)
        )
        doc_of = {a.idx: a.doc_id for a in selected}
        return CorrelatedChain(
            key=key,
            hits=[a.hit for a in selected],
            total_size=len(segment),
            truncated=len(selected) < len(segment),
            first_ts=segment[0].ts,
            last_ts=segment[-1].ts,
            hosts=self._host_labels(segment),
            users=sorted({a.user for a in segment if a.user}),
            tactics=tactics,
            max_risk=max(a.risk for a in segment),
            evidence=dict(sorted(evidence.items())),  # stable key order across runs
            split_by_span=was_split,
            links=[(doc_of[a], doc_of[b], reason) for a, b, reason in edges if a in doc_of and b in doc_of],
            host_keys={a.doc_id: a.host for a in selected},
        )

    @staticmethod
    def _host_labels(segment: List[_Alert]) -> List[str]:
        """Display names of the chain's hosts; two machines sharing a name stay distinguishable."""
        label_of = {a.host: a.host_label for a in segment}
        taken = Counter(label_of.values())
        return sorted(
            label if taken[label] == 1 else f"{label} [{key}]" for key, label in label_of.items()
        )

    @staticmethod
    def _select_events(segment: List[_Alert], cap: int) -> List[_Alert]:
        """Keep the anchor, then the strongest alert per tactic set, then fill by risk."""
        chosen: Set[int] = {segment[0].idx}
        strongest: Dict[Tuple[str, ...], _Alert] = {}
        for alert in segment:
            signature = alert.tactics or (f"rule:{alert.rule}",)
            current = strongest.get(signature)
            if current is None or alert.risk > current.risk:
                strongest[signature] = alert
        by_risk = lambda a: (-a.risk, a.ts, a.doc_id)  # noqa: E731
        for alert in sorted(strongest.values(), key=by_risk):
            if len(chosen) >= cap:
                break
            chosen.add(alert.idx)
        for alert in sorted(segment, key=by_risk):
            if len(chosen) >= cap:
                break
            chosen.add(alert.idx)
        return [a for a in segment if a.idx in chosen]
