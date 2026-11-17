"""
Elastic Security alerts -> SEPSes model.

The transformer is pure: it reads alert documents (and the correlator's buckets) and builds
``SEPSesLogEvent`` / ``AttackChain`` objects.  It opens no connection, so it can run
anywhere and is trivial to test.

Identity - what makes two alerts talk about *the same* thing
------------------------------------------------------------
Every entity gets a URI ``<base>Class/<segments>`` (``utils.uris``).  The segments are
chosen so that the same real-world entity always gets the same URI and different entities
never share one:

* ``LogEvent``    the alert's ``_id``.
* ``Host``        the host key (``id:<host.id>`` or ``name:<host.name>``); a correlator
                  bucket supplies it, so a name-only alert maps to the same node as the
                  alerts that carry the id.
* ``Process``     ``<host key>/<process.entity_id>``.  A PID alone is reused by the operating
                  system, so a process without an ``entity_id`` is scoped to its alert.
* ``User``        ``<domain>/<name>`` for a domain account (matched without regard to case);
                  ``<host key>/<name>`` for a local account, because ``root`` or ``SYSTEM`` on
                  one machine is not the same account as on another.
* ``File``        ``<host key>/<path>``; the hashes are properties, so a file seen on several
                  machines is found through them.
* ``NetworkFlow`` the alert's ``_id`` (the connection the alert describes).
"""
from __future__ import annotations

import copy
import hashlib
import logging
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from cyber_attack_chain.config.constants import Evidence
from cyber_attack_chain.config.settings import settings
from cyber_attack_chain.models.event import SEPSesLogEvent
from cyber_attack_chain.models.resource import (
    SEPSesFile,
    SEPSesHost,
    SEPSesNetworkFlow,
    SEPSesProcess,
    SEPSesUser,
)
from cyber_attack_chain.models.threat import (
    AttackChain,
    ChainLink,
    MITRESubTechnique,
    MITRETTP,
    merge_ttps,
)
from cyber_attack_chain.utils.alert_fields import (
    as_list,
    dig,
    first_str,
    ip_list,
    make_host_key,
    parse_ts,
    read_host,
    to_float,
    to_int,
)
from cyber_attack_chain.utils.uris import make_uri, normalize_base_uri

logger = logging.getLogger(__name__)

# Keys of the correlator's summary that are kept on the chain (the heavy ``links`` and
# ``host_keys`` are turned into graph edges and nodes instead).
_CORRELATION_KEYS = (
    "method",
    "first_event_time",
    "last_event_time",
    "hosts",
    "users",
    "tactics",
    "max_risk_score",
    "evidence",
    "strong_links",
    "weak_only",
    "truncated",
    "split_by_span",
    "scan_truncated",
)
_UNSCOPED = "unscoped"  # URI segment for an entity whose host is unknown


def _first_ip(value: Any) -> Optional[str]:
    ips = ip_list(value)
    return ips[0] if ips else None


def _port(value: Any) -> Optional[int]:
    port = to_int(value)
    return port if port is not None and 0 <= port <= 65535 else None


def _number(value: Any) -> Optional[float]:
    """A risk score: whole numbers stay ``int`` so they print and store as ``73``, not ``73.0``."""
    number = to_float(value)
    if number is None:
        return None
    # a whole number beyond 64 bits stays a float: Neo4j stores a float of any size but no wider integer
    return int(number) if number.is_integer() and abs(number) < 2**63 else number


class ElasticToSEPSesTransformer:
    """Transforms Elastic Security alerts into SEPSes-modelled objects."""

    def __init__(self, base_uri: Optional[str] = None):
        self.base_uri = normalize_base_uri(base_uri if base_uri is not None else settings.SEPSES_BASE_URI)

    # ------------------------------------------------------------------- identity
    def uri(self, class_name: str, *segments: Any) -> str:
        return make_uri(self.base_uri, class_name, *segments)

    # ---------------------------------------------------------------------- TTPs
    @staticmethod
    def _tactics_of(value: Any) -> List[Tuple[Optional[str], Optional[str]]]:
        """``(id, name)`` pairs of a rule's tactic, which may be an object, a list or a string."""
        found: List[Tuple[Optional[str], Optional[str]]] = []
        for item in as_list(value):
            if isinstance(item, dict):
                pair = (first_str(item.get("id")), first_str(item.get("name")))
            else:
                text = first_str(item)
                pair = (text, None) if text and text.upper().startswith("TA") and text[2:].isdigit() else (None, text)
            if (pair[0] or pair[1]) and pair not in found:
                found.append(pair)
        return found

    @staticmethod
    def _subtechniques_of(value: Any) -> List[MITRESubTechnique]:
        subs: Dict[str, MITRESubTechnique] = {}
        for item in as_list(value):
            if not isinstance(item, dict):
                continue
            sub_id = first_str(item.get("id"))
            if sub_id and sub_id not in subs:
                subs[sub_id] = MITRESubTechnique(id=sub_id, name=first_str(item.get("name")))
        return list(subs.values())

    def _extract_ttps(self, threat_data: Any) -> List[MITRETTP]:
        """
        MITRE ATT&CK tactic/technique pairs of ``kibana.alert.rule.threat``.

        Each entry of that array names one tactic and the techniques used for it, so a
        technique belongs to the tactic of its own entry.  Entries of another framework are
        skipped; an entry without a tactic still yields its techniques.
        """
        ttps: List[MITRETTP] = []
        for item in as_list(threat_data):
            if not isinstance(item, dict):
                continue
            framework = item.get("framework")
            if framework and "mitre att&ck" not in str(framework).lower():
                continue
            tactics = self._tactics_of(item.get("tactic")) or [(None, None)]
            for technique in as_list(item.get("technique")):
                if not isinstance(technique, dict):
                    continue
                technique_id = first_str(technique.get("id"))
                if not technique_id:
                    continue
                technique_name = first_str(technique.get("name")) or technique_id
                subtechniques = self._subtechniques_of(technique.get("subtechnique"))
                for tactic_id, tactic_name in tactics:
                    ttps.append(
                        MITRETTP(
                            technique_id=technique_id,
                            technique_name=technique_name,
                            tactic_id=tactic_id,
                            tactic_name=tactic_name,
                            subtechniques=list(subtechniques),
                        )
                    )
        return ttps

    # ----------------------------------------------------------------- entities
    def _build_host(
        self, source: Mapping[str, Any], host_key: Optional[str]
    ) -> Tuple[Optional[SEPSesHost], Optional[str], Optional[str]]:
        host_id, host_name = read_host(source)  # type: ignore[arg-type]
        key = host_key or make_host_key(host_id, host_name)
        if key is None:
            return None, None, host_name
        if key.startswith("id:"):
            host_id = host_id or key[3:]
        host = SEPSesHost(
            id=self.uri("Host", key),
            hostname=host_name,
            host_id=host_id,
            ips=ip_list(dig(source, "host.ip")),
        )
        return host, key, host_name

    def _build_user(
        self, source: Mapping[str, Any], host_key: Optional[str], host_name: Optional[str]
    ) -> Optional[SEPSesUser]:
        name = first_str(dig(source, "user.name"))
        domain = first_str(dig(source, "user.domain"))
        user_id = first_str(dig(source, "user.id"))
        label = name or (f"id:{user_id}" if user_id else None)
        if label is None:
            return None
        local = domain is None or (host_name is not None and domain.casefold() == host_name.casefold())
        if domain is not None:  # Windows-style accounts: names are not case sensitive
            label = label.casefold()
        if local:
            scope = host_key or _UNSCOPED
            uri = self.uri("User", scope, label)
        else:
            uri = self.uri("User", domain.casefold(), label)  # type: ignore[union-attr]
        return SEPSesUser(id=uri, username=name, domain=domain, user_id=user_id)

    def _build_process(
        self, source: Mapping[str, Any], host_key: Optional[str], doc_id: str
    ) -> Optional[SEPSesProcess]:
        entity_id = first_str(dig(source, "process.entity_id"))
        pid = to_int(dig(source, "process.pid"))
        name = first_str(dig(source, "process.name"))
        executable = first_str(dig(source, "process.executable"))
        command_line = first_str(dig(source, "process.command_line"))
        if entity_id is None and pid is None and not (name or executable or command_line):
            return None

        if entity_id and host_key:
            uri = self.uri("Process", host_key, entity_id)
        else:  # nothing identifies this process beyond the alert that mentions it
            uri = self.uri("Process", "alert", doc_id)

        parent_entity_id = first_str(dig(source, "process.parent.entity_id"))
        if parent_entity_id == entity_id:
            parent_entity_id = None
        parent_id = self.uri("Process", host_key, parent_entity_id) if parent_entity_id and host_key else None
        return SEPSesProcess(
            id=uri,
            entity_id=entity_id,
            pid=pid,
            name=name,
            executable=executable,
            command_line=command_line,
            parent_entity_id=parent_entity_id,
            parent_pid=to_int(dig(source, "process.parent.pid")),
            parent_name=first_str(dig(source, "process.parent.name")),
            parent_id=parent_id,
        )

    def _build_file(self, source: Mapping[str, Any], host_key: Optional[str]) -> Optional[SEPSesFile]:
        path = first_str(dig(source, "file.path"))
        name = first_str(dig(source, "file.name"))
        hashes = {
            algorithm: (first_str(dig(source, f"file.hash.{algorithm}")) or "").lower() or None
            for algorithm in ("md5", "sha1", "sha256")
        }
        identity = path or name
        if identity is None:  # a hash alone still identifies the content
            identity = next((f"{algorithm}:{value}" for algorithm, value in hashes.items() if value), None)
        if identity is None:
            return None
        return SEPSesFile(
            id=self.uri("File", host_key or _UNSCOPED, identity),
            path=path,
            name=name,
            hash_md5=hashes["md5"],
            hash_sha1=hashes["sha1"],
            hash_sha256=hashes["sha256"],
        )

    def _build_flow(self, source: Mapping[str, Any], doc_id: str) -> Optional[SEPSesNetworkFlow]:
        src_ip = _first_ip(dig(source, "source.ip"))
        dst_ip = _first_ip(dig(source, "destination.ip"))
        if src_ip is None and dst_ip is None:
            return None
        protocol = first_str(dig(source, "network.protocol"))
        transport = first_str(dig(source, "network.transport"))
        return SEPSesNetworkFlow(
            id=self.uri("NetworkFlow", doc_id),
            src_ip=src_ip,
            src_port=_port(dig(source, "source.port")),
            dst_ip=dst_ip,
            dst_port=_port(dig(source, "destination.port")),
            protocol=protocol.lower() if protocol else None,
            transport=transport.lower() if transport else None,
        )

    # --------------------------------------------------------------------- events
    def transform_log_event(self, elastic_doc: Mapping[str, Any], host_key: Optional[str] = None) -> SEPSesLogEvent:
        """
        Turn one alert hit (``{"_id": ..., "_source": {...}}``) into a ``SEPSesLogEvent``.

        ``host_key`` is the host identity the correlator resolved for this alert; without it
        the key is derived from the alert alone.  Raises ``ValueError`` for an alert that
        cannot be placed in time or told apart from the others (no ``_id``, no timestamp):
        inventing a timestamp or an id would silently corrupt the chain.
        """
        if not isinstance(elastic_doc, Mapping):
            raise ValueError(f"alert must be a mapping, got {type(elastic_doc).__name__}")
        doc_id = str(elastic_doc.get("_id") or "").strip()
        if not doc_id:
            raise ValueError("alert has no _id")
        source = elastic_doc.get("_source") or {}

        alert_time = parse_ts(dig(source, "@timestamp"))
        # Event time, not alert-creation time: a rule's look-back window means the alert can
        # be raised long after the activity (the correlator orders by the same rule).
        timestamp = parse_ts(dig(source, "kibana.alert.original_time")) or alert_time
        if timestamp is None:
            raise ValueError(f"alert {doc_id} has no usable timestamp")

        host, key, host_name = self._build_host(source, host_key)
        severity = first_str(dig(source, "kibana.alert.severity"))
        ancestors = [
            str(item["id"])
            for item in as_list(dig(source, "kibana.alert.ancestors"))
            if isinstance(item, dict) and item.get("id")
        ]
        return SEPSesLogEvent(
            id=self.uri("LogEvent", doc_id),
            timestamp=timestamp,
            alert_timestamp=alert_time,
            severity=severity.lower() if severity else None,
            risk_score=_number(dig(source, "kibana.alert.risk_score")),
            rule_name=first_str(dig(source, "kibana.alert.rule.name")),
            rule_id=first_str(dig(source, "kibana.alert.rule.rule_id")),
            workflow_status=first_str(dig(source, "kibana.alert.workflow_status")),
            elastic_uuid=first_str(dig(source, "kibana.alert.uuid")) or doc_id,
            host=host,
            user=self._build_user(source, key, host_name),
            process=self._build_process(source, key, doc_id),
            file=self._build_file(source, key),
            network_flow=self._build_flow(source, doc_id),
            ancestors=ancestors,
            ttps=self._extract_ttps(dig(source, "kibana.alert.rule.threat")),
        )

    # --------------------------------------------------------------------- chains
    def transform_attack_chain(self, bucket: Mapping[str, Any]) -> AttackChain:
        """
        Turn a correlator bucket (``key`` + ``alerts_in_chain.hits.hits`` + ``correlation``)
        into an ``AttackChain`` with its events in chronological order.

        An alert that cannot be transformed is skipped and counted
        (``correlation["skipped_events"]``) rather than losing the whole chain.
        """
        hits = as_list(dig(bucket, "alerts_in_chain.hits.hits"))
        stated = bucket.get("correlation")
        correlation: Dict[str, Any] = stated if isinstance(stated, dict) else {}
        stated_keys = correlation.get("host_keys")
        host_keys: Dict[Any, Any] = stated_keys if isinstance(stated_keys, dict) else {}

        events: List[SEPSesLogEvent] = []
        event_of_doc: Dict[str, str] = {}
        skipped = 0
        for hit in hits:
            doc_id = hit.get("_id") if isinstance(hit, dict) else None
            try:
                event = self.transform_log_event(hit, host_key=host_keys.get(doc_id))
            except ValueError as exc:
                skipped += 1
                logger.warning("Skipping an alert of chain %s: %s", bucket.get("key"), exc)
                continue
            events.append(event)
            event_of_doc[str(doc_id)] = event.id
        events.sort(key=lambda e: (e.timestamp, e.id))

        key = bucket.get("key")
        if key in (None, ""):
            if not events:
                raise ValueError("chain bucket has no key and no usable alert to derive one from")
            key = hashlib.sha256(events[0].id.encode("utf-8")).hexdigest()[:16]

        summary = copy.deepcopy({name: correlation[name] for name in _CORRELATION_KEYS if name in correlation})
        if skipped:
            summary["skipped_events"] = skipped

        reported_size = to_int(bucket.get("doc_count")) or 0
        return AttackChain(
            chain_id=f"chain-{key}",
            log_events=events,
            size=len(events),
            first_timestamp=events[0].timestamp if events else None,
            last_timestamp=events[-1].timestamp if events else None,
            unique_ttps=merge_ttps(ttp for event in events for ttp in event.ttps),
            total_size=max(reported_size, len(events)),
            links=self._chain_links(correlation.get("links"), event_of_doc, events),
            correlation=summary,
        )

    @staticmethod
    def _chain_links(
        raw_links: Any, event_of_doc: Mapping[str, str], events: Sequence[SEPSesLogEvent]
    ) -> List[ChainLink]:
        """Evidence links between events that are in the chain, earliest first, no repeats."""
        position = {event.id: index for index, event in enumerate(events)}
        links: Dict[Tuple[str, str, str], ChainLink] = {}
        for raw in as_list(raw_links):
            if not isinstance(raw, dict):
                continue
            source = event_of_doc.get(str(raw.get("source")))
            target = event_of_doc.get(str(raw.get("target")))
            reason = raw.get("reason")
            if source is None or target is None or source == target or reason not in Evidence.ALL:
                continue
            links.setdefault((source, target, reason), ChainLink(source=source, target=target, reason=reason))
        return sorted(links.values(), key=lambda link: (position[link.source], position[link.target], link.reason))
