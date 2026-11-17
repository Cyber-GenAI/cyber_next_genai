"""
SEPSes model -> Cypher statements for Neo4j.

``SEPSesToNeo4jTransformer.generate_chain_statements(chain)`` returns ``(cypher, parameters)``
pairs that store one attack chain.  Two rules hold for every statement:

* **Values travel as parameters.**  Nothing from an alert is ever written into query text, so
  a command line, a file name or a user name can neither break a statement nor inject Cypher.
  Only labels and relationship types are interpolated, and those come from
  ``config.constants`` because Cypher cannot parametrise them.
* **Writes are idempotent.**  Nodes are ``MERGE``d on their ``id`` (the constraint that
  ``db.schema`` creates) and their properties are *set*, never used as part of the merge
  pattern, so storing the same chain again - or a grown version of it - updates the graph
  instead of duplicating it.  A property whose value is unknown is left out rather than sent as
  ``null``, because ``SET n += {key: null}`` would delete what an earlier alert recorded.

Graph model
-----------
::

    (:AttackChain)-[:CONTAINS_EVENT {position}]->(:LogEvent)
    (:LogEvent)-[:PRECEDES {chainId, step}]->(:LogEvent)                      chronological order
    (:LogEvent)-[:CORRELATED_WITH {chainId, reason, strength}]->(:LogEvent)   why they belong together
    (:LogEvent)-[:HAS_HOST|HAS_PROCESS|HAS_USER|HAS_FILE|HAS_NETWORK_FLOW]->(resource)
    (:Process)-[:PARENT_OF]->(:Process)
    (:LogEvent|:AttackChain)-[:USES_TTP {tacticIds}]->(:Technique)
    (:Technique)-[:SUBTECHNIQUE_OF]->(:Technique)
    (:Technique)-[:IN_TACTIC]->(:Tactic)

Storing a chain first removes what the chain had in an earlier run - its membership, its
evidence and its techniques - and the links of its events to their resources, so a chain that
shrank or changed, or an event that is now described differently, does not keep stale
relationships next to the new ones.  The events themselves stay: they are facts about alerts,
and may now belong to another chain.  So do the resource, technique and tactic nodes, which
other chains may share.

Order of the statements (they run in one transaction, see ``Neo4jClient.execute_write_batch``):
reset the chain and its events, merge the chain node, merge resources, events and their links,
merge the MITRE nodes and links, then attach the events to the chain.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional, Tuple

from cyber_attack_chain.config.constants import (
    TACTIC_ID_OF,
    TACTIC_RANK,
    Evidence,
    NodeLabel,
    RelType,
    normalize_tactic,
    tactic_display_name,
)
from cyber_attack_chain.db.schema import Neo4jSchemaManager
from cyber_attack_chain.models.base import compact
from cyber_attack_chain.models.event import SEPSesLogEvent
from cyber_attack_chain.models.threat import AttackChain, MITRETTP
from cyber_attack_chain.utils.alert_fields import to_iso

__all__ = ["INDEXED_TEXT_LIMIT", "SEPSesToNeo4jTransformer", "Statement", "TEXT_LIMIT"]

logger = logging.getLogger(__name__)

Statement = Tuple[str, Dict[str, Any]]

# Neo4j refuses to write a value that is too large to index (about 8 kB), and one such value
# would fail the whole chain.  Text that is indexed is therefore cut at 1000 characters (the
# same bound Elasticsearch puts on its keyword fields), any other text at 32000.
INDEXED_TEXT_LIMIT = 1000
TEXT_LIMIT = 32_000
_INDEXED_PROPERTIES = frozenset(prop for _, prop, _ in Neo4jSchemaManager.INDEXES)

# What a node does not carry as plain properties: it is a relationship, a timestamp that needs
# converting, or provenance that lives in the document stored in Elasticsearch.
_EVENT_SKIP = frozenset(
    {"id", "timestamp", "alertTimestamp", "ancestors", "host", "user", "process", "file", "networkFlow", "ttps"}
)
_ENTITY_SKIP = frozenset({"id", "timestamp"})
_PROCESS_SKIP = _ENTITY_SKIP | {"parentId"}  # the PARENT_OF relationship says it


def _clip(value: Any, limit: int) -> Any:
    return value[:limit] if isinstance(value, str) and len(value) > limit else value


def _properties(values: Dict[str, Any], skip: frozenset = _ENTITY_SKIP) -> Dict[str, Any]:
    """``values`` as node properties: without ``skip``, long text cut (see ``TEXT_LIMIT``)."""
    props: Dict[str, Any] = {}
    for key, value in values.items():
        if key in skip:
            continue
        limit = INDEXED_TEXT_LIMIT if key in _INDEXED_PROPERTIES else TEXT_LIMIT
        props[key] = [_clip(item, limit) for item in value] if isinstance(value, list) else _clip(value, limit)
    return props


def _strings(value: Any) -> List[str]:
    """A list of non-empty strings: the only kind of list Neo4j accepts as a property."""
    if not isinstance(value, (list, tuple, set, frozenset)):
        return []
    return [str(item) for item in value if item is not None and str(item) != ""]


def _tactic_node(ttp: MITRETTP) -> Optional[Tuple[str, Dict[str, Any]]]:
    """
    ``(id, properties)`` of the ``Tactic`` node a TTP points at, or ``None`` when the rule
    names no tactic.

    A known tactic gets its ATT&CK id and a fixed display name whichever way the rule spelled
    it (``TA0002``, ``Execution``, ``defense_evasion``), so every spelling lands on one node
    and the name cannot flip between alerts; an unknown one keeps what the rule gave.
    """
    canonical = normalize_tactic(ttp.tactic_id) or normalize_tactic(ttp.tactic_name)
    node_id = (TACTIC_ID_OF.get(canonical) if canonical else None) or ttp.tactic_id or ttp.tactic_name
    if not node_id:
        return None
    node_id = _clip(node_id, INDEXED_TEXT_LIMIT)  # the id is unique-constrained and the name indexed: both must fit an index
    if canonical:
        return node_id, {"name": tactic_display_name(canonical), "key": canonical, "rank": TACTIC_RANK[canonical]}
    return node_id, compact({"name": _clip(ttp.tactic_name or ttp.tactic_id, INDEXED_TEXT_LIMIT)})


def _merge_into(table: Dict[str, Dict[str, Any]], key: str, props: Dict[str, Any]) -> None:
    table.setdefault(key, {}).update(props)  # a later alert refines what an earlier one knew


class SEPSesToNeo4jTransformer:
    """Generates the parameterised Cypher that stores an ``AttackChain``."""

    # --------------------------------------------------------------- templates
    @staticmethod
    def _merge_nodes(label: str) -> str:
        return (
            "UNWIND $batch AS row "
            f"MERGE (n:{label} {{id: row.id}}) "
            f"SET n:{NodeLabel.SEPSES_RESOURCE}, n += row.props"
        )

    @staticmethod
    def _link(source_label: str, rel: str, target_label: str) -> str:
        return (
            "UNWIND $batch AS row "
            f"MATCH (s:{source_label} {{id: row.sourceId}}) "
            f"MATCH (t:{target_label} {{id: row.targetId}}) "
            f"MERGE (s)-[:{rel}]->(t)"
        )

    @staticmethod
    def _uses_ttp(source_label: str, source_id: str) -> str:
        return (
            "UNWIND $batch AS row "
            f"MATCH (s:{source_label} {{id: {source_id}}}) "
            f"MATCH (t:{NodeLabel.TECHNIQUE} {{id: row.targetId}}) "
            f"MERGE (s)-[r:{RelType.USES_TTP}]->(t) "
            "SET r.tacticIds = row.tacticIds"
        )

    # ---------------------------------------------------------------- the chain
    @classmethod
    def generate_chain_statements(cls, chain: AttackChain) -> List[Statement]:
        """All statements that store ``chain``; run them in one transaction, in this order."""
        if not chain.chain_id:
            raise ValueError("a chain needs a chain_id")
        if not chain.log_events:
            raise ValueError(f"chain {chain.chain_id} has no events to store")
        events = sorted(chain.log_events, key=lambda e: (e.timestamp, e.id))
        chain_id = chain.chain_id
        statements: List[Statement] = []

        def add(query: str, batch: List[Dict[str, Any]], **extra: Any) -> None:
            if batch:  # a statement without rows would do nothing
                statements.append((query, {"batch": batch, **extra}))

        statements.extend(cls._reset_statements(chain_id, [event.id for event in events]))
        statements.append(cls._chain_statement(chain, events))
        statements.extend(cls._resource_statements(events))
        statements.extend(cls._event_statements(events))
        statements.extend(cls._ttp_statements(chain, events))

        # ---- attach the events to the chain
        add(
            "UNWIND $batch AS row "
            f"MATCH (c:{NodeLabel.ATTACK_CHAIN} {{id: $chainId}}) "
            f"MATCH (e:{NodeLabel.LOG_EVENT} {{id: row.eventId}}) "
            f"MERGE (c)-[r:{RelType.CONTAINS_EVENT}]->(e) "
            "SET r.position = row.position",
            [{"eventId": event.id, "position": position} for position, event in enumerate(events)],
            chainId=chain_id,
        )
        add(
            "UNWIND $batch AS row "
            f"MATCH (a:{NodeLabel.LOG_EVENT} {{id: row.source}}) "
            f"MATCH (b:{NodeLabel.LOG_EVENT} {{id: row.target}}) "
            f"MERGE (a)-[r:{RelType.PRECEDES} {{chainId: $chainId}}]->(b) "
            "SET r.step = row.step",
            [
                {"source": earlier.id, "target": later.id, "step": step}
                for step, (earlier, later) in enumerate(zip(events, events[1:]))
                if earlier.id != later.id
            ],
            chainId=chain_id,
        )
        in_chain = {event.id for event in events}
        add(
            "UNWIND $batch AS row "
            f"MATCH (a:{NodeLabel.LOG_EVENT} {{id: row.source}}) "
            f"MATCH (b:{NodeLabel.LOG_EVENT} {{id: row.target}}) "
            f"MERGE (a)-[r:{RelType.CORRELATED_WITH} {{chainId: $chainId, reason: row.reason}}]->(b) "
            "SET r.strength = row.strength",
            [
                {"source": link.source, "target": link.target, "reason": link.reason, "strength": link.strength}
                for link in chain.links
                if link.source in in_chain and link.target in in_chain
            ],
            chainId=chain_id,
        )
        return statements

    # ------------------------------------------------------------------ pieces
    @classmethod
    def _reset_statements(cls, chain_id: str, event_ids: List[str]) -> List[Statement]:
        """
        Drop what an earlier run attached to the chain and to its events.

        The evidence goes first: it is found through the chain's membership links.  The links
        from the events to their resources go too and are written again below, so an event that
        is now described by another host, process or user does not keep the old link as well.
        Only links are deleted; no node is.
        """
        described_by = "|".join(
            (RelType.HAS_HOST, RelType.HAS_PROCESS, RelType.HAS_USER, RelType.HAS_FILE, RelType.HAS_NETWORK_FLOW)
        )
        return [
            (
                f"MATCH (:{NodeLabel.ATTACK_CHAIN} {{id: $chainId}})-[:{RelType.CONTAINS_EVENT}]->(:{NodeLabel.LOG_EVENT})"
                f"-[r:{RelType.PRECEDES}|{RelType.CORRELATED_WITH} {{chainId: $chainId}}]->(:{NodeLabel.LOG_EVENT}) "
                "DELETE r",
                {"chainId": chain_id},
            ),
            (
                f"MATCH (:{NodeLabel.ATTACK_CHAIN} {{id: $chainId}})-[r:{RelType.CONTAINS_EVENT}|{RelType.USES_TTP}]->() "
                "DELETE r",
                {"chainId": chain_id},
            ),
            (
                f"UNWIND $ids AS eventId MATCH (:{NodeLabel.LOG_EVENT} {{id: eventId}})-[r:{described_by}]->() DELETE r",
                {"ids": list(event_ids)},
            ),
        ]

    @classmethod
    def _chain_statement(cls, chain: AttackChain, events: List[SEPSesLogEvent]) -> Statement:
        """The chain node.  ``SET c = props`` replaces the summary, so nothing stale survives a re-run."""
        return (
            f"MERGE (c:{NodeLabel.ATTACK_CHAIN} {{id: $chainId}}) "
            "SET c = $props "
            "SET c.firstTimestamp = datetime($firstTimestamp), "
            "c.lastTimestamp = datetime($lastTimestamp), "
            "c.storedAt = datetime()",
            {
                "chainId": chain.chain_id,
                "props": cls._chain_properties(chain, events),
                "firstTimestamp": to_iso(chain.first_timestamp or events[0].timestamp),
                "lastTimestamp": to_iso(chain.last_timestamp or events[-1].timestamp),
            },
        )

    @classmethod
    def _chain_properties(cls, chain: AttackChain, events: List[SEPSesLogEvent]) -> Dict[str, Any]:
        info = chain.correlation or {}
        stated = info.get("evidence")
        evidence: Dict[str, Any] = stated if isinstance(stated, dict) else {}
        risks = [event.risk_score for event in events if event.risk_score is not None]
        max_risk = info.get("max_risk_score")
        if max_risk is None and risks:
            max_risk = max(risks)
        return compact(
            {
                "id": chain.chain_id,
                "size": len(events),
                "totalSize": max(chain.total_size, len(events)),
                "truncated": chain.truncated,
                "method": info.get("method"),
                "maxRiskScore": max_risk,
                "strongLinks": info.get("strong_links"),
                "weakOnly": info.get("weak_only"),
                "splitBySpan": info.get("split_by_span"),
                "scanTruncated": info.get("scan_truncated"),
                "skippedEvents": info.get("skipped_events"),
                "tactics": _strings(info.get("tactics")),
                "hosts": _strings(info.get("hosts")),
                "users": _strings(info.get("users")),
                "lineageLinks": evidence.get(Evidence.LINEAGE),
                "lateralLinks": evidence.get(Evidence.LATERAL),
                "hostSessionLinks": evidence.get(Evidence.HOST_SESSION),
            }
        )

    @classmethod
    def _resource_statements(cls, events: List[SEPSesLogEvent]) -> List[Statement]:
        """Host, User, File, NetworkFlow and Process nodes, and the ``PARENT_OF`` links between processes."""
        hosts: Dict[str, Dict[str, Any]] = {}
        users: Dict[str, Dict[str, Any]] = {}
        files: Dict[str, Dict[str, Any]] = {}
        flows: Dict[str, Dict[str, Any]] = {}
        processes: Dict[str, Dict[str, Any]] = {}
        stubs: Dict[str, Dict[str, Any]] = {}
        parent_edges: Dict[Tuple[str, str], None] = {}
        for event in events:
            if event.host:
                _merge_into(hosts, event.host.id, _properties(event.host.to_dict()))
            if event.user:
                _merge_into(users, event.user.id, _properties(event.user.to_dict()))
            if event.file:
                _merge_into(files, event.file.id, _properties(event.file.to_dict()))
            if event.network_flow:
                _merge_into(flows, event.network_flow.id, _properties(event.network_flow.to_dict()))
            process = event.process
            if process:
                _merge_into(processes, process.id, _properties(process.to_dict(), _PROCESS_SKIP))
                if process.parent_id and process.parent_id != process.id:
                    stubs.setdefault(
                        process.parent_id,
                        _properties(
                            compact(
                                {"entityId": process.parent_entity_id, "pid": process.parent_pid, "name": process.parent_name}
                            )
                        ),
                    )
                    parent_edges[(process.parent_id, process.id)] = None

        def rows(table: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
            return [{"id": node_id, "props": props} for node_id, props in table.items()]

        out: List[Statement] = []

        def add(query: str, batch: List[Dict[str, Any]]) -> None:
            if batch:
                out.append((query, {"batch": batch}))

        add(cls._merge_nodes(NodeLabel.HOST), rows(hosts))
        add(cls._merge_nodes(NodeLabel.USER), rows(users))
        add(cls._merge_nodes(NodeLabel.FILE), rows(files))
        add(cls._merge_nodes(NodeLabel.NETWORK_FLOW), rows(flows))
        add(cls._merge_nodes(NodeLabel.PROCESS), rows(processes))
        # A parent that raised no alert of its own is known only from its child; ON CREATE
        # leaves a node that another chain already described in full untouched.
        add(
            "UNWIND $batch AS row "
            f"MERGE (n:{NodeLabel.PROCESS} {{id: row.id}}) "
            f"ON CREATE SET n:{NodeLabel.SEPSES_RESOURCE}, n += row.props",
            rows({node_id: props for node_id, props in stubs.items() if node_id not in processes}),
        )
        add(
            cls._link(NodeLabel.PROCESS, RelType.PARENT_OF, NodeLabel.PROCESS),
            [{"sourceId": parent, "targetId": child} for parent, child in parent_edges],
        )
        return out

    @classmethod
    def _event_statements(cls, events: List[SEPSesLogEvent]) -> List[Statement]:
        """The LogEvent nodes and their ``HAS_*`` links to the resources."""
        out: List[Statement] = [
            (
                "UNWIND $batch AS row "
                f"MERGE (e:{NodeLabel.LOG_EVENT} {{id: row.id}}) "
                f"SET e:{NodeLabel.SEPSES_LOG_EVENT}, e += row.props "
                "SET e.timestamp = datetime(row.timestamp), "
                "e.alertTimestamp = CASE WHEN row.alertTimestamp IS NULL THEN null "
                "ELSE datetime(row.alertTimestamp) END",
                {
                    "batch": [
                        {
                            "id": event.id,
                            "props": _properties(event.to_dict(), _EVENT_SKIP),
                            "timestamp": to_iso(event.timestamp),
                            "alertTimestamp": to_iso(event.alert_timestamp),
                        }
                        for event in events
                    ]
                },
            )
        ]
        for attribute, rel, label in (
            ("host", RelType.HAS_HOST, NodeLabel.HOST),
            ("process", RelType.HAS_PROCESS, NodeLabel.PROCESS),
            ("user", RelType.HAS_USER, NodeLabel.USER),
            ("file", RelType.HAS_FILE, NodeLabel.FILE),
            ("network_flow", RelType.HAS_NETWORK_FLOW, NodeLabel.NETWORK_FLOW),
        ):
            batch = [
                {"sourceId": event.id, "targetId": getattr(event, attribute).id}
                for event in events
                if getattr(event, attribute) is not None
            ]
            if batch:
                out.append((cls._link(NodeLabel.LOG_EVENT, rel, label), {"batch": batch}))
        return out

    @classmethod
    def _ttp_statements(cls, chain: AttackChain, events: List[SEPSesLogEvent]) -> List[Statement]:
        """Tactic and Technique nodes, how they relate, and which events and chain use them."""
        techniques: Dict[str, Dict[str, Any]] = {}
        tactics: Dict[str, Dict[str, Any]] = {}
        sub_of: Dict[Tuple[str, str], None] = {}  # (sub-technique, technique)
        in_tactic: Dict[Tuple[str, str], None] = {}  # (technique or sub-technique, tactic)

        def tactics_by_technique(ttps: Iterable[MITRETTP]) -> Dict[str, List[str]]:
            """Technique (and sub-technique) id -> ids of the tactics it was reported under."""
            found: Dict[str, List[str]] = {}
            for ttp in ttps:
                tactic = _tactic_node(ttp)
                if tactic:
                    _merge_into(tactics, tactic[0], tactic[1])
                members = [(ttp.technique_id, ttp.technique_name, False, None)] + [
                    (sub.id, sub.name or "", True, ttp.technique_id) for sub in ttp.subtechniques
                ]
                for technique_id, name, is_sub, parent in members:
                    technique_id = _clip(technique_id, INDEXED_TEXT_LIMIT)  # rule metadata is free text, but the id is indexed
                    parent = _clip(parent, INDEXED_TEXT_LIMIT)
                    _merge_into(
                        techniques,
                        technique_id,
                        compact({"name": _clip(name, INDEXED_TEXT_LIMIT), "isSubtechnique": is_sub}),
                    )
                    reported = found.setdefault(technique_id, [])
                    if parent:
                        sub_of[(technique_id, parent)] = None
                    if tactic:
                        in_tactic[(technique_id, tactic[0])] = None
                        if tactic[0] not in reported:
                            reported.append(tactic[0])
            return found

        event_rows = [
            {"sourceId": event.id, "targetId": technique_id, "tacticIds": tactic_ids}
            for event in events
            for technique_id, tactic_ids in tactics_by_technique(event.ttps).items()
        ]
        chain_rows = [
            {"targetId": technique_id, "tacticIds": tactic_ids}
            for technique_id, tactic_ids in tactics_by_technique(chain.unique_ttps).items()
        ]

        out: List[Statement] = []

        def add(query: str, batch: List[Dict[str, Any]], **extra: Any) -> None:
            if batch:
                out.append((query, {"batch": batch, **extra}))

        add(
            f"UNWIND $batch AS row MERGE (ta:{NodeLabel.TACTIC} {{id: row.id}}) SET ta += row.props",
            [{"id": tactic_id, "props": props} for tactic_id, props in tactics.items()],
        )
        add(
            f"UNWIND $batch AS row MERGE (t:{NodeLabel.TECHNIQUE} {{id: row.id}}) SET t += row.props",
            [{"id": technique_id, "props": props} for technique_id, props in techniques.items()],
        )
        add(
            cls._link(NodeLabel.TECHNIQUE, RelType.SUBTECHNIQUE_OF, NodeLabel.TECHNIQUE),
            [{"sourceId": sub, "targetId": parent} for sub, parent in sub_of],
        )
        add(
            cls._link(NodeLabel.TECHNIQUE, RelType.IN_TACTIC, NodeLabel.TACTIC),
            [{"sourceId": technique_id, "targetId": tactic_id} for technique_id, tactic_id in in_tactic],
        )
        add(cls._uses_ttp(NodeLabel.LOG_EVENT, "row.sourceId"), event_rows)
        add(cls._uses_ttp(NodeLabel.ATTACK_CHAIN, "$chainId"), chain_rows, chainId=chain.chain_id)
        return out
