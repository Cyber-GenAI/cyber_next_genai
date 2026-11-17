"""
Graph samples for graph neural networks: one stored attack chain -> one self-describing graph.

``GraphSampleBuilder.build(rows)`` takes what ``GraphQueryService.get_chain_graph`` reads out of
Neo4j and returns a plain dictionary - JSON-ready, no tensor or framework type - with

* ``nodes``: per node type the ``ids`` (the ids the nodes have in Neo4j) and a ``features`` matrix
  with one row per node; ``nodeFeatureNames`` names the columns,
* ``edges``: per edge type ``"Source|RELATIONSHIP|Target"`` two lists, ``source`` and ``target``,
  holding positions in the ``ids`` lists of those node types - the ``edge_index`` of PyTorch
  Geometric and the ``(src, dst)`` pairs of DGL are these two lists - and, where an edge carries
  attributes, an ``attributes`` matrix named by ``edgeAttributeNames``,
* ``chain``: the facts about the chain as a whole.

Every node type and every edge type is always present (empty when the chain has none), so all
samples have the same schema.  Edges point the way they do in Neo4j; add the reverse direction
in the training code if the model needs it.

What the features are - and are not
-----------------------------------
All features are numbers.  Where a quantity has a natural range it is scaled to [0, 1] (risk
score, severity, kill-chain position, ports, the share of the chain's events a node takes part
in); otherwise it is a count, a flag (0/1) or ``log1p`` of a duration in seconds.  A flag
``...Known`` says whether the value next to it is real or only a placeholder for "unknown".

The export carries the *structure* of an attack, not its contents: no command line, path, user
name, host name or rule name is read from the database - only whether one exists (see
``services.graph_service``).  The node ids are the exception, and they are what lets a sample be
joined back to the graph: they can contain host and user names, so an export is as sensitive as
the graph itself.

There are no labels.  Whether a chain is "an APT29 intrusion" or "a red-team exercise" is
knowledge the graph does not hold; add it from your own source.
"""
from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from cyber_attack_chain.config.constants import (
    SEVERITY_ORDER,
    TACTIC_ORDER,
    Evidence,
    NodeLabel,
    RelType,
    severity_rank,
    tactic_rank,
)
from cyber_attack_chain.utils.alert_fields import parse_ts

__all__ = [
    "EDGE_ATTRIBUTES",
    "EDGE_TYPES",
    "GraphSampleBuilder",
    "NODE_FEATURES",
    "NODE_TYPES",
    "SAMPLE_FORMAT",
    "edge_key",
]

SAMPLE_FORMAT = "cyber-attack-chain-graph/1"

NODE_TYPES: Tuple[str, ...] = (
    NodeLabel.LOG_EVENT,
    NodeLabel.HOST,
    NodeLabel.PROCESS,
    NodeLabel.USER,
    NodeLabel.FILE,
    NodeLabel.NETWORK_FLOW,
    NodeLabel.TECHNIQUE,
    NodeLabel.TACTIC,
)

# The columns of each node type's feature matrix, in order.
NODE_FEATURES: Dict[str, Tuple[str, ...]] = {
    NodeLabel.LOG_EVENT: (
        "riskScore",  # risk score / 100
        "riskKnown",
        "severity",  # low 0, medium 1/3, high 2/3, critical 1
        "severityKnown",
        "position",  # place in the chronological order, 0 (first) .. 1 (last)
        "elapsedLog1p",  # log(1 + seconds since the chain's first event)
        "hourSin",  # time of day (UTC) on a circle, so 23:59 lies next to 00:01
        "hourCos",
        "techniqueCount",  # ATT&CK (sub-)techniques of the rule behind the alert
        "tacticRank",  # earliest kill-chain tactic among them: 0 (reconnaissance) .. 1 (impact)
        "tacticKnown",
    ),
    NodeLabel.HOST: ("eventShare", "ipCount"),
    NodeLabel.PROCESS: (
        "eventShare",
        "hasCommandLine",
        "hasParent",
        "isStub",  # known only as the parent of another process: it raised no alert of its own
    ),
    NodeLabel.USER: ("eventShare", "hasDomain"),
    NodeLabel.FILE: ("eventShare", "hasPath", "hasHash"),
    NodeLabel.NETWORK_FLOW: ("eventShare", "dstPort", "dstPortKnown"),  # port / 65535
    NodeLabel.TECHNIQUE: ("eventShare", "isSubtechnique", "tacticRank", "tacticKnown"),
    NodeLabel.TACTIC: ("rank", "rankKnown"),  # rank: position in the kill chain, 0 .. 1
}

# (source type, relationship, target type) of every edge type, in the order they appear in a sample.
EDGE_TYPES: Tuple[Tuple[str, str, str], ...] = (
    (NodeLabel.LOG_EVENT, RelType.PRECEDES, NodeLabel.LOG_EVENT),
    (NodeLabel.LOG_EVENT, RelType.CORRELATED_WITH, NodeLabel.LOG_EVENT),
    (NodeLabel.LOG_EVENT, RelType.HAS_HOST, NodeLabel.HOST),
    (NodeLabel.LOG_EVENT, RelType.HAS_PROCESS, NodeLabel.PROCESS),
    (NodeLabel.LOG_EVENT, RelType.HAS_USER, NodeLabel.USER),
    (NodeLabel.LOG_EVENT, RelType.HAS_FILE, NodeLabel.FILE),
    (NodeLabel.LOG_EVENT, RelType.HAS_NETWORK_FLOW, NodeLabel.NETWORK_FLOW),
    (NodeLabel.PROCESS, RelType.PARENT_OF, NodeLabel.PROCESS),
    (NodeLabel.LOG_EVENT, RelType.USES_TTP, NodeLabel.TECHNIQUE),
    (NodeLabel.TECHNIQUE, RelType.IN_TACTIC, NodeLabel.TACTIC),
    (NodeLabel.TECHNIQUE, RelType.SUBTECHNIQUE_OF, NodeLabel.TECHNIQUE),
)

# Edge types with attributes: ``CORRELATED_WITH`` is one-hot over the kinds of evidence.
EDGE_ATTRIBUTES: Dict[Tuple[str, str, str], Tuple[str, ...]] = {
    (NodeLabel.LOG_EVENT, RelType.CORRELATED_WITH, NodeLabel.LOG_EVENT): tuple(Evidence.ALL),
}

# which edge type, and so which node type, a resource row of ``GRAPH_RESOURCES`` is
_RESOURCE_TYPES: Dict[str, str] = {
    RelType.HAS_HOST: NodeLabel.HOST,
    RelType.HAS_PROCESS: NodeLabel.PROCESS,
    RelType.HAS_USER: NodeLabel.USER,
    RelType.HAS_FILE: NodeLabel.FILE,
    RelType.HAS_NETWORK_FLOW: NodeLabel.NETWORK_FLOW,
}
_RESOURCE_ORDER = {relationship: place for place, relationship in enumerate(_RESOURCE_TYPES)}

_LAST_RANK = len(TACTIC_ORDER) - 1
_TOP_SEVERITY = len(SEVERITY_ORDER) - 1
_DECIMALS = 6
_TACTIC_ID_LENGTH = 6  # TA0001


def edge_key(source: str, relationship: str, target: str) -> str:
    """``("LogEvent", "HAS_HOST", "Host")`` -> ``"LogEvent|HAS_HOST|Host"``, the key of an edge type in a sample."""
    return f"{source}|{relationship}|{target}"


# ------------------------------------------------------------------------------ small readers
def _text(value: Any) -> Optional[str]:
    """A non-empty string, or ``None`` (an id that is not text cannot name a node)."""
    return value if isinstance(value, str) and value else None


def _number(value: Any) -> Optional[float]:
    """A finite number, or ``None``; booleans and text are not numbers here."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _flag(value: Any) -> float:
    return 1.0 if value else 0.0


def _unit(value: Optional[float], high: float) -> float:
    """``value / high`` limited to [0, 1]; 0 for an unknown value."""
    if value is None or high <= 0:
        return 0.0
    return min(max(value / high, 0.0), 1.0)


def _rows(rows: Any) -> List[Mapping[str, Any]]:
    return [row for row in rows or [] if isinstance(row, Mapping)]


def _tactic_ids(value: Any) -> List[str]:
    """The ATT&CK tactic ids (``TA0002``) in ``value``, upper-cased, without duplicates; anything else is dropped."""
    found: List[str] = []
    for item in value if isinstance(value, (list, tuple)) else []:
        text = _text(item)
        if text and len(text.strip()) == _TACTIC_ID_LENGTH and tactic_rank(text) is not None:
            text = text.strip().upper()
            if text not in found:
                found.append(text)
    return found


def _earliest_tactic(tactic_ids: Iterable[str]) -> Optional[float]:
    """The lowest kill-chain rank among the tactics, scaled to [0, 1]; ``None`` when none is known."""
    ranks = [rank for rank in (tactic_rank(tactic) for tactic in tactic_ids) if rank is not None]
    return min(ranks) / _LAST_RANK if ranks else None


def _round(values: Sequence[float]) -> List[float]:
    return [round(float(value), _DECIMALS) + 0.0 for value in values]  # "+ 0.0" turns -0.0 into 0.0


def _seconds(later: datetime, earlier: datetime) -> float:
    return (later - earlier).total_seconds()


class _Event:
    """What is known about one event while a sample is built."""

    __slots__ = ("id", "risk", "severity", "when", "techniques", "tactics")

    def __init__(self, event_id: str, row: Mapping[str, Any]):
        self.id = event_id
        self.risk = _number(row.get("riskScore"))
        self.severity = severity_rank(row.get("severity"))
        self.when = parse_ts(row.get("timestamp"))
        self.techniques: List[str] = []
        self.tactics: List[str] = []


class GraphSampleBuilder:
    """Turns the rows of one chain's graph into a sample (see the module text for its shape)."""

    @staticmethod
    def build(rows: Mapping[str, Any]) -> Dict[str, Any]:
        """
        ``rows`` is what ``GraphQueryService.get_chain_graph`` returns.  Raises ``ValueError`` for
        a chain that has no id or no events: there is no graph to make of it.  Rows that do not
        fit - a missing id, an unknown relationship, an edge to an event the chain does not
        contain - are left out instead of failing the whole chain.
        """
        stated = rows.get("chain")
        header: Mapping[str, Any] = stated if isinstance(stated, Mapping) else {}
        chain_id = _text(header.get("chainId"))
        if chain_id is None:
            raise ValueError("the chain has no id")

        events = GraphSampleBuilder._events(rows.get("events"))
        if not events:
            raise ValueError(f"chain {chain_id} has no events")
        event_index = {event.id: place for place, event in enumerate(events)}

        nodes: Dict[str, Dict[str, Dict[str, Any]]] = {label: {} for label in NODE_TYPES}
        for event in events:
            nodes[NodeLabel.LOG_EVENT][event.id] = {}
        edges: Dict[Tuple[str, str, str], Dict[Tuple[str, str, str], None]] = {kind: {} for kind in EDGE_TYPES}

        GraphSampleBuilder._read_resources(rows.get("resources"), event_index, nodes, edges)
        GraphSampleBuilder._read_parents(rows.get("parents"), nodes, edges)
        GraphSampleBuilder._read_techniques(rows.get("eventTechniques"), rows.get("techniques"), events, event_index, nodes, edges)
        GraphSampleBuilder._read_sequence(rows.get("sequence"), event_index, edges)

        return {
            "format": SAMPLE_FORMAT,
            "chainId": chain_id,
            "chain": GraphSampleBuilder._summary(header, events),
            "nodeFeatureNames": {label: list(NODE_FEATURES[label]) for label in NODE_TYPES},
            "nodes": GraphSampleBuilder._node_tables(events, nodes),
            "edgeAttributeNames": {edge_key(*kind): list(names) for kind, names in EDGE_ATTRIBUTES.items()},
            "edges": GraphSampleBuilder._edge_tables(nodes, edges, event_index),
        }

    # ------------------------------------------------------------------------ reading rows
    @staticmethod
    def _events(rows: Any) -> List[_Event]:
        """The chain's events in chronological order (``position``, then id), each once."""
        wanted: Dict[str, Tuple[Any, Mapping[str, Any]]] = {}
        for row in _rows(rows):
            event_id = _text(row.get("id"))
            if event_id and event_id not in wanted:
                position = _number(row.get("position"))
                wanted[event_id] = (position if position is not None else math.inf, row)
        ordered = sorted(wanted.items(), key=lambda item: (item[1][0], item[0]))
        return [_Event(event_id, row) for event_id, (_, row) in ordered]

    @staticmethod
    def _read_resources(rows, event_index, nodes, edges) -> None:
        """Host, process, user, file and network-flow nodes, and the edges that attach them to events."""
        ordered = sorted(
            (
                row
                for row in _rows(rows)
                if _text(row.get("eventId")) in event_index
                and _text(row.get("relationship")) in _RESOURCE_TYPES
                and _text(row.get("id"))
            ),
            key=lambda row: (event_index[row["eventId"]], _RESOURCE_ORDER[row["relationship"]], row["id"]),
        )
        for row in ordered:
            relationship = row["relationship"]
            label = _RESOURCE_TYPES[relationship]
            node = nodes[label].setdefault(row["id"], {"events": set()})
            node.setdefault("events", set()).add(row["eventId"])
            node["ipCount"] = max(node.get("ipCount", 0.0), _number(row.get("ipCount")) or 0.0)
            for flag in ("hasCommandLine", "hasDomain", "hasPath", "hasHash"):
                node[flag] = node.get(flag, 0.0) or _flag(row.get(flag))
            if node.get("dstPort") is None:
                node["dstPort"] = _number(row.get("dstPort"))
            edges[(NodeLabel.LOG_EVENT, relationship, label)][(row["eventId"], row["id"], "")] = None

    @staticmethod
    def _read_parents(rows, nodes, edges) -> None:
        """``PARENT_OF`` between processes; a parent that raised no alert becomes a stub process node."""
        processes = nodes[NodeLabel.PROCESS]
        for row in sorted(_rows(rows), key=lambda row: (str(row.get("parentId")), str(row.get("childId")))):
            parent, child = _text(row.get("parentId")), _text(row.get("childId"))
            if not parent or not child or parent == child:
                continue
            for process in (parent, child):
                processes.setdefault(process, {"events": set()})
            processes[parent]["hasCommandLine"] = processes[parent].get("hasCommandLine", 0.0) or _flag(row.get("parentHasCommandLine"))
            processes[child]["hasParent"] = 1.0
            edges[(NodeLabel.PROCESS, RelType.PARENT_OF, NodeLabel.PROCESS)][(parent, child, "")] = None

    @staticmethod
    def _read_techniques(event_rows, technique_rows, events, event_index, nodes, edges) -> None:
        """Technique and tactic nodes, which events use which technique, and how techniques relate."""
        techniques, tactics = nodes[NodeLabel.TECHNIQUE], nodes[NodeLabel.TACTIC]
        by_event = lambda row: (event_index.get(_text(row.get("eventId")), math.inf), str(row.get("id")))  # noqa: E731
        for row in sorted(_rows(event_rows), key=by_event):
            event_id, technique = _text(row.get("eventId")), _text(row.get("id"))
            if event_id not in event_index or not technique:
                continue
            node = techniques.setdefault(technique, {"events": set(), "tactics": []})
            node["events"].add(event_id)
            node["isSubtechnique"] = node.get("isSubtechnique", 0.0) or _flag(row.get("isSubtechnique"))
            found = _tactic_ids(row.get("tacticIds"))
            node["tactics"] += [tactic for tactic in found if tactic not in node["tactics"]]
            event = events[event_index[event_id]]
            if technique not in event.techniques:
                event.techniques.append(technique)
            event.tactics += [tactic for tactic in found if tactic not in event.tactics]
            edges[(NodeLabel.LOG_EVENT, RelType.USES_TTP, NodeLabel.TECHNIQUE)][(event_id, technique, "")] = None

        for row in sorted(_rows(technique_rows), key=lambda row: tuple(str(row.get(key)) for key in ("id", "tacticId", "parentId"))):
            technique = _text(row.get("id"))
            if not technique:
                continue
            node = techniques.setdefault(technique, {"events": set(), "tactics": []})
            tactic = _text(row.get("tacticId"))
            if tactic:
                rank = _number(row.get("tacticRank"))
                known = tactic_rank(tactic)
                tactics.setdefault(tactic, {"rank": rank if rank is not None else known})
                edges[(NodeLabel.TECHNIQUE, RelType.IN_TACTIC, NodeLabel.TACTIC)][(technique, tactic, "")] = None
                found = _tactic_ids([tactic])
                node["tactics"] += [item for item in found if item not in node["tactics"]]
            parent = _text(row.get("parentId"))
            if parent and parent != technique:
                techniques.setdefault(parent, {"events": set(), "tactics": []})
                edges[(NodeLabel.TECHNIQUE, RelType.SUBTECHNIQUE_OF, NodeLabel.TECHNIQUE)][(technique, parent, "")] = None
                node["isSubtechnique"] = 1.0

    @staticmethod
    def _read_sequence(rows, event_index, edges) -> None:
        """``PRECEDES`` (chronological order) and ``CORRELATED_WITH`` (why events belong together) between events."""
        precedes = edges[(NodeLabel.LOG_EVENT, RelType.PRECEDES, NodeLabel.LOG_EVENT)]
        correlated = edges[(NodeLabel.LOG_EVENT, RelType.CORRELATED_WITH, NodeLabel.LOG_EVENT)]
        usable = [
            row
            for row in _rows(rows)
            if _text(row.get("source")) in event_index and _text(row.get("target")) in event_index
        ]

        def order(row: Mapping[str, Any]) -> Tuple[float, int, int, str]:
            step = _number(row.get("step"))
            return (math.inf if step is None else step, event_index[row["source"]], event_index[row["target"]], str(row.get("reason")))

        for row in sorted(usable, key=order):
            if row.get("relationship") == RelType.PRECEDES:
                precedes[(row["source"], row["target"], "")] = None
            elif row.get("relationship") == RelType.CORRELATED_WITH:
                correlated[(row["source"], row["target"], str(row.get("reason")))] = None

    # ------------------------------------------------------------------------- the chain
    @staticmethod
    def _summary(header: Mapping[str, Any], events: List[_Event]) -> Dict[str, Any]:
        times = [event.when for event in events if event.when is not None]
        total = _number(header.get("totalSize"))
        strong = _number(header.get("strongLinks"))
        risk = _number(header.get("maxRiskScore"))
        return {
            "size": len(events),
            "totalSize": int(total) if total is not None and total >= len(events) else len(events),
            "truncated": bool(header.get("truncated")),
            "maxRiskScore": risk,
            "strongLinks": int(strong) if strong is not None else None,
            "weakOnly": bool(header.get("weakOnly")),
            "firstTimestamp": _text(header.get("firstTimestamp")),
            "lastTimestamp": _text(header.get("lastTimestamp")),
            "spanSeconds": round(_seconds(max(times), min(times)), 3) if len(times) > 1 else 0.0,
            "tactics": _tactic_ids(header.get("tactics")),
        }

    # ------------------------------------------------------------------ features and tables
    @staticmethod
    def _node_tables(events: List[_Event], nodes: Dict[str, Dict[str, Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
        count = len(events)
        started = min((event.when for event in events if event.when is not None), default=None)
        tables: Dict[str, Dict[str, Any]] = {}
        for label in NODE_TYPES:
            if label == NodeLabel.LOG_EVENT:
                ids = [event.id for event in events]
                features = [GraphSampleBuilder._event_features(place, event, count, started) for place, event in enumerate(events)]
            else:
                ids = GraphSampleBuilder._ordered(label, nodes[label])
                features = [GraphSampleBuilder._features(label, nodes[label][node_id], count) for node_id in ids]
            tables[label] = {"ids": ids, "features": features}
        return tables

    @staticmethod
    def _ordered(label: str, table: Dict[str, Dict[str, Any]]) -> List[str]:
        """Node ids in an order that does not depend on the database: tactics by kill-chain rank, the rest by id."""
        if label == NodeLabel.TACTIC:
            return sorted(table, key=lambda tactic: (math.inf if table[tactic].get("rank") is None else table[tactic]["rank"], tactic))
        return sorted(table)

    @staticmethod
    def _event_features(place: int, event: _Event, count: int, started: Optional[datetime]) -> List[float]:
        elapsed = max(_seconds(event.when, started), 0.0) if event.when is not None and started is not None else 0.0
        if event.when is not None:
            day_fraction = (event.when.hour + event.when.minute / 60 + event.when.second / 3600) / 24
            hour_sin, hour_cos = math.sin(2 * math.pi * day_fraction), math.cos(2 * math.pi * day_fraction)
        else:
            hour_sin = hour_cos = 0.0
        tactic = _earliest_tactic(event.tactics)
        return _round(
            [
                _unit(event.risk, 100.0),
                _flag(event.risk is not None),
                _unit(None if event.severity is None else float(event.severity), float(_TOP_SEVERITY)),
                _flag(event.severity is not None),
                place / (count - 1) if count > 1 else 0.0,
                math.log1p(elapsed),
                hour_sin,
                hour_cos,
                float(len(event.techniques)),
                tactic or 0.0,
                _flag(tactic is not None),
            ]
        )

    @staticmethod
    def _features(label: str, node: Dict[str, Any], count: int) -> List[float]:
        share = _unit(float(len(node.get("events", ()))), float(count))
        if label == NodeLabel.HOST:
            values = [share, node.get("ipCount", 0.0)]
        elif label == NodeLabel.PROCESS:
            values = [share, node.get("hasCommandLine", 0.0), node.get("hasParent", 0.0), _flag(not node.get("events"))]
        elif label == NodeLabel.USER:
            values = [share, node.get("hasDomain", 0.0)]
        elif label == NodeLabel.FILE:
            values = [share, node.get("hasPath", 0.0), node.get("hasHash", 0.0)]
        elif label == NodeLabel.NETWORK_FLOW:
            port = node.get("dstPort")
            values = [share, _unit(port, 65535.0), _flag(port is not None)]
        elif label == NodeLabel.TECHNIQUE:
            tactic = _earliest_tactic(node.get("tactics", ()))
            values = [share, node.get("isSubtechnique", 0.0), tactic or 0.0, _flag(tactic is not None)]
        else:  # TACTIC
            rank = node.get("rank")
            values = [_unit(None if rank is None else float(rank), float(_LAST_RANK)), _flag(rank is not None)]
        return _round(values)

    @staticmethod
    def _edge_tables(nodes, edges, event_index) -> Dict[str, Dict[str, Any]]:
        positions = {
            label: {node_id: place for place, node_id in enumerate(GraphSampleBuilder._ordered(label, nodes[label]))}
            for label in NODE_TYPES
            if label != NodeLabel.LOG_EVENT
        }
        positions[NodeLabel.LOG_EVENT] = event_index
        tables: Dict[str, Dict[str, Any]] = {}
        for kind in EDGE_TYPES:
            source_type, _, target_type = kind
            names = EDGE_ATTRIBUTES.get(kind)
            sources: List[int] = []
            targets: List[int] = []
            attributes: List[List[float]] = []
            for source, target, extra in edges[kind]:
                # every edge was added together with its two end nodes, so both are in ``positions``
                sources.append(positions[source_type][source])
                targets.append(positions[target_type][target])
                if names is not None:
                    attributes.append([1.0 if extra == name else 0.0 for name in names])
            table: Dict[str, Any] = {"source": sources, "target": targets}
            if names is not None:
                table["attributes"] = attributes
            tables[edge_key(*kind)] = table
        return tables
