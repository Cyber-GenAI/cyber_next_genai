"""
The read side of the graph: what the pipeline stored in Neo4j, as plain dictionaries.

Every query is a constant with ``$parameters``; labels and relationship types come from
``config.constants`` (Cypher cannot parametrise them), values never reach the query text.
Datetimes are returned as ISO strings (``toString``) so the results are JSON-ready and need
no driver types.

Neo4j reads at "read committed": two queries of one transaction can see two states of a chain that
the pipeline stores again in between.  ``get_chain_graph`` therefore reads the chain's header
(which carries the time of its last store) before and after the rows and, when the two differ,
reads the chain again.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from cyber_attack_chain.config.constants import NodeLabel, RelType, tactic_display_name
from cyber_attack_chain.db.schema import Neo4jSchemaManager

__all__ = ["GraphChanged", "GraphQueryService", "MAX_LIMIT", "READ_ATTEMPTS"]

logger = logging.getLogger(__name__)

MAX_LIMIT = 1000  # the most chains one listing returns
READ_ATTEMPTS = 2  # how often ``get_chain_graph`` reads a chain that was stored again while it was being read

# the columns that describe a chain, shared by the list and the single-chain query
_CHAIN_COLUMNS = (
    "c.id AS chainId, c.size AS size, c.totalSize AS totalSize, c.truncated AS truncated, "
    "c.maxRiskScore AS maxRiskScore, c.weakOnly AS weakOnly, c.strongLinks AS strongLinks, "
    "c.method AS method, toString(c.firstTimestamp) AS firstTimestamp, "
    "toString(c.lastTimestamp) AS lastTimestamp, c.tactics AS tactics, c.hosts AS hosts, "
    "c.users AS users, toString(c.storedAt) AS storedAt"
)

LIST_CHAINS = (
    f"MATCH (c:{NodeLabel.ATTACK_CHAIN}) "
    "WHERE c.size >= $minSize AND coalesce(c.maxRiskScore, 0) >= $minRisk "
    f"RETURN {_CHAIN_COLUMNS} "
    "ORDER BY c.lastTimestamp DESC, c.id SKIP $skip LIMIT $limit"
)

CHAIN_HEADER = f"MATCH (c:{NodeLabel.ATTACK_CHAIN} {{id: $chainId}}) RETURN {_CHAIN_COLUMNS}"

CHAIN_EVENTS = (
    f"MATCH (c:{NodeLabel.ATTACK_CHAIN} {{id: $chainId}})-[m:{RelType.CONTAINS_EVENT}]->(e:{NodeLabel.LOG_EVENT}) "
    f"OPTIONAL MATCH (e)-[:{RelType.HAS_HOST}]->(h:{NodeLabel.HOST}) "
    f"OPTIONAL MATCH (e)-[:{RelType.HAS_PROCESS}]->(p:{NodeLabel.PROCESS}) "
    f"OPTIONAL MATCH (e)-[:{RelType.HAS_USER}]->(u:{NodeLabel.USER}) "
    f"OPTIONAL MATCH (e)-[x:{RelType.USES_TTP}]->(t:{NodeLabel.TECHNIQUE}) "
    "WITH m, e, h, p, u, collect(DISTINCT CASE WHEN t IS NULL THEN null ELSE "
    "{id: t.id, name: t.name, isSubtechnique: t.isSubtechnique, tacticIds: x.tacticIds} END) AS ttps "
    "RETURN m.position AS position, e.id AS eventId, toString(e.timestamp) AS timestamp, "
    "e.ruleName AS ruleName, e.severity AS severity, e.riskScore AS riskScore, "
    "h.hostname AS hostname, p.name AS processName, p.commandLine AS commandLine, "
    "u.username AS username, ttps "
    "ORDER BY position"
)

CHAIN_LINKS = (
    f"MATCH (:{NodeLabel.ATTACK_CHAIN} {{id: $chainId}})-[:{RelType.CONTAINS_EVENT}]->(a:{NodeLabel.LOG_EVENT})"
    f"-[r:{RelType.CORRELATED_WITH} {{chainId: $chainId}}]->(b:{NodeLabel.LOG_EVENT}) "
    "RETURN a.id AS source, b.id AS target, r.reason AS reason, r.strength AS strength "
    "ORDER BY a.timestamp, b.timestamp, r.reason"
)

CHAIN_TECHNIQUES = (
    f"MATCH (c:{NodeLabel.ATTACK_CHAIN} {{id: $chainId}})-[x:{RelType.USES_TTP}]->(t:{NodeLabel.TECHNIQUE}) "
    "RETURN t.id AS id, t.name AS name, t.isSubtechnique AS isSubtechnique, x.tacticIds AS tacticIds "
    "ORDER BY t.id"
)

# ----------------------------------------------------- the graph of one chain, for export
# What ``transformers.neo4j_to_gnn`` turns into a graph sample.  The queries return identifiers,
# counts and flags, never the text of a command line, a path or a user name: the export carries
# the structure of an attack, not its contents.  The resource query reads the properties of
# whatever node it meets (a missing property is simply null), so one query serves all five kinds.
_IN_CHAIN = f"(:{NodeLabel.ATTACK_CHAIN} {{id: $chainId}})-[:{RelType.CONTAINS_EVENT}]->"

GRAPH_EVENTS = (
    f"MATCH (:{NodeLabel.ATTACK_CHAIN} {{id: $chainId}})-[m:{RelType.CONTAINS_EVENT}]->(e:{NodeLabel.LOG_EVENT}) "
    "RETURN e.id AS id, m.position AS position, toString(e.timestamp) AS timestamp, "
    "e.riskScore AS riskScore, e.severity AS severity "
    "ORDER BY position, id"
)

GRAPH_RESOURCES = (
    f"MATCH {_IN_CHAIN}(e:{NodeLabel.LOG_EVENT})"
    f"-[r:{RelType.HAS_HOST}|{RelType.HAS_PROCESS}|{RelType.HAS_USER}|{RelType.HAS_FILE}|{RelType.HAS_NETWORK_FLOW}]->(n) "
    "RETURN e.id AS eventId, type(r) AS relationship, n.id AS id, "
    "CASE WHEN n.ips IS NULL THEN 0 ELSE size(n.ips) END AS ipCount, "
    "n.commandLine IS NOT NULL AS hasCommandLine, n.domain IS NOT NULL AS hasDomain, "
    "n.path IS NOT NULL AS hasPath, n.hashSha256 IS NOT NULL AS hasHash, n.dstPort AS dstPort "
    "ORDER BY eventId, relationship"
)

GRAPH_PARENTS = (
    f"MATCH {_IN_CHAIN}(:{NodeLabel.LOG_EVENT})-[:{RelType.HAS_PROCESS}]->(p:{NodeLabel.PROCESS})"
    f"<-[:{RelType.PARENT_OF}]-(parent:{NodeLabel.PROCESS}) "
    "RETURN DISTINCT parent.id AS parentId, p.id AS childId, parent.commandLine IS NOT NULL AS parentHasCommandLine "
    "ORDER BY parentId, childId"
)

GRAPH_EVENT_TECHNIQUES = (
    f"MATCH {_IN_CHAIN}(e:{NodeLabel.LOG_EVENT})-[x:{RelType.USES_TTP}]->(t:{NodeLabel.TECHNIQUE}) "
    "RETURN e.id AS eventId, t.id AS id, t.isSubtechnique AS isSubtechnique, x.tacticIds AS tacticIds "
    "ORDER BY eventId, id"
)

# IN_TACTIC belongs to the technique, shared by every chain; the chain's own events say under which of
# those tactics they reported it (``tacticIds`` of USES_TTP), so only those are returned.
GRAPH_TECHNIQUES = (
    f"MATCH {_IN_CHAIN}(:{NodeLabel.LOG_EVENT})-[x:{RelType.USES_TTP}]->(t:{NodeLabel.TECHNIQUE}) "
    f"OPTIONAL MATCH (t)-[:{RelType.IN_TACTIC}]->(ta:{NodeLabel.TACTIC}) WHERE ta.id IN x.tacticIds "
    f"OPTIONAL MATCH (t)-[:{RelType.SUBTECHNIQUE_OF}]->(parent:{NodeLabel.TECHNIQUE}) "
    "RETURN DISTINCT t.id AS id, ta.id AS tacticId, ta.rank AS tacticRank, parent.id AS parentId "
    "ORDER BY id, tacticId, parentId"
)

GRAPH_SEQUENCE = (
    f"MATCH {_IN_CHAIN}(a:{NodeLabel.LOG_EVENT})"
    f"-[r:{RelType.PRECEDES}|{RelType.CORRELATED_WITH} {{chainId: $chainId}}]->(b:{NodeLabel.LOG_EVENT}) "
    "RETURN a.id AS source, b.id AS target, type(r) AS relationship, r.reason AS reason, r.step AS step "
    "ORDER BY relationship, step, source, target, reason"
)

# the order in which ``get_chain_graph`` runs them and names what they return
GRAPH_QUERIES = (
    ("chain", CHAIN_HEADER),
    ("events", GRAPH_EVENTS),
    ("resources", GRAPH_RESOURCES),
    ("parents", GRAPH_PARENTS),
    ("eventTechniques", GRAPH_EVENT_TECHNIQUES),
    ("techniques", GRAPH_TECHNIQUES),
    ("sequence", GRAPH_SEQUENCE),
)

# nodes counted by ``graph_counts``
COUNTED_LABELS = (
    NodeLabel.ATTACK_CHAIN,
    NodeLabel.LOG_EVENT,
    NodeLabel.HOST,
    NodeLabel.USER,
    NodeLabel.PROCESS,
    NodeLabel.FILE,
    NodeLabel.NETWORK_FLOW,
    NodeLabel.TECHNIQUE,
    NodeLabel.TACTIC,
)


class GraphChanged(RuntimeError):
    """A chain was stored again while it was being read, on every attempt: its rows do not describe one state of it."""


def _describe_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """Add the single ``technique`` / ``tactic`` an event is shown under (the first technique that is not a sub-technique)."""
    ttps = [ttp for ttp in event.get("ttps") or [] if isinstance(ttp, dict)]
    ttps.sort(key=lambda ttp: (bool(ttp.get("isSubtechnique")), str(ttp.get("id") or "")))
    event["ttps"] = ttps
    first = ttps[0] if ttps else {}
    tactic_ids = first.get("tacticIds") or []
    event["technique"] = first.get("name") or first.get("id")
    event["tactic"] = tactic_display_name(tactic_ids[0]) if tactic_ids else None
    return event


class GraphQueryService:
    """Reads chains, events and the schema state from Neo4j through a ``Neo4jClient``."""

    def __init__(self, neo4j_client: Any):
        self.neo4j_client = neo4j_client

    async def schema_status(self) -> Dict[str, Any]:
        """Constraints and indexes present, missing or still building (see ``Neo4jSchemaManager``)."""
        return await Neo4jSchemaManager.check_schema_status(self.neo4j_client)

    async def list_chains(
        self, limit: int = 20, min_size: int = 1, min_risk: float = 0, skip: int = 0
    ) -> List[Dict[str, Any]]:
        """The most recently active chains first, ``skip`` of them left out (for paging)."""
        if not 1 <= int(limit) <= MAX_LIMIT:
            raise ValueError(f"limit must be between 1 and {MAX_LIMIT}")
        if int(skip) < 0:
            raise ValueError("skip must not be negative")
        return await self.neo4j_client.execute_read(
            LIST_CHAINS, {"limit": int(limit), "minSize": int(min_size), "minRisk": min_risk, "skip": int(skip)}
        )

    async def get_chain(self, chain_id: str) -> Optional[Dict[str, Any]]:
        """
        One chain with its events in chronological order, the evidence that links them and
        the techniques it uses; ``None`` when there is no such chain.
        """
        header = await self.neo4j_client.execute_read(CHAIN_HEADER, {"chainId": chain_id})
        if not header:
            return None
        params = {"chainId": chain_id}
        events = await self.neo4j_client.execute_read(CHAIN_EVENTS, params)
        links = await self.neo4j_client.execute_read(CHAIN_LINKS, params)
        techniques = await self.neo4j_client.execute_read(CHAIN_TECHNIQUES, params)
        chain = dict(header[0])
        chain["events"] = [_describe_event(dict(event)) for event in events]
        chain["links"] = links
        chain["techniques"] = techniques
        return chain

    async def get_chain_graph(self, chain_id: str) -> Optional[Dict[str, Any]]:
        """
        The graph of one chain as the rows of ``GRAPH_QUERIES`` (``chain``, ``events``,
        ``resources``, ``parents``, ``eventTechniques``, ``techniques``, ``sequence``), read in one
        read transaction and closed by a second read of the chain's header; ``None`` when there is
        no such chain.  ``transformers.neo4j_to_gnn`` turns the result into a graph sample.

        A transaction does not freeze what it reads (see the module text), so a chain that the
        pipeline stores again meanwhile would give rows of two states.  The header holds the time
        of the last store: when it differs between the first and the last read, the chain is read
        again, up to ``READ_ATTEMPTS`` times in all, and ``GraphChanged`` is raised if it changed
        every time.
        """
        params = {"chainId": chain_id}
        queries = [(query, params) for _, query in GRAPH_QUERIES] + [(CHAIN_HEADER, params)]
        for attempt in range(1, READ_ATTEMPTS + 1):
            *answers, header_after = await self.neo4j_client.execute_read_batch(queries)
            graph = {name: rows for (name, _), rows in zip(GRAPH_QUERIES, answers)}
            if not graph["chain"]:
                return None
            graph["chain"] = dict(graph["chain"][0])
            if len(header_after) == 1 and dict(header_after[0]) == graph["chain"]:
                return graph
            logger.info("Chain %s was stored again while it was being read (attempt %d of %d)", chain_id, attempt, READ_ATTEMPTS)
        raise GraphChanged(f"chain {chain_id} was stored again while it was being read, {READ_ATTEMPTS} times in a row")

    async def get_sample_chain(self, min_size: int = 3) -> Dict[str, Any]:
        """The newest chain of at least ``min_size`` events, in full; ``{}`` when there is none."""
        newest = await self.list_chains(limit=1, min_size=min_size)
        if not newest:
            return {}
        return await self.get_chain(newest[0]["chainId"]) or {}

    async def graph_counts(self) -> Dict[str, int]:
        """How many nodes of each kind the graph holds."""
        counts: Dict[str, int] = {}
        for label in COUNTED_LABELS:  # constants, never data: the label is part of the query text
            rows = await self.neo4j_client.execute_read(f"MATCH (n:{label}) RETURN count(n) AS count")
            counts[label] = int(rows[0]["count"]) if rows else 0
        return counts
