"""
In-memory stand-ins for the Neo4j driver and the Elasticsearch client, so the tests exercise the
clients, the schema manager, the pipeline and the CLI without a database.

``FakeNeo4j`` implements the part of the async driver the project uses:
``driver.session(database=...)`` -> ``execute_read`` / ``execute_write`` (managed
transactions), ``tx.run`` -> result with ``data()`` and ``consume()``, ``verify_connectivity``
and ``close``.  Every statement that ran is recorded, grouped by transaction, together with
whether the transaction committed.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Tuple

COUNTER_FIELDS = ("nodes_created", "relationships_created", "properties_set", "labels_added")


@dataclass
class Transaction:
    kind: str  # "read" or "write"
    database: Optional[str]
    statements: List[Tuple[str, Dict[str, Any]]] = field(default_factory=list)
    committed: bool = False


class FakeResult:
    def __init__(self, records: List[Dict[str, Any]], counters: Dict[str, int]):
        self._records = records
        self._counters = counters

    async def data(self) -> List[Dict[str, Any]]:
        return [dict(record) for record in self._records]

    async def consume(self) -> Any:
        return SimpleNamespace(counters=SimpleNamespace(**self._counters))


class FakeTx:
    def __init__(self, neo: "FakeNeo4j", record: Transaction):
        self._neo = neo
        self._record = record

    async def run(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> FakeResult:
        params = dict(parameters or {})
        self._record.statements.append((query, params))
        self._neo.statements.append((query, params))
        for entry in list(self._neo.statement_errors):
            marker, error, once = entry
            if marker in query:
                if once:
                    self._neo.statement_errors.remove(entry)
                raise error
        records: List[Dict[str, Any]] = []
        for marker, response in self._neo.responses:
            if marker in query:
                records = response(query, params) if callable(response) else response
                break
        counters = {name: 1 if name in self._neo.count_per_statement else 0 for name in COUNTER_FIELDS}
        return FakeResult(list(records), counters)


class FakeSession:
    def __init__(self, neo: "FakeNeo4j", database: Optional[str]):
        self._neo = neo
        self._database = database

    async def __aenter__(self) -> "FakeSession":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def _run(self, kind: str, work: Callable[..., Any], *args: Any) -> Any:
        self._neo.attempts += 1
        if self._neo.failures:  # a connection-level failure before the transaction starts
            raise self._neo.failures.pop(0)
        record = Transaction(kind=kind, database=self._database)
        self._neo.transactions.append(record)
        result = await work(FakeTx(self._neo, record), *args)
        record.committed = True  # an exception above leaves it False: rolled back
        return result

    async def execute_read(self, work: Callable[..., Any], *args: Any) -> Any:
        return await self._run("read", work, *args)

    async def execute_write(self, work: Callable[..., Any], *args: Any) -> Any:
        return await self._run("write", work, *args)


class FakeNeo4j:
    """
    ``failures``          exceptions raised, one per attempt, before any transaction starts
    ``statement_errors``  ``(substring of the query, exception, once)`` raised when such a query runs
    ``responses``         ``(substring of the query, records | callable(query, params))``
    ``count_per_statement`` which update counters each statement reports as 1
    """

    def __init__(self, failures: Optional[List[BaseException]] = None):
        self.failures: List[BaseException] = list(failures or [])
        self.statement_errors: List[Tuple[str, BaseException, bool]] = []
        self.responses: List[Tuple[str, Any]] = []
        self.count_per_statement: Tuple[str, ...] = ()
        self.transactions: List[Transaction] = []
        self.statements: List[Tuple[str, Dict[str, Any]]] = []
        self.attempts = 0
        self.sessions: List[Optional[str]] = []
        self.closed = 0
        self.verified = 0
        self.verify_error: Optional[BaseException] = None

    # driver API --------------------------------------------------------------
    def session(self, database: Optional[str] = None, **_: Any) -> FakeSession:
        self.sessions.append(database)
        return FakeSession(self, database)

    async def verify_connectivity(self) -> None:
        self.verified += 1
        if self.verify_error:
            raise self.verify_error

    async def close(self) -> None:
        self.closed += 1

    # conveniences ------------------------------------------------------------
    def respond(self, marker: str, records: Any) -> None:
        self.responses.append((marker, records))

    def fail_statement(self, marker: str, error: BaseException, once: bool = False) -> None:
        self.statement_errors.append((marker, error, once))

    @property
    def committed(self) -> List[Transaction]:
        return [t for t in self.transactions if t.committed]


# One marker per query of ``GraphQueryService.get_chain_graph``, none of them contained in another
# query (the fake answers with the first response whose marker the query contains).
GRAPH_MARKERS = {
    "chain": "MATCH (c:AttackChain {id: $chainId}) RETURN",
    "events": "RETURN e.id AS id, m.position",
    "resources": "type(r) AS relationship, n.id AS id",
    "parents": "p.id AS childId",
    "eventTechniques": "RETURN e.id AS eventId, t.id AS id",
    "techniques": "RETURN DISTINCT t.id AS id",
    "sequence": "r.step AS step",
}


def serve_chain_graphs(fake: "FakeNeo4j", graphs: Dict[str, Dict[str, Any]]) -> None:
    """
    Make ``fake`` answer ``list_chains`` and ``get_chain_graph`` from ``graphs``: chain id -> the
    rows ``get_chain_graph`` returns for it.  The listing honours SKIP and LIMIT, in the order of
    ``graphs``; a chain id that is not in ``graphs`` does not exist.
    """
    ids = list(graphs)

    def listing(query: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        return [dict(graphs[i]["chain"]) for i in ids[params["skip"] : params["skip"] + params["limit"]]]

    def rows_of(name: str) -> Callable[[str, Dict[str, Any]], List[Dict[str, Any]]]:
        def answer(query: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
            graph = graphs.get(params["chainId"])
            if graph is None:
                return []
            return [dict(graph[name])] if name == "chain" else [dict(row) for row in graph[name]]

        return answer

    fake.respond("ORDER BY c.lastTimestamp DESC", listing)
    for name, marker in GRAPH_MARKERS.items():
        fake.respond(marker, rows_of(name))


class RecordingSleep:
    """Replaces ``asyncio.sleep`` so retry tests take no time and can inspect the delays."""

    def __init__(self) -> None:
        self.delays: List[float] = []

    async def __call__(self, delay: float) -> None:
        self.delays.append(delay)


def schema_rows(*, skip_constraint=None, skip_index=None, index_state="ONLINE", unique_type="UNIQUENESS"):
    """What ``SHOW INDEXES`` / ``SHOW CONSTRAINTS`` return for a database with the full schema."""
    from cyber_attack_chain.db.schema import Neo4jSchemaManager as Schema

    indexes = [
        {"name": name, "labelsOrTypes": [label], "properties": [prop], "type": "RANGE", "state": index_state}
        for label, prop, name in Schema.INDEXES
        if name != skip_index
    ]
    # a uniqueness constraint is backed by an index of its own, which SHOW INDEXES lists too
    indexes += [
        {"name": name, "labelsOrTypes": [label], "properties": [prop], "type": "RANGE", "state": "ONLINE"}
        for label, prop, name in Schema.CONSTRAINTS
    ]
    indexes.append({"name": "index_token_lookup", "labelsOrTypes": None, "properties": None, "type": "LOOKUP", "state": "ONLINE"})
    constraints = [
        {"name": name, "type": unique_type, "labelsOrTypes": [label], "properties": [prop], "entityType": "NODE"}
        for label, prop, name in Schema.CONSTRAINTS
        if name != skip_constraint
    ]
    return indexes, constraints


class FakeElastic:
    """The part of ``ElasticSearchClient`` the pipeline uses (``FakeFidelity`` keeps the signatures honest)."""

    def __init__(self, buckets=(), scan=None, stats=None):
        self.buckets = list(buckets)
        self.scan = scan or {"scanned": 0, "truncated": False}
        self.stats = stats or {}
        self.fetches = []
        self.fetch_error = None
        self.stored = []
        self.store_calls = 0
        self.store_errors = {}  # chain id -> exception raised when that chain is stored
        self.template_calls = 0
        self.template_error = None
        self.health_answer = {"ok": True, "cluster_name": "lab", "version": "8.17.1"}
        self.alerts = 7
        self.count_calls = []
        self.count_error = None
        self.template_present = True
        self.template_lookup_error = None
        self.closed = 0

    async def fetch_attack_chains(self, time_gte=None, time_lte=None, min_risk_score=None, max_chains=None, max_chain_size=None):
        self.fetches.append(
            dict(time_gte=time_gte, time_lte=time_lte, min_risk_score=min_risk_score, max_chains=max_chains, max_chain_size=max_chain_size)
        )
        if self.fetch_error is not None:
            raise self.fetch_error
        return {
            "aggregations": {"attack_chains": {"buckets": copy.deepcopy(self.buckets)}},
            "scan": dict(self.scan),
            "correlation_stats": dict(self.stats),
        }

    async def store_standardized_chain(self, chain, **options):
        self.store_calls += 1
        error = self.store_errors.get(chain["chainId"])
        if error is not None:
            raise error
        self.stored.append(chain)
        return chain["chainId"]

    @staticmethod
    def template_name():
        return "attack-chains-template"

    async def ensure_target_template(self):
        self.template_calls += 1
        if self.template_error is not None:
            raise self.template_error
        return {"name": self.template_name(), "index_patterns": ["attack-chains-*"], "version": 1, "acknowledged": True}

    async def template_exists(self):
        if self.template_lookup_error is not None:
            raise self.template_lookup_error
        return self.template_present

    async def health(self):
        return dict(self.health_answer)

    async def count_alerts(self, time_gte=None, time_lte=None, min_risk_score=None):
        self.count_calls.append((time_gte, time_lte, min_risk_score))
        if self.count_error is not None:
            raise self.count_error
        return self.alerts

    async def close(self):
        self.closed += 1
