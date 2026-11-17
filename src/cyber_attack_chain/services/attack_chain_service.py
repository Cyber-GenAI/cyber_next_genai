"""
The pipeline: Elasticsearch alerts -> attack chains -> SEPSes model -> Elasticsearch + Neo4j.

``AsyncDataManager.run_pipeline`` does the whole run and reports what happened per chain in a
``PipelineResult``.  Failure handling follows one rule: a problem with one chain is recorded and
the run goes on with the next, unless the cause is an unreachable server - then the stores that
are down are skipped for the rest of the run instead of waiting through every retry again for
every chain.

Chains are written one after another on purpose: they share Host, User and Technique nodes, and
concurrent transactions that merge the same nodes in a different order deadlock.  A chain's
Neo4j statements run in one transaction, so a chain is stored completely or not at all.

The clients are injectable (tests, or an application that owns its connections); when none is
given they are created on first use from the settings and closed by ``close()``.  Injected
clients are never closed here.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Union

from cyber_attack_chain.clients.elastic_client import ChainStorageError, ElasticSearchClient
from cyber_attack_chain.clients.neo4j_client import Neo4jClient, Neo4jRetriesExhausted
from cyber_attack_chain.db.schema import Neo4jSchemaManager
from cyber_attack_chain.models.threat import AttackChain
from cyber_attack_chain.services.export_service import ExportResult, GraphExporter
from cyber_attack_chain.services.graph_service import GraphQueryService
from cyber_attack_chain.transformers.elastic_to_sepses import ElasticToSEPSesTransformer
from cyber_attack_chain.transformers.sepses_to_neo4j import SEPSesToNeo4jTransformer

__all__ = ["AsyncDataManager", "ChainOutcome", "PipelineResult", "SchemaSetupError"]

logger = logging.getLogger(__name__)


class SchemaSetupError(RuntimeError):
    """The Neo4j schema cannot be read, or its constraints cannot be created."""


@dataclass
class ChainOutcome:
    """What happened to one chain.  ``errors`` maps a stage to its message; empty means success."""

    chain_id: str
    events: int = 0
    truncated: bool = False
    elasticsearch_id: Optional[str] = None
    neo4j_stored: bool = False
    statements: int = 0  # Cypher statements generated (in a dry run, the ones that would have run)
    errors: Dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chainId": self.chain_id,
            "events": self.events,
            "truncated": self.truncated,
            "elasticsearchId": self.elasticsearch_id,
            "neo4jStored": self.neo4j_stored,
            "statements": self.statements,
            "errors": dict(self.errors),
        }


@dataclass
class PipelineResult:
    """The outcome of one run: counts, per-chain detail and anything the operator should know."""

    dry_run: bool = False
    alerts_scanned: int = 0
    scan_truncated: bool = False
    chains_found: int = 0
    correlation: Dict[str, Any] = field(default_factory=dict)
    outcomes: List[ChainOutcome] = field(default_factory=list)
    neo4j_counters: Dict[str, int] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    schema: Optional[Dict[str, Any]] = None
    template: Optional[Dict[str, Any]] = None
    duration_seconds: float = 0.0

    @property
    def stored_ids(self) -> List[str]:
        """Elasticsearch ``_id`` of every stored chain document."""
        return [o.elasticsearch_id for o in self.outcomes if o.elasticsearch_id]

    @property
    def elasticsearch_stored(self) -> int:
        return len(self.stored_ids)

    @property
    def neo4j_stored(self) -> int:
        return sum(1 for o in self.outcomes if o.neo4j_stored)

    @property
    def failures(self) -> List[ChainOutcome]:
        return [o for o in self.outcomes if not o.ok]

    @property
    def ok(self) -> bool:
        return not self.failures

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dryRun": self.dry_run,
            "ok": self.ok,
            "alertsScanned": self.alerts_scanned,
            "scanTruncated": self.scan_truncated,
            "chainsFound": self.chains_found,
            "elasticsearchStored": self.elasticsearch_stored,
            "neo4jStored": self.neo4j_stored,
            "neo4jCounters": dict(self.neo4j_counters),
            "correlation": dict(self.correlation),
            "warnings": list(self.warnings),
            "schema": self.schema,
            "template": self.template,
            "durationSeconds": round(self.duration_seconds, 3),
            "chains": [outcome.to_dict() for outcome in self.outcomes],
        }


class AsyncDataManager:
    """Runs the pipeline and answers questions about what it stored."""

    def __init__(
        self,
        es_client: Optional[ElasticSearchClient] = None,
        neo4j_client: Optional[Neo4jClient] = None,
        sepses_transformer: Optional[ElasticToSEPSesTransformer] = None,
        neo4j_transformer: Optional[SEPSesToNeo4jTransformer] = None,
    ):
        self._es_client = es_client
        self._neo4j_client = neo4j_client
        self._owned: List[Any] = []  # what this manager created, and therefore closes
        self.sepses_transformer = sepses_transformer or ElasticToSEPSesTransformer()
        self.neo4j_transformer = neo4j_transformer or SEPSesToNeo4jTransformer()
        self._schema: Optional[Dict[str, Any]] = None
        self._template: Optional[Dict[str, Any]] = None

    # ----------------------------------------------------------------- lifecycle
    @property
    def es_client(self) -> ElasticSearchClient:
        if self._es_client is None:
            self._es_client = ElasticSearchClient()
            self._owned.append(self._es_client)
        return self._es_client

    @property
    def neo4j_client(self) -> Neo4jClient:
        if self._neo4j_client is None:
            self._neo4j_client = Neo4jClient()
            self._owned.append(self._neo4j_client)
        return self._neo4j_client

    @property
    def graph(self) -> GraphQueryService:
        return GraphQueryService(self.neo4j_client)

    @property
    def schema_initialized(self) -> bool:
        return self._schema is not None

    async def __aenter__(self) -> "AsyncDataManager":
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()

    async def close(self) -> None:
        """Close the clients this manager created; one that fails to close does not keep the other open."""
        for client in reversed(self._owned):
            try:
                await client.close()
            except Exception as exc:
                logger.warning("Could not close %s cleanly: %s", type(client).__name__, exc)
        self._owned.clear()

    # --------------------------------------------------------------------- setup
    async def initialize_schema(self) -> Dict[str, Any]:
        """
        Make sure the Neo4j constraints and indexes exist (once per manager).

        Raises ``SchemaSetupError`` when the schema cannot be read, or a uniqueness constraint
        cannot be created: without them the graph would be written without the guarantee that
        an entity exists once.  An index that cannot be created only slows queries down and is
        reported in the returned ``failures``.
        """
        if self._schema is not None:
            return self._schema
        status = await Neo4jSchemaManager.check_schema_status(self.neo4j_client)
        if status["status"] == "error":
            raise SchemaSetupError(f"cannot read the Neo4j schema: {status.get('error')}")
        if not (status["missing_constraints"] or status["missing_indexes"]):
            if status["not_online"]:
                logger.info("Neo4j indexes still building: %s", ", ".join(status["not_online"]))
            self._schema = {"status": "present", "created": False, "failures": []}
            return self._schema

        logger.warning(
            "Neo4j schema incomplete (%d constraint(s) and %d index(es) missing); creating it",
            len(status["missing_constraints"]), len(status["missing_indexes"]),
        )
        created = await Neo4jSchemaManager.initialize_schema(self.neo4j_client)
        broken = [f for f in created["failures"] if f["kind"] == "constraint"]
        if broken:
            detail = "; ".join(f"{f['name']}: {f['error']}" for f in broken)
            raise SchemaSetupError(f"cannot create the Neo4j uniqueness constraints ({detail})")
        self._schema = {"status": "created", "created": True, **created}
        return self._schema

    async def ensure_target_template(self, warnings: Optional[List[str]] = None) -> Optional[Dict[str, Any]]:
        """Install the Elasticsearch index template (once per manager); a refusal is a warning, not a failure."""
        if self._template is not None:
            return self._template
        try:
            self._template = await self.es_client.ensure_target_template()
        except ChainStorageError as exc:
            logger.warning("Index template not installed: %s", exc)
            if warnings is not None:
                warnings.append(f"index template not installed, dynamic mapping will apply: {exc}")
        return self._template

    # ------------------------------------------------------------------ pipeline
    async def run_pipeline(
        self,
        time_gte: Optional[str] = None,
        time_lte: Optional[str] = None,
        min_risk_score: Optional[int] = None,
        max_chains: Optional[int] = None,
        max_chain_size: Optional[int] = None,
        *,
        dry_run: bool = False,
        ensure_schema: bool = True,
        store_elasticsearch: bool = True,
        store_neo4j: bool = True,
    ) -> PipelineResult:
        """
        Fetch alerts, correlate them into chains, transform each chain and store it.

        ``dry_run`` goes as far as generating the documents and Cypher statements (so they are
        validated and counted) but writes nothing and installs nothing.  Arguments left out
        come from the settings.
        """
        started = time.monotonic()
        result = PipelineResult(dry_run=dry_run)

        if not dry_run:  # fail before the expensive part when a target is not usable
            if store_neo4j and ensure_schema:
                result.schema = await self.initialize_schema()
                unbuilt = [failure["name"] for failure in result.schema.get("failures", [])]
                if unbuilt:
                    result.warnings.append(
                        f"{len(unbuilt)} Neo4j index(es) could not be created and queries may be slow: {', '.join(unbuilt)}"
                    )
            if store_elasticsearch:
                result.template = await self.ensure_target_template(result.warnings)

        response = await self.es_client.fetch_attack_chains(
            time_gte=time_gte,
            time_lte=time_lte,
            min_risk_score=min_risk_score,
            max_chains=max_chains,
            max_chain_size=max_chain_size,
        )
        buckets = response["aggregations"]["attack_chains"]["buckets"]
        scan = response.get("scan") or {}
        result.alerts_scanned = int(scan.get("scanned", 0))
        result.scan_truncated = bool(scan.get("truncated"))
        result.correlation = dict(response.get("correlation_stats") or {})
        result.chains_found = len(buckets)
        logger.info("Correlated %d alert(s) into %d chain(s)", result.alerts_scanned, len(buckets))
        if result.scan_truncated:
            result.warnings.append(
                "the alert scan hit its safety cap: the newest alerts of the window are missing; "
                "narrow the time range or raise CHAIN_MAX_ALERTS_SCANNED"
            )

        prepared = self._transform(buckets, result)
        await self._store(prepared, result, dry_run, store_elasticsearch, store_neo4j)

        result.duration_seconds = time.monotonic() - started
        logger.info(
            "Run finished in %.1fs: %d chain(s) found, %d stored in Elasticsearch, %d in Neo4j, %d failed",
            result.duration_seconds, result.chains_found, result.elasticsearch_stored,
            result.neo4j_stored, len(result.failures),
        )
        return result

    async def process_attack_chains(self, **options: Any) -> List[str]:
        """``run_pipeline`` for callers that only want the Elasticsearch ids of the stored chains."""
        return (await self.run_pipeline(**options)).stored_ids

    def _transform(self, buckets: List[Dict[str, Any]], result: PipelineResult) -> List[Union[AttackChain, ChainOutcome]]:
        """
        One item per bucket, in bucket order: the ``AttackChain``, or - for a bucket that cannot
        be transformed - the failed ``ChainOutcome`` that reports it.
        """
        prepared: List[Union[AttackChain, ChainOutcome]] = []
        for bucket in buckets:
            label = f"chain-{bucket.get('key')}" if bucket.get("key") else "unknown"
            try:
                chain = self.sepses_transformer.transform_attack_chain(bucket)
                label = chain.chain_id
                if not chain.log_events:
                    raise ValueError("none of its alerts could be transformed")
            except Exception as exc:
                logger.error("Chain %s could not be transformed: %s", label, exc)
                prepared.append(ChainOutcome(chain_id=label, errors={"transform": f"{type(exc).__name__}: {exc}"}))
                continue
            skipped = chain.correlation.get("skipped_events")
            if skipped:
                result.warnings.append(f"{chain.chain_id}: {skipped} alert(s) could not be transformed and were left out")
            prepared.append(chain)
        return prepared

    async def _store(
        self,
        prepared: List[Union[AttackChain, ChainOutcome]],
        result: PipelineResult,
        dry_run: bool,
        store_elasticsearch: bool,
        store_neo4j: bool,
    ) -> None:
        counters: Dict[str, int] = {}
        elasticsearch_up = neo4j_up = True
        for chain in prepared:
            if isinstance(chain, ChainOutcome):  # it failed before there was anything to store
                result.outcomes.append(chain)
                continue
            outcome = ChainOutcome(chain_id=chain.chain_id, events=len(chain.log_events), truncated=chain.truncated)
            result.outcomes.append(outcome)
            try:
                document = chain.to_dict()
                statements = self.neo4j_transformer.generate_chain_statements(chain) if store_neo4j else []
            except Exception as exc:  # a chain that cannot even be serialised is a defect worth seeing
                logger.exception("Chain %s could not be prepared for storage", chain.chain_id)
                outcome.errors["transform"] = f"{type(exc).__name__}: {exc}"
                continue
            outcome.statements = len(statements)
            if dry_run:
                continue

            if store_elasticsearch:
                if not elasticsearch_up:
                    outcome.errors["elasticsearch"] = "skipped: Elasticsearch was unavailable for an earlier chain"
                else:
                    try:
                        outcome.elasticsearch_id = await self.es_client.store_standardized_chain(document)
                    except ChainStorageError as exc:
                        outcome.errors["elasticsearch"] = str(exc)
                        if exc.transient:
                            elasticsearch_up = False
                            result.warnings.append("Elasticsearch stopped answering; the remaining chains were not stored there")
                    except Exception as exc:
                        outcome.errors["elasticsearch"] = f"{type(exc).__name__}: {exc}"
                        logger.error("Chain %s: Elasticsearch store failed: %s", chain.chain_id, exc)

            if store_neo4j:
                if not neo4j_up:
                    outcome.errors["neo4j"] = "skipped: Neo4j was unavailable for an earlier chain"
                else:
                    try:
                        written = await self.neo4j_client.execute_write_batch(statements)
                        outcome.neo4j_stored = True
                        for name, value in written.items():
                            counters[name] = counters.get(name, 0) + value
                    except Neo4jRetriesExhausted as exc:
                        outcome.errors["neo4j"] = str(exc)
                        neo4j_up = False
                        result.warnings.append("Neo4j stopped answering; the remaining chains were not stored there")
                    except Exception as exc:
                        outcome.errors["neo4j"] = f"{type(exc).__name__}: {exc}"
                        logger.error("Chain %s: Neo4j store failed: %s", chain.chain_id, exc)

            if outcome.ok:
                logger.info(
                    "Chain %s stored (%d events%s)", chain.chain_id, outcome.events,
                    ", truncated" if outcome.truncated else "",
                )
        result.neo4j_counters = counters

    # ------------------------------------------------------------------- queries
    async def get_sample_attack_chain(self, min_size: int = 3) -> Dict[str, Any]:
        """The newest chain with at least ``min_size`` events, for a quick look."""
        return await self.graph.get_sample_chain(min_size)

    async def get_schema_status(self) -> Dict[str, Any]:
        return await self.graph.schema_status()

    async def export_graph_samples(
        self,
        sink: Callable[[Dict[str, Any]], None],
        *,
        limit: int = 1000,
        min_size: int = 1,
        min_risk: float = 0,
    ) -> ExportResult:
        """Hand the stored chains, newest first and each as a graph sample, to ``sink`` (see ``GraphExporter``)."""
        return await GraphExporter(self.graph).export(sink, limit=limit, min_size=min_size, min_risk=min_risk)

    async def check(
        self,
        time_gte: Optional[str] = None,
        time_lte: Optional[str] = None,
        min_risk_score: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Is everything reachable and in place?  Never raises: each problem is reported under the
        service it belongs to (``reachable`` says whether it answered, ``ok`` whether it is usable
        for the pipeline), and the top-level ``ok`` is true only when both services are usable.
        An incomplete Neo4j schema is not a problem: the pipeline creates it.
        """
        try:
            elasticsearch = await self.es_client.health()
        except Exception as exc:  # the client could not even be built (a CA file that is not valid PEM, say)
            elasticsearch = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        elasticsearch["reachable"] = bool(elasticsearch["ok"])
        if elasticsearch["reachable"]:
            try:
                elasticsearch["alerts_in_window"] = await self.es_client.count_alerts(time_gte, time_lte, min_risk_score)
            except Exception as exc:
                elasticsearch["ok"] = False
                elasticsearch["error"] = f"the alert indices cannot be read: {type(exc).__name__}: {exc}"
            try:
                elasticsearch["template_installed"] = await self.es_client.template_exists()
            except Exception as exc:
                elasticsearch["template_installed"] = None
                logger.debug("Could not look for the index template: %s", exc)

        neo4j: Dict[str, Any] = {"reachable": False, "ok": False}
        try:
            await self.neo4j_client.verify_connectivity()
            neo4j["reachable"] = True
            schema = await self.graph.schema_status()
            neo4j["schema"] = schema
            if schema.get("status") == "error":
                raise RuntimeError(f"schema check failed: {schema.get('error')}")
            neo4j["counts"] = await self.graph.graph_counts()
            neo4j["ok"] = True
        except Exception as exc:
            neo4j["error"] = f"{type(exc).__name__}: {exc}"
        return {"ok": bool(elasticsearch["ok"] and neo4j["ok"]), "elasticsearch": elasticsearch, "neo4j": neo4j}
