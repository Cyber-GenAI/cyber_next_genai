import asyncio
import logging
import random
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from elasticsearch import AsyncElasticsearch, Elasticsearch
from elasticsearch.exceptions import ApiError, AuthenticationException, TransportError

from cyber_attack_chain.config.settings import settings
from cyber_attack_chain.correlation.chain_correlator import (
    AttackChainCorrelator,
    CorrelationConfig,
)
from cyber_attack_chain.utils.alert_fields import parse_ts
from cyber_attack_chain.utils.credentials import reveal

try:  # elastic-transport ships with elasticsearch-py 8+; absent only in stripped-down test setups
    from elastic_transport import SerializationError as _SerializationError
    from elastic_transport import TlsError as _TlsError
except ImportError:  # pragma: no cover
    _SerializationError = _TlsError = None

logger = logging.getLogger(__name__)

# Alerts still being worked; closed alerts are excluded from chain reconstruction.
WORKFLOW_STATUSES: Tuple[str, ...] = ("open", "acknowledged")

# Transient HTTP statuses worth retrying on writes (overload / gateway problems).
_TRANSIENT_STATUSES = frozenset({429, 502, 503, 504})

# Index template for the standardized chains.  Bump TEMPLATE_VERSION when the mappings change;
# the priority only has to beat the built-in templates, whose patterns do not overlap ours.
TEMPLATE_VERSION = 1
TEMPLATE_PRIORITY = 250


class ChainStorageError(Exception):
    """
    A chain could not be stored (or the index template installed).

    ``transient`` is True when the cause was a failure that a retry can cure (network
    trouble, overload) and it persisted through every attempt: Elasticsearch itself is
    probably unavailable, so trying the next chain right away would only repeat the wait.
    """

    def __init__(
        self,
        message: str,
        successful: int = 0,
        failed: int = 0,
        errors: Optional[List[Dict]] = None,
        transient: bool = False,
    ):
        super().__init__(message)
        self.successful = successful
        self.failed = failed
        self.errors = errors or []
        self.transient = transient


def _body(response: Any) -> Any:
    """ApiResponse objects expose ``.body``; plain dicts (tests, other clients) pass through."""
    return getattr(response, "body", response)


def _verify_certs() -> bool:
    """TLS verification is on unless ELASTIC_VERIFY_CERTS is explicitly set to false."""
    verify = settings.ELASTIC_VERIFY_CERTS
    if not verify:
        logger.warning("TLS certificate verification for Elasticsearch is DISABLED (development only)")
    return verify


def _host_url() -> str:
    """
    The URL the client is given: ``settings.elastic_url`` with its port spelled out.

    elastic-transport insists on a port in a host URL and supplies a default only for https, so
    ``http://es.example.com`` would be accepted by the settings and refused on first use.
    """
    url = settings.elastic_url
    parts = urlsplit(url)
    if parts.port is not None:
        return url
    host = parts.hostname or ""
    if ":" in host:  # an IPv6 address needs its brackets back
        host = f"[{host}]"
    port = 443 if parts.scheme == "https" else 80
    return urlunsplit((parts.scheme, f"{host}:{port}", parts.path, "", ""))


def _client_kwargs() -> Dict[str, Any]:
    """
    Connection arguments for ``Elasticsearch`` / ``AsyncElasticsearch``, from the settings.

    An API key wins over a user name and password when both are configured.  The secrets
    are unwrapped here, at the last moment, and never logged.
    """
    kwargs: Dict[str, Any] = {
        "hosts": _host_url(),
        "verify_certs": _verify_certs(),
        "max_retries": settings.ELASTIC_MAX_RETRIES,
        "retry_on_timeout": True,
        "request_timeout": settings.ELASTIC_REQUEST_TIMEOUT,
    }
    api_key = reveal(settings.ELASTIC_API_KEY)
    if api_key:
        kwargs["api_key"] = api_key
    else:
        kwargs["basic_auth"] = (settings.ELASTIC_USER, reveal(settings.ELASTIC_PASSWORD))
    if settings.ELASTIC_CA_CERTS:
        kwargs["ca_certs"] = str(settings.ELASTIC_CA_CERTS)
    return kwargs


class ElasticSearchClient:
    """
    Async Elasticsearch client for attack-chain extraction.

    Chains are reconstructed from *entities and time* (process lineage, lateral
    movement, per-host sessions - see ``correlation.chain_correlator``), not from
    ``kibana.alert.ancestors.id`` which only identifies alerts raised by the same source
    event.  Elasticsearch is used for what it is good at - filtered, paginated retrieval
    through a point-in-time (PIT) - and the correlation itself runs in Python, because a
    connected-components problem cannot be expressed as a single aggregation.
    """

    def __init__(self, correlation: Optional[CorrelationConfig] = None):
        self.client = AsyncElasticsearch(**_client_kwargs())
        self._closed = False
        self._correlator = AttackChainCorrelator(correlation or CorrelationConfig.from_settings(settings))
        self._page_size = settings.ELASTIC_PAGE_SIZE
        self._max_alerts = settings.CHAIN_MAX_ALERTS_SCANNED
        self._pit_keep_alive = settings.ELASTIC_PIT_KEEP_ALIVE

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()

    async def close(self):
        if not self._closed:
            await self.client.close()
            self._closed = True

    # ------------------------------------------------------------------ query
    @staticmethod
    def build_alert_query(time_gte: str, time_lte: str, min_risk_score: int) -> Dict[str, Any]:
        """
        Candidate alerts for correlation.

        * ``kibana.alert.ancestors.id`` is deliberately not used: every alert has it, so an
          ``exists`` filter on it selects nothing in particular.
        * Building-block alerts are excluded (they are rule-internal signals, hidden by
          default in the Security UI).
        * An alert without a host cannot be correlated by entity, so it is filtered out here
          instead of being downloaded and discarded.
        """
        return {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": time_gte, "lte": time_lte}}},
                    {"terms": {"kibana.alert.workflow_status": list(WORKFLOW_STATUSES)}},
                    {"range": {"kibana.alert.risk_score": {"gte": min_risk_score}}},
                    {
                        "bool": {
                            "should": [
                                {"exists": {"field": "host.id"}},
                                {"exists": {"field": "host.name"}},
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                ],
                "must_not": [{"exists": {"field": "kibana.alert.building_block_type"}}],
            }
        }

    @staticmethod
    def _get_source_fields() -> List[str]:
        """Return exact fields required for correlation and SEPSes transformation"""
        return [
            "@timestamp",
            "kibana.alert.original_time",  # event time; @timestamp is alert-creation time
            # network
            "source.ip", "source.port",
            "destination.ip", "destination.port",
            # entities used for correlation
            "host.id", "host.name", "host.ip",
            "user.id", "user.name", "user.domain",
            "process.entity_id", "process.parent.entity_id", "process.Ext.ancestry",
            "process.parent.pid", "process.parent.name",
            "process.pid", "process.name", "process.executable", "process.command_line",
            "file.path", "file.name",
            "file.hash.md5", "file.hash.sha1", "file.hash.sha256",
            "network.transport", "network.protocol",
            # alert metadata
            "kibana.alert.severity",
            "kibana.alert.risk_score",
            "kibana.alert.rule.rule_id",
            "kibana.alert.rule.name",
            "kibana.alert.rule.threat", "kibana.alert.rule.threat.*",  # MITRE TTPs
            "kibana.alert.ancestors",  # provenance only; not used for grouping
            "kibana.alert.workflow_status",
            "kibana.alert.uuid",
        ]

    # --------------------------------------------------------------- retrieval
    async def fetch_alerts(
        self,
        time_gte: Optional[str] = None,
        time_lte: Optional[str] = None,
        min_risk_score: Optional[int] = None,
        page_size: Optional[int] = None,
        max_alerts: Optional[int] = None,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Download candidate alerts with PIT + ``search_after`` (stable, deep pagination).

        Returns ``(hits, scan_info)``; ``scan_info["truncated"]`` is True when the safety
        cap ``max_alerts`` stopped the scan, in which case the newest alerts are missing.
        """
        time_gte = time_gte if time_gte is not None else settings.TIME_RANGE_GTE
        time_lte = time_lte if time_lte is not None else settings.TIME_RANGE_LTE
        min_risk_score = settings.MIN_RISK_SCORE if min_risk_score is None else min_risk_score
        page_size = page_size or self._page_size
        max_alerts = max_alerts or self._max_alerts

        query = self.build_alert_query(time_gte, time_lte, min_risk_score)
        hits: List[Dict[str, Any]] = []
        pages = 0
        truncated = False
        pit_id: Optional[str] = None

        try:
            logger.info("Fetching alerts: %s to %s (min risk %s)", time_gte, time_lte, min_risk_score)
            pit = _body(
                await self.client.open_point_in_time(
                    index=settings.ELASTIC_INDEX_PATTERN, keep_alive=self._pit_keep_alive
                )
            )
            pit_id = pit["id"]
            cursor: Optional[List[Any]] = None

            while True:
                remaining = max_alerts - len(hits)
                # Ask for one hit more than the cap allows: seeing it proves the data was cut
                # short, and not seeing it proves the scan is complete.
                size = min(page_size, remaining + 1)
                body: Dict[str, Any] = {
                    "size": size,
                    "track_total_hits": False,
                    "query": query,
                    "_source": {"includes": self._get_source_fields()},
                    "sort": [{"@timestamp": "asc"}, {"_shard_doc": "asc"}],
                    "pit": {"id": pit_id, "keep_alive": self._pit_keep_alive},
                }
                if cursor is not None:
                    body["search_after"] = cursor

                response = _body(await self.client.search(body=body))
                pit_id = response.get("pit_id", pit_id)  # the id can change between pages
                page = response["hits"]["hits"]
                if not page:
                    break

                pages += 1
                if len(page) > remaining:
                    hits.extend(page[:remaining])
                    truncated = True
                    logger.warning(
                        "Alert scan stopped at the %d-alert safety cap; narrow the time range "
                        "or raise CHAIN_MAX_ALERTS_SCANNED",
                        max_alerts,
                    )
                    break
                hits.extend(page)
                cursor = page[-1]["sort"]
                if len(page) < size:
                    break
        except AuthenticationException as e:
            logger.error("Elasticsearch authentication failed: %s", e)
            raise
        except ApiError as e:
            logger.error("Elasticsearch query error: %s", getattr(e, "info", e))
            raise
        except TransportError as e:
            logger.error("Elasticsearch connection failed: %s", e)
            raise
        finally:
            await self._close_pit(pit_id)

        return hits, {"scanned": len(hits), "pages": pages, "truncated": truncated}

    async def _close_pit(self, pit_id: Optional[str]) -> None:
        if not pit_id:
            return
        try:
            await self.client.close_point_in_time(id=pit_id)
        except Exception as e:  # best effort: the PIT expires on its own after keep_alive
            logger.debug("Could not close point-in-time: %s", e)

    async def fetch_attack_chains(
        self,
        time_gte: Optional[str] = None,
        time_lte: Optional[str] = None,
        min_risk_score: Optional[int] = None,
        max_chains: Optional[int] = None,
        max_chain_size: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Fetch alerts, correlate them into chains and return them in the shape the old
        terms-aggregation produced (``aggregations.attack_chains.buckets``), so
        ``AsyncDataManager`` and ``ElasticToSEPSesTransformer`` keep working unchanged.
        """
        max_chains = settings.MAX_CHAINS if max_chains is None else max_chains
        max_chain_size = settings.MAX_CHAIN_SIZE if max_chain_size is None else max_chain_size

        hits, scan = await self.fetch_alerts(time_gte, time_lte, min_risk_score)
        chains, stats = self._correlator.correlate(
            hits, max_chains=max_chains, max_chain_size=max_chain_size
        )
        logger.info(
            "Correlated %d alerts into %d chains (%d components, %d split by span)",
            stats.usable, stats.returned, stats.components, stats.split_by_span,
        )
        buckets = [c.to_bucket() for c in chains]
        if scan["truncated"]:
            # Callers that only read the buckets still learn that newer alerts are missing.
            for bucket in buckets:
                bucket["correlation"]["scan_truncated"] = True
        return {
            "aggregations": {"attack_chains": {"buckets": buckets}},
            "scan": scan,
            "correlation_stats": stats.as_dict(),
        }

    # ------------------------------------------------------------------- setup
    @staticmethod
    def template_name() -> str:
        return f"{settings.TARGET_INDEX_PREFIX}-template"

    @staticmethod
    def build_target_template() -> Dict[str, Any]:
        """
        Composable index template for the standardized chains.

        Explicit types where a guess would be wrong or costly (dates, risk scores that can be
        fractional, the chain id as an exact-match key), every other string a keyword instead
        of text-plus-keyword, and ``ignore_malformed`` so one odd value cannot make Elasticsearch
        refuse a whole chain.  Chains keep ``logEvents`` as a plain object array (not
        ``nested``): that is enough to filter and aggregate, and cheaper.
        """
        return {
            "index_patterns": settings.target_index_patterns(),
            "priority": TEMPLATE_PRIORITY,
            "version": TEMPLATE_VERSION,
            "template": {
                "settings": {
                    "number_of_shards": 1,
                    "index.mapping.ignore_malformed": True,
                },
                "mappings": {
                    "dynamic_templates": [
                        {
                            "strings_are_keywords": {
                                "match_mapping_type": "string",
                                "mapping": {"type": "keyword", "ignore_above": 1024},
                            }
                        }
                    ],
                    "properties": {
                        "chainId": {"type": "keyword"},
                        "size": {"type": "integer"},
                        "totalSize": {"type": "integer"},
                        "truncated": {"type": "boolean"},
                        "firstTimestamp": {"type": "date"},
                        "lastTimestamp": {"type": "date"},
                        "storedAt": {"type": "date"},
                        "logEvents": {
                            "properties": {
                                "timestamp": {"type": "date"},
                                "alertTimestamp": {"type": "date"},
                                "riskScore": {"type": "float"},
                            }
                        },
                        "correlation": {
                            "properties": {
                                "first_event_time": {"type": "date"},
                                "last_event_time": {"type": "date"},
                                "max_risk_score": {"type": "float"},
                            }
                        },
                    },
                },
            },
        }

    async def ensure_target_template(self) -> Dict[str, Any]:
        """Create or update the index template of the standardized chains (idempotent)."""
        name = self.template_name()
        body = self.build_target_template()
        try:
            response = _body(await self.client.indices.put_index_template(name=name, **body))
        except Exception as exc:
            raise ChainStorageError(
                f"could not install the index template {name}: {type(exc).__name__}: {exc}",
                transient=self._is_transient(exc),
            ) from exc
        acknowledged = bool(response.get("acknowledged", True)) if isinstance(response, dict) else True
        logger.info("Index template %s installed for %s", name, ", ".join(body["index_patterns"]))
        return {
            "name": name,
            "index_patterns": list(body["index_patterns"]),
            "version": TEMPLATE_VERSION,
            "acknowledged": acknowledged,
        }

    async def template_exists(self) -> bool:
        return bool(await self.client.indices.exists_index_template(name=self.template_name()))

    async def health(self) -> Dict[str, Any]:
        """
        Whether the cluster answers and accepts the credentials: ``{"ok": True, "cluster_name",
        "version"}`` or ``{"ok": False, "error"}``.  Never raises.
        """
        try:
            info = _body(await self.client.info())
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        version = info.get("version") if isinstance(info, dict) else None
        return {
            "ok": True,
            "cluster_name": info.get("cluster_name") if isinstance(info, dict) else None,
            "version": version.get("number") if isinstance(version, dict) else None,
        }

    async def count_alerts(
        self,
        time_gte: Optional[str] = None,
        time_lte: Optional[str] = None,
        min_risk_score: Optional[int] = None,
    ) -> int:
        """How many candidate alerts the window holds (what ``fetch_alerts`` would download)."""
        query = self.build_alert_query(
            time_gte if time_gte is not None else settings.TIME_RANGE_GTE,
            time_lte if time_lte is not None else settings.TIME_RANGE_LTE,
            settings.MIN_RISK_SCORE if min_risk_score is None else min_risk_score,
        )
        response = _body(await self.client.count(index=settings.ELASTIC_INDEX_PATTERN, query=query))
        return int(response["count"])

    # ----------------------------------------------------------------- storage
    @staticmethod
    def index_for(chain: Dict[str, Any]) -> str:
        """
        The index a chain document goes to.  With daily rollover the day is the UTC day the
        chain *started* (``firstTimestamp``), not the day it was processed, so processing the
        same chain again lands in the same index and replaces its document instead of adding a
        copy.  A document without a usable start time goes to today's index.
        """
        raw = chain.get("firstTimestamp") if isinstance(chain, dict) else None
        started = parse_ts(raw) if isinstance(raw, str) else None  # the document holds ISO text; a number is not a time here
        return settings.get_target_index(started)

    @staticmethod
    def _is_transient(exc: BaseException) -> bool:
        """Network trouble and overload responses are retryable; everything else is not."""
        if isinstance(exc, ApiError):
            status = getattr(getattr(exc, "meta", None), "status", None)
            return status in _TRANSIENT_STATUSES
        # A bad certificate, a document the JSON serializer cannot encode and a reply that is not JSON
        # (a proxy's error page, say) will not fix themselves within a few seconds; both are TransportErrors.
        permanent = tuple(kind for kind in (_TlsError, _SerializationError) if kind is not None)
        if permanent and isinstance(exc, permanent):
            return False
        return isinstance(exc, (TransportError, asyncio.TimeoutError))

    async def store_standardized_chain(
        self,
        chain: Dict[str, Any],
        refresh: bool = False,
        max_retries: int = 3,
        retry_delay: float = 1.0,
        use_chain_id_as_doc_id: bool = True,
        pipeline: Optional[str] = None,
    ) -> str:
        """
        Store a standardized SEPSes chain in the dedicated Elasticsearch index.

        Args:
            chain: The standardized chain document to store
            refresh: Refresh strategy - True for immediate searchability, False for performance
            max_retries: Retries after the first attempt on transient failures
            retry_delay: Initial delay in seconds, doubled after every failed attempt
            use_chain_id_as_doc_id: Use chainId as ``_id`` so a retry or re-run upserts
                the same document instead of duplicating it
            pipeline: Optional ingest pipeline name

        Returns:
            str: The document ID of the stored chain

        Raises:
            ValueError: If chain is None, empty or not a dict
            ChainStorageError: On a non-retryable error, or once retries are exhausted
        """
        if not chain:
            raise ValueError("Chain document cannot be None or empty")
        if not isinstance(chain, dict):
            raise ValueError(f"Chain must be a dictionary, got {type(chain).__name__}")

        index_name = self.index_for(chain)
        chain_id = chain.get("chainId", "unknown")
        index_params: Dict[str, Any] = {"index": index_name, "document": chain, "refresh": refresh}
        if use_chain_id_as_doc_id and chain.get("chainId"):
            index_params["id"] = chain["chainId"]
        if pipeline:
            index_params["pipeline"] = pipeline

        total_attempts = max_retries + 1
        last_error: Optional[BaseException] = None
        for attempt in range(1, total_attempts + 1):
            try:
                result = await self.client.index(**index_params)
                doc_id = result["_id"]
                logger.info(
                    "Stored chain in Elasticsearch: %s/%s (chainId=%s, attempt=%d)",
                    index_name, doc_id, chain_id, attempt,
                )
                return doc_id
            except Exception as e:
                if not self._is_transient(e):
                    msg = f"Non-retryable error storing chain {chain_id}: {type(e).__name__}: {e}"
                    logger.error(msg)
                    raise ChainStorageError(msg) from e
                last_error = e
                if attempt == total_attempts:
                    break
                delay = retry_delay * (2 ** (attempt - 1))
                delay += random.uniform(0, delay * 0.1)  # jitter avoids synchronized retries
                logger.warning(
                    "Retry %d/%d for chain %s after %s; waiting %.1fs",
                    attempt, max_retries, chain_id, type(e).__name__, delay,
                )
                await asyncio.sleep(delay)

        msg = (
            f"Failed to store chain {chain_id} after {total_attempts} attempts. "
            f"Last error: {type(last_error).__name__}: {last_error}"
        )
        logger.error(msg)
        raise ChainStorageError(msg, transient=True) from last_error

    @staticmethod
    def get_target_index():
        """Today's index (what a document without a start time is written to)."""
        return settings.get_target_index()


class ElasticSyncClient:
    """
    Synchronous Elasticsearch client.
    Pure Python client, no curl/subprocess.
    """

    def __init__(self):
        self.syncclient = Elasticsearch(**_client_kwargs())
        self._closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def close(self):
        if not self._closed:
            self.syncclient.close()
            self._closed = True

    def get_sub_ttp(self, rule_id: str) -> Dict[str, Any]:
        """
        The ATT&CK sub-techniques of a detection rule, read from the rule's saved object in ``.kibana*``.

        Not used by the pipeline, which takes the techniques straight from the alert
        (``kibana.alert.rule.threat``).  Kept for ad-hoc use only: ``.kibana*`` holds Kibana's own
        system indices, whose layout is not a public API and may change between versions (and a user
        who may search alerts usually may not read them) - prefer the Detection Engine API
        (``GET /api/detection_engine/rules?rule_id=...``) for anything lasting.
        """
        query = {
            "size": 1,
            "track_total_hits": False,
            "_source": ["security-rule.threat"],
            "query": {"term": {"security-rule.rule_id.keyword": rule_id}},
        }

        try:
            response = self.syncclient.search(index=".kibana*", body=query)

            hits = response.get("hits", {}).get("hits", [])
            if not hits:
                return {"subtechniques": []}

            threat = hits[0]["_source"].get("security-rule", {}).get("threat", [])

            subtechniques = []
            # flatten nested structure safely
            for t in threat:
                for technique in t.get("technique", []):
                    for sub in technique.get("subtechnique", []):
                        subtechniques.append(
                            {
                                "id": sub.get("id"),
                                "name": sub.get("name"),
                                "reference": sub.get("reference"),
                            }
                        )

            return {"subtechniques": subtechniques}

        except Exception as e:
            logger.error(f"Failed to retrieve sub-techniques for rule_id={rule_id}: {e}")
            raise
