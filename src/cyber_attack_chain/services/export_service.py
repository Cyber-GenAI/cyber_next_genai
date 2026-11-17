"""
Exports the stored attack chains as graph samples (see ``transformers.neo4j_to_gnn``).

The chains are listed newest first, a page at a time, and read and converted one by one; each
sample goes to a ``sink`` as soon as it is made, so memory use does not grow with the export.
Failure handling follows the pipeline's rule:

* a chain that cannot be read or converted is recorded and the export goes on with the next one;
* when ``MAX_CONSECUTIVE_FAILURES`` chains in a row fail the cause is not the chains (a server
  refusing the queries, say) and the export stops instead of failing a thousand times over;
* an unreachable database (``Neo4jRetriesExhausted``) and a sink that cannot write (a full disk) stop
  it at once: neither is the chain's fault, and both would hit every chain that follows.

The chains are not read as one snapshot: a pipeline run that writes while the export runs can
change what later pages list.  A chain listed twice is exported once.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set

from cyber_attack_chain.clients.neo4j_client import Neo4jRetriesExhausted
from cyber_attack_chain.services.graph_service import MAX_LIMIT, GraphQueryService
from cyber_attack_chain.transformers.neo4j_to_gnn import GraphSampleBuilder

__all__ = ["ExportResult", "GraphExporter", "MAX_CONSECUTIVE_FAILURES", "MAX_EXPORT", "PAGE_SIZE"]

logger = logging.getLogger(__name__)

PAGE_SIZE = 100  # chains listed per query
MAX_EXPORT = 100_000  # the most chains one export takes
MAX_CONSECUTIVE_FAILURES = 10


@dataclass
class ExportResult:
    """What an export did: how many chains it met, how many it exported, and which it could not."""

    chains_listed: int = 0
    exported: int = 0
    failures: List[Dict[str, str]] = field(default_factory=list)  # {"chainId": ..., "error": ...}
    stopped_early: bool = False

    @property
    def ok(self) -> bool:
        return not self.failures and not self.stopped_early

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "chainsListed": self.chains_listed,
            "exported": self.exported,
            "failed": [dict(failure) for failure in self.failures],
            "stoppedEarly": self.stopped_early,
        }


class GraphExporter:
    """Reads chains through a ``GraphQueryService`` and hands them, as graph samples, to a sink."""

    def __init__(
        self,
        graph: GraphQueryService,
        builder: Any = GraphSampleBuilder,
        page_size: int = PAGE_SIZE,
        max_consecutive_failures: int = MAX_CONSECUTIVE_FAILURES,
    ):
        if not 1 <= page_size <= MAX_LIMIT:
            raise ValueError(f"page_size must be between 1 and {MAX_LIMIT}")
        if max_consecutive_failures < 1:
            raise ValueError("max_consecutive_failures must be at least 1")
        self.graph = graph
        self.builder = builder
        self.page_size = page_size
        self.max_consecutive_failures = max_consecutive_failures

    async def export(
        self,
        sink: Callable[[Dict[str, Any]], None],
        *,
        limit: int = 1000,
        min_size: int = 1,
        min_risk: float = 0,
    ) -> ExportResult:
        """
        Pass up to ``limit`` chains - the newest with at least ``min_size`` events and a highest
        risk score of ``min_risk`` or more - to ``sink``, one sample each, and report what happened.
        An exception from ``sink`` is not caught: a sample that cannot be written is not a chain
        problem.
        """
        if not 1 <= limit <= MAX_EXPORT:
            raise ValueError(f"limit must be between 1 and {MAX_EXPORT}")
        result = ExportResult()
        seen: Set[str] = set()
        skip = 0
        failed_in_a_row = 0
        while result.chains_listed < limit:
            wanted = min(self.page_size, limit - result.chains_listed)
            page = await self.graph.list_chains(limit=wanted, min_size=min_size, min_risk=min_risk, skip=skip)
            skip += len(page)
            for header in page:
                chain_id = header.get("chainId") if isinstance(header, dict) else None
                if not isinstance(chain_id, str) or not chain_id or chain_id in seen:
                    continue
                seen.add(chain_id)
                result.chains_listed += 1
                sample = await self._sample(chain_id, result)
                if sample is None:
                    failed_in_a_row += 1
                    if failed_in_a_row >= self.max_consecutive_failures:
                        logger.error("%d chains in a row could not be exported; stopping", failed_in_a_row)
                        result.stopped_early = True
                        return result
                    continue
                failed_in_a_row = 0
                sink(sample)
                result.exported += 1
            if len(page) < wanted:
                break
        return result

    async def _sample(self, chain_id: str, result: ExportResult) -> Optional[Dict[str, Any]]:
        """The sample of one chain, or ``None`` after recording why there is none."""
        try:
            rows = await self.graph.get_chain_graph(chain_id)
            if rows is None:
                raise LookupError("the chain is gone: it was listed but cannot be read any more")
            return self.builder.build(rows)
        except Neo4jRetriesExhausted:
            raise
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            logger.warning("Chain %s was not exported: %s", chain_id, message)
            result.failures.append({"chainId": chain_id, "error": message})
            return None
