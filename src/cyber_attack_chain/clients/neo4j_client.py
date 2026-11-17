"""
Async Neo4j client.

* Every statement runs in a *managed transaction* (``session.execute_read`` /
  ``execute_write``), which the driver itself retries on transient errors.  On top of that a
  bounded retry with exponential backoff rides out longer interruptions (a cluster leader
  switch, a restart).  What is retried is decided by the exception *class*, never by
  searching the message text.
* Query text is never built from data: callers pass Cypher with ``$parameters``.
* ``close()`` may be called any number of times.

The driver is injectable (``Neo4jClient(driver=...)``), which is how the tests run without a
database; without one the client connects as configured in ``settings``.
"""
from __future__ import annotations

import asyncio
import logging
import random
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple, TypeVar

from neo4j import AsyncGraphDatabase
from neo4j.exceptions import Neo4jError, ServiceUnavailable, SessionExpired

from cyber_attack_chain.config.settings import settings
from cyber_attack_chain.utils.credentials import reveal

if TYPE_CHECKING:  # annotations only; not importable under this name on every driver version
    from neo4j import AsyncDriver, AsyncManagedTransaction

logger = logging.getLogger(__name__)

Statement = Tuple[str, Dict[str, Any]]
T = TypeVar("T")

_UNSET: Any = object()
_MAX_BACKOFF_SECONDS = 30.0
_COUNTERS = (
    "nodes_created",
    "nodes_deleted",
    "relationships_created",
    "relationships_deleted",
    "properties_set",
    "labels_added",
    "indexes_added",
    "constraints_added",
)


class Neo4jRetriesExhausted(ConnectionError):
    """A retryable failure persisted through every attempt."""

    def __init__(self, message: str, attempts: int, last_error: BaseException):
        super().__init__(message)
        self.attempts = attempts
        self.last_error = last_error


def is_retryable(exc: BaseException) -> bool:
    """
    True for failures that a repeat can cure: the server went away (``ServiceUnavailable``,
    ``SessionExpired``) or reported a transient condition such as a deadlock.  Syntax
    errors, constraint violations and bad credentials are permanent and are not retried.
    """
    if isinstance(exc, (ServiceUnavailable, SessionExpired)):
        return True
    if isinstance(exc, Neo4jError):
        return bool(exc.is_retryable())
    return False


def _empty_counters() -> Dict[str, int]:
    return dict.fromkeys(_COUNTERS, 0)


def _add_counters(total: Dict[str, int], summary: Any) -> None:
    counters = getattr(summary, "counters", None)
    if counters is None:
        return
    for name in _COUNTERS:
        total[name] += int(getattr(counters, name, 0) or 0)


class Neo4jClient:
    """Async Neo4j client with context management."""

    def __init__(
        self,
        driver: Optional["AsyncDriver"] = None,
        *,
        database: Optional[str] = _UNSET,
        write_retries: int = _UNSET,
        sleep: Optional[Callable[[float], Awaitable[None]]] = None,
    ):
        """
        ``driver``: an already built driver (tests, or an application that owns one).
        ``database``: ``None`` selects the server's default database; leaving it out takes
        ``NEO4J_DATABASE`` from the settings, and so does ``write_retries``
        (``NEO4J_WRITE_RETRIES``).  ``sleep`` replaces ``asyncio.sleep`` between retries.
        """
        self.driver = driver if driver is not None else self._driver_from_settings()
        self.database: Optional[str] = settings.NEO4J_DATABASE if database is _UNSET else database
        self.write_retries = int(settings.NEO4J_WRITE_RETRIES if write_retries is _UNSET else write_retries)
        if self.write_retries < 0:
            raise ValueError("write_retries must be >= 0")
        self._sleep = sleep or asyncio.sleep
        self._closed = False

    @staticmethod
    def _driver_from_settings() -> "AsyncDriver":
        return AsyncGraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, reveal(settings.NEO4J_PASSWORD)),
            max_connection_pool_size=settings.NEO4J_MAX_POOL_SIZE,
            connection_acquisition_timeout=settings.NEO4J_ACQUIRE_TIMEOUT,
        )

    # --------------------------------------------------------------- lifecycle
    async def __aenter__(self) -> "Neo4jClient":
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()

    async def close(self) -> None:
        if not self._closed:
            self._closed = True
            await self.driver.close()
            logger.info("Neo4j driver connection closed.")

    async def verify_connectivity(self) -> None:
        """Raise if the server cannot be reached or rejects the credentials."""
        await self.driver.verify_connectivity()

    # ------------------------------------------------------------------- retry
    async def _with_retry(self, description: str, operation: Callable[[], Awaitable[T]]) -> T:
        attempts = self.write_retries + 1
        for attempt in range(1, attempts + 1):
            try:
                return await operation()
            except Exception as exc:
                if not is_retryable(exc):
                    logger.error("Neo4j %s failed: %s: %s", description, type(exc).__name__, exc)
                    raise
                if attempt == attempts:
                    message = (
                        f"Neo4j {description} failed after {attempts} attempt(s); "
                        f"last error: {type(exc).__name__}: {exc}"
                    )
                    logger.error(message)
                    raise Neo4jRetriesExhausted(message, attempts, exc) from exc
                delay = min(2.0**attempt, _MAX_BACKOFF_SECONDS) * random.uniform(0.8, 1.2)
                logger.warning(
                    "Neo4j %s failed (%s); retry %d/%d in %.1fs",
                    description, type(exc).__name__, attempt, self.write_retries, delay,
                )
                await self._sleep(delay)
        raise AssertionError("unreachable")  # pragma: no cover

    def _session(self):
        return self.driver.session(database=self.database)

    # -------------------------------------------------------------------- reads
    async def execute_read(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Run a read query and return its records as a list of dicts."""
        return (await self.execute_read_batch([(query, parameters or {})]))[0]

    async def execute_read_batch(self, statements: Sequence[Statement]) -> List[List[Dict[str, Any]]]:
        """
        Run several read queries in ONE read transaction, so that they all see the same state of
        the database, and return the records of each - one list per query, in the order given.
        """
        statements = list(statements)
        if not statements:
            return []

        async def _read(tx: "AsyncManagedTransaction") -> List[List[Dict[str, Any]]]:
            answers: List[List[Dict[str, Any]]] = []  # a driver retry runs this function again from scratch
            for query, params in statements:
                result = await tx.run(query, params or {})
                answers.append(await result.data())
            return answers

        async def _attempt() -> List[List[Dict[str, Any]]]:
            async with self._session() as session:
                return await session.execute_read(_read)

        return await self._with_retry("read", _attempt)

    # ------------------------------------------------------------------- writes
    async def execute_write_batch(self, statements: Sequence[Statement]) -> Dict[str, int]:
        """
        Run several ``(query, parameters)`` statements in ONE transaction: either all of
        them are applied or none.  Returns the summed update counters.
        """
        statements = list(statements)
        totals = _empty_counters()
        if not statements:
            return totals

        async def _write(tx: "AsyncManagedTransaction") -> Dict[str, int]:
            batch_totals = _empty_counters()  # a driver retry runs this function again from scratch
            for query, params in statements:
                result = await tx.run(query, params or {})
                _add_counters(batch_totals, await result.consume())  # consuming surfaces errors here
            return batch_totals

        async def _attempt() -> Dict[str, int]:
            async with self._session() as session:
                return await session.execute_write(_write)

        return await self._with_retry("write", _attempt)

    async def execute_write(self, query: str, parameters: Optional[Dict[str, Any]] = None) -> Dict[str, int]:
        """Run a single write statement in a managed transaction."""
        return await self.execute_write_batch([(query, parameters or {})])

    async def execute_bulk_write(
        self,
        query: str,
        data: Sequence[Dict[str, Any]],
        chunk_size: int = 1000,
        param_name: str = "batch",
    ) -> Dict[str, int]:
        """
        Apply ``query`` to ``data`` in chunks of ``chunk_size`` rows, one transaction per
        chunk.  The query must read its rows with ``UNWIND $batch AS row`` (or the name
        given as ``param_name``).
        """
        if chunk_size < 1:
            raise ValueError("chunk_size must be >= 1")
        totals = _empty_counters()
        if not data:
            logger.debug("Bulk write called with no rows.")
            return totals
        logger.info("Bulk write of %d rows in chunks of %d", len(data), chunk_size)
        for start in range(0, len(data), chunk_size):
            chunk = list(data[start : start + chunk_size])
            counters = await self.execute_write_batch([(query, {param_name: chunk})])
            for name, value in counters.items():
                totals[name] += value
            logger.debug("Bulk write: rows %d-%d done", start, start + len(chunk))
        return totals
