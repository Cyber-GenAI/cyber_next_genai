"""MCP tools that turn a SEPSes AttackChain into Neo4j Cypher queries."""

import json
import logging
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from cyber_attack_chain.models.event import SEPSesLogEvent
from cyber_attack_chain.models.resource import (
    SEPSesFile,
    SEPSesHost,
    SEPSesNetworkFlow,
    SEPSesProcess,
    SEPSesUser,
)
from cyber_attack_chain.models.threat import MITRETTP, AttackChain
from cyber_attack_chain.transformers.sepses_to_neo4j import (
    SEPSesToNeo4jTransformer,
)

from ..app import mcp

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Deserialization helpers
# ---------------------------------------------------------------------------
def _parse_timestamp(value: Any, field: str) -> datetime:
    """Parse an ISO 8601 timestamp.

    Bad or missing values raise an error. Replacing them with the current time
    would silently corrupt the attack timeline.
    """
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"Invalid {field}: {value!r}") from exc
    raise ValueError(f"Missing or invalid {field}")


def _build_resource(cls: type, data: Optional[Dict[str, Any]], *fields: str) -> Any:
    """Build a resource entity, or return None if the event has no such data."""
    if not data:
        return None
    return cls(id=data.get("id", ""), **{name: data.get(name) for name in fields})


def _build_ttp(data: Dict[str, Any]) -> MITRETTP:
    """Build a MITRE ATT&CK technique entry."""
    return MITRETTP(
        technique_id=data.get("technique_id", ""),
        technique_name=data.get("technique_name", ""),
        tactic_id=data.get("tactic_id", ""),
        tactic_name=data.get("tactic_name", ""),
        subtechnique=data.get("subtechnique"),
    )


def _build_log_event(data: Dict[str, Any], timestamp: datetime) -> SEPSesLogEvent:
    """Build one log event with its related resources and TTPs."""
    return SEPSesLogEvent(
        id=data.get("id", ""),
        timestamp=timestamp,
        severity=data.get("severity"),
        risk_score=data.get("risk_score"),
        rule_name=data.get("rule_name"),
        workflow_status=data.get("workflow_status"),
        elastic_uuid=data.get("elastic_uuid"),
        host=_build_resource(SEPSesHost, data.get("host"), "hostname", "ip"),
        user=_build_resource(SEPSesUser, data.get("user"), "username", "domain"),
        process=_build_resource(
            SEPSesProcess, data.get("process"), "pid", "name", "command_line"
        ),
        file=_build_resource(SEPSesFile, data.get("file"), "path", "name"),
        network_flow=_build_resource(
            SEPSesNetworkFlow,
            data.get("network_flow"),
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
        ),
        ancestors=data.get("ancestors", []),
        ttps=[_build_ttp(ttp) for ttp in data.get("ttps", [])],
    )


def _deserialize_attack_chain(chain_dict: Dict[str, Any]) -> AttackChain:
    """Convert a JSON dictionary into an AttackChain object."""
    try:
        log_events = []
        timestamps = []
        for event in chain_dict.get("log_events", []):
            timestamp = _parse_timestamp(
                event.get("timestamp"), f"timestamp of event {event.get('id', '?')}"
            )
            timestamps.append(timestamp)
            log_events.append(_build_log_event(event, timestamp))

        # If the chain boundaries are not given, derive them from the events.
        first = chain_dict.get("first_timestamp") or min(timestamps, default=None)
        last = chain_dict.get("last_timestamp") or max(timestamps, default=None)

        return AttackChain(
            chain_id=chain_dict.get("chain_id", ""),
            log_events=log_events,
            size=chain_dict.get("size", len(log_events)),
            first_timestamp=_parse_timestamp(first, "first_timestamp"),
            last_timestamp=_parse_timestamp(last, "last_timestamp"),
            unique_ttps=[_build_ttp(t) for t in chain_dict.get("unique_ttps", [])],
        )
    except Exception as exc:
        logger.error("Failed to deserialize AttackChain: %s", exc)
        raise ValueError(f"Invalid chain structure: {exc}") from exc


def _generate(
    chain_dict: Dict[str, Any],
    builder: Callable[[AttackChain], List[Any]],
    include_chain_id: bool = False,
) -> str:
    """Run a query builder and wrap the result in a JSON response."""
    try:
        chain = _deserialize_attack_chain(chain_dict)
        queries = builder(chain)
        result: Dict[str, Any] = {"status": "success"}
        if include_chain_id:
            result["chain_id"] = chain.chain_id
        result["total_queries"] = len(queries)
        result["queries"] = queries
        return json.dumps(result, indent=2)
    except Exception as exc:
        logger.exception("Failed to generate Cypher queries")
        error: Dict[str, Any] = {"status": "error", "error": str(exc)}
        if include_chain_id:
            error["chain_id"] = chain_dict.get("chain_id", "unknown")
        return json.dumps(error, indent=2)


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
@mcp.tool()
def generate_cypher_queries_for_chain(chain_dict: Dict[str, Any]) -> str:
    """
    Generate all Cypher queries needed to store a complete SEPSes AttackChain in Neo4j.

    The queries create:
    1. Resource entities (Host, Process, User, File, NetworkFlow)
    2. LogEvent nodes with relationships to resources
    3. Temporal relationships (PRECEDES) between consecutive events
    4. An AttackChain metadata node with relationships to events and TTPs

    Args:
        chain_dict: Dictionary representation of an AttackChain:
            {
                "chain_id": "chain-abc123",
                "size": 3,
                "first_timestamp": "2024-01-01T10:00:00",
                "last_timestamp": "2024-01-01T10:05:00",
                "log_events": [...],
                "unique_ttps": [...]
            }
            Every log event needs an ISO 8601 "timestamp".

    Returns:
        JSON string containing the list of Cypher queries to execute in Neo4j
    """
    return _generate(
        chain_dict,
        SEPSesToNeo4jTransformer.generate_chain_queries,
        include_chain_id=True,
    )


@mcp.tool()
def generate_resource_queries_only(chain_dict: Dict[str, Any]) -> str:
    """
    Generate only the MERGE queries for unique resource entities
    (Host, Process, User, File, NetworkFlow).

    Args:
        chain_dict: Dictionary representation of an AttackChain

    Returns:
        JSON string containing the list of Cypher queries for resources
    """
    return _generate(chain_dict, SEPSesToNeo4jTransformer._create_resource_queries)


@mcp.tool()
def generate_logevent_queries_only(chain_dict: Dict[str, Any]) -> str:
    """
    Generate only the CREATE and MERGE queries for LogEvent nodes and their relationships.

    Args:
        chain_dict: Dictionary representation of an AttackChain

    Returns:
        JSON string containing the list of Cypher queries for log events
    """
    return _generate(chain_dict, SEPSesToNeo4jTransformer._create_logevent_queries)


@mcp.tool()
def generate_temporal_queries_only(chain_dict: Dict[str, Any]) -> str:
    """
    Generate only the PRECEDES relationships between consecutive LogEvents.

    Args:
        chain_dict: Dictionary representation of an AttackChain

    Returns:
        JSON string containing the list of Cypher queries for temporal relationships
    """
    return _generate(chain_dict, SEPSesToNeo4jTransformer._create_temporal_queries)


@mcp.tool()
def generate_chain_metadata_queries_only(chain_dict: Dict[str, Any]) -> str:
    """
    Generate only the AttackChain metadata node and its relationships to events and TTPs.

    Args:
        chain_dict: Dictionary representation of an AttackChain

    Returns:
        JSON string containing the list of Cypher queries for chain metadata
    """
    return _generate(
        chain_dict, SEPSesToNeo4jTransformer._create_chain_metadata_queries
    )


# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------
@mcp.resource("sepses://neo4j-transformer/schema")
def get_neo4j_transformer_schema() -> str:
    """
    Schema definition for the SEPSes to Neo4j transformation.
    Describes the expected input structure and the generated Cypher query patterns.
    """
    schema = {
        "input_structure": {
            "AttackChain": {
                "chain_id": "string (unique identifier)",
                "size": "int (number of log events)",
                "first_timestamp": "datetime (ISO 8601)",
                "last_timestamp": "datetime (ISO 8601)",
                "log_events": "List[SEPSesLogEvent]",
                "unique_ttps": "List[MITRETTP]",
            }
        },
        "generated_queries": {
            "resource_queries": "MERGE queries for Host, Process, User, File, NetworkFlow",
            "logevent_queries": "MERGE queries for LogEvent nodes with relationships",
            "temporal_queries": "PRECEDES relationships between consecutive events",
            "metadata_queries": "AttackChain node with CONTAINS_EVENT and USES_TTP relationships",
        },
        "relationship_types": {
            "HAS_HOST": "LogEvent -> Host",
            "HAS_PROCESS": "LogEvent -> Process",
            "HAS_USER": "LogEvent -> User",
            "HAS_FILE": "LogEvent -> File",
            "HAS_NETWORK_FLOW": "LogEvent -> NetworkFlow",
            "USES_TTP": "LogEvent -> Technique, AttackChain -> Technique",
            "PRECEDES": "LogEvent -> LogEvent (temporal ordering)",
            "CONTAINS_EVENT": "AttackChain -> LogEvent",
        },
        "node_labels": {
            "Host": "Computing host or server",
            "Process": "Executing process",
            "User": "User account",
            "File": "File system object",
            "NetworkFlow": "Network communication",
            "LogEvent": "Security event",
            "AttackChain": "Attack sequence container",
            "Technique": "MITRE ATT&CK technique",
        },
    }
    return json.dumps(schema, indent=2)