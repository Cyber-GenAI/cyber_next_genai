import json
import logging
from datetime import datetime
from typing import Any, Dict

from fastmcp import FastMCP

from archives.cyber_mcp_Servers.app import mcp

from cyber_attack_chain.models.threat import AttackChain, MITRETTP
from cyber_attack_chain.models.event import SEPSesLogEvent
from cyber_attack_chain.models.resource import (
    SEPSesHost,
    SEPSesProcess,
    SEPSesUser,
    SEPSesFile,
    SEPSesNetworkFlow,
)
from cyber_attack_chain.transformers.sepses_to_neo4j import (
    SEPSesToNeo4jTransformer,
)

logger = logging.getLogger(__name__)

def _deserialize_attack_chain(chain_dict: Dict[str, Any]) -> AttackChain:
    """
    تبدیل دیکشنری JSON به شیء AttackChain
    این تابع برای تبدیل خروجی توابع transform به ورودی قابل استفاده برای generate_chain_queries استفاده می‌شود
    """
    try:
        # تبدیل log_events
        log_events = []
        for event_dict in chain_dict.get('log_events', []):
            # تبدیل Host
            host = None
            if event_dict.get('host'):
                host_dict = event_dict['host']
                host = SEPSesHost(
                    id=host_dict.get('id', ''),
                    hostname=host_dict.get('hostname'),
                    ip=host_dict.get('ip')
                )

            # تبدیل Process
            process = None
            if event_dict.get('process'):
                process_dict = event_dict['process']
                process = SEPSesProcess(
                    id=process_dict.get('id', ''),
                    pid=process_dict.get('pid'),
                    name=process_dict.get('name'),
                    command_line=process_dict.get('command_line')
                )

            # تبدیل User
            user = None
            if event_dict.get('user'):
                user_dict = event_dict['user']
                user = SEPSesUser(
                    id=user_dict.get('id', ''),
                    username=user_dict.get('username'),
                    domain=user_dict.get('domain')
                )

            # تبدیل File
            file_obj = None
            if event_dict.get('file'):
                file_dict = event_dict['file']
                file_obj = SEPSesFile(
                    id=file_dict.get('id', ''),
                    path=file_dict.get('path'),
                    name=file_dict.get('name')
                )

            # تبدیل NetworkFlow
            network_flow = None
            if event_dict.get('network_flow'):
                flow_dict = event_dict['network_flow']
                network_flow = SEPSesNetworkFlow(
                    id=flow_dict.get('id', ''),
                    src_ip=flow_dict.get('src_ip'),
                    src_port=flow_dict.get('src_port'),
                    dst_ip=flow_dict.get('dst_ip'),
                    dst_port=flow_dict.get('dst_port')
                )

            # تبدیل TTPs
            ttps = []
            for ttp_dict in event_dict.get('ttps', []):
                ttp = MITRETTP(
                    technique_id=ttp_dict.get('technique_id', ''),
                    technique_name=ttp_dict.get('technique_name', ''),
                    tactic_id=ttp_dict.get('tactic_id', ''),
                    tactic_name=ttp_dict.get('tactic_name', ''),
                    subtechnique=ttp_dict.get('subtechnique')
                )
                ttps.append(ttp)

            # تبدیل timestamp
            timestamp_str = event_dict.get('timestamp', datetime.now().isoformat())
            if isinstance(timestamp_str, str):
                try:
                    timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
                except:
                    timestamp = datetime.now()
            else:
                timestamp = timestamp_str

            # ایجاد SEPSesLogEvent
            log_event = SEPSesLogEvent(
                id=event_dict.get('id', ''),
                timestamp=timestamp,
                severity=event_dict.get('severity'),
                risk_score=event_dict.get('risk_score'),
                rule_name=event_dict.get('rule_name'),
                workflow_status=event_dict.get('workflow_status'),
                elastic_uuid=event_dict.get('elastic_uuid'),
                host=host,
                user=user,
                process=process,
                file=file_obj,
                network_flow=network_flow,
                ancestors=event_dict.get('ancestors', []),
                ttps=ttps
            )
            log_events.append(log_event)

        # تبدیل unique_ttps
        unique_ttps = []
        for ttp_dict in chain_dict.get('unique_ttps', []):
            ttp = MITRETTP(
                technique_id=ttp_dict.get('technique_id', ''),
                technique_name=ttp_dict.get('technique_name', ''),
                tactic_id=ttp_dict.get('tactic_id', ''),
                tactic_name=ttp_dict.get('tactic_name', ''),
                subtechnique=ttp_dict.get('subtechnique')
            )
            unique_ttps.append(ttp)

        # تبدیل timestamps
        first_ts_str = chain_dict.get('first_timestamp', datetime.now().isoformat())
        last_ts_str = chain_dict.get('last_timestamp', datetime.now().isoformat())

        if isinstance(first_ts_str, str):
            try:
                first_timestamp = datetime.fromisoformat(first_ts_str.replace('Z', '+00:00'))
            except:
                first_timestamp = datetime.now()
        else:
            first_timestamp = first_ts_str

        if isinstance(last_ts_str, str):
            try:
                last_timestamp = datetime.fromisoformat(last_ts_str.replace('Z', '+00:00'))
            except:
                last_timestamp = datetime.now()
        else:
            last_timestamp = last_ts_str

        # ایجاد AttackChain
        attack_chain = AttackChain(
            chain_id=chain_dict.get('chain_id', ''),
            log_events=log_events,
            size=chain_dict.get('size', len(log_events)),
            first_timestamp=first_timestamp,
            last_timestamp=last_timestamp,
            unique_ttps=unique_ttps
        )

        return attack_chain

    except Exception as e:
        logger.error(f"Failed to deserialize AttackChain: {e}")
        raise ValueError(f"Invalid chain structure: {str(e)}")


@mcp.tool()
def generate_cypher_queries_for_chain(chain_dict: Dict[str, Any]) -> str:
    """
    Generate all Cypher queries needed to store a complete SEPSes AttackChain in Neo4j.

    This tool takes a SEPSes AttackChain (as JSON dictionary) and generates all necessary
    Cypher queries to create:
    1. Resource entities (Host, Process, User, File, NetworkFlow)
    2. LogEvent nodes with relationships to resources
    3. Temporal relationships (PRECEDES) between consecutive events
    4. AttackChain metadata node with relationships to events and TTPs

    Args:
        chain_dict: Dictionary representation of AttackChain with structure:
                   {
                       "chain_id": "chain-abc123",
                       "size": 3,
                       "first_timestamp": "2024-01-01T10:00:00",
                       "last_timestamp": "2024-01-01T10:05:00",
                       "log_events": [...],
                       "unique_ttps": [...]
                   }

    Returns:
        JSON string containing list of Cypher queries to execute in Neo4j
    """
    try:
        # تبدیل دیکشنری به شیء AttackChain
        chain = _deserialize_attack_chain(chain_dict)

        # تولید کوئری‌ها
        queries = SEPSesToNeo4jTransformer.generate_chain_queries(chain)

        return json.dumps({
            "status": "success",
            "chain_id": chain.chain_id,
            "total_queries": len(queries),
            "queries": queries
        }, indent=2)

    except Exception as e:
        logger.error(f"Failed to generate Cypher queries: {e}")
        return json.dumps({
            "status": "error",
            "error": str(e),
            "chain_id": chain_dict.get('chain_id', 'unknown')
        }, indent=2)


@mcp.tool()
def generate_resource_queries_only(chain_dict: Dict[str, Any]) -> str:
    """
    Generate only the MERGE queries for unique resource entities (Host, Process, User, File, NetworkFlow).
    Use this when you want to create resources separately from the full chain.

    Args:
        chain_dict: Dictionary representation of AttackChain

    Returns:
        JSON string containing list of Cypher queries for resources only
    """
    try:
        chain = _deserialize_attack_chain(chain_dict)
        queries = SEPSesToNeo4jTransformer._create_resource_queries(chain)

        return json.dumps({
            "status": "success",
            "total_queries": len(queries),
            "queries": queries
        }, indent=2)

    except Exception as e:
        logger.error(f"Failed to generate resource queries: {e}")
        return json.dumps({
            "status": "error",
            "error": str(e)
        }, indent=2)


@mcp.tool()
def generate_logevent_queries_only(chain_dict: Dict[str, Any]) -> str:
    """
    Generate only the CREATE & MERGE queries for LogEvent nodes and their relationships.
    Use this when you want to create log events separately.

    Args:
        chain_dict: Dictionary representation of AttackChain

    Returns:
        JSON string containing list of Cypher queries for log events only
    """
    try:
        chain = _deserialize_attack_chain(chain_dict)
        queries = SEPSesToNeo4jTransformer._create_logevent_queries(chain)

        return json.dumps({
            "status": "success",
            "total_queries": len(queries),
            "queries": queries
        }, indent=2)

    except Exception as e:
        logger.error(f"Failed to generate log event queries: {e}")
        return json.dumps({
            "status": "error",
            "error": str(e)
        }, indent=2)


@mcp.tool()
def generate_temporal_queries_only(chain_dict: Dict[str, Any]) -> str:
    """
    Generate only the PRECEDES relationships between consecutive LogEvents.
    Use this to establish temporal ordering in the attack chain.

    Args:
        chain_dict: Dictionary representation of AttackChain

    Returns:
        JSON string containing list of Cypher queries for temporal relationships
    """
    try:
        chain = _deserialize_attack_chain(chain_dict)
        queries = SEPSesToNeo4jTransformer._create_temporal_queries(chain)

        return json.dumps({
            "status": "success",
            "total_queries": len(queries),
            "queries": queries
        }, indent=2)

    except Exception as e:
        logger.error(f"Failed to generate temporal queries: {e}")
        return json.dumps({
            "status": "error",
            "error": str(e)
        }, indent=2)


@mcp.tool()
def generate_chain_metadata_queries_only(chain_dict: Dict[str, Any]) -> str:
    """
    Generate only the AttackChain metadata node and its relationships to events and TTPs.
    Use this to create the chain container separately.

    Args:
        chain_dict: Dictionary representation of AttackChain

    Returns:
        JSON string containing list of Cypher queries for chain metadata
    """
    try:
        chain = _deserialize_attack_chain(chain_dict)
        queries = SEPSesToNeo4jTransformer._create_chain_metadata_queries(chain)

        return json.dumps({
            "status": "success",
            "total_queries": len(queries),
            "queries": queries
        }, indent=2)

    except Exception as e:
        logger.error(f"Failed to generate chain metadata queries: {e}")
        return json.dumps({
            "status": "error",
            "error": str(e)
        }, indent=2)


@mcp.resource("sepses://neo4j-transformer/schema")
def get_neo4j_transformer_schema() -> str:
    """
    Schema definition for SEPSes to Neo4j transformation.
    Describes the expected input structure and generated Cypher query patterns.
    """
    schema = {
        "input_structure": {
            "AttackChain": {
                "chain_id": "string (unique identifier)",
                "size": "int (number of log events)",
                "first_timestamp": "datetime (ISO 8601)",
                "last_timestamp": "datetime (ISO 8601)",
                "log_events": "List[SEPSesLogEvent]",
                "unique_ttps": "List[MITRETTP]"
            }
        },
        "generated_queries": {
            "resource_queries": "MERGE queries for Host, Process, User, File, NetworkFlow",
            "logevent_queries": "MERGE queries for LogEvent nodes with relationships",
            "temporal_queries": "PRECEDES relationships between consecutive events",
            "metadata_queries": "AttackChain node with CONTAINS_EVENT and USES_TTP relationships"
        },
        "relationship_types": {
            "HAS_HOST": "LogEvent -> Host",
            "HAS_PROCESS": "LogEvent -> Process",
            "HAS_USER": "LogEvent -> User",
            "HAS_FILE": "LogEvent -> File",
            "HAS_NETWORK_FLOW": "LogEvent -> NetworkFlow",
            "USES_TTP": "LogEvent -> Technique, AttackChain -> Technique",
            "PRECEDES": "LogEvent -> LogEvent (temporal ordering)",
            "CONTAINS_EVENT": "AttackChain -> LogEvent"
        },
        "node_labels": {
            "Host": "Computing host/server",
            "Process": "Executing process",
            "User": "User account",
            "File": "File system object",
            "NetworkFlow": "Network communication",
            "LogEvent": "Security event",
            "AttackChain": "Attack sequence container",
            "Technique": "MITRE ATT&CK technique"
        }
    }
    return json.dumps(schema, indent=2)
