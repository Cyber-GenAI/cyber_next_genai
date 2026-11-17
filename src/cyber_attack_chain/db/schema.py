"""
Neo4j schema for the attack-chain graph: uniqueness constraints and indexes.

Everything here is idempotent (``IF NOT EXISTS``) and needs Neo4j 5 or newer.  Labels,
properties and names come from the tables below and never from data, which is why they may be
written into the statements: Cypher cannot take them as parameters.

* A uniqueness constraint creates its own index, so no separate index is declared on ``id``.
* ``status`` compares what the database has with what is expected by *schema* (label and
  property), not by name, so a constraint someone created by hand under another name counts.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Tuple

from cyber_attack_chain.config.constants import NodeLabel

__all__ = ["Neo4jSchemaManager"]

logger = logging.getLogger(__name__)

_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PLAIN_INDEX_TYPES = {"RANGE", "BTREE"}  # BTREE is what Neo4j 5.0 calls its default index


class Neo4jSchemaManager:
    """Creates and inspects the constraints and indexes of the graph model."""

    # (label, property, name).  The first eight names are those earlier versions used.
    CONSTRAINTS: List[Tuple[str, str, str]] = [
        (NodeLabel.LOG_EVENT, "id", "constraint_logevent_id_unique"),
        (NodeLabel.HOST, "id", "constraint_host_id_unique"),
        (NodeLabel.PROCESS, "id", "constraint_process_id_unique"),
        (NodeLabel.USER, "id", "constraint_user_id_unique"),
        (NodeLabel.FILE, "id", "constraint_file_id_unique"),
        (NodeLabel.NETWORK_FLOW, "id", "constraint_networkflow_id_unique"),
        (NodeLabel.ATTACK_CHAIN, "id", "constraint_attackchain_id_unique"),
        (NodeLabel.TECHNIQUE, "id", "constraint_technique_id_unique"),
        (NodeLabel.TACTIC, "id", "constraint_tactic_id_unique"),
    ]

    # Indexes for the properties the queries filter and sort on (label, property, name).
    INDEXES: List[Tuple[str, str, str]] = [
        (NodeLabel.LOG_EVENT, "timestamp", "idx_logevent_timestamp"),
        (NodeLabel.LOG_EVENT, "elasticUuid", "idx_logevent_uuid"),
        (NodeLabel.LOG_EVENT, "severity", "idx_logevent_severity"),
        (NodeLabel.LOG_EVENT, "riskScore", "idx_logevent_riskscore"),
        (NodeLabel.LOG_EVENT, "ruleName", "idx_logevent_rulename"),
        (NodeLabel.LOG_EVENT, "ruleId", "idx_logevent_ruleid"),
        (NodeLabel.HOST, "hostname", "idx_host_hostname"),
        (NodeLabel.HOST, "hostId", "idx_host_hostid"),
        (NodeLabel.HOST, "ip", "idx_host_ip"),
        (NodeLabel.PROCESS, "entityId", "idx_process_entityid"),
        (NodeLabel.PROCESS, "pid", "idx_process_pid"),
        (NodeLabel.PROCESS, "name", "idx_process_name"),
        (NodeLabel.USER, "username", "idx_user_username"),
        (NodeLabel.USER, "domain", "idx_user_domain"),
        (NodeLabel.FILE, "path", "idx_file_path"),
        (NodeLabel.FILE, "name", "idx_file_name"),
        (NodeLabel.FILE, "hashSha256", "idx_file_sha256"),
        (NodeLabel.NETWORK_FLOW, "srcIp", "idx_networkflow_srcip"),
        (NodeLabel.NETWORK_FLOW, "dstIp", "idx_networkflow_dstip"),
        (NodeLabel.ATTACK_CHAIN, "size", "idx_attackchain_size"),
        (NodeLabel.ATTACK_CHAIN, "firstTimestamp", "idx_attackchain_firstts"),
        (NodeLabel.ATTACK_CHAIN, "lastTimestamp", "idx_attackchain_lastts"),
        (NodeLabel.ATTACK_CHAIN, "maxRiskScore", "idx_attackchain_maxrisk"),
        (NodeLabel.TECHNIQUE, "name", "idx_technique_name"),
        (NodeLabel.TACTIC, "name", "idx_tactic_name"),
    ]

    @classmethod
    def _check_identifiers(cls) -> None:
        """Refuse to build statements from anything that is not a plain identifier."""
        for label, prop, name in (*cls.CONSTRAINTS, *cls.INDEXES):
            for part in (label, prop, name):
                if not _IDENTIFIER.match(part):
                    raise ValueError(f"not a plain identifier: {part!r}")

    # -------------------------------------------------------------- statements
    @staticmethod
    def get_create_constraint_queries() -> List[str]:
        """``CREATE CONSTRAINT ... IF NOT EXISTS`` for every uniqueness constraint."""
        Neo4jSchemaManager._check_identifiers()
        return [
            f"CREATE CONSTRAINT {name} IF NOT EXISTS FOR (n:{label}) REQUIRE n.`{prop}` IS UNIQUE"
            for label, prop, name in Neo4jSchemaManager.CONSTRAINTS
        ]

    @staticmethod
    def get_create_index_queries() -> List[str]:
        """``CREATE INDEX ... IF NOT EXISTS`` for every index."""
        Neo4jSchemaManager._check_identifiers()
        return [
            f"CREATE INDEX {name} IF NOT EXISTS FOR (n:{label}) ON (n.`{prop}`)"
            for label, prop, name in Neo4jSchemaManager.INDEXES
        ]

    # ---------------------------------------------------------------- creation
    @staticmethod
    async def initialize_schema(neo4j_client: Any) -> Dict[str, Any]:
        """
        Create every constraint, then every index.  Safe to run repeatedly.

        A statement that fails does not stop the others; it is logged and listed in
        ``failures`` so the caller can report it instead of continuing with a half-built
        schema unawares.  ``constraints_created`` / ``indexes_created`` count the statements
        that went through (created or already present).
        """
        logger.info("Initializing the Neo4j schema ...")
        failures: List[Dict[str, str]] = []
        done = {"constraint": 0, "index": 0}

        steps = [
            ("constraint", name, query)
            for (_, _, name), query in zip(
                Neo4jSchemaManager.CONSTRAINTS, Neo4jSchemaManager.get_create_constraint_queries()
            )
        ] + [
            ("index", name, query)
            for (_, _, name), query in zip(Neo4jSchemaManager.INDEXES, Neo4jSchemaManager.get_create_index_queries())
        ]
        for kind, name, query in steps:  # constraints first: they create the id indexes
            try:
                await neo4j_client.execute_write(query)
                done[kind] += 1
                logger.debug("%s ensured: %s", kind, name)
            except Exception as exc:
                message = f"{type(exc).__name__}: {str(exc)[:300]}"
                failure = {"kind": kind, "name": name, "error": message}
                if kind == "constraint" and "index" in str(exc).lower() and "already exists" in str(exc).lower():
                    failure["hint"] = (
                        "a plain index on the same property blocks the constraint; "
                        "list it with SHOW INDEXES and remove it with DROP INDEX <name>"
                    )
                failures.append(failure)
                logger.error("Could not create %s %s: %s", kind, name, message)

        logger.info(
            "Schema: %d/%d constraints and %d/%d indexes in place, %d failure(s)",
            done["constraint"], len(Neo4jSchemaManager.CONSTRAINTS),
            done["index"], len(Neo4jSchemaManager.INDEXES), len(failures),
        )
        return {
            "constraints_created": done["constraint"],
            "indexes_created": done["index"],
            "constraints_expected": len(Neo4jSchemaManager.CONSTRAINTS),
            "indexes_expected": len(Neo4jSchemaManager.INDEXES),
            "failures": failures,
        }

    # ------------------------------------------------------------------ status
    @staticmethod
    async def get_schema_info_query(neo4j_client: Any) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Raw ``SHOW INDEXES`` / ``SHOW CONSTRAINTS`` rows (every index and constraint)."""
        indexes = await neo4j_client.execute_read(
            "SHOW INDEXES YIELD name, labelsOrTypes, properties, type, state "
            "RETURN name, labelsOrTypes, properties, type, state"
        )
        constraints = await neo4j_client.execute_read(
            "SHOW CONSTRAINTS YIELD name, type, labelsOrTypes, properties, entityType "
            "RETURN name, type, labelsOrTypes, properties, entityType"
        )
        return indexes, constraints

    @staticmethod
    def _schema_key(row: Dict[str, Any]) -> Tuple[str, str]:
        """``(label, property)`` of a single-label, single-property index or constraint."""
        labels, props = row.get("labelsOrTypes") or [], row.get("properties") or []
        return (labels[0], props[0]) if len(labels) == 1 and len(props) == 1 else ("", "")

    @staticmethod
    async def check_schema_status(neo4j_client: Any) -> Dict[str, Any]:
        """
        Compare the database with the expected schema.

        ``status`` is ``healthy`` (everything present and online), ``incomplete`` (something
        is missing or still building) or ``error`` (the check itself failed).
        """
        expected_indexes = len(Neo4jSchemaManager.INDEXES)
        expected_constraints = len(Neo4jSchemaManager.CONSTRAINTS)
        try:
            index_rows, constraint_rows = await Neo4jSchemaManager.get_schema_info_query(neo4j_client)
        except Exception as exc:
            logger.error("Schema status check failed: %s", exc)
            return {
                "status": "error",
                "error": f"{type(exc).__name__}: {exc}",
                "expected_indexes": expected_indexes,
                "expected_constraints": expected_constraints,
            }

        key = Neo4jSchemaManager._schema_key
        unique = {
            key(row): row
            for row in constraint_rows
            if str(row.get("type", "")).upper().startswith("UNIQUENESS") and row.get("entityType", "NODE") == "NODE"
        }
        plain = {key(row): row for row in index_rows if str(row.get("type", "")).upper() in _PLAIN_INDEX_TYPES}

        constraints, missing_constraints = [], []
        for label, prop, name in Neo4jSchemaManager.CONSTRAINTS:
            row = unique.get((label, prop))
            if row is None:
                missing_constraints.append(name)
            else:
                constraints.append({"name": row.get("name", name), "label": label, "property": prop})

        indexes, missing_indexes, not_online = [], [], []
        for label, prop, name in Neo4jSchemaManager.INDEXES:
            row = plain.get((label, prop))
            if row is None:
                missing_indexes.append(name)
                continue
            state = str(row.get("state", "ONLINE")).upper()
            indexes.append({"name": row.get("name", name), "label": label, "property": prop, "state": state})
            if state != "ONLINE":
                not_online.append(name)

        complete = not (missing_constraints or missing_indexes or not_online)
        return {
            "status": "healthy" if complete else "incomplete",
            "total_indexes": len(indexes),
            "total_constraints": len(constraints),
            "expected_indexes": expected_indexes,
            "expected_constraints": expected_constraints,
            "indexes": indexes,
            "constraints": constraints,
            "missing_indexes": missing_indexes,
            "missing_constraints": missing_constraints,
            "not_online": not_online,
        }
