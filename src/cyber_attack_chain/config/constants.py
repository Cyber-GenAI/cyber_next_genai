"""
Project-wide constants: the graph vocabulary, MITRE ATT&CK tactic order and severity scale.

Nothing here reads configuration or the environment, so every module (including the
pure-Python correlator) can import it safely.  Neo4j labels and relationship types are
defined once, because Cypher cannot parametrise them: they are interpolated into query text
and therefore must only ever come from this module, never from alert data.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Final, Optional, Tuple

# --------------------------------------------------------------------------- SEPSES
DEFAULT_SEPSES_BASE_URI: Final[str] = "https://w3id.org/sepses/vocab/event/log#"


# ----------------------------------------------------------------------- graph model
class NodeLabel:
    """Neo4j node labels."""

    LOG_EVENT: Final[str] = "LogEvent"
    HOST: Final[str] = "Host"
    PROCESS: Final[str] = "Process"
    USER: Final[str] = "User"
    FILE: Final[str] = "File"
    NETWORK_FLOW: Final[str] = "NetworkFlow"
    ATTACK_CHAIN: Final[str] = "AttackChain"
    TECHNIQUE: Final[str] = "Technique"
    TACTIC: Final[str] = "Tactic"
    # secondary labels
    SEPSES_RESOURCE: Final[str] = "SEPSesResource"
    SEPSES_LOG_EVENT: Final[str] = "SEPSesLogEvent"


class RelType:
    """Neo4j relationship types."""

    HAS_HOST: Final[str] = "HAS_HOST"
    HAS_PROCESS: Final[str] = "HAS_PROCESS"
    HAS_USER: Final[str] = "HAS_USER"
    HAS_FILE: Final[str] = "HAS_FILE"
    HAS_NETWORK_FLOW: Final[str] = "HAS_NETWORK_FLOW"
    PARENT_OF: Final[str] = "PARENT_OF"  # (:Process)-[:PARENT_OF]->(:Process)
    USES_TTP: Final[str] = "USES_TTP"  # event or chain -> technique
    IN_TACTIC: Final[str] = "IN_TACTIC"  # technique -> tactic
    SUBTECHNIQUE_OF: Final[str] = "SUBTECHNIQUE_OF"  # sub-technique -> technique
    PRECEDES: Final[str] = "PRECEDES"  # chronological order inside one chain
    CORRELATED_WITH: Final[str] = "CORRELATED_WITH"  # evidence the correlator used
    CONTAINS_EVENT: Final[str] = "CONTAINS_EVENT"  # chain -> event


class Evidence:
    """Kinds of evidence the correlator links alerts with (see ``correlation``)."""

    LINEAGE: Final[str] = "lineage"
    LATERAL: Final[str] = "lateral"
    HOST_SESSION: Final[str] = "host_session"

    STRONG: Final[frozenset] = frozenset({LINEAGE, LATERAL})
    ALL: Final[Tuple[str, ...]] = (LINEAGE, LATERAL, HOST_SESSION)

    @classmethod
    def strength(cls, reason: str) -> str:
        return "strong" if reason in cls.STRONG else "weak"


# ---------------------------------------------------------------------- MITRE ATT&CK
# Kill-chain order of the enterprise tactics, numbered exactly as the reference data in
# ``.data/threat_group_APT.json`` numbers them (``tactic_rank``).
TACTIC_ORDER: Final[Tuple[str, ...]] = (
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)
TACTIC_RANK: Final[Dict[str, int]] = {name: rank for rank, name in enumerate(TACTIC_ORDER)}
TACTIC_IDS: Final[Dict[str, str]] = {
    "TA0043": "reconnaissance",
    "TA0042": "resource-development",
    "TA0001": "initial-access",
    "TA0002": "execution",
    "TA0003": "persistence",
    "TA0004": "privilege-escalation",
    "TA0005": "defense-evasion",
    "TA0006": "credential-access",
    "TA0007": "discovery",
    "TA0008": "lateral-movement",
    "TA0009": "collection",
    "TA0011": "command-and-control",
    "TA0010": "exfiltration",
    "TA0040": "impact",
}

TACTIC_ID_OF: Final[Dict[str, str]] = {name: tactic_id for tactic_id, name in TACTIC_IDS.items()}

# Mermaid description of the tactic sequence, handy for documentation and dashboards.
KILL_CHAIN_GRAPH: Final[str] = "flowchart LR\n" + "\n".join(
    f"    {a.replace('-', '_')}[{a}] --> {b.replace('-', '_')}[{b}]"
    for a, b in zip(TACTIC_ORDER, TACTIC_ORDER[1:])
)

_TACTIC_ID = re.compile(r"^TA\d{4}$", re.IGNORECASE)


def normalize_tactic(value: Any) -> Optional[str]:
    """
    Canonical tactic name for an ATT&CK tactic id or any spelling of its name.

    ``"TA0002"``, ``"Execution"``, ``"Defense Evasion"`` and ``"defense_evasion"`` all
    resolve to a name from ``TACTIC_ORDER``; anything else yields ``None``.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if _TACTIC_ID.match(text):
        return TACTIC_IDS.get(text.upper())
    name = re.sub(r"[\s_]+", "-", text.lower()).replace("&", "and")
    name = re.sub(r"-+", "-", name)
    return name if name in TACTIC_RANK else None


def tactic_rank(value: Any) -> Optional[int]:
    """Position of a tactic in the kill chain (0 = reconnaissance), ``None`` if unknown."""
    name = normalize_tactic(value)
    return TACTIC_RANK[name] if name else None


def tactic_display_name(value: Any) -> str:
    """
    ``TA0011`` or ``command-and-control`` -> ``Command and Control``.  Text that is not a known
    tactic comes back as it was given (``""`` for ``None``).
    """
    canonical = normalize_tactic(value)
    if canonical is None:
        return "" if value is None else str(value).strip()
    return " ".join(word if word == "and" else word.capitalize() for word in canonical.split("-"))


# ------------------------------------------------------------------------- severity
SEVERITY_ORDER: Final[Tuple[str, ...]] = ("low", "medium", "high", "critical")


def severity_rank(value: Any) -> Optional[int]:
    """0 (low) .. 3 (critical); ``None`` for a missing or unknown severity."""
    if value is None:
        return None
    text = str(value).strip().lower()
    return SEVERITY_ORDER.index(text) if text in SEVERITY_ORDER else None
