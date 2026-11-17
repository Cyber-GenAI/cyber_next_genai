"""MITRE ATT&CK references and the attack chain that groups correlated events."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Tuple

from cyber_attack_chain.config.constants import Evidence
from cyber_attack_chain.models.base import compact
from cyber_attack_chain.utils.alert_fields import to_iso

if TYPE_CHECKING:  # the event module imports this one, so the import is for type checkers only
    from cyber_attack_chain.models.event import SEPSesLogEvent

__all__ = ["AttackChain", "ChainLink", "MITRESubTechnique", "MITRETTP", "merge_ttps"]


@dataclass(frozen=True)
class MITRESubTechnique:
    """A sub-technique such as ``T1059.001`` (PowerShell)."""

    id: str
    name: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return compact({"id": self.id, "name": self.name})


@dataclass
class MITRETTP:
    """
    One tactic/technique pair a detection rule maps to (``kibana.alert.rule.threat``).

    A custom extension of the model (SEPSes has no native class for it).  The tactic is
    optional because a rule may list techniques without one; ``tactic_id`` is the ATT&CK id
    (``TA0002``) and ``tactic_name`` its display name (``Execution``).
    """

    technique_id: str
    technique_name: str
    tactic_id: Optional[str] = None
    tactic_name: Optional[str] = None
    subtechniques: List[MITRESubTechnique] = field(default_factory=list)

    @property
    def subtechnique(self) -> Optional[str]:
        """Name of the first sub-technique (what earlier versions stored), if any."""
        for sub in self.subtechniques:
            return sub.name or sub.id
        return None

    @property
    def key(self) -> Tuple[str, str]:
        """What makes two TTPs the same one: the technique within a tactic."""
        return (self.technique_id, (self.tactic_id or self.tactic_name or "").lower())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "techniqueId": self.technique_id,
            "techniqueName": self.technique_name,
            "tacticId": self.tactic_id,
            "tacticName": self.tactic_name,
            "subtechnique": self.subtechnique,
            "subtechniques": [sub.to_dict() for sub in self.subtechniques],
        }


def merge_ttps(ttps: Iterable[MITRETTP]) -> List[MITRETTP]:
    """
    Distinct TTPs in order of first appearance.

    The same technique can come with different sub-techniques from different rules; the
    merged entry lists all of them.  The inputs are not modified.
    """
    merged: Dict[Tuple[str, str], MITRETTP] = {}
    for ttp in ttps:
        known = merged.get(ttp.key)
        if known is None:
            merged[ttp.key] = MITRETTP(
                technique_id=ttp.technique_id,
                technique_name=ttp.technique_name,
                tactic_id=ttp.tactic_id,
                tactic_name=ttp.tactic_name,
                subtechniques=list(ttp.subtechniques),
            )
            continue
        have = {sub.id for sub in known.subtechniques}
        known.subtechniques.extend(sub for sub in ttp.subtechniques if sub.id not in have)
    return list(merged.values())


@dataclass(frozen=True)
class ChainLink:
    """
    Evidence that two events of a chain belong together.

    ``source`` and ``target`` are LogEvent URIs, oriented from the earlier event to the later
    one.  ``reason`` is one of ``Evidence.ALL``; lineage and lateral links are strong
    evidence, a host session is weak.
    """

    source: str
    target: str
    reason: str

    @property
    def strength(self) -> str:
        return Evidence.strength(self.reason)

    def to_dict(self) -> Dict[str, str]:
        return {"source": self.source, "target": self.target, "reason": self.reason, "strength": self.strength}


@dataclass
class AttackChain:
    """
    A reconstructed attack chain: the correlated alerts of one intrusion, oldest first.

    Not a native SEPSes class, but a wrapper for analysis.  ``size`` counts the events held
    here; ``total_size`` the alerts the chain had before it was capped at ``MAX_CHAIN_SIZE``.
    ``correlation`` summarises how the chain was built (evidence counts, whether it rests on
    weak evidence alone, whether the scan was cut short).
    """

    chain_id: str
    log_events: List["SEPSesLogEvent"] = field(default_factory=list)
    size: int = 0
    first_timestamp: Optional[datetime] = None
    last_timestamp: Optional[datetime] = None
    unique_ttps: List[MITRETTP] = field(default_factory=list)
    total_size: int = 0
    links: List[ChainLink] = field(default_factory=list)
    correlation: Dict[str, Any] = field(default_factory=dict)

    @property
    def truncated(self) -> bool:
        """True when alerts of the chain are not part of ``log_events``."""
        return bool(self.correlation.get("truncated")) or self.total_size > self.size > 0

    def add_log_event(self, log_event: "SEPSesLogEvent") -> None:
        self.log_events.append(log_event)

    def to_dict(self) -> Dict[str, Any]:
        """The standardized document stored in Elasticsearch (``chainId`` is its ``_id``)."""
        return {
            "chainId": self.chain_id,
            "size": self.size,
            "totalSize": max(self.total_size, self.size),
            "truncated": self.truncated,
            "firstTimestamp": to_iso(self.first_timestamp),
            "lastTimestamp": to_iso(self.last_timestamp),
            "logEvents": [event.to_dict() for event in self.log_events],
            "uniqueTtps": [ttp.to_dict() for ttp in self.unique_ttps],
            "links": [link.to_dict() for link in self.links],
            "correlation": dict(self.correlation),
            "storedAt": datetime.now(timezone.utc).isoformat(),
        }
