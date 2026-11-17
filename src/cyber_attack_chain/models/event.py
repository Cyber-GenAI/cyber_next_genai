"""The log event: one Elastic Security alert expressed in the SEPSes model."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from cyber_attack_chain.models.base import SEPSesEntity, compact
from cyber_attack_chain.models.resource import (
    SEPSesFile,
    SEPSesHost,
    SEPSesNetworkFlow,
    SEPSesProcess,
    SEPSesUser,
)
from cyber_attack_chain.models.threat import MITRETTP
from cyber_attack_chain.utils.alert_fields import to_iso

__all__ = ["SEPSesLogEvent"]


@dataclass
class SEPSesLogEvent(SEPSesEntity):
    """
    An alert as a ``sepses:LogEvent``.

    The vocabulary has no "alert" class, so a security alert is a log event carrying a few
    extra properties (severity, risk score, rule, workflow status).  The project's mapping
    to the vocabulary's object properties:

    * ``hasHost`` -> ``host``            * ``hasProcess`` -> ``process``
    * ``hasUser`` -> ``user``            * ``hasFile`` -> ``file``
    * ``hasNetworkFlow`` -> ``network_flow``

    ``timestamp`` is when the activity happened (``kibana.alert.original_time``, falling back
    to ``@timestamp``); ``alert_timestamp`` is when the alert was raised.  A rule's look-back
    window can make the two differ by a lot, and chains are ordered by the first.
    """

    timestamp: datetime = None  # type: ignore[assignment]  # required, see __post_init__
    alert_timestamp: Optional[datetime] = None
    severity: Optional[str] = None
    risk_score: Optional[float] = None
    rule_name: Optional[str] = None
    rule_id: Optional[str] = None
    workflow_status: Optional[str] = None
    elastic_uuid: Optional[str] = None

    host: Optional[SEPSesHost] = None
    user: Optional[SEPSesUser] = None
    process: Optional[SEPSesProcess] = None
    file: Optional[SEPSesFile] = None
    network_flow: Optional[SEPSesNetworkFlow] = None

    ancestors: List[str] = field(default_factory=list)  # kibana.alert.ancestors[].id (provenance)
    ttps: List[MITRETTP] = field(default_factory=list)

    def __post_init__(self) -> None:
        # A dataclass field that is re-declared in a subclass keeps the base class's default,
        # so "required" has to be enforced here.
        if self.timestamp is None:
            raise ValueError(f"log event {self.id!r} has no timestamp")

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "id": self.id,
            "timestamp": to_iso(self.timestamp),
            "ancestors": list(self.ancestors),
        }
        d.update(
            compact(
                {
                    "alertTimestamp": to_iso(self.alert_timestamp),
                    "severity": self.severity,
                    "riskScore": self.risk_score,
                    "ruleName": self.rule_name,
                    "ruleId": self.rule_id,
                    "workflowStatus": self.workflow_status,
                    "elasticUuid": self.elastic_uuid,
                }
            )
        )
        for key, entity in (
            ("host", self.host),
            ("user", self.user),
            ("process", self.process),
            ("file", self.file),
            ("networkFlow", self.network_flow),
        ):
            if entity is not None:
                d[key] = entity.to_dict()
        if self.ttps:
            d["ttps"] = [ttp.to_dict() for ttp in self.ttps]
        return d
