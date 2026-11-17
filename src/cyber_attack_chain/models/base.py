"""Base class and helpers shared by the SEPSes entity models."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, Mapping, Optional

from cyber_attack_chain.utils.alert_fields import to_iso

__all__ = ["SEPSesEntity", "compact"]


def compact(values: Mapping[str, Any]) -> Dict[str, Any]:
    """
    ``values`` without the entries that carry no information: ``None``, empty strings and
    empty collections.  ``0`` and ``False`` are information and stay.

    The graph writer relies on this: ``SET n += {key: null}`` *removes* a property in Cypher,
    so a missing value must never be sent as ``null`` or it would erase what an earlier
    alert already recorded.
    """
    return {
        key: value
        for key, value in values.items()
        if value is not None and not (isinstance(value, (str, list, tuple, set, dict)) and len(value) == 0)
    }


@dataclass
class SEPSesEntity:
    """
    Base class of every entity of the model.

    ``id`` is the entity's URI, ``<base>ClassName/<identifying segments>`` (see
    ``utils.uris``); it is also the ``id`` property of the node in Neo4j.
    """

    id: str
    timestamp: Optional[datetime] = None

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable form (camelCase keys, empty values left out)."""
        return compact({"id": self.id, "timestamp": to_iso(self.timestamp)})
