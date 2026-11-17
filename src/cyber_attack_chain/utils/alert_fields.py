"""
Readers for Elastic Security alert documents, shared by correlation and transformation.

An alert ``_source`` mixes two storage styles: ECS fields are nested objects
(``{"process": {"parent": {"entity_id": ..}}}``) while ``kibana.alert.*`` fields are stored
as flat dotted keys.  Every helper here accepts either style, never raises on malformed
input, and returns ``None`` / an empty value when a field is missing or unusable.  Keeping
one implementation means the correlator and the SEPSes transformer cannot disagree about
what a host, a timestamp or a tactic is.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Set, Tuple

from cyber_attack_chain.config.constants import TACTIC_ID_OF, normalize_tactic

__all__ = [
    "as_list",
    "build_host_aliases",
    "dig",
    "extract_tactics",
    "first_str",
    "ip_list",
    "ip_set",
    "make_host_key",
    "parse_ts",
    "read_host",
    "resolve_host_id",
    "str_list",
    "tactic_label",
    "to_float",
    "to_int",
    "to_iso",
    "usable_for_lateral",
]


def dig(source: Any, path: str) -> Any:
    """
    Read ``path`` from an alert ``_source`` regardless of how Elasticsearch stored it:
    flat dotted keys (``{"kibana.alert.uuid": ..}``), nested objects
    (``{"process": {"parent": {..}}}``) or any mixture of the two.
    """
    if not isinstance(source, dict):
        return None
    if path in source:
        return source[path]
    parts = path.split(".")
    for i in range(1, len(parts)):
        head = ".".join(parts[:i])
        if head in source:
            found = dig(source[head], ".".join(parts[i:]))
            if found is not None:
                return found
    return None


def as_list(value: Any) -> List[Any]:
    """``None`` -> ``[]``, a scalar -> ``[scalar]``, a collection -> its non-null items."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        return [v for v in value if v is not None]
    return [value]


def str_list(value: Any) -> List[str]:
    """Stripped, non-empty string forms of ``as_list(value)``."""
    out: List[str] = []
    for item in as_list(value):
        text = str(item).strip()
        if text:
            out.append(text)
    return out


def first_str(value: Any) -> Optional[str]:
    items = str_list(value)
    return items[0] if items else None


INT64_MIN = -(2**63)
INT64_MAX = 2**63 - 1


def to_int(value: Any) -> Optional[int]:
    """
    Integer form of a scalar (or the first item of a list); ``None`` when it is not numeric or does not
    fit a 64-bit integer - the widest integer Neo4j stores, so a larger one would fail a whole chain.
    """
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        whole = value  # exact: no round trip through a float
    else:
        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError):
            return None
        if not math.isfinite(number):
            return None
        whole = int(number)
    return whole if INT64_MIN <= whole <= INT64_MAX else None


def to_float(value: Any) -> Optional[float]:
    """Finite float form of a scalar (or the first item of a list); ``None`` otherwise."""
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


_ISO_TIMESTAMP = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?\s*(Z|z|[+-]\d{2}(?::?\d{2})?)?$"
)
_MAX_TIMESTAMP_LENGTH = 64  # the longest real one is about 35 characters


def _canonical_iso(text: str) -> str:
    """
    ``text`` in the one spelling every Python version's ``datetime.fromisoformat`` reads.

    Before Python 3.11 ``fromisoformat`` accepts exactly three or six fractional digits and
    only ``+HH:MM`` offsets, but Elasticsearch writes milliseconds or nanoseconds, Neo4j's
    ``toString`` nanoseconds, and people type ``Z``, ``+0330`` or ``+03``.  The fraction is
    padded or cut to microseconds, the offset written ``+HH:MM`` and ``Z`` as ``+00:00``.  Text
    that is not a date-time of this shape is returned unchanged.
    """
    match = _ISO_TIMESTAMP.match(text)
    if not match:
        return text
    date, hour, minute, second, fraction, zone = match.groups()
    out = f"{date}T{hour}:{minute}:{second or '00'}"
    if fraction:
        out += "." + (fraction + "000000")[:6]
    if zone:
        if zone in ("Z", "z"):
            out += "+00:00"
        else:
            digits = zone[1:].replace(":", "")
            out += f"{zone[0]}{digits[:2]}:{digits[2:4] or '00'}"
    return out


def parse_ts(value: Any) -> Optional[datetime]:
    """Parse an Elasticsearch timestamp into an aware UTC datetime (None if unusable)."""
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)):
        try:
            parsed = datetime.fromtimestamp(value / 1000.0, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        text = value.strip()
        if not text or len(text) > _MAX_TIMESTAMP_LENGTH:
            return None
        text = _canonical_iso(text)
        if text[-1] in ("Z", "z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    try:
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (OverflowError, ValueError):  # e.g. year 1 / year 9999 with a UTC offset
        return None


def to_iso(value: Optional[datetime]) -> Optional[str]:
    """UTC ISO-8601 string (``2026-10-01T10:00:00+00:00``), the form Cypher's ``datetime()`` reads."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


# ---------------------------------------------------------------------------- hosts
def read_host(source: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """``(host.id, host.name)``; a bare string under ``host`` is taken as the name."""
    raw = source.get("host") if isinstance(source, dict) else None
    name = first_str(dig(source, "host.name")) or (
        raw.strip() if isinstance(raw, str) and raw.strip() else None
    )
    return first_str(dig(source, "host.id")), name


def build_host_aliases(hosts: Iterable[Tuple[Optional[str], Optional[str]]]) -> Dict[str, str]:
    """
    Map ``host.name`` (lower-cased) to ``host.id`` for names owned by exactly one id.

    Some sources only report ``host.name``.  When that name belongs to a single ``host.id``
    elsewhere in the data it is the same machine; a name shared by several ids is ambiguous
    and is left out, so such alerts stay separate rather than being merged by guesswork.
    """
    owners: Dict[str, Set[str]] = defaultdict(set)
    for host_id, host_name in hosts:
        if host_id and host_name:
            owners[host_name.lower()].add(host_id)
    return {name: next(iter(ids)) for name, ids in owners.items() if len(ids) == 1}


def resolve_host_id(
    host_id: Optional[str], host_name: Optional[str], aliases: Mapping[str, str]
) -> Optional[str]:
    """The alert's own ``host.id``, else the id that uniquely owns its name, else ``None``."""
    if host_id:
        return host_id
    if host_name:
        return aliases.get(host_name.lower())
    return None


def make_host_key(host_id: Optional[str], host_name: Optional[str]) -> Optional[str]:
    """Stable identity of a host: ``id:<host.id>``, else ``name:<lower-cased host.name>``."""
    if host_id:
        return f"id:{host_id}"
    if host_name:
        return f"name:{host_name.lower()}"
    return None


# ------------------------------------------------------------------------- network
def ip_list(value: Any) -> List[str]:
    """Valid IP addresses in canonical form, first-seen order, no duplicates.

    IPv4-mapped IPv6 (``::ffff:10.0.0.1``, what dual-stack sockets report for IPv4 peers)
    collapses to plain IPv4.
    """
    out: List[str] = []
    for item in str_list(value):
        try:
            addr = ipaddress.ip_address(item)
        except ValueError:
            continue
        text = str(getattr(addr, "ipv4_mapped", None) or addr)
        if text not in out:
            out.append(text)
    return out


def ip_set(value: Any) -> FrozenSet[str]:
    """``ip_list`` as an unordered set."""
    return frozenset(ip_list(value))


def usable_for_lateral(ip: str) -> bool:
    """Loopback, link-local, unspecified and multicast addresses prove nothing."""
    addr = ipaddress.ip_address(ip)
    return not (addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast)


# --------------------------------------------------------------------------- MITRE
def tactic_label(value: Any) -> str:
    """
    The label a tactic goes by in the correlator and the graph: its ATT&CK id (``TA0002``)
    when it is one of the enterprise tactics, whichever way the rule spelled it (``TA0002``,
    ``Execution``, ``defense_evasion``), otherwise the text the rule gave.  One tactic is
    then never counted twice because two rules named it differently.
    """
    canonical = normalize_tactic(value)
    return TACTIC_ID_OF[canonical] if canonical else str(value).strip()


def extract_tactics(source: Dict[str, Any]) -> Tuple[str, ...]:
    """MITRE ATT&CK tactic ids (see ``tactic_label``) in order of first appearance."""
    found: List[str] = []
    for item in as_list(dig(source, "kibana.alert.rule.threat")):
        if not isinstance(item, dict):
            continue
        framework = item.get("framework")
        if framework and "mitre att&ck" not in str(framework).lower():
            continue
        for tactic in as_list(item.get("tactic")):
            tid = (tactic.get("id") or tactic.get("name")) if isinstance(tactic, dict) else tactic
            if tid:
                found.append(str(tid))
    if not found:
        found.extend(str_list(dig(source, "kibana.alert.rule.threat.tactic.id")))
    return tuple(dict.fromkeys(label for label in map(tactic_label, found) if label))
