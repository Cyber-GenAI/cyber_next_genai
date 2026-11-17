"""Small helpers for credentials: unwrapping ``pydantic.SecretStr`` and hiding passwords in URLs."""
from __future__ import annotations

from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

MASK = "***"


def reveal(secret: Any) -> Optional[str]:
    """
    The plain text of a ``SecretStr`` (or of a plain ``str``), ``None`` for ``None``.

    Call it at the last moment, when handing the value to a client library, and never log
    its result.
    """
    if secret is None:
        return None
    getter = getattr(secret, "get_secret_value", None)
    return getter() if callable(getter) else str(secret)


def mask_url(url: Any) -> str:
    """
    ``url`` with the password of its user-info part replaced by ``***``
    (``bolt://neo4j:secret@host:7687`` -> ``bolt://neo4j:***@host:7687``), safe to show or log.

    A URL without a password comes back unchanged; text that cannot be parsed as a URL is not
    echoed at all, because it might contain the very secret this is meant to hide.
    """
    if url is None:
        return ""
    text = str(url)
    try:
        parts = urlsplit(text)
    except ValueError:
        return "<unparseable URL>"
    userinfo, at, hostinfo = parts.netloc.rpartition("@")  # the last "@": a password may contain one
    if not at or ":" not in userinfo:
        return text
    user = userinfo.split(":", 1)[0]
    return urlunsplit((parts.scheme, f"{user}:{MASK}@{hostinfo}", parts.path, parts.query, parts.fragment))
