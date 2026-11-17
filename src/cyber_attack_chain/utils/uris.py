"""
Identifier helpers for SEPSes resources.

Every entity gets a URI of the form ``<base>ClassName/<segment>/<segment>...``, e.g.
``https://w3id.org/sepses/vocab/event/log#Process/id:abc/entity-123``.  Segments are
percent-encoded, so a file path, a user name or a command-line fragment can never inject a
``/``, ``#`` or ``?`` into the identifier.
"""
from __future__ import annotations

import hashlib
from typing import Any
from urllib.parse import quote

__all__ = ["MAX_SEGMENT_LENGTH", "make_uri", "normalize_base_uri", "quote_segment"]

# Neo4j refuses to index a property value larger than about 8 KB, and every ``id`` carries a
# uniqueness constraint.  A hostile or garbled path must not make a whole chain unwritable, so
# an over-long segment is shortened and tagged with a digest that keeps it unique.
MAX_SEGMENT_LENGTH = 480
_DIGEST_CHARS = 16


def normalize_base_uri(value: str) -> str:
    """
    Validate a namespace URI and make sure it ends in ``#`` or ``/``.

    The result is concatenated directly with the class name, so a missing separator would
    glue the two together (``...event/logLogEvent/...``).
    """
    text = (value or "").strip()
    if not text:
        raise ValueError("SEPSes base URI must not be empty")
    if not text.startswith(("http://", "https://")):
        raise ValueError(f"SEPSes base URI must start with http:// or https://, got {text!r}")
    return text if text.endswith(("#", "/")) else text + "#"


def quote_segment(value: Any, max_length: int = MAX_SEGMENT_LENGTH) -> str:
    """
    Percent-encode one path segment (``:`` and ``@`` stay readable, ``/`` is encoded).

    A segment whose encoded form exceeds ``max_length`` characters is cut and ends in
    ``~<digest of the whole value>``, so two long values that share a prefix stay distinct.
    """
    text = str(value)
    quoted = quote(text, safe=":@")
    if len(quoted) <= max_length:
        return quoted
    digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:_DIGEST_CHARS]
    cut = max(max_length - _DIGEST_CHARS - 1, 0)
    escape = quoted.rfind("%", max(cut - 2, 0), cut)
    if escape != -1:  # never cut through a %XX escape
        cut = escape
    return f"{quoted[:cut]}~{digest}"


def make_uri(base: str, class_name: str, *segments: Any) -> str:
    """``<base><class_name>/<seg>/<seg>``; ``segments`` must not be empty."""
    if not segments:
        raise ValueError("a URI needs at least one identifying segment")
    return normalize_base_uri(base) + class_name + "/" + "/".join(quote_segment(s) for s in segments)
