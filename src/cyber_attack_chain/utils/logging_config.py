"""Logging setup shared by the CLI and any script that embeds the pipeline."""
from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import List, Optional, Union

_FORMAT = "%(asctime)s - %(levelname)s - %(name)s - %(message)s"
_HANDLER_MARK = "_cyber_attack_chain_handler"
# Client libraries log every request at INFO; keep that for --verbose runs only.
_NOISY_LOGGERS = ("elastic_transport", "elasticsearch", "neo4j", "urllib3", "asyncio")


def resolve_level(level: Union[str, int, None], *, verbose: bool = False) -> int:
    """``--verbose`` wins, then a level name or number, then INFO."""
    if verbose:
        return logging.DEBUG
    if isinstance(level, int):
        return level
    value = getattr(logging, str(level or "INFO").strip().upper(), None)
    return value if isinstance(value, int) else logging.INFO


def configure_logging(
    level: Union[str, int, None] = "INFO",
    log_file: Optional[Union[str, Path]] = None,
    *,
    verbose: bool = False,
) -> int:
    """
    Install a console handler (and a rotating file handler when ``log_file`` is given).

    Safe to call repeatedly: handlers installed by an earlier call are replaced, not
    duplicated.  A log file that cannot be opened is reported and skipped instead of
    aborting the run.  Returns the effective level.
    """
    effective = resolve_level(level, verbose=verbose)
    root = logging.getLogger()
    for handler in list(root.handlers):
        if getattr(handler, _HANDLER_MARK, False):
            root.removeHandler(handler)
            handler.close()

    formatter = logging.Formatter(_FORMAT)
    handlers: List[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if log_file:
        path = Path(log_file)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            handlers.append(RotatingFileHandler(path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"))
        except OSError as exc:
            print(f"warning: cannot write log file {path}: {exc}", file=sys.stderr)

    for handler in handlers:
        handler.setFormatter(formatter)
        setattr(handler, _HANDLER_MARK, True)
        root.addHandler(handler)
    root.setLevel(effective)

    quiet = effective if verbose else max(effective, logging.WARNING)
    for name in _NOISY_LOGGERS:
        logging.getLogger(name).setLevel(quiet)
    return effective
