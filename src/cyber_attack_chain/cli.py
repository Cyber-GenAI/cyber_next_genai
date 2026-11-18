"""
Command line interface: ``attack-chain <command>``.

Each command is a thin typer wrapper around a ``_run_*`` function that does the work and returns
the exit code, so the logic can be tested without a terminal:

    0    done
    1    the work failed, or was only partly done (some chains failed, a service is down, ...)
    2    bad usage or bad configuration
    130  interrupted (Ctrl-C)

Everything that comes from alerts - rule names, host names, command lines - is untrusted.  Before
it is printed, ``printable`` strips control characters (a command line can carry terminal escape
sequences) and ``escape`` keeps Rich from reading ``[brackets]`` in it as markup.  ``--json``
output is plain JSON on stdout; logs and errors go to stderr.
"""
import asyncio
import json
import logging
import os
import sys
import unicodedata
from pathlib import Path
from typing import Any, Callable, Coroutine, Dict, List, Optional, Sequence, Tuple

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from cyber_attack_chain.clients.elastic_client import ChainStorageError
from cyber_attack_chain.config.constants import tactic_display_name
from cyber_attack_chain.config.settings import ConfigurationError, is_valid_es_time, settings
from cyber_attack_chain.services.attack_chain_service import AsyncDataManager, PipelineResult, SchemaSetupError
from cyber_attack_chain.services.export_service import MAX_EXPORT, ExportResult
from cyber_attack_chain.services.graph_service import MAX_LIMIT
from cyber_attack_chain.transformers.neo4j_to_gnn import SAMPLE_FORMAT
from cyber_attack_chain.utils.alert_fields import parse_ts
from cyber_attack_chain.utils.credentials import mask_url
from cyber_attack_chain.utils.logging_config import configure_logging

logger = logging.getLogger(__name__)

app = typer.Typer(
    help="Reconstruct attack chains from Elastic Security alerts and store them in Elasticsearch and Neo4j.",
    no_args_is_help=True,
    add_completion=False,
)
# emoji=False: ":name:" in a rule or host name must be printed as it is, not turned into a picture.
console = Console(emoji=False)
err_console = Console(stderr=True, emoji=False)

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130

# The bounds of the MAX_CHAINS and MAX_CHAIN_SIZE settings (a test keeps them in step), so that a
# value outside them is refused here, with the flag's name, instead of deep inside a run.
MAX_CHAINS_LIMIT = 500
MAX_CHAIN_SIZE_LIMIT = 1000
SCHEMA_ACTIONS = ("status", "init")
SCHEMA_TARGETS = ("neo4j", "elastic", "all")
MAX_FAILURE_ROWS = 20

_SEVERITY_STYLES = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green"}
_BIDI_CONTROLS = {ord(ch): None for ch in "\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"}


# --------------------------------------------------------------------------- text safety
def printable(value: Any, limit: int = 0) -> str:
    """
    ``value`` as text that is safe to print: control characters (terminal escape sequences!) and
    lone surrogates become ``?``, line breaks and tabs a space, bidirectional overrides vanish,
    and with ``limit`` the text is cut to that many characters, ending in ``…``.  ``None`` is ``-``.
    """
    if value is None:
        return "-"
    chars = []
    for ch in str(value):
        if ch in "\r\n\t":
            chars.append(" ")
        elif unicodedata.category(ch) in ("Cc", "Cs"):
            chars.append("?")
        else:
            chars.append(ch)
    text = "".join(chars).translate(_BIDI_CONTROLS)
    if limit > 0 and len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def cell(value: Any, limit: int = 0) -> str:
    """``printable`` text with Rich markup neutralised: what to pass to ``console.print`` or a table cell."""
    return escape(printable(value, limit))


def short_time(value: Any) -> str:
    """``2026-10-01T10:03:00.123Z`` -> ``2026-10-01 10:03:00``; ``-`` when there is no time."""
    if not value:
        return "-"
    return printable(value)[:19].replace("T", " ")


def _join(values: Any, limit: int = 0) -> str:
    if not isinstance(values, (list, tuple)):
        return printable(values, limit)
    return printable(", ".join(printable(v) for v in values) or None, limit)


# ----------------------------------------------------------------------------- options
def validate_window(time_gte: Optional[str], time_lte: Optional[str]) -> List[str]:
    """Problems with ``--from`` / ``--to`` (an Elasticsearch date expression each, in the right order)."""
    problems: List[str] = []
    for flag, value in (("--from", time_gte), ("--to", time_lte)):
        if value is not None and not is_valid_es_time(value):
            problems.append(
                f"{flag}: {printable(value, 60)!r} is not an Elasticsearch date expression "
                "(try now-24h, now/d or 2026-01-31T00:00:00Z)"
            )
    if not problems and time_gte is not None and time_lte is not None:
        start, end = parse_ts(time_gte), parse_ts(time_lte)  # None for date math such as now-1d: not comparable
        if start is not None and end is not None and start >= end:
            problems.append("--from must be earlier than --to")
    return problems


def _range_problems(*checks: Tuple[str, Optional[int], int, int]) -> List[str]:
    return [
        f"{flag} must be between {low} and {high}, got {value}"
        for flag, value, low, high in checks
        if value is not None and not low <= value <= high
    ]


def validate_run_options(
    time_gte: Optional[str] = None,
    time_lte: Optional[str] = None,
    min_risk: Optional[int] = None,
    max_chains: Optional[int] = None,
    max_chain_size: Optional[int] = None,
) -> List[str]:
    """Every problem with the options of ``process`` / ``check`` (empty when they are fine)."""
    return validate_window(time_gte, time_lte) + _range_problems(
        ("--min-risk", min_risk, 0, 100),
        ("--max-chains", max_chains, 1, MAX_CHAINS_LIMIT),
        ("--max-chain-size", max_chain_size, 1, MAX_CHAIN_SIZE_LIMIT),
    )


def _clean(value: Optional[str]) -> Optional[str]:
    return None if value is None else value.strip()


# -------------------------------------------------------------------------- plumbing
def _emit_json(payload: Any) -> None:
    """Machine-readable output: plain JSON on stdout, ASCII-escaped so nothing in it can upset a terminal."""
    print(json.dumps(payload, indent=2, default=str))


def _error(message: Any) -> None:
    lines = str(message).splitlines() or [""]
    err_console.print(f"[bold red]Error:[/bold red] {cell(lines[0])}")
    for line in lines[1:]:
        err_console.print(cell(line))


def _usage_error(problems: Sequence[str]) -> int:
    err_console.print("[bold red]Invalid options:[/bold red]")
    for problem in problems:
        err_console.print(f"  - {cell(problem)}")
    return EXIT_USAGE


def _robust_streams() -> None:
    """Never let a character the terminal's encoding cannot show abort a command: print ``?`` instead."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(errors="replace")
            except (OSError, ValueError):
                pass


def _begin(verbose: bool) -> None:
    """Start of every command: robust output streams, then logging as configured (``-v`` overrides the level)."""
    _robust_streams()
    try:
        level, log_file = settings.LOG_LEVEL, settings.LOG_FILE
    except ConfigurationError:
        level, log_file = "INFO", None  # the command reports the configuration problem itself
    configure_logging(level, log_file, verbose=verbose)


def _execute(operation: Callable[[], Coroutine[Any, Any, int]]) -> int:
    """
    Run an async command.  An operational failure becomes one clear message and an exit code,
    never a traceback (``-v`` logs it at debug level).
    """
    try:
        return asyncio.run(operation())
    except KeyboardInterrupt:
        _error("interrupted")
        return EXIT_INTERRUPTED
    except ConfigurationError as exc:
        _error(str(exc))
        return EXIT_USAGE
    except SchemaSetupError as exc:
        _error(f"Neo4j schema: {exc}")
        return EXIT_FAILED
    except Exception as exc:
        logger.debug("The command failed", exc_info=True)
        _error(f"{type(exc).__name__}: {exc}")
        return EXIT_FAILED


def _target_description() -> str:
    """The index (pattern) the chains are stored in."""
    patterns = settings.target_index_patterns()
    return patterns[0] if settings.TARGET_INDEX_ROLLOVER == "none" else patterns[1]


# ------------------------------------------------------------------------- process
def run_headline(result: PipelineResult) -> Tuple[str, str]:
    """``(text, Rich style)`` for the top of the run summary."""
    if not result.ok:
        return f"{len(result.failures)} of {result.chains_found} chain(s) failed", "red"
    if result.chains_found == 0:
        return "No attack chains found in the window", "yellow"
    if result.dry_run:
        return f"Dry run: {result.chains_found} chain(s) would be stored", "cyan"
    return f"{result.chains_found} attack chain(s) processed", "green"


def run_summary(result: PipelineResult, target: str) -> List[str]:
    """The figures of a run, one per line."""
    lines = [f"Alerts scanned: {result.alerts_scanned}", f"Chains found: {result.chains_found}"]
    if result.dry_run:
        lines.append(f"Cypher statements that would run: {sum(o.statements for o in result.outcomes)}")
    else:
        lines.append(f"Stored in Elasticsearch ({target}): {result.elasticsearch_stored}")
        lines.append(f"Stored in Neo4j: {result.neo4j_stored}")
    if result.failures:
        lines.append(f"Failed: {len(result.failures)}")
    lines.append(f"Duration: {result.duration_seconds:.1f}s")
    return lines


def failure_rows(result: PipelineResult, limit: int = MAX_FAILURE_ROWS) -> Tuple[List[Tuple[str, str, str]], int]:
    """``(chain, stage, error)`` rows of the failed chains - at most ``limit`` - and how many were left out."""
    rows = [(o.chain_id, stage, message) for o in result.failures for stage, message in o.errors.items()]
    return rows[:limit], max(len(rows) - limit, 0)


def _render_run(result: PipelineResult, target: str) -> None:
    text, style = run_headline(result)
    lines = [f"[bold {style}]{escape(text)}[/bold {style}]"] + [f"  • {cell(line)}" for line in run_summary(result, target)]
    console.print(Panel.fit("\n".join(lines), title="Dry Run" if result.dry_run else "Processing Complete", border_style=style))
    for warning in result.warnings:
        console.print(f"[yellow]![/yellow] {cell(warning)}")
    if result.chains_found == 0 and result.ok:
        console.print("Try a wider window (--from now-7d) or a lower --min-risk.")
    if result.dry_run and result.chains_found:
        console.print("Nothing was written. Run again without --dry-run to store the chains.")
    rows, hidden = failure_rows(result)
    if rows:
        table = Table(title="Failed chains", show_lines=True)
        table.add_column("Chain", style="cyan")
        table.add_column("Stage", style="magenta")
        table.add_column("Error", style="red", overflow="fold")
        for row in rows:
            table.add_row(*(cell(value) for value in row))
        console.print(table)
        if hidden:
            console.print(f"... and {hidden} more (--json lists them all)")


def _run_process(
    *,
    time_gte: Optional[str],
    time_lte: Optional[str],
    min_risk: Optional[int],
    max_chains: Optional[int],
    max_chain_size: Optional[int],
    dry_run: bool,
    no_elasticsearch: bool,
    no_neo4j: bool,
    as_json: bool,
    verbose: bool,
) -> int:
    _begin(verbose)
    time_gte, time_lte = _clean(time_gte), _clean(time_lte)
    problems = validate_run_options(time_gte, time_lte, min_risk, max_chains, max_chain_size)
    if no_elasticsearch and no_neo4j and not dry_run:
        problems.append("--no-elasticsearch and --no-neo4j together leave nothing to do (add --dry-run to only validate)")
    if problems:
        return _usage_error(problems)

    async def run() -> int:
        async with AsyncDataManager() as manager:
            result = await manager.run_pipeline(
                time_gte,
                time_lte,
                min_risk,
                max_chains,
                max_chain_size,
                dry_run=dry_run,
                store_elasticsearch=not no_elasticsearch,
                store_neo4j=not no_neo4j,
            )
        if as_json:
            _emit_json(result.to_dict())
        else:
            _render_run(result, _target_description())
        return EXIT_OK if result.ok else EXIT_FAILED

    return _execute(run)


# ----------------------------------------------------------------------- one chain
def evidence_summary(links: Any) -> str:
    """``lateral: 1, lineage: 3`` - how many links of each kind of evidence a chain has."""
    counts: Dict[str, int] = {}
    for link in links or []:
        reason = printable(link.get("reason") if isinstance(link, dict) else None)
        counts[reason] = counts.get(reason, 0) + 1
    return ", ".join(f"{reason}: {count}" for reason, count in sorted(counts.items())) or "none"


def chain_header_lines(chain: Dict[str, Any]) -> List[str]:
    """What describes a chain as a whole, one ``Label: value`` per line (plain text)."""
    events = str(chain.get("size", 0))
    if chain.get("truncated"):
        total = chain.get("totalSize")
        events += f" of {total} (truncated)" if total not in (None, chain.get("size")) else " (truncated)"
    lines = [
        f"Chain: {printable(chain.get('chainId'))}",
        f"Events: {events}",
        f"Time range: {short_time(chain.get('firstTimestamp'))} → {short_time(chain.get('lastTimestamp'))}",
    ]
    for label, key in (("Hosts", "hosts"), ("Users", "users")):
        if chain.get(key):
            lines.append(f"{label}: {_join(chain[key], 120)}")
    tactics = [tactic_display_name(t) for t in chain.get("tactics") or []]
    if tactics:
        lines.append(f"Tactics: {_join(tactics, 160)}")
    if chain.get("maxRiskScore") is not None:
        lines.append(f"Max risk score: {printable(chain['maxRiskScore'])}")
    evidence = evidence_summary(chain.get("links"))
    lines.append(f"Evidence: {evidence}" + ("  (weak evidence only: same-host sessions)" if chain.get("weakOnly") else ""))
    return lines


def chain_event_rows(chain: Dict[str, Any]) -> List[Tuple[str, ...]]:
    """``(#, time, rule, severity, host, process, tactic → technique)`` per event, as printable text."""
    rows: List[Tuple[str, ...]] = []
    for number, event in enumerate(chain.get("events") or [], 1):
        technique, tactic = event.get("technique"), event.get("tactic")
        ttp = f"{tactic} → {technique}" if tactic and technique else (technique or tactic)
        rows.append(
            (
                str(number),
                short_time(event.get("timestamp")),
                printable(event.get("ruleName"), 40),
                printable(event.get("severity")).lower() if event.get("severity") else "-",
                printable(event.get("hostname"), 24),
                printable(event.get("processName"), 30),
                printable(ttp, 40),
            )
        )
    return rows


def technique_rows(chain: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """``(id, name, tactics)`` of the techniques the chain uses."""
    return [
        (
            printable(t.get("id")),
            printable(t.get("name") or t.get("id"), 60),
            _join([tactic_display_name(x) for x in t.get("tacticIds") or []], 60),
        )
        for t in chain.get("techniques") or []
        if isinstance(t, dict)
    ]


def severity_markup(severity: str) -> str:
    """The severity as Rich markup: an upper-case coloured label for the four known levels, the escaped text otherwise."""
    text = severity.strip()
    style = _SEVERITY_STYLES.get(text.lower())
    if style:
        return f"[{style}]{text.upper()}[/{style}]"  # one of four fixed words: nothing from the alert reaches the markup
    return escape(text)


def _render_chain(chain: Dict[str, Any]) -> None:
    console.print(Panel.fit("\n".join(cell(line) for line in chain_header_lines(chain)), title="Attack Chain", border_style="blue"))
    events = Table(title="Log Events in Chain (Chronological Order)", show_lines=True)
    events.add_column("#", style="cyan", justify="right")
    events.add_column("Time", style="yellow", no_wrap=True)
    events.add_column("Rule", style="magenta", overflow="fold")
    events.add_column("Severity", justify="center")
    events.add_column("Host", style="green", overflow="fold")
    events.add_column("Process", overflow="fold")
    events.add_column("TTP", style="blue", overflow="fold")
    for number, when, rule, severity, host, process, ttp in chain_event_rows(chain):
        events.add_row(cell(number), cell(when), cell(rule), severity_markup(severity), cell(host), cell(process), cell(ttp))
    console.print(events)
    techniques = technique_rows(chain)
    if techniques:
        table = Table(title="Techniques", show_lines=False)
        table.add_column("ID", style="cyan")
        table.add_column("Name", style="magenta", overflow="fold")
        table.add_column("Tactics", style="blue", overflow="fold")
        for row in techniques:
            table.add_row(*(cell(value) for value in row))
        console.print(table)
    if settings.NEODASH_URL:
        console.print(f"Interactive visualization: {cell(settings.NEODASH_URL)}")


def _run_show(*, chain_id: Optional[str], min_size: int, as_json: bool, verbose: bool) -> int:
    _begin(verbose)
    chain_id = _clean(chain_id)
    problems = []
    if chain_id is not None and not chain_id:
        problems.append("--chain-id must not be empty")
    problems += _range_problems(("--min-size", min_size, 1, 10**6))
    if problems:
        return _usage_error(problems)

    async def run() -> int:
        async with AsyncDataManager() as manager:
            if chain_id:
                chain = await manager.graph.get_chain(chain_id) or {}
            else:
                chain = await manager.get_sample_attack_chain(min_size)
        if as_json:
            _emit_json(chain)
        elif chain:
            _render_chain(chain)
        elif chain_id:
            _error(f"no attack chain with the id {printable(chain_id, 80)!r} in Neo4j")
        else:
            console.print("[bold red]No attack chains found in Neo4j[/bold red]")
            console.print("Try running: [bold]attack-chain process --min-risk 30[/bold]")
        return EXIT_FAILED if (chain_id and not chain) else EXIT_OK

    return _execute(run)


# ------------------------------------------------------------------------ the list
def chain_list_rows(chains: Sequence[Dict[str, Any]]) -> List[Tuple[str, ...]]:
    """One printable row per chain: id, events, risk, first and last event, hosts, tactics, flags."""
    rows: List[Tuple[str, ...]] = []
    for chain in chains:
        flags = ("T" if chain.get("truncated") else "") + ("W" if chain.get("weakOnly") else "")
        rows.append(
            (
                printable(chain.get("chainId")),
                printable(chain.get("size")),
                printable(chain.get("maxRiskScore")),
                short_time(chain.get("firstTimestamp")),
                short_time(chain.get("lastTimestamp")),
                _join(chain.get("hosts"), 40),
                _join([tactic_display_name(t) for t in chain.get("tactics") or []], 50),
                flags or "-",
            )
        )
    return rows


def _run_list(*, limit: int, min_size: int, min_risk: int, as_json: bool, verbose: bool) -> int:
    _begin(verbose)
    problems = _range_problems(("--limit", limit, 1, MAX_LIMIT), ("--min-size", min_size, 1, 10**6), ("--min-risk", min_risk, 0, 100))
    if problems:
        return _usage_error(problems)

    async def run() -> int:
        async with AsyncDataManager() as manager:
            chains = await manager.graph.list_chains(limit=limit, min_size=min_size, min_risk=min_risk)
        if as_json:
            _emit_json(chains)
        elif not chains:
            console.print("No attack chains found in Neo4j.")
        else:
            table = Table(title=f"Attack chains (newest {len(chains)})", show_lines=False)
            for name, style in (("Chain", "cyan"), ("Events", "white"), ("Risk", "red"), ("First event", "yellow"),
                                ("Last event", "yellow"), ("Hosts", "green"), ("Tactics", "blue"), ("Flags", "magenta")):
                table.add_column(name, style=style, overflow="fold")
            for row in chain_list_rows(chains):
                table.add_row(*(cell(value) for value in row))
            console.print(table)
            console.print("Flags: T = truncated at the chain size limit, W = linked by weak evidence only")
        return EXIT_OK

    return _execute(run)


# ---------------------------------------------------------------------------- export
class _AtomicFile:
    """
    A text file written next to ``path`` that takes ``path``'s place only on ``commit()``.

    Leave the ``with`` block without committing - an error, Ctrl-C, nothing to write - and the file
    is removed, so ``path`` is never half a file and an earlier file is never lost.  It is created
    for its owner only (the ids in it name hosts and users) and never through something that
    already exists at that name (``O_EXCL``: a symbolic link planted there is not followed).
    """

    def __init__(self, path: Path):
        self.path = path
        self._temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        self._handle: Any = None
        self._committed = False

    def __enter__(self) -> "_AtomicFile":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(self._temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            self._handle = os.fdopen(descriptor, "w", encoding="utf-8", newline="\n")
        except BaseException:
            os.close(descriptor)
            self._remove()
            raise
        return self

    def write(self, text: str) -> None:
        self._handle.write(text)

    def commit(self) -> None:
        """Close the file and let it replace ``path``."""
        self._handle.close()
        os.replace(self._temporary, self.path)
        self._committed = True

    def _remove(self) -> None:
        try:
            self._temporary.unlink()
        except OSError:
            pass

    def __exit__(self, *exc_info: Any) -> None:
        if self._committed:
            return
        try:
            self._handle.close()
        except OSError:
            pass
        self._remove()


def export_headline(result: ExportResult) -> Tuple[str, str]:
    """``(text, Rich style)`` for the top of the export summary."""
    if result.stopped_early:
        return f"Stopped early: too many chains in a row could not be exported ({len(result.failures)} failed)", "red"
    if not result.ok:
        return f"{len(result.failures)} of {result.chains_listed} chain(s) could not be exported", "red"
    if result.chains_listed == 0:
        return "No attack chains matched", "yellow"
    return f"{result.exported} chain(s) exported", "green"


def _render_export(result: ExportResult, path: Path) -> None:
    text, style = export_headline(result)
    lines = [f"[bold {style}]{escape(text)}[/bold {style}]", f"  • Chains listed: {result.chains_listed}", f"  • Exported: {result.exported}"]
    if result.failures:
        lines.append(f"  • Failed: {len(result.failures)}")
    if result.exported:
        lines += [f"  • File: {cell(path)}", f"  • Format: {cell(SAMPLE_FORMAT)}, one graph per line"]
    console.print(Panel.fit("\n".join(lines), title="Graph export", border_style=style))
    if not result.exported:
        console.print("Nothing was written." + ("" if result.failures else " Run 'attack-chain process' first, or lower --min-size / --min-risk."))
    elif result.failures:
        console.print(f"The file holds the {result.exported} chain(s) that could be exported.")
    if result.failures:
        table = Table(title="Chains not exported", show_lines=True)
        table.add_column("Chain", style="cyan")
        table.add_column("Error", style="red", overflow="fold")
        for failure in result.failures[:MAX_FAILURE_ROWS]:
            table.add_row(cell(failure.get("chainId")), cell(failure.get("error")))
        console.print(table)
        if len(result.failures) > MAX_FAILURE_ROWS:
            console.print(f"... and {len(result.failures) - MAX_FAILURE_ROWS} more (--json lists them all)")


def _run_export(
    *,
    out: Optional[str],
    limit: int,
    min_size: int,
    min_risk: int,
    overwrite: bool,
    as_json: bool,
    verbose: bool,
) -> int:
    _begin(verbose)
    text = _clean(out)
    problems = _range_problems(("--limit", limit, 1, MAX_EXPORT), ("--min-size", min_size, 1, 10**6), ("--min-risk", min_risk, 0, 100))
    path: Optional[Path] = None
    if not text:
        problems.insert(0, "--out is required: the file to write, one graph per line")
    elif "\0" in text:
        problems.insert(0, "--out must not contain a NUL character")
    else:
        try:
            path = Path(text).expanduser()
        except RuntimeError:  # ~name for a user that does not exist
            problems.insert(0, f"--out {printable(text, 80)!r}: cannot find that home directory")
    if path is not None:
        try:
            if path.is_dir():
                problems.append(f"--out {printable(text, 80)!r} is a directory, not a file")
            elif path.exists() and not overwrite:
                problems.append(f"{printable(text, 80)!r} already exists; add --overwrite to replace it")
        except OSError as exc:  # a name too long, a directory that cannot be searched: before Python 3.13 these raise
            problems.append(f"--out {printable(text, 80)!r} cannot be used: {printable(exc.strerror or type(exc).__name__, 80)}")
    if problems or path is None:
        return _usage_error(problems)

    async def run() -> int:
        async with AsyncDataManager() as manager:
            with _AtomicFile(path) as target:
                result = await manager.export_graph_samples(
                    lambda sample: target.write(json.dumps(sample, separators=(",", ":"), allow_nan=False) + "\n"),
                    limit=limit,
                    min_size=min_size,
                    min_risk=min_risk,
                )
                if result.exported:  # an export of nothing writes no file: an earlier one stays as it was
                    target.commit()
        if as_json:
            _emit_json({**result.to_dict(), "format": SAMPLE_FORMAT, "file": str(path) if result.exported else None})
        else:
            _render_export(result, path)
        return EXIT_OK if result.ok else EXIT_FAILED

    return _execute(run)


# ------------------------------------------------------------------------- config
def config_rows() -> List[Tuple[str, str, str]]:
    """``(category, parameter, value)`` for every setting that matters; secrets are never shown."""
    s = settings
    authentication = "API key" if s.ELASTIC_API_KEY is not None else f"user {s.ELASTIC_USER} + password"
    return [
        ("Elasticsearch", "Host", s.ELASTIC_HOST),
        ("", "URL used", s.elastic_url),
        ("", "Authentication", authentication + " (hidden)"),
        ("", "Verify certificates", "yes" if s.ELASTIC_VERIFY_CERTS else "NO (development only)"),
        ("", "CA bundle", str(s.ELASTIC_CA_CERTS) if s.ELASTIC_CA_CERTS else "system default"),
        ("", "Alert index pattern", s.ELASTIC_INDEX_PATTERN),
        ("", "Chains stored in", f"{_target_description()} (rollover: {s.TARGET_INDEX_ROLLOVER})"),
        ("", "Page size / max alerts per run", f"{s.ELASTIC_PAGE_SIZE} / {s.CHAIN_MAX_ALERTS_SCANNED}"),
        ("Neo4j", "URI", mask_url(s.NEO4J_URI)),
        ("", "User / password", f"{s.NEO4J_USER} / set (hidden)"),
        ("", "Database", s.NEO4J_DATABASE or "server default"),
        ("", "Write retries", str(s.NEO4J_WRITE_RETRIES)),
        ("Query", "Time range", f"{s.TIME_RANGE_GTE} → {s.TIME_RANGE_LTE}"),
        ("", "Min risk score", str(s.MIN_RISK_SCORE)),
        ("", "Max chains / max chain size", f"{s.MAX_CHAINS} / {s.MAX_CHAIN_SIZE}"),
        ("Correlation", "Min chain size / min tactics", f"{s.CHAIN_MIN_SIZE} / {s.CHAIN_MIN_TACTICS}"),
        ("", "Host session gap", f"{s.CHAIN_HOST_GAP_MINUTES:g} min (enabled: {s.CHAIN_ENABLE_HOST_SESSIONS})"),
        ("", "Lateral movement window", f"{s.CHAIN_LATERAL_WINDOW_MINUTES:g} min (enabled: {s.CHAIN_ENABLE_LATERAL})"),
        ("", "Process lineage window", f"{s.CHAIN_LINEAGE_WINDOW_HOURS:g} h"),
        ("", "Max chain span", f"{s.CHAIN_MAX_SPAN_HOURS:g} h"),
        ("Logging", "Level / file", f"{s.LOG_LEVEL} / {s.LOG_FILE or 'console only'}"),
        ("SEPSes", "Base URI", s.SEPSES_BASE_URI),
        ("Integrations", "NeoDash", s.NEODASH_URL or "not set"),
    ]


def _run_config() -> int:
    _begin(False)
    try:
        rows = config_rows()
    except ConfigurationError as exc:
        _error(str(exc))
        return EXIT_USAGE
    table = Table(title="Project Configuration", show_lines=True)
    table.add_column("Category", style="bold blue")
    table.add_column("Parameter", style="cyan")
    table.add_column("Value", style="green", overflow="fold")
    for row in rows:
        table.add_row(*(cell(value) for value in row))
    console.print(table)
    return EXIT_OK


# -------------------------------------------------------------------------- schema
def schema_summary(status: Dict[str, Any]) -> Tuple[str, str, List[str]]:
    """``(headline, Rich style, detail lines)`` for a Neo4j schema status."""
    lines = [
        f"Constraints: {status.get('total_constraints', 0)}/{status.get('expected_constraints', 0)}",
        f"Indexes: {status.get('total_indexes', 0)}/{status.get('expected_indexes', 0)}",
    ]
    for label, key in (("Missing constraints", "missing_constraints"), ("Missing indexes", "missing_indexes"),
                       ("Still building", "not_online")):
        if status.get(key):
            lines.append(f"{label}: {', '.join(printable(name) for name in status[key])}")
    if status.get("status") == "healthy":
        return "Neo4j schema is healthy", "green", lines
    return "Neo4j schema is incomplete: run 'attack-chain schema init'", "yellow", lines


def _render_neo4j_status(status: Dict[str, Any], verbose: bool) -> None:
    headline, style, lines = schema_summary(status)
    body = "\n".join([f"[bold {style}]{escape(headline)}[/bold {style}]"] + [f"  • {cell(line)}" for line in lines])
    console.print(Panel.fit(body, title="Neo4j Schema", border_style=style))
    if verbose:
        for title, key in (("Indexes", "indexes"), ("Constraints", "constraints")):
            table = Table(title=title, show_header=True, header_style="bold magenta")
            for column in ("Name", "Label", "Property"):
                table.add_column(column, style="cyan")
            for item in status.get(key) or []:
                table.add_row(cell(item.get("name")), cell(item.get("label")), cell(item.get("property")))
            console.print(table)


async def _schema_neo4j(manager: AsyncDataManager, action: str, verbose: bool) -> int:
    if action == "status":
        status = await manager.get_schema_status()
        if status.get("status") == "error":
            _error(f"Neo4j schema check failed: {status.get('error')}")
            return EXIT_FAILED
        _render_neo4j_status(status, verbose)
        return EXIT_OK if status.get("status") == "healthy" else EXIT_FAILED

    console.print("[bold blue]Initializing the Neo4j schema...[/bold blue]")
    try:
        outcome = await manager.initialize_schema()
    except SchemaSetupError as exc:
        _error(f"Neo4j schema: {exc}")
        return EXIT_FAILED
    if outcome.get("status") == "present":
        console.print("[green]The Neo4j schema is already complete.[/green]")
    else:
        console.print(
            f"[green]Schema ready:[/green] {outcome.get('constraints_created')}/{outcome.get('constraints_expected')} constraints, "
            f"{outcome.get('indexes_created')}/{outcome.get('indexes_expected')} indexes"
        )
    failures = outcome.get("failures") or []
    if failures:
        table = Table(title="Could not be created", show_lines=True)
        for column in ("Kind", "Name", "Error"):
            table.add_column(column, style="red", overflow="fold")
        for failure in failures:
            table.add_row(cell(failure.get("kind")), cell(failure.get("name")), cell(failure.get("error")))
        console.print(table)
        return EXIT_FAILED
    return EXIT_OK


async def _schema_elastic(manager: AsyncDataManager, action: str) -> int:
    client = manager.es_client
    if action == "status":
        installed = await client.template_exists()
        if installed:
            console.print(f"[green]Elasticsearch index template {cell(client.template_name())} is installed.[/green]")
            return EXIT_OK
        console.print(
            f"[yellow]Elasticsearch index template {cell(client.template_name())} is not installed: "
            "run 'attack-chain schema init --target elastic'.[/yellow]"
        )
        return EXIT_FAILED
    try:
        info = await client.ensure_target_template()
    except ChainStorageError as exc:
        _error(str(exc))
        return EXIT_FAILED
    console.print(
        f"[green]Elasticsearch index template {cell(info['name'])} installed[/green] "
        f"for {cell(', '.join(info['index_patterns']))}"
    )
    return EXIT_OK


def _run_schema(*, action: str, target: str, verbose: bool) -> int:
    _begin(verbose)
    problems = []
    if action not in SCHEMA_ACTIONS:
        problems.append(f"unknown action {printable(action, 40)!r}: use {' or '.join(SCHEMA_ACTIONS)}")
    if target not in SCHEMA_TARGETS:
        problems.append(f"--target must be one of {', '.join(SCHEMA_TARGETS)}, got {printable(target, 40)!r}")
    if problems:
        return _usage_error(problems)

    async def run() -> int:
        code = EXIT_OK
        async with AsyncDataManager() as manager:
            if target in ("neo4j", "all"):
                code = max(code, await _schema_neo4j(manager, action, verbose))
            if target in ("elastic", "all"):
                code = max(code, await _schema_elastic(manager, action))
        return code

    return _execute(run)


# --------------------------------------------------------------------------- check
def check_rows(report: Dict[str, Any]) -> List[Tuple[str, str, str, str]]:
    """``(area, check, result, mark)`` rows for a ``check()`` report; mark is ``ok``, ``fail`` or ``note``."""
    rows: List[Tuple[str, str, str, str]] = []
    es = report.get("elasticsearch") or {}
    if es.get("reachable"):
        detail = ", ".join(
            part for part in (f"cluster {es['cluster_name']}" if es.get("cluster_name") else "",
                              f"version {es['version']}" if es.get("version") else "") if part
        )
        rows.append(("Elasticsearch", "Reachable", "yes" + (f" ({detail})" if detail else ""), "ok"))
        if "alerts_in_window" in es:
            rows.append(("", "Alerts in the window", str(es["alerts_in_window"]), "ok"))
        elif es.get("error"):
            rows.append(("", "Alert indices", str(es["error"]), "fail"))
        installed = es.get("template_installed")
        if installed is True:
            rows.append(("", "Index template", "installed", "ok"))
        elif installed is False:
            rows.append(("", "Index template", "not installed (created by 'process' or 'schema init --target elastic')", "note"))
    else:
        rows.append(("Elasticsearch", "Reachable", str(es.get("error") or "no answer"), "fail"))

    neo = report.get("neo4j") or {}
    if neo.get("reachable"):
        rows.append(("Neo4j", "Reachable", "yes", "ok"))
        schema = neo.get("schema") or {}
        if schema.get("status") == "healthy":
            rows.append(("", "Schema", f"healthy ({schema.get('total_constraints')}/{schema.get('expected_constraints')} "
                                       f"constraints, {schema.get('total_indexes')}/{schema.get('expected_indexes')} indexes)", "ok"))
        elif schema.get("status") == "incomplete":
            rows.append(("", "Schema", "incomplete (created by 'process' or 'schema init')", "note"))
        if neo.get("error"):
            rows.append(("", "Schema check", str(neo["error"]), "fail"))
        counts = neo.get("counts")
        if counts:
            rows.append(("", "Graph", ", ".join(f"{count} {label}" for label, count in counts.items()), "ok"))
    else:
        rows.append(("Neo4j", "Reachable", str(neo.get("error") or "no answer"), "fail"))
    return rows


def _render_check(report: Dict[str, Any]) -> None:
    table = Table(title="Environment check", show_lines=False)
    table.add_column("Service", style="bold blue")
    table.add_column("Check", style="cyan")
    table.add_column("", justify="center")
    table.add_column("Result", overflow="fold")
    marks = {"ok": "[green]✓[/green]", "fail": "[bold red]✗[/bold red]", "note": "[yellow]![/yellow]"}
    for area, name, result, mark in check_rows(report):
        table.add_row(cell(area), cell(name), marks[mark], cell(result))
    console.print(table)
    if report.get("ok"):
        console.print("[green]Everything the pipeline needs is in place.[/green]")
    else:
        console.print("[bold red]Problems found:[/bold red] fix the rows marked ✗, then run 'attack-chain check' again.")


def _run_check(*, time_gte: Optional[str], time_lte: Optional[str], min_risk: Optional[int], as_json: bool, verbose: bool) -> int:
    _begin(verbose)
    time_gte, time_lte = _clean(time_gte), _clean(time_lte)
    problems = validate_run_options(time_gte, time_lte, min_risk)
    if problems:
        return _usage_error(problems)

    async def run() -> int:
        async with AsyncDataManager() as manager:
            report = await manager.check(time_gte, time_lte, min_risk)
        if as_json:
            _emit_json(report)
        else:
            _render_check(report)
        return EXIT_OK if report["ok"] else EXIT_FAILED

    return _execute(run)


# ------------------------------------------------------------------------ commands
@app.command()
def process(
    time_gte: Optional[str] = typer.Option(None, "--from", help="Start time (e.g., 'now-1y'); default: TIME_RANGE_GTE"),
    time_lte: Optional[str] = typer.Option(None, "--to", help="End time (e.g., 'now'); default: TIME_RANGE_LTE"),
    min_risk: Optional[int] = typer.Option(None, "--min-risk", help="Minimum risk score, 0-100; default: MIN_RISK_SCORE"),
    max_chains: Optional[int] = typer.Option(None, "--max-chains", help="At most this many chains; default: MAX_CHAINS"),
    max_chain_size: Optional[int] = typer.Option(None, "--max-chain-size", help="At most this many alerts per chain; default: MAX_CHAIN_SIZE"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Correlate and transform, but write nothing"),
    no_elasticsearch: bool = typer.Option(False, "--no-elasticsearch", help="Do not store the chains in Elasticsearch"),
    no_neo4j: bool = typer.Option(False, "--no-neo4j", help="Do not store the chains in Neo4j"),
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON on stdout (for scripts)"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose logging"),
):
    """Extract, transform, and store attack chains from Elasticsearch to Neo4j"""
    raise typer.Exit(
        _run_process(
            time_gte=time_gte,
            time_lte=time_lte,
            min_risk=min_risk,
            max_chains=max_chains,
            max_chain_size=max_chain_size,
            dry_run=dry_run,
            no_elasticsearch=no_elasticsearch,
            no_neo4j=no_neo4j,
            as_json=as_json,
            verbose=verbose,
        )
    )


@app.command()
def show_attack_chain(
    chain_id: Optional[str] = typer.Option(None, "--chain-id", "-c", help="Show this chain; default: the newest chain with at least --min-size events"),
    min_size: int = typer.Option(3, "--min-size", help="Smallest chain to pick as the sample"),
    as_json: bool = typer.Option(False, "--json", help="Print the chain as JSON on stdout"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose logging"),
):
    """Display an attack chain from Neo4j"""
    raise typer.Exit(_run_show(chain_id=chain_id, min_size=min_size, as_json=as_json, verbose=verbose))


@app.command()
def list_chains(
    limit: int = typer.Option(20, "--limit", "-n", help="How many chains to list, newest first"),
    min_size: int = typer.Option(1, "--min-size", help="Only chains with at least this many events"),
    min_risk: int = typer.Option(0, "--min-risk", help="Only chains whose highest risk score is at least this"),
    as_json: bool = typer.Option(False, "--json", help="Print the chains as JSON on stdout"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose logging"),
):
    """List the attack chains stored in Neo4j"""
    raise typer.Exit(_run_list(limit=limit, min_size=min_size, min_risk=min_risk, as_json=as_json, verbose=verbose))


@app.command()
def export_graphs(
    out: Optional[str] = typer.Option(None, "--out", "-o", help="File to write: one graph sample (JSON) per line"),
    limit: int = typer.Option(1000, "--limit", "-n", help="Export at most this many chains, newest first"),
    min_size: int = typer.Option(2, "--min-size", help="Only chains with at least this many events"),
    min_risk: int = typer.Option(0, "--min-risk", help="Only chains whose highest risk score is at least this"),
    overwrite: bool = typer.Option(False, "--overwrite", help="Replace the file if it exists"),
    as_json: bool = typer.Option(False, "--json", help="Print the summary as JSON on stdout"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose logging"),
):
    """Export the chains stored in Neo4j as graph samples (JSON lines) for training graph neural networks"""
    raise typer.Exit(
        _run_export(out=out, limit=limit, min_size=min_size, min_risk=min_risk, overwrite=overwrite, as_json=as_json, verbose=verbose)
    )


@app.command()
def config():
    """Display current configuration"""
    raise typer.Exit(_run_config())


@app.command()
def schema(
    action: str = typer.Argument("status", help="Action: status, init"),
    target: str = typer.Option("neo4j", "--target", "-t", help="What to manage: neo4j, elastic (the index template of the chains) or all"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show detailed schema information"),
):
    """
    Manage the database schema: Neo4j indexes and constraints, and the Elasticsearch index template

    Actions:
      status  Show current schema status (default); exits 1 when something is missing
      init    Create what is missing (idempotent - safe to run multiple times)
    """
    raise typer.Exit(_run_schema(action=action, target=target, verbose=verbose))


@app.command()
def check(
    time_gte: Optional[str] = typer.Option(None, "--from", help="Start of the window the alerts are counted in; default: TIME_RANGE_GTE"),
    time_lte: Optional[str] = typer.Option(None, "--to", help="End of that window; default: TIME_RANGE_LTE"),
    min_risk: Optional[int] = typer.Option(None, "--min-risk", help="Minimum risk score, 0-100; default: MIN_RISK_SCORE"),
    as_json: bool = typer.Option(False, "--json", help="Print the report as JSON on stdout"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose logging"),
):
    """Check that Elasticsearch and Neo4j are reachable and ready; exits 1 when they are not"""
    raise typer.Exit(_run_check(time_gte=time_gte, time_lte=time_lte, min_risk=min_risk, as_json=as_json, verbose=verbose))


if __name__ == "__main__":
    app()
    
