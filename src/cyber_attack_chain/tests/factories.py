"""Synthetic Elastic Security alert hits shared by the tests."""
import copy
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

T0 = datetime(2026, 10, 1, 10, 0, tzinfo=timezone.utc)

HOST_IPS = {"h1": "10.0.0.1", "h2": "10.0.0.2", "h3": "10.0.0.3"}


def minutes(n: float) -> timedelta:
    return timedelta(minutes=n)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_alert(
    doc_id: str,
    ts: datetime,
    *,
    host: str = "h1",
    host_ips: Optional[List[str]] = None,
    user: Optional[str] = "alice",
    entity_id: Optional[str] = None,
    parent_id: Optional[str] = None,
    ancestry: Optional[List[str]] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    risk: int = 50,
    tactic: Optional[str] = "TA0002",
    original_time: Optional[datetime] = None,
    source_event: str = "evt-1",
) -> Dict[str, Any]:
    """Alert hit shaped like a ``.alerts-security.alerts-*`` document (nested ECS + flat kibana.*)."""
    ips = host_ips if host_ips is not None else [HOST_IPS.get(host, "10.9.9.9")]
    source: Dict[str, Any] = {
        "@timestamp": iso(ts),
        "host": {"id": f"id-{host}", "name": host, "ip": ips},
        "kibana.alert.risk_score": risk,
        "kibana.alert.rule.name": f"rule-{doc_id}",
        "kibana.alert.rule.threat": (
            [
                {
                    "framework": "MITRE ATT&CK",
                    "tactic": {"id": tactic, "name": tactic},
                    "technique": [{"id": "T0000", "name": "technique"}],
                }
            ]
            if tactic
            else []
        ),
        "kibana.alert.ancestors": [{"id": source_event, "type": "event", "depth": 0}],
    }
    if user:
        source["user"] = {"name": user}
    process: Dict[str, Any] = {}
    if entity_id:
        process["entity_id"] = entity_id
    if parent_id:
        process["parent"] = {"entity_id": parent_id}
    if ancestry:
        process["Ext"] = {"ancestry": ancestry}
    if process:
        source["process"] = process
    if src_ip:
        source["source"] = {"ip": src_ip}
    if dst_ip:
        source["destination"] = {"ip": dst_ip}
    if original_time:
        source["kibana.alert.original_time"] = iso(original_time)
    return {"_id": doc_id, "_source": source}


def ids(chain) -> List[str]:
    """Alert ids of a chain, in the order the chain returns them."""
    return [hit["_id"] for hit in chain.hits]


def alert(doc_id, ts, source=None, **kwargs):
    """A factory alert with extra ``_source`` content merged in (top-level keys are replaced)."""
    hit = make_alert(doc_id, ts, **kwargs)
    hit["_source"].update(copy.deepcopy(source or {}))
    return hit


def threat(tactic_id, tactic_name, *techniques):
    """One ``kibana.alert.rule.threat`` entry; a technique is ``(id, name[, [(sub_id, sub_name), ...]])``."""
    return {
        "framework": "MITRE ATT&CK",
        "tactic": {"id": tactic_id, "name": tactic_name},
        "technique": [
            {
                "id": tid,
                "name": tname,
                "subtechnique": [{"id": sid, "name": sname} for sid, sname in (subs[0] if subs else [])],
            }
            for tid, tname, *subs in techniques
        ],
    }


def process_fields(entity_id, pid, name, parent=None, parent_pid=None, parent_name=None, ancestry=None, command_line=None):
    body = {"entity_id": entity_id, "pid": pid, "name": name, "executable": "C:\\bin\\" + name}
    if command_line:
        body["command_line"] = command_line
    if parent:
        body["parent"] = {"entity_id": parent, "pid": parent_pid, "name": parent_name}
    if ancestry:
        body["Ext"] = {"ancestry": ancestry}
    return body


def scenario():
    """
    Phishing on h1 (cmd -> powershell -> net) and a lateral step to h2, with a stub parent (PX,
    which never raised an alert), one file, two network flows and four distinct techniques.
    """
    return [
        alert(
            "a1", T0, host="h1", user="alice", risk=21,
            source={
                "process": process_fields("P1", 10, "cmd.exe", parent="PX", parent_pid=1, parent_name="explorer.exe"),
                "kibana.alert.rule.threat": [
                    threat("TA0001", "Initial Access", ("T1566", "Phishing", [("T1566.001", "Spearphishing Attachment")]))
                ],
            },
        ),
        alert(
            "a2", T0 + minutes(1), host="h1", user="alice", risk=47,
            source={
                "process": process_fields(
                    "P2", 20, "powershell.exe", parent="P1", parent_pid=10, parent_name="cmd.exe",
                    ancestry=["P1"], command_line="powershell -enc AAAA",
                ),
                "file": {"path": "C:\\Users\\alice\\evil.ps1", "name": "evil.ps1", "hash": {"sha256": "ab" * 32}},
                "kibana.alert.rule.threat": [
                    threat("TA0002", "Execution", ("T1059", "Command and Scripting Interpreter", [("T1059.001", "PowerShell")]))
                ],
            },
        ),
        alert(
            "a3", T0 + minutes(3), host="h1", user="alice", risk=73,
            source={
                "process": process_fields("P3", 30, "net.exe", parent="P2", parent_pid=20, parent_name="powershell.exe", ancestry=["P2", "P1"]),
                "destination": {"ip": "10.0.0.2", "port": 445},
                "network": {"transport": "tcp", "protocol": "smb"},
                "kibana.alert.rule.threat": [
                    threat("TA0008", "Lateral Movement", ("T1021", "Remote Services", [("T1021.002", "SMB/Windows Admin Shares")]))
                ],
            },
        ),
        alert(
            "a4", T0 + minutes(4), host="h2", user="bob", risk=0,
            source={
                "process": process_fields("Q1", 99, "svchost.exe"),
                "source": {"ip": "10.0.0.1", "port": 50123},
                "network": {"transport": "tcp"},
                "kibana.alert.rule.threat": [threat("", "Persistence", ("T1547", "Boot or Logon Autostart Execution"))],
            },
        ),
    ]


def buckets_of(hits, **config):
    """Chains the correlator builds from ``hits``, as the buckets the Elasticsearch client returns."""
    from cyber_attack_chain.correlation.chain_correlator import AttackChainCorrelator, CorrelationConfig

    config.setdefault("min_chain_size", 1)
    chains, _ = AttackChainCorrelator(CorrelationConfig(**config)).correlate(hits)
    return [chain.to_bucket() for chain in chains]


def incident(tag, host, minute, alerts=2):
    """``alerts`` alerts of one process lineage on ``host``: a chain of their own, unrelated to any other incident."""
    return [
        make_alert(
            f"{tag}{n}", T0 + minutes(minute + n), host=host, host_ips=[f"10.1.0.{ord(tag)}"], user=f"user-{tag}",
            entity_id=f"{tag}-P{n}", parent_id=f"{tag}-P{n - 1}" if n else None, risk=30 + n,
        )
        for n in range(alerts)
    ]


def three_chains():
    return buckets_of(incident("x", "hx", 0) + incident("y", "hy", 30) + incident("z", "hz", 60))


def chain_id(bucket):
    return f"chain-{bucket['key']}"


# ---- what GraphQueryService reads back from Neo4j (shared by the graph-service and CLI tests)
GRAPH_HEADER = {
    "chainId": "chain-abc", "size": 3, "totalSize": 3, "truncated": False, "maxRiskScore": 73, "weakOnly": False,
    "strongLinks": 2, "method": "entity_time", "firstTimestamp": "2026-10-01T10:00:00Z",
    "lastTimestamp": "2026-10-01T10:04:00Z", "tactics": ["TA0001", "TA0002"], "hosts": ["h1"], "users": ["alice"],
}


def graph_event(position, **fields):
    """One row of the chain-events query."""
    base = {
        "position": position, "eventId": f"ev-{position}", "timestamp": f"2026-10-01T10:0{position}:00Z",
        "ruleName": f"rule-{position}", "severity": "high", "riskScore": 50, "hostname": "h1",
        "processName": "cmd.exe", "commandLine": None, "username": "alice", "ttps": [],
    }
    base.update(fields)
    return base


def graph_rows(chain_id="chain-abc"):
    """
    What ``GraphQueryService.get_chain_graph`` returns for a chain of three events on two hosts:
    ev-0 (low, 10:00) phishes, ev-1 (high, 10:30) runs PowerShell below a parent process that raised
    no alert of its own, ev-2 (no risk, no severity, 11:00) moves laterally to host-2.
    """
    return {
        "chain": {
            "chainId": chain_id, "size": 3, "totalSize": 3, "truncated": False, "maxRiskScore": 73,
            "strongLinks": 2, "weakOnly": False, "firstTimestamp": "2026-10-01T10:00:00Z",
            "lastTimestamp": "2026-10-01T11:00:00Z", "tactics": ["TA0001", "TA0002"],
        },
        "events": [
            {"id": "ev-0", "position": 0, "timestamp": "2026-10-01T10:00:00Z", "riskScore": 21, "severity": "low"},
            {"id": "ev-1", "position": 1, "timestamp": "2026-10-01T10:30:00Z", "riskScore": 73, "severity": "high"},
            {"id": "ev-2", "position": 2, "timestamp": "2026-10-01T11:00:00Z", "riskScore": None, "severity": None},
        ],
        "resources": [
            {"eventId": "ev-0", "relationship": "HAS_HOST", "id": "host-1", "ipCount": 2},
            {"eventId": "ev-0", "relationship": "HAS_PROCESS", "id": "proc-a", "hasCommandLine": True},
            {"eventId": "ev-0", "relationship": "HAS_USER", "id": "user-1", "hasDomain": True},
            {"eventId": "ev-1", "relationship": "HAS_HOST", "id": "host-1", "ipCount": 2},
            {"eventId": "ev-1", "relationship": "HAS_PROCESS", "id": "proc-b", "hasCommandLine": True},
            {"eventId": "ev-1", "relationship": "HAS_FILE", "id": "file-1", "hasPath": True, "hasHash": False},
            {"eventId": "ev-2", "relationship": "HAS_HOST", "id": "host-2", "ipCount": 1},
            {"eventId": "ev-2", "relationship": "HAS_NETWORK_FLOW", "id": "flow-1", "dstPort": 445},
        ],
        "parents": [
            {"parentId": "proc-root", "childId": "proc-a", "parentHasCommandLine": False},
            {"parentId": "proc-a", "childId": "proc-b", "parentHasCommandLine": True},
        ],
        "eventTechniques": [
            {"eventId": "ev-0", "id": "T1566", "isSubtechnique": False, "tacticIds": ["TA0001"]},
            {"eventId": "ev-1", "id": "T1059", "isSubtechnique": False, "tacticIds": ["TA0002", "TA0011"]},
            {"eventId": "ev-1", "id": "T1059.001", "isSubtechnique": True, "tacticIds": ["TA0002"]},
        ],
        "techniques": [
            {"id": "T1059", "tacticId": "TA0002", "tacticRank": 3, "parentId": None},
            {"id": "T1059", "tacticId": "TA0011", "tacticRank": 11, "parentId": None},
            {"id": "T1059.001", "tacticId": "TA0002", "tacticRank": 3, "parentId": "T1059"},
            {"id": "T1566", "tacticId": "TA0001", "tacticRank": 2, "parentId": None},
        ],
        "sequence": [
            {"source": "ev-0", "target": "ev-1", "relationship": "PRECEDES", "reason": None, "step": 0},
            {"source": "ev-1", "target": "ev-2", "relationship": "PRECEDES", "reason": None, "step": 1},
            {"source": "ev-0", "target": "ev-1", "relationship": "CORRELATED_WITH", "reason": "lineage", "step": None},
            {"source": "ev-1", "target": "ev-2", "relationship": "CORRELATED_WITH", "reason": "lateral", "step": None},
            {"source": "ev-0", "target": "ev-2", "relationship": "CORRELATED_WITH", "reason": "host_session", "step": None},
        ],
    }
