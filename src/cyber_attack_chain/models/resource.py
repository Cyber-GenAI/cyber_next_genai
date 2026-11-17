"""
Resources an alert refers to: the host, process, user, file and network flow.

Identity rules (how the ``id`` URIs are built) live in ``transformers.elastic_to_sepses``;
the classes here only carry values.  Property names follow the SEPSes log vocabulary where
the project has mapped one; the mapping is the project's own convention.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cyber_attack_chain.models.base import SEPSesEntity, compact

__all__ = ["SEPSesFile", "SEPSesHost", "SEPSesNetworkFlow", "SEPSesProcess", "SEPSesUser"]


@dataclass
class SEPSesHost(SEPSesEntity):
    """
    A monitored machine (``sepses:Host``).

    ``host_id`` is Elastic's ``host.id``, ``hostname`` its ``host.name``.  A machine has
    several addresses, so they are kept as a list (``ips``); ``ip`` is the first one.
    """

    hostname: Optional[str] = None
    host_id: Optional[str] = None
    ips: List[str] = field(default_factory=list)
    labels: List[str] = field(default_factory=list)

    @property
    def ip(self) -> Optional[str]:
        return self.ips[0] if self.ips else None

    def to_dict(self) -> Dict[str, Any]:
        d = super().to_dict()
        d.update(
            compact(
                {
                    "hostname": self.hostname,
                    "hostId": self.host_id,
                    "ip": self.ip,
                    "ips": self.ips,
                    "labels": self.labels,
                }
            )
        )
        return d


@dataclass
class SEPSesProcess(SEPSesEntity):
    """
    A process instance (``sepses:Process``).

    ``entity_id`` is Elastic's ``process.entity_id``, which stays unique when the operating
    system reuses a PID.  ``parent_id`` is the URI of the parent's node, known whenever the
    alert names the parent's ``entity_id``.
    """

    entity_id: Optional[str] = None
    pid: Optional[int] = None
    name: Optional[str] = None
    executable: Optional[str] = None
    command_line: Optional[str] = None
    parent_entity_id: Optional[str] = None
    parent_pid: Optional[int] = None
    parent_name: Optional[str] = None
    parent_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = super().to_dict()
        d.update(
            compact(
                {
                    "entityId": self.entity_id,
                    "pid": self.pid,
                    "name": self.name,
                    "executable": self.executable,
                    "commandLine": self.command_line,
                    "parentEntityId": self.parent_entity_id,
                    "parentPid": self.parent_pid,
                    "parentName": self.parent_name,
                    "parentId": self.parent_id,
                }
            )
        )
        return d


@dataclass
class SEPSesUser(SEPSesEntity):
    """An account (``sepses:User``): ``user.name``, ``user.domain`` and ``user.id``."""

    username: Optional[str] = None
    domain: Optional[str] = None
    user_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = super().to_dict()
        d.update(compact({"username": self.username, "domain": self.domain, "userId": self.user_id}))
        return d


@dataclass
class SEPSesFile(SEPSesEntity):
    """A file (``sepses:File``) with whatever hashes the sensor reported."""

    path: Optional[str] = None
    name: Optional[str] = None
    hash_md5: Optional[str] = None
    hash_sha1: Optional[str] = None
    hash_sha256: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = super().to_dict()
        d.update(
            compact(
                {
                    "path": self.path,
                    "name": self.name,
                    "hashMd5": self.hash_md5,
                    "hashSha1": self.hash_sha1,
                    "hashSha256": self.hash_sha256,
                }
            )
        )
        return d


@dataclass
class SEPSesNetworkFlow(SEPSesEntity):
    """
    The connection an alert describes (``sepses:NetworkFlow``).

    ``transport`` is ``network.transport`` (tcp, udp), ``protocol`` the application
    protocol ``network.protocol`` (http, dns).
    """

    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    transport: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = super().to_dict()
        d.update(
            compact(
                {
                    "srcIp": self.src_ip,
                    "srcPort": self.src_port,
                    "dstIp": self.dst_ip,
                    "dstPort": self.dst_port,
                    "protocol": self.protocol,
                    "transport": self.transport,
                }
            )
        )
        return d
