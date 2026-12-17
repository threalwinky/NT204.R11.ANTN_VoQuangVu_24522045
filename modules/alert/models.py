from dataclasses import dataclass
from typing import Literal


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: str
    timestamp: float
    sid: int
    message: str
    severity: str
    src_ip: str
    dst_ip: str
    protocol: str
    application_protocol: str | None
    flow_id: str | None
    classtype: str | None
    priority: int | None
    src_port: int | None
    dst_port: int | None
    first_seen: float
    last_seen: float
    count: int = 1


@dataclass(frozen=True, slots=True)
class AlertResult:
    status: Literal["accepted", "rejected", "suppressed"]
    alert: Alert | None = None
    reason: str | None = None
