from collections.abc import Iterable, Mapping
from ipaddress import ip_address
from math import isfinite
from uuid import uuid4

from ..engine.detection import DetectionEvent
from .models import SEVERITIES, Alert, AlertResult
from .repository import AlertRepository


DEFAULT_PRIORITY_SEVERITY = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
MAX_TIMESTAMP = 253402300800  # Exclusive upper bound for UTC year 9999.


def required_text(fields: Mapping[str, object], name: str) -> str:
    value = fields.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a nonempty string")
    return value.strip()


def optional_text(fields: Mapping[str, object], name: str) -> str | None:
    value = fields.get(name)
    if value is not None and not isinstance(value, str):
        raise ValueError(f"{name} must be a string or null")
    return (value.strip() or None) if value is not None else None


def normalized_ip(fields: Mapping[str, object], name: str) -> str:
    value = required_text(fields, name)
    try:
        return str(ip_address(value))
    except ValueError as error:
        raise ValueError(f"{name} must be a valid IP address") from error


def optional_port(fields: Mapping[str, object], name: str) -> int | None:
    value = fields.get(name)
    if value is not None and (type(value) is not int or not 0 <= value <= 65535):
        raise ValueError(f"{name} must be a port number or null")
    return value


def positive_window(value: object) -> float:
    if type(value) in (int, float):
        try:
            window = float(value)
        except OverflowError:
            pass
        else:
            if isfinite(window) and window > 0:
                return window
    raise ValueError("aggregation window must be a positive finite number")


class AlertManager:
    def __init__(
        self,
        priority_severity: Mapping[int, str] | None = None,
        *,
        default_severity: str = "LOW",
        minimum_severity: str = "LOW",
        suppressed_sids: Iterable[int] = (),
        aggregation_window: float | None = None,
    ) -> None:
        mapping = DEFAULT_PRIORITY_SEVERITY if priority_severity is None else priority_severity
        for priority, severity in mapping.items():
            if type(priority) is not int or priority < 1 or severity not in SEVERITIES:
                raise ValueError("priority mapping must use positive integers and known severities")
        if default_severity not in SEVERITIES:
            raise ValueError("default_severity must be a known severity")
        if minimum_severity not in SEVERITIES:
            raise ValueError("minimum_severity must be a known severity")
        suppressed_sids = tuple(suppressed_sids)
        if any(type(sid) is not int or not 0 < sid < 2**63 for sid in suppressed_sids):
            raise ValueError("suppressed_sids must contain positive 64-bit integers")
        self.aggregation_window = (
            positive_window(aggregation_window) if aggregation_window is not None else None
        )
        self.minimum_severity = minimum_severity
        self.suppressed_sids = frozenset(suppressed_sids)
        self.priority_severity = dict(mapping)
        self.default_severity = default_severity

    def create(self, event: DetectionEvent | Mapping[str, object]) -> AlertResult:
        if isinstance(event, DetectionEvent):
            fields = event.to_dict()
        elif isinstance(event, Mapping):
            fields = event
        else:
            return AlertResult("rejected", reason="expected a DetectionEvent or mapping")

        try:
            raw_timestamp = fields.get("timestamp")
            if type(raw_timestamp) not in (int, float) or not 0 <= raw_timestamp < MAX_TIMESTAMP:
                raise ValueError("timestamp must be a valid Unix timestamp")
            timestamp = float(raw_timestamp)

            sid = fields.get("sid")
            if type(sid) is not int or not 0 < sid < 2**63:
                raise ValueError("sid must be a positive 64-bit integer")

            priority = fields.get("priority")
            if priority is not None and (type(priority) is not int or not -(2**63) <= priority < 2**63):
                raise ValueError("priority must be a 64-bit integer or null")

            protocol_fields = (
                fields if "transport_protocol" in fields
                else {"transport_protocol": fields.get("protocol")}
            )
            protocol = optional_text(protocol_fields, "transport_protocol")
            application = optional_text(fields, "application_protocol")
            alert = Alert(
                alert_id=str(uuid4()),
                timestamp=timestamp,
                sid=sid,
                message=required_text(fields, "msg"),
                severity=self.priority_severity.get(priority, self.default_severity),
                src_ip=normalized_ip(fields, "src_ip"),
                dst_ip=normalized_ip(fields, "dst_ip"),
                protocol=protocol.upper() if protocol else "UNKNOWN",
                application_protocol=application.upper() if application else None,
                flow_id=optional_text(fields, "flow_id"),
                classtype=optional_text(fields, "classtype"),
                priority=priority,
                src_port=optional_port(fields, "src_port"),
                dst_port=optional_port(fields, "dst_port"),
                first_seen=timestamp,
                last_seen=timestamp,
            )
        except ValueError as error:
            return AlertResult("rejected", reason=str(error))
        return AlertResult("accepted", alert=alert)

    def process(
        self,
        event: DetectionEvent | Mapping[str, object],
        repository: AlertRepository,
    ) -> AlertResult:
        result = self.create(event)
        alert = result.alert
        if alert is None:
            return result
        if alert.sid in self.suppressed_sids:
            return AlertResult("suppressed", reason="SID is suppressed")
        if SEVERITIES.index(alert.severity) > SEVERITIES.index(self.minimum_severity):
            return AlertResult("suppressed", reason="severity is below the configured minimum")
        stored = repository.save(alert, aggregation_window=self.aggregation_window)
        return AlertResult("accepted", alert=stored)
