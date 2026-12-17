from collections.abc import Iterable
from datetime import datetime, timezone

from .models import Alert


def utc_iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def format_alerts(alerts: Iterable[Alert]) -> str:
    lines = [
        f"{utc_iso(alert.first_seen)} {alert.severity} {alert.alert_id} "
        f"SID={alert.sid} {alert.src_ip} -> {alert.dst_ip} {alert.protocol} "
        f"count={alert.count} last_seen={utc_iso(alert.last_seen)} "
        f"{' '.join(alert.message.split())}"
        for alert in alerts
    ]
    return "\n".join(lines) + "\n" if lines else "No alerts found.\n"
