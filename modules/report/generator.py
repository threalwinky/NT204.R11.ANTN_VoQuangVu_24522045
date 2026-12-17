from collections import Counter
from collections.abc import Iterable

from ..alert.formatting import utc_iso
from ..alert.models import SEVERITIES
from ..alert.repository import AlertRepository


def rank_by_count(values: Iterable[int] | Iterable[str], top_n: int) -> list[dict]:
    counts = Counter(values)
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [{"value": value, "count": count} for value, count in ordered[:top_n]]


class ReportGenerator:
    def __init__(self, repository: AlertRepository, *, top_n: int = 10) -> None:
        if type(top_n) is not int or top_n < 1:
            raise ValueError("top_n must be a positive integer")
        self.repository = repository
        self.top_n = top_n

    def generate(self, start: float, end: float) -> dict:
        if not start < end:
            raise ValueError("report start must be earlier than report end")

        alerts = self.repository.query(start=start, end=end)
        severity = Counter(alert.severity for alert in alerts)
        transport = Counter(alert.protocol for alert in alerts)
        application = Counter(alert.application_protocol or "UNKNOWN" for alert in alerts)
        per_hour = Counter(utc_iso(int(alert.first_seen // 3600) * 3600) for alert in alerts)
        return {
            "period": {"from": utc_iso(start), "to": utc_iso(end)},
            "total_alerts": len(alerts),
            "total_count": sum(alert.count for alert in alerts),
            "severity": {level: severity[level] for level in SEVERITIES},
            "top_sids": rank_by_count((alert.sid for alert in alerts), self.top_n),
            "top_classtypes": rank_by_count(
                (alert.classtype or "UNCLASSIFIED" for alert in alerts), self.top_n,
            ),
            "top_source_ips": rank_by_count((alert.src_ip for alert in alerts), self.top_n),
            "top_destination_ips": rank_by_count((alert.dst_ip for alert in alerts), self.top_n),
            "transport_protocols": dict(sorted(transport.items())),
            "application_protocols": dict(sorted(application.items())),
            "alerts_per_hour": dict(sorted(per_hour.items())),
        }
