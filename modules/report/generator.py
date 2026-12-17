from collections import Counter

from ..alert.formatting import utc_iso
from ..alert.models import SEVERITIES
from ..alert.repository import AlertRepository


class ReportGenerator:
    def __init__(self, repository: AlertRepository) -> None:
        self.repository = repository

    def generate(self, start: float, end: float) -> dict:
        if not start < end:
            raise ValueError("report start must be earlier than report end")

        alerts = self.repository.query(start=start, end=end)
        severity = Counter(alert.severity for alert in alerts)
        return {
            "period": {"from": utc_iso(start), "to": utc_iso(end)},
            "total_alerts": len(alerts),
            "total_count": sum(alert.count for alert in alerts),
            "severity": {level: severity[level] for level in SEVERITIES},
        }
