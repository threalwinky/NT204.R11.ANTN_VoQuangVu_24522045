import json


def format_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def format_text(report: dict) -> str:
    period = report["period"]
    lines = [
        "IDS SECURITY REPORT",
        f"Period (UTC): {period['from']} -> {period['to']}",
        f"Total alerts: {report['total_alerts']}",
        f"Total detections (sum of alert counts): {report['total_count']}",
    ]
    for title, key in (
        ("Severity", "severity"),
        ("Transport protocols", "transport_protocols"),
        ("Application protocols", "application_protocols"),
        ("Alerts per hour (UTC)", "alerts_per_hour"),
    ):
        items = ", ".join(f"{name} ({count})" for name, count in report[key].items())
        lines.append(f"{title}: {items or 'none'}")

    for title, key in (
        ("Top SIDs", "top_sids"),
        ("Top classtypes", "top_classtypes"),
        ("Top source IPs", "top_source_ips"),
        ("Top destination IPs", "top_destination_ips"),
    ):
        items = ", ".join(f"{entry['value']} ({entry['count']})" for entry in report[key])
        lines.append(f"{title}: {items or 'none'}")

    return "\n".join(lines) + "\n"
