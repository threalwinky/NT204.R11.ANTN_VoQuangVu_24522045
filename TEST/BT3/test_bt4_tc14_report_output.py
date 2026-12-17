import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from modules.alert.repository import AlertRepository


PROJECT = Path(__file__).resolve().parents[2]


def run_cli(*arguments, check=True):
    return subprocess.run(
        [sys.executable, str(PROJECT / "main.py"), *map(str, arguments)],
        cwd=PROJECT,
        capture_output=True,
        text=True,
        timeout=15,
        check=check,
    )


def test_tc14_pcap_alert_export_and_reports_match_stored_alerts(tmp_path):
    config_path = tmp_path / "bt4.json"
    config_path.write_text(json.dumps({
        "storage": {"type": "sqlite", "path": "alerts.sqlite3"},
        "severity": {"minimum": "HIGH"},
        "filter": {"suppressed_sids": [1002]},
        "aggregation": {"enabled": True, "window_seconds": 60},
        "report": {"top_n": 1},
    }), encoding="utf-8")
    rule_path = tmp_path / "local.rules"
    rule_path.write_text(
        "\n".join(
            'alert tcp any any -> any 80 (msg:"HTTP observed"; content:"GET "; '
            f'sid:{sid}; rev:1; priority:{priority}; classtype:web-application-activity;)'
            for sid, priority in ((1001, 2), (1002, 1), (1003, 4))
        ) + "\n",
        encoding="utf-8",
    )
    pcap_path = tmp_path / "sample.pcap"
    start = datetime.fromisoformat("2026-11-01T00:00:00+00:00").timestamp()
    packets = []
    for offset in (0, 10, 60):
        packet = (
            Ether() / IP(src="192.0.2.1", dst="198.51.100.2")
            / TCP(sport=43210, dport=80, flags="PA")
            / Raw(load=b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
        )
        packet.time = start + offset
        packets.append(packet)
    wrpcap(str(pcap_path), packets)

    capture = run_cli(
        "--pcap", pcap_path, "--rules", rule_path,
        "--alert-config", config_path, "--detections-only",
    )
    detections = [json.loads(line) for line in capture.stdout.splitlines()]
    assert len(detections) == 9
    assert {record["record_type"] for record in detections} == {"detection"}
    assert {record["sid"] for record in detections} == {1001, 1002, 1003}
    assert "Reading from" in capture.stderr

    with AlertRepository(tmp_path / "alerts.sqlite3", read_only=True) as repository:
        stored = repository.query()
    assert [alert.sid for alert in stored] == [1001, 1001]
    assert [alert.count for alert in stored] == [2, 1]

    alert_file = tmp_path / "alerts.txt"
    run_cli("alerts", "--config", config_path, "--sid", 1001, "--output", alert_file)
    lines = alert_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(stored)
    assert "SID=1001" in lines[0] and "count=2" in lines[0]
    assert "count=1" in lines[1]

    report_args = (
        "report", "--config", config_path,
        "--from", "2026-11-01T07:00:00+07:00", "--to", "2026-11-02",
    )
    text = run_cli(*report_args, "--format", "text").stdout
    report_file = tmp_path / "report.json"
    run_cli(*report_args, "--format", "json", "--output", report_file)
    report = json.loads(report_file.read_text(encoding="utf-8"))

    assert report["period"] == {"from": "2026-11-01T00:00:00Z", "to": "2026-11-02T00:00:00Z"}
    assert report["total_alerts"] == len(stored)
    assert report["total_count"] == sum(alert.count for alert in stored)
    assert report["severity"] == {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 0, "LOW": 0}
    assert report["top_sids"] == [{"value": 1001, "count": 2}]
    assert report["top_classtypes"] == [{"value": "web-application-activity", "count": 2}]
    assert report["top_source_ips"] == [{"value": "192.0.2.1", "count": 2}]
    assert report["top_destination_ips"] == [{"value": "198.51.100.2", "count": 2}]
    assert report["transport_protocols"] == {"TCP": 2}
    assert report["application_protocols"] == {"HTTP": 2}
    assert report["alerts_per_hour"] == {"2026-11-01T00:00:00Z": 2}
    for expected in (
        "IDS SECURITY REPORT", "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z",
        "Total alerts: 2", "Total detections (sum of alert counts): 3", "HIGH (2)",
        "1001 (2)", "web-application-activity (2)", "192.0.2.1 (2)", "198.51.100.2 (2)",
        "TCP (2)", "HTTP (2)", "2026-11-01T00:00:00Z (2)",
    ):
        assert expected in text


def test_tc14_empty_and_invalid_periods_from_cli(tmp_path):
    config = tmp_path / "bt4.json"
    config.write_text('{"storage": {"path": "alerts.sqlite3"}}', encoding="utf-8")
    empty = run_cli(
        "report", "--config", config, "--from", "2026-11-01", "--to", "2026-11-02",
        "--format", "json",
    )
    report = json.loads(empty.stdout)
    assert report["total_alerts"] == report["total_count"] == 0
    assert report["alerts_per_hour"] == {}
    assert not (tmp_path / "alerts.sqlite3").exists()

    invalid = run_cli(
        "report", "--config", config, "--from", "2026-11-02", "--to", "2026-11-01",
        check=False,
    )
    assert invalid.returncode == 2
    assert "--from must be earlier than --to" in invalid.stderr
