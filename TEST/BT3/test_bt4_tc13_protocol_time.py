from modules.alert.manager import AlertManager
from modules.alert.repository import AlertRepository
from modules.report.generator import ReportGenerator


def test_tc13_protocols_and_utc_hours_count_alert_groups(tmp_path, bt4_detection):
    manager = AlertManager(aggregation_window=60)
    with AlertRepository(tmp_path / "alerts.sqlite3") as repository:
        events = (
            bt4_detection(timestamp=3599),
            bt4_detection(timestamp=3600),
            bt4_detection(timestamp=3600, sid=43, transport_protocol="UDP", application_protocol="DNS"),
            bt4_detection(timestamp=3610, sid=44, application_protocol=None),
        )
        for event in events:
            manager.process(event, repository)
        report = ReportGenerator(repository).generate(0, 7200)

    assert report["total_alerts"] == 3
    assert report["total_count"] == 4
    assert report["transport_protocols"] == {"TCP": 2, "UDP": 1}
    assert report["application_protocols"] == {"DNS": 1, "HTTP": 1, "UNKNOWN": 1}
    assert report["alerts_per_hour"] == {
        "1970-01-01T00:00:00Z": 1, "1970-01-01T01:00:00Z": 2,
    }
