from modules.alert.manager import AlertManager
from modules.alert.repository import AlertRepository
from modules.report.generator import ReportGenerator


def test_tc11_severity_totals_distinguish_groups_from_event_counts(tmp_path, bt4_detection):
    manager = AlertManager(aggregation_window=60)
    with AlertRepository(tmp_path / "alerts.sqlite3") as repository:
        for event in (
            bt4_detection(timestamp=999, sid=41),
            bt4_detection(timestamp=1000),
            bt4_detection(timestamp=1005),
            bt4_detection(timestamp=1010, sid=43, priority=1),
            bt4_detection(timestamp=1020, sid=44, priority=2),
            bt4_detection(timestamp=1030, sid=45, priority=4),
        ):
            manager.process(event, repository)

        report = ReportGenerator(repository).generate(1000, 1030)
        assert report["total_alerts"] == 3
        assert report["total_count"] == 4
        assert report["severity"] == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 0}


def test_tc11_empty_range_returns_zero_totals(tmp_path):
    path = tmp_path / "not-created.sqlite3"
    with AlertRepository(path, read_only=True) as repository:
        report = ReportGenerator(repository).generate(1000, 2000)
    assert report["total_alerts"] == report["total_count"] == 0
    assert not any(report["severity"].values())
    assert report["period"] == {
        "from": "1970-01-01T00:16:40Z", "to": "1970-01-01T00:33:20Z",
    }
    assert not path.exists()
