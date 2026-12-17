from modules.alert.manager import AlertManager
from modules.alert.repository import AlertRepository


def test_tc04_filters_below_minimum_severity_before_storage(tmp_path, bt4_detection):
    manager = AlertManager(minimum_severity="HIGH")
    with AlertRepository(tmp_path / "alerts.sqlite3") as repository:
        rejected = manager.process(bt4_detection(priority=3), repository)
        at_minimum = manager.process(bt4_detection(priority=2), repository)
        above_minimum = manager.process(bt4_detection(priority=1), repository)
        assert rejected.status == "suppressed"
        assert "severity" in rejected.reason
        assert at_minimum.status == above_minimum.status == "accepted"
        assert {alert.alert_id for alert in repository.query()} == {
            at_minimum.alert.alert_id, above_minimum.alert.alert_id,
        }
