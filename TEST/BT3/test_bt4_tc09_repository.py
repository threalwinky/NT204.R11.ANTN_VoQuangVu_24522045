from modules.alert.manager import AlertManager
from modules.alert.repository import AlertRepository


def test_tc09_alert_survives_reopening_repository(tmp_path, bt4_detection):
    storage = tmp_path / "nested" / "alerts.sqlite3"
    alert = AlertManager().create(bt4_detection()).alert
    with AlertRepository(storage) as repository:
        repository.save(alert)

    with AlertRepository(storage, read_only=True) as repository:
        assert repository.get(alert.alert_id) == alert
        assert repository.get("missing") is None
        assert repository.get(alert.alert_id).application_protocol == "HTTP"
