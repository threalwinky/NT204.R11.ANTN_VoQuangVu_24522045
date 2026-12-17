import pytest

from modules.alert.manager import AlertManager
from modules.alert.repository import AlertRepository


@pytest.mark.parametrize("outside_at", [1060, 1100])
def test_tc08_event_at_or_after_window_end_opens_new_group(tmp_path, bt4_detection, outside_at):
    manager = AlertManager(aggregation_window=60)
    with AlertRepository(tmp_path / "alerts.sqlite3") as repository:
        first = manager.process(bt4_detection(timestamp=1000), repository).alert
        manager.process(bt4_detection(timestamp=1059), repository)
        outside = manager.process(bt4_detection(timestamp=outside_at), repository).alert
        assert first.alert_id != outside.alert_id
        assert outside.first_seen == outside.last_seen == outside_at
        assert [alert.count for alert in repository.query()] == [2, 1]
