import pytest

from modules.alert.manager import AlertManager
from modules.alert.repository import AlertRepository


@pytest.mark.parametrize("changed_key", [
    {"sid": 43}, {"src_ip": "192.0.2.3"}, {"dst_ip": "192.0.2.4"},
])
def test_tc06_different_keys_create_independent_groups(tmp_path, bt4_detection, changed_key):
    manager = AlertManager(aggregation_window=60)
    with AlertRepository(tmp_path / "alerts.sqlite3") as repository:
        first = manager.process(bt4_detection(), repository).alert
        other = manager.process(bt4_detection(**changed_key), repository).alert
        assert first.alert_id != other.alert_id
        assert len(repository.query()) == 2
        assert first.count == other.count == 1


def test_tc06_disabled_aggregation_stores_identical_events_separately(tmp_path, bt4_detection):
    manager = AlertManager()
    with AlertRepository(tmp_path / "alerts.sqlite3") as repository:
        first = manager.process(bt4_detection(), repository).alert
        second = manager.process(bt4_detection(), repository).alert
        assert first.alert_id != second.alert_id
        assert [alert.count for alert in repository.query()] == [1, 1]
