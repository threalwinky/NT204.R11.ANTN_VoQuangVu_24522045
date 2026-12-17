from concurrent.futures import ThreadPoolExecutor

from modules.alert.manager import AlertManager
from modules.alert.repository import AlertRepository


def test_tc07_aggregates_in_window_and_preserves_first_and_last_seen(tmp_path, bt4_detection):
    path = tmp_path / "alerts.sqlite3"
    manager = AlertManager(aggregation_window=60)
    with AlertRepository(path) as repository:
        first = manager.process(bt4_detection(timestamp=1000), repository).alert
        latest = manager.process(bt4_detection(timestamp=1059), repository).alert
        late_arrival = manager.process(bt4_detection(timestamp=1020), repository).alert
        assert first.alert_id == latest.alert_id == late_arrival.alert_id
        assert late_arrival.first_seen == 1000
        assert late_arrival.last_seen == 1059
        assert late_arrival.count == 3

    with AlertRepository(path, read_only=True) as repository:
        assert repository.query() == [late_arrival]


def test_tc07_concurrent_updates_keep_one_group_and_all_events(tmp_path, bt4_detection):
    path = tmp_path / "alerts.sqlite3"
    manager = AlertManager(aggregation_window=60)
    with AlertRepository(path) as repository:
        manager.process(bt4_detection(timestamp=1000), repository)

    def process(timestamp):
        with AlertRepository(path) as repository:
            result = manager.process(bt4_detection(timestamp=timestamp), repository)
            assert result.status == "accepted"

    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(process, range(1001, 1013)))

    with AlertRepository(path, read_only=True) as repository:
        alert, = repository.query()
        assert (alert.first_seen, alert.last_seen, alert.count) == (1000, 1012, 13)
