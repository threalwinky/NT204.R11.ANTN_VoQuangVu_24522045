from modules.alert.manager import AlertManager
from modules.alert.repository import AlertRepository


def test_tc10_combines_time_and_alert_filters(tmp_path, bt4_detection):
    manager = AlertManager()
    path = tmp_path / "alerts.sqlite3"
    events = [
        bt4_detection(timestamp=999),
        bt4_detection(timestamp=1000),
        bt4_detection(timestamp=1001, sid=43),
        bt4_detection(timestamp=1002, priority=1),
        bt4_detection(timestamp=1003, src_ip="192.0.2.3"),
        bt4_detection(timestamp=1004, dst_ip="192.0.2.4"),
        bt4_detection(timestamp=1005),
    ]
    with AlertRepository(path) as repository:
        stored = [repository.save(manager.create(event).alert) for event in events]

    with AlertRepository(path, read_only=True) as repository:
        assert repository.query(start=1000, end=1005) == stored[1:6]
        assert repository.query(severity="CRITICAL") == [stored[3]]
        assert repository.query(sid=43) == [stored[2]]
        assert repository.query(src_ip="192.0.2.3") == [stored[4]]
        assert repository.query(dst_ip="192.0.2.4") == [stored[5]]
        assert repository.query(
            start=1000, end=1005, severity="HIGH", sid=42,
            src_ip="192.0.2.1", dst_ip="192.0.2.2",
        ) == [stored[1]]
        assert repository.query(start=1006) == []
