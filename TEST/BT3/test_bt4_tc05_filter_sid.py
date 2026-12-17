from modules.alert.manager import AlertManager
from modules.alert.repository import AlertRepository


def test_tc05_suppressed_sid_never_enters_repository(tmp_path, bt4_detection):
    path = tmp_path / "alerts.sqlite3"
    manager = AlertManager(suppressed_sids=[42])
    with AlertRepository(path) as repository:
        suppressed = manager.process(bt4_detection(sid=42, priority=1), repository)
        accepted = manager.process(bt4_detection(sid=43, priority=1), repository)
        assert suppressed.status == "suppressed"
        assert "SID" in suppressed.reason

    with AlertRepository(path, read_only=True) as repository:
        assert repository.query() == [accepted.alert]
