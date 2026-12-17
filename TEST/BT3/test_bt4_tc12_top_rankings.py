from modules.alert.manager import AlertManager
from modules.alert.repository import AlertRepository
from modules.report.generator import ReportGenerator


def test_tc12_ranks_sids_classtypes_and_ips_with_top_n(tmp_path, bt4_detection):
    data = (
        (43, "B", "192.0.2.2", "198.51.100.1"),
        (43, "A", "192.0.2.1", "198.51.100.1"),
        (42, "A", "192.0.2.1", "198.51.100.2"),
        (42, "B", "192.0.2.1", "198.51.100.3"),
        (44, "C", "192.0.2.4", "198.51.100.2"),
    )
    manager = AlertManager()
    with AlertRepository(tmp_path / "alerts.sqlite3") as repository:
        for sid, classtype, source, destination in data:
            manager.process(bt4_detection(
                sid=sid, classtype=classtype, src_ip=source, dst_ip=destination,
            ), repository)
        report = ReportGenerator(repository, top_n=2).generate(1000, 2000)

    assert report["top_sids"] == [{"value": 42, "count": 2}, {"value": 43, "count": 2}]
    assert report["top_classtypes"] == [{"value": "A", "count": 2}, {"value": "B", "count": 2}]
    assert report["top_source_ips"] == [
        {"value": "192.0.2.1", "count": 3}, {"value": "192.0.2.2", "count": 1},
    ]
    assert report["top_destination_ips"] == [
        {"value": "198.51.100.1", "count": 2}, {"value": "198.51.100.2", "count": 2},
    ]
