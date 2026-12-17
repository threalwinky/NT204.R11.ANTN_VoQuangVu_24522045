from uuid import UUID

from modules.alert.manager import AlertManager
from modules.engine.detection import DetectionEvent


def test_tc01_valid_detection_becomes_normalized_alert_with_unique_id():
    event = DetectionEvent(
        timestamp=1000,
        packet_id=1,
        sid=42,
        rev=1,
        msg="  observed HTTP  ",
        src_ip="2001:0db8::1",
        dst_ip="192.0.2.2",
        src_port=43210,
        dst_port=80,
        network_protocol="IPv6",
        transport_protocol="tcp",
        application_protocol=" http ",
        flow_id=" flow-1 ",
        matched_info={},
        priority=2,
        classtype="web-application-activity",
    )
    manager = AlertManager()
    result = manager.create(event)
    alert = result.alert
    assert result.status == "accepted"
    assert alert.alert_id == str(UUID(alert.alert_id))
    assert manager.create(event).alert.alert_id != alert.alert_id
    assert (alert.timestamp, alert.first_seen, alert.last_seen, alert.count) == (
        1000.0, 1000.0, 1000.0, 1,
    )
    assert (alert.sid, alert.message, alert.severity) == (42, "observed HTTP", "HIGH")
    assert (alert.src_ip, alert.dst_ip, alert.src_port, alert.dst_port) == (
        "2001:db8::1", "192.0.2.2", 43210, 80,
    )
    assert (alert.protocol, alert.application_protocol, alert.flow_id) == (
        "TCP", "HTTP", "flow-1",
    )
