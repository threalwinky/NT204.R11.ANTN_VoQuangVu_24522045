import pytest

from modules.alert.manager import AlertManager


@pytest.mark.parametrize("priority, severity", [
    (1, "CRITICAL"), (2, "HIGH"), (3, "MEDIUM"), (4, "LOW"),
    (None, "LOW"), (99, "LOW"),
])
def test_tc02_default_priority_mapping(priority, severity):
    result = AlertManager().create({
        "timestamp": 1000, "sid": 42, "msg": "observed",
        "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2", "priority": priority,
    })
    assert result.alert.severity == severity


def test_tc02_configured_mapping_and_fallback():
    manager = AlertManager({2: "CRITICAL"}, default_severity="MEDIUM")
    event = {
        "timestamp": 1000, "sid": 42, "msg": "observed",
        "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2",
    }
    assert manager.create(event | {"priority": 2}).alert.severity == "CRITICAL"
    assert manager.create(event).alert.severity == "MEDIUM"
