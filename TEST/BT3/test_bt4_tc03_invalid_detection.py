import pytest

from modules.alert.manager import AlertManager


@pytest.mark.parametrize("field, invalid", [
    ("timestamp", None),
    ("timestamp", float("nan")),
    ("timestamp", 10**500),
    ("sid", True),
    ("sid", 2**63),
    ("msg", ""),
    ("src_ip", "invalid"),
    ("dst_ip", None),
    ("application_protocol", 7),
    ("src_port", 65536),
])
def test_tc03_rejects_invalid_fields(field, invalid):
    event = {
        "timestamp": 1000, "sid": 42, "msg": "observed",
        "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2",
    }
    result = AlertManager().create(event | {field: invalid})
    assert result.status == "rejected"
    assert result.alert is None
    assert field in result.reason


def test_tc03_missing_detection_input():
    result = AlertManager().create(None)
    assert result.status == "rejected"
    assert result.reason
