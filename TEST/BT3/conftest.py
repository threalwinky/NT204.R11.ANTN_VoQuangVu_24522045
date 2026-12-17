import pytest


@pytest.fixture
def bt4_detection():
    def make_event(**overrides):
        return {
            "timestamp": 1000,
            "sid": 42,
            "msg": "Observed HTTP request",
            "src_ip": "192.0.2.1",
            "dst_ip": "192.0.2.2",
            "src_port": 43210,
            "dst_port": 80,
            "transport_protocol": "TCP",
            "application_protocol": "HTTP",
            "flow_id": "flow-1",
            "classtype": "test-activity",
            "priority": 2,
        } | overrides
    return make_event
