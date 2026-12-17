from scapy.layers.dns import DNS, DNSQR, DNSRR, DNSRRMX
from scapy.layers.inet import IP, UDP

from modules.core import parse_packet
from modules.detector import detect_application_protocol
from modules.models import NormalizedIDSEvent
from modules.parsers import (
    parse_dns_response,
    parse_ipv4,
    parse_udp,
)

packet = (
    IP(
        src="8.8.8.8",
        dst="192.168.1.10",
    )
    / UDP(
        sport=53,
        dport=53000,
    )
    / DNS(
        id=1234,
        qr=1,
        qd=DNSQR(
            qname="example.com",
            qtype="A",
        ),
        an=DNSRR(
            rrname="example.com",
            type="A",
            ttl=300,
            rdata="93.184.216.34",
        ),
    )
)

event = NormalizedIDSEvent(
    packet_id=1,
    timestamp=1234567890.0,
)

parse_ipv4(packet, event)
parse_udp(packet, event)
detect_application_protocol(packet, event)
parse_dns_response(packet, event)

answer = event.application_data["answer"]

print(event.to_dict())
print(answer)

def test_dns_response_parser():
    assert event.application_protocol == "DNS"
    assert event.application_data["type"] == "response"
    assert answer["name"] == "example.com"
    assert answer["record_type"] == "A"
    assert answer["record_type_code"] == 1
    assert answer["ttl"] == 300
    assert answer["data"] == "93.184.216.34"


def test_dns_mx_response_parser():
    packet = (
        IP(src="192.0.2.53", dst="192.0.2.10")
        / UDP(sport=53, dport=53000)
        / DNS(
            qr=1,
            qd=DNSQR(qname="example.test", qtype="MX"),
            an=DNSRRMX(
                rrname="example.test",
                ttl=300,
                preference=10,
                exchange="mail.example.test",
            ),
        )
    )

    event = parse_packet(IP(bytes(packet)), packet_id=1)

    assert event.application_protocol == "DNS"
    assert event.preprocess_status == "valid"
    assert event.application_data["type"] == "response"
    assert event.application_data["answer"] == {
        "name": "example.test",
        "normalized_name": "example.test",
        "record_type": "MX",
        "record_type_code": 15,
        "ttl": 300,
        "data": "mail.example.test",
        "preference": 10,
    }
