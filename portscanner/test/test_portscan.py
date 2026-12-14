from portscan import parse_ports, scan_ports
import argparse
import pytest
import socket

# --- تست‌های parse_ports ---
def test_parse_ports_valid_input():
    port = "22"
    result = parse_ports(port)
    assert 22 in result

    port = "22,54"
    result = parse_ports(port)
    assert 22 in result and 54 in result

    port = "22-54"
    result = parse_ports(port)
    assert 22 in result and 54 in result and 30 in result

    port = "23,22-54"
    result = parse_ports(port)
    assert 22 in result and 54 in result and 23 in result

def test_parse_ports_invalid_input():

    port = "abc"
    with pytest.raises(argparse.ArgumentTypeError):
        parse_ports(port)

    port = "54-22"
    with pytest.raises(argparse.ArgumentTypeError):
        parse_ports(port)

    port = "65536"
    with pytest.raises(argparse.ArgumentTypeError):
        parse_ports(port)

# --- تست‌های scan_ports ---
def test_scan_ports():

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        sort_of_ports = set()
        port = s.getsockname()[1]
        try:
            port_name = socket.getservbyport(port, "tcp")
        except OSError:
            port_name = "unknown"
        sort_of_ports.add(port)
        result = scan_ports("127.0.0.1", sort_of_ports, 0.5)
        assert (port, port_name) in result["open"]
