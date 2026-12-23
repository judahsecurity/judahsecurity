"""Embedded IPv4 (mapped, NAT64, 6to4) and carrier-grade NAT never count as public."""

import ipaddress

import pytest

from probe_sandbox import egress


@pytest.mark.parametrize("address, public", [
    ("93.184.216.34", True),
    ("100.64.1.1", False),                  # carrier-grade NAT
    ("::ffff:169.254.169.254", False),      # IPv4-mapped metadata
    ("64:ff9b::7f00:1", False),             # NAT64 loopback
    ("64:ff9b::5db8:d822", False),          # NAT64 prefix itself is reserved
    ("2002:7f00:1::1", False),              # 6to4 loopback
    ("2606:4700::1111", True),
])
def test_public_addresses(address, public):
    assert egress._public(ipaddress.ip_address(address)) is public
