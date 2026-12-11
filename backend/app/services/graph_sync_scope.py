"""Resolve scan targets to inventory asset values for incremental graph sync."""

import ipaddress
from urllib.parse import urlparse


def graph_asset_values_for_hosts(values) -> list[str]:
    """Include hostnames and exact URLs that may identify scanned assets."""
    asset_values = set()
    for value in values:
        text = str(value or "").strip()
        if not text:
            continue
        if "://" in text:
            asset_values.add(text)
        try:
            ipaddress.ip_address(text)
            host = text
        except ValueError:
            try:
                host = urlparse(text if "://" in text else f"//{text}").hostname
            except ValueError:
                continue
        if host:
            asset_values.add(host.lower().rstrip("."))
    return sorted(asset_values)
