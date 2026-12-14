import ipaddress

# Addresses inside an organization's own network. The documentation ranges
# (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are deliberately NOT listed:
# we treat them as "the internet" in the simulator.
_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)


def _parse(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if value is None:
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def is_internal_ip(value: str | None) -> bool:
    """True for private, loopback and link-local addresses."""
    address = _parse(value)
    return address is not None and any(address in network for network in _INTERNAL_NETWORKS)


def is_public_ip(value: str | None) -> bool:
    """True only for addresses routable on the public internet (safe to ask third parties about)."""
    address = _parse(value)
    return address is not None and address.is_global