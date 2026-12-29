from __future__ import annotations

import ipaddress
from collections.abc import Iterable


def first_host(allowed_ips: str) -> str | None:
    for part in allowed_ips.split(","):
        part = part.strip()
        if not part:
            continue
        net = ipaddress.ip_network(part, strict=False)
        if net.num_addresses == 1:
            return str(net.network_address)
    return None


def in_pool(ip: str, start: str, end: str) -> bool:
    a = ipaddress.ip_address(ip)
    return ipaddress.ip_address(start) <= a <= ipaddress.ip_address(end)


def next_free(start: str, end: str, used: Iterable[str]) -> str | None:
    taken = {ipaddress.ip_address(x) for x in used if x}
    cur = ipaddress.ip_address(start)
    last = ipaddress.ip_address(end)
    while cur <= last:
        if cur not in taken:
            return str(cur)
        cur += 1
    return None
