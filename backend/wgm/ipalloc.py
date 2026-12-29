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


def networks(allowed_ips: str) -> list:
    out = []
    for part in (allowed_ips or "").split(","):
        part = part.strip()
        if part:
            try:
                out.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                continue
    return out


def owner(ip: str, owned: list[tuple[object, str]]) -> str | None:
    a = ipaddress.ip_address(ip)
    for net, who in owned:
        if a in net:
            return who
    return None


def next_free_excluding(start: str, end: str, owned: list[tuple[object, str]]) -> str | None:
    cur, last = ipaddress.ip_address(start), ipaddress.ip_address(end)
    while cur <= last:
        if not any(cur in net for net, _ in owned):
            return str(cur)
        cur += 1
    return None
