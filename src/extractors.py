from __future__ import annotations

import ipaddress
import re

from src.models import IoCType

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+\.?$"
)
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


def defang_and_normalize(indicator: str) -> str:
    value = indicator.strip()
    value = re.sub(r"^hxxps?://", "", value, flags=re.IGNORECASE)
    value = value.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    value = value.split("/")[0].strip().lower()
    return value


def is_private_or_reserved_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def classify_ioc(normalized: str) -> IoCType:
    try:
        addr = ipaddress.ip_address(normalized)
        return IoCType.IPV4 if addr.version == 4 else IoCType.IPV6
    except ValueError:
        pass

    if _MD5_RE.match(normalized):
        return IoCType.MD5
    if _SHA1_RE.match(normalized):
        return IoCType.SHA1
    if _SHA256_RE.match(normalized):
        return IoCType.SHA256
    if _DOMAIN_RE.match(normalized):
        return IoCType.DOMAIN
    return IoCType.UNKNOWN
