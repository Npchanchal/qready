"""Guards network scans against SSRF when qready runs as a shared service.

The CLI scans anything the operator asks for. The hosted API refuses private, loopback,
link-local and metadata addresses unless QREADY_ALLOW_PRIVATE=1.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket

_HOST_RX = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


class TargetNotAllowed(ValueError):
    pass


def private_allowed() -> bool:
    return os.environ.get("QREADY_ALLOW_PRIVATE", "1" if os.environ.get("QREADY_MODE") != "api"
                          else "0") == "1"


def check_target(host: str, *, allow_private: bool | None = None) -> None:
    if not host or not _HOST_RX.match(host):
        raise TargetNotAllowed(f"Invalid host: {host!r}")
    if allow_private is None:
        allow_private = private_allowed()
    if allow_private:
        return
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise TargetNotAllowed(f"Cannot resolve {host}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            raise TargetNotAllowed(f"{host} resolves to a non-public address ({ip})")
