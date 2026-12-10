"""Optional live capture (disabled by default; isolated, authorised lab networks only)."""
from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger("nids.live")


class LiveCaptureError(Exception):
    """Raised when capture cannot start (permissions, interface, platform)."""


def capture_packets(interface: str, duration: int, max_packets: int) -> list[Any]:
    """Blocking, bounded capture. sniff() stops at `timeout` or `count`, so no thread is left running."""
    from scapy.sendrecv import sniff

    logger.info("Live capture start: iface=%s duration=%ss max_packets=%s", interface, duration, max_packets)
    try:
        packets = sniff(iface=interface, timeout=duration, count=max_packets, store=True)
    except PermissionError as exc:
        raise LiveCaptureError("Insufficient privileges: grant CAP_NET_RAW (or run as root) in a lab VM") from exc
    except OSError as exc:
        raise LiveCaptureError(f"Cannot capture on '{interface}': {exc}") from exc
    logger.info("Live capture finished: %d packets", len(packets))
    return list(packets)
