"""Conservative keys for inventory observations, independent of audit IDs."""
from __future__ import annotations

import hashlib
import re


def normalize_mac(value: object) -> str | None:
    """Return a unicast EUI-48 value, or no usable link-layer observation."""
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    if re.fullmatch(r"[0-9a-f]{12}", text):
        compact = text
    elif re.fullmatch(r"[0-9a-f]{2}(?P<separator>[:-])(?:[0-9a-f]{2}(?P=separator)){4}[0-9a-f]{2}", text):
        compact = re.sub(r"[:-]", "", text)
    elif re.fullmatch(r"(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}", text):
        compact = text.replace(".", "")
    else:
        return None
    if compact == "000000000000" or int(compact[:2], 16) & 1:
        return None
    return ":".join(compact[index:index + 2] for index in range(0, 12, 2))


def inventory_id(address: str, mac: object = None) -> str:
    """Keep the legacy IP-only ID and distinguish observed MACs at that address."""
    normalized = normalize_mac(mac)
    identity = f"{address}\0{normalized}" if normalized else address
    return "asset-" + hashlib.sha256(identity.encode()).hexdigest()[:20]
