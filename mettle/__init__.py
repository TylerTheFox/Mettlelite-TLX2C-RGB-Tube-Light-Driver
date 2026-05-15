"""mettle — standalone driver for Mettle BLE stage lights.

Public surface:

    from mettle import MettleBroadcaster

`packet` and `pc1` are exposed for users who want to construct or decode
Mettle broadcasts without using the bundled mgmt-socket emitter (e.g. to
ship the bytes through a different transport, or to write a sniffer).
"""

from __future__ import annotations

from . import packet, pc1
from .broadcast import MettleBroadcaster
from .packet import (
    MANUFACTURER_ID,
    FeatureType,
    Mode,
    build_packet,
    cct_feature,
    decode_packet,
    gel_feature,
    hsi_feature,
    rgb_to_hsi,
)

__all__ = [
    "MettleBroadcaster",
    "MANUFACTURER_ID",
    "Mode",
    "FeatureType",
    "build_packet",
    "decode_packet",
    "cct_feature",
    "hsi_feature",
    "gel_feature",
    "rgb_to_hsi",
    "packet",
    "pc1",
]

__version__ = "0.1.0"
