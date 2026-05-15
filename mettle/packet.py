"""Mettle broadcast packet construction.

Wraps the PC1 cipher in the higher-level packet structure used by the
Mettle phone app:

    plaintext = HEAD (2 bytes)           — Head.MOBILE = [0x4F, 0x65]
              + MIDDLE (varies)          — mode/type/group/feature bytes
              + LOOP_INDEX (1 byte)      — sequence counter, 1..32 then wraps
              + PASSWORD (6 bytes)       — "CZMT" + 2-digit channel

    reversed  = plaintext[::-1]          — byte-reversed before encryption
    ciphertext = PC1.encrypt(reversed)

The 9..16+ byte ciphertext is then placed in a BLE manufacturer-data field
with company ID 0x3A3A and broadcast as a legacy ADV_NONCONN_IND
advertisement preceded by a Flags AD section (value 0x01 — see
docs/protocol.md §2).

Reference: cn.mettlecorp.smartlight.broadcast.{Broadcast, ControlBroadcast}

This module has no external dependencies (uses only `pc1` from this
package) and is safe to vendor into other projects.
"""

from __future__ import annotations

from enum import IntEnum
from typing import Optional

from . import pc1


# ---------------------------------------------------------------------------
# Constants from the decompiled Java
# ---------------------------------------------------------------------------

MANUFACTURER_ID = 0x3A3A   # 14906 — unregistered/placeholder vendor ID

HEAD_MOBILE = bytes([0x4F, 0x65])       # phone (or this driver) → light
HEAD_LIGHT = bytes([0xB1, 0x7D])        # light → phone (status; we don't emit)
HEAD_HANDSHAKE = bytes([0x2A, 0xC8])    # handshake / pairing

CONTROL_FLAG = 0x60                      # `96` in the Java source


class Mode(IntEnum):
    """Already pre-shifted to occupy the high bits of the first MIDDLE byte."""

    ALL = 0          # broadcast to every light on the channel
    RESERVE = 1 << 3  # 8 — reserved, unused
    SINGLE = 2 << 3   # 16 — address a single fixture by serial
    GROUP = 3 << 3    # 24 — address a sub-group; INTVALUE carries group index


class FeatureType(IntEnum):
    RESERVE_A = 0
    CCT = 1           # color temperature + brightness (also acts as "power")
    HSI = 2           # hue/saturation/intensity (used for RGB via conversion)
    RGBW = 3          # rare; unused on TLX2 line
    GEL = 4           # built-in gel filter preset (0..47)
    EFX = 5           # built-in effects
    PIXEL = 6         # per-pixel addressing (TLX panels)


ZERO_SENTINEL = 213    # Broadcast.ZERO — reserved value, see hue_feature note


# ---------------------------------------------------------------------------
# Packet assembly
# ---------------------------------------------------------------------------


def _format_channel(channel: int) -> bytes:
    """`channel=4` → `b'CZMT04'`. Matches Util.toTwoDigits + 'CZMT' prefix."""
    if not 0 <= channel <= 99:
        raise ValueError(f"channel out of range (must be 0..99): {channel}")
    return f"CZMT{channel:02d}".encode("ascii")


def _build_middle(
    mode: Mode,
    feature_type: FeatureType,
    feature_bytes: bytes,
    intvalue: int = 0,
    package_number: int = 0,
) -> bytes:
    """Mirror of `ControlBroadcast.setMiddleContent`.

      middle[0] = mode.value | CONTROL_FLAG | feature.type
      middle[1] = (package_number << 4) | (feature_len + 1)
      middle[2] = intvalue   (group selector when mode == GROUP, else 0)
      middle[3..] = feature data
    """
    if not 0 <= intvalue <= 255:
        raise ValueError("intvalue out of byte range")
    if len(feature_bytes) > 14:
        raise ValueError("feature payload too long for one packet")
    return bytes([
        (mode | CONTROL_FLAG | feature_type) & 0xFF,
        ((package_number << 4) | (len(feature_bytes) + 1)) & 0xFF,
        intvalue & 0xFF,
    ]) + bytes(feature_bytes)


def build_packet(
    channel: int,
    mode: Mode,
    feature_type: FeatureType,
    feature_bytes: bytes,
    loop_index: int,
    *,
    intvalue: int = 0,
    head: bytes = HEAD_MOBILE,
) -> bytes:
    """Build the encrypted on-the-wire ciphertext for one Mettle command.

    Result bytes go directly into a BLE manufacturer-data field under
    company ID MANUFACTURER_ID (0x3A3A). The caller wraps that in the
    on-air Flags + ManufacturerData AD structure (see broadcast.py).
    """
    if head not in (HEAD_MOBILE, HEAD_LIGHT, HEAD_HANDSHAKE):
        raise ValueError(f"unrecognized head: {head.hex()}")
    if not 1 <= loop_index <= 32:
        raise ValueError(f"loop_index must be in 1..32, got {loop_index}")

    middle = _build_middle(mode, feature_type, feature_bytes, intvalue=intvalue)
    password = _format_channel(channel)

    if head == HEAD_MOBILE:
        plaintext = head + middle + bytes([loop_index]) + password
    else:
        # Light → phone status broadcasts omit loop_index (we don't emit
        # these; included so decode_packet() can round-trip them).
        plaintext = head + middle + password

    reversed_plain = plaintext[::-1]
    return pc1.encrypt(reversed_plain)


def decode_packet(ciphertext: bytes) -> bytes:
    """Decrypt and reverse a captured Mettle broadcast back to its plaintext.

    Useful for sniffing the phone app's broadcasts to learn the on-air
    plaintext, debug a new feature, or build a channel scanner.
    """
    return pc1.decrypt(ciphertext)[::-1]


# ---------------------------------------------------------------------------
# Feature byte builders (mirror the Java Feature subclasses)
# ---------------------------------------------------------------------------


def cct_feature(power_pct: int, kelvin: Optional[int] = None) -> bytes:
    """CCT feature bytes (1 or 2 byte payload).

    power_pct: 0..100 (0 = OFF). 213 sentinel is reserved for the light side.
    kelvin:    optional 2000..12000 Kelvin. Converted to the protocol's
               adv-CCT encoding: (kelvin - 2000) // 50 + 77.
    """
    power_pct = max(0, min(100, int(power_pct)))
    if kelvin is None:
        return bytes([power_pct])
    if not 2000 <= kelvin <= 12000:
        raise ValueError(f"kelvin out of supported range (2000..12000): {kelvin}")
    adv_cct = ((kelvin - 2000) // 50) + 77
    return bytes([power_pct, adv_cct & 0xFF])


def hsi_feature(hue: int, saturation: int, intensity: int) -> bytes:
    """HSI feature bytes — 4 bytes: [intensity, saturation, hue_hi, hue_lo].

    hue:        0..360 (360 maps to 0,0; 213 is sentinel-remapped to 361)
    saturation: 0..100
    intensity:  0..100
    """
    intensity = max(0, min(100, int(intensity)))
    saturation = max(0, min(100, int(saturation)))
    hue = int(hue) % 361
    if hue == 360:
        hue_bytes = bytes([0, 0])
    else:
        # Java remaps 213 → 361 to avoid collision with the ZERO sentinel.
        h = 361 if hue == ZERO_SENTINEL else hue
        hue_bytes = bytes([(h >> 8) & 0xFF, h & 0xFF])
    return bytes([intensity, saturation]) + hue_bytes


def gel_feature(power_pct: int, gel_num: int) -> bytes:
    """Gel filter feature — 2 bytes: [power, gel#]."""
    power_pct = max(0, min(100, int(power_pct)))
    gel_num = max(0, min(47, int(gel_num)))    # Java: 48 gels (0..47)
    return bytes([power_pct, gel_num])


def rgb_to_hsi(r: int, g: int, b: int) -> tuple[int, int, int]:
    """Standard RGB → HSV with V→I, H→0..360, S→0..100, I→0..100."""
    rf, gf, bf = r / 255.0, g / 255.0, b / 255.0
    cmax = max(rf, gf, bf)
    cmin = min(rf, gf, bf)
    delta = cmax - cmin
    if delta == 0:
        hue = 0.0
    elif cmax == rf:
        hue = 60.0 * (((gf - bf) / delta) % 6)
    elif cmax == gf:
        hue = 60.0 * (((bf - rf) / delta) + 2)
    else:
        hue = 60.0 * (((rf - gf) / delta) + 4)
    sat = 0.0 if cmax == 0 else (delta / cmax) * 100
    inten = cmax * 100
    return int(round(hue)) % 360, int(round(sat)), int(round(inten))
