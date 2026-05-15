"""Known-vector tests for the Mettle protocol implementation.

These vectors come from on-air captures of the real Mettle phone app
driving a TLX2C, plus the driver's own first-known-good outputs. Any
implementation that matches all of these is byte-compatible with the
official app.

No BLE hardware needed — pure encode/decode round-trips.
"""

from __future__ import annotations

import pytest

from mettle import pc1
from mettle.packet import (
    FeatureType,
    HEAD_MOBILE,
    Mode,
    build_packet,
    cct_feature,
    decode_packet,
    gel_feature,
    hsi_feature,
    rgb_to_hsi,
)
from mettle.broadcast import MettleBroadcaster


# ---------------------------------------------------------------------------
# PC1 cipher — round-trip and key sanity
# ---------------------------------------------------------------------------


def test_pc1_key_starts_with_changzhou():
    """First 8 bytes of the universal key spell 'ChAnGzHo'."""
    assert pc1.KEY[:8] == b"ChAnGzHo"
    assert len(pc1.KEY) == 16


def test_pc1_roundtrip_simple():
    plaintext = b"hello-mettle"
    ct = pc1.encrypt(plaintext)
    assert ct != plaintext
    assert pc1.decrypt(ct) == plaintext


def test_pc1_roundtrip_full_packet():
    # The shape of a real Mettle packet (HEAD + MIDDLE + LOOP + CZMT04).
    plaintext = bytes.fromhex("4F656102000001435A4D543034")
    ct = pc1.encrypt(plaintext)
    assert pc1.decrypt(ct) == plaintext


# ---------------------------------------------------------------------------
# Packet-level vectors — bit-exact against the spec's §9 samples
# ---------------------------------------------------------------------------


def test_rgb_red_channel_4_loop1_matches_capture():
    """Spec §9: RGB red, channel 4, loop_index=1 → known ciphertext."""
    ct = build_packet(
        channel=4,
        mode=Mode.ALL,
        feature_type=FeatureType.HSI,
        feature_bytes=hsi_feature(0, 100, 100),
        loop_index=1,
    )
    assert ct.hex() == "3cfdbb7bd64cb9449706b85d19b964ef"


def test_power_off_channel_4_loop1_first_six_bytes():
    """The first 6 ciphertext bytes are the encrypted reversed-password.

    They depend on channel only, not on loop_index or feature — so a power-
    off command on channel 4 starts with the same `3cfdbb7bd64c` prefix as
    the RGB red command. This is the channel-fingerprint described in §3.
    """
    ct = build_packet(
        channel=4,
        mode=Mode.ALL,
        feature_type=FeatureType.CCT,
        feature_bytes=cct_feature(0),
        loop_index=1,
    )
    assert ct[:6].hex() == "3cfdbb7bd64c"


def test_phone_orange_capture_decodes():
    """A real on-air capture from the Mettle phone app, channel 4."""
    # The on-air bytes after `02 01 01 11 ff 3a 3a`.
    ciphertext = bytes.fromhex("3cfdbb7bd64cbfac7e47e0c8ea46")
    plaintext = decode_packet(ciphertext)
    assert plaintext.startswith(HEAD_MOBILE)
    # Password tail must be the channel-4 password.
    assert plaintext.endswith(b"CZMT04")


# ---------------------------------------------------------------------------
# AD wrapper — Flags + ManufacturerData layout
# ---------------------------------------------------------------------------


def test_wrap_ad_rgb_red_matches_spec():
    """Spec §9: on-air AD bytes for RGB red on channel 4, loop_index=1."""
    ct = build_packet(
        channel=4, mode=Mode.ALL, feature_type=FeatureType.HSI,
        feature_bytes=hsi_feature(0, 100, 100), loop_index=1,
    )
    ad = MettleBroadcaster._wrap_ad(ct)
    assert ad.hex() == "02010113ff3a3a3cfdbb7bd64cb9449706b85d19b964ef"


def test_wrap_ad_flags_byte_is_0x01_not_0x06():
    """Must be 0x01 (LE Limited Discoverable) — NOT 0x06. The tube filters
    on this exact value; getting it wrong is silent failure."""
    ad = MettleBroadcaster._wrap_ad(b"\x00" * 4)
    assert ad[:3] == b"\x02\x01\x01"


def test_wrap_ad_company_id_is_little_endian_3a3a():
    """Manufacturer-Data company ID = 0x3A3A, on-wire = '3A 3A' (palindrome
    so endianness is indistinguishable — but we still pack as little-
    endian to make the intent clear)."""
    ad = MettleBroadcaster._wrap_ad(b"X")
    # length=4, type=0xFF, company_lo=0x3A, company_hi=0x3A, payload=0x58
    assert ad[3:] == b"\x04\xff\x3a\x3aX"


# ---------------------------------------------------------------------------
# Feature byte encoders
# ---------------------------------------------------------------------------


def test_cct_feature_power_only():
    assert cct_feature(0) == b"\x00"
    assert cct_feature(100) == b"\x64"
    assert cct_feature(50) == b"\x32"
    # Clamp out-of-range without exploding.
    assert cct_feature(150) == b"\x64"
    assert cct_feature(-10) == b"\x00"


def test_cct_feature_with_kelvin():
    # Spec §5.1 worked examples.
    assert cct_feature(100, kelvin=5600).hex() == "6495"  # 149 = (5600-2000)/50 + 77
    assert cct_feature(100, kelvin=3200).hex() == "6465"  # 101 = (3200-2000)/50 + 77


def test_cct_feature_rejects_kelvin_out_of_range():
    with pytest.raises(ValueError):
        cct_feature(50, kelvin=1500)
    with pytest.raises(ValueError):
        cct_feature(50, kelvin=15000)


def test_hsi_feature_layout():
    # RGB red → H=0, S=100, I=100 → [intensity, saturation, hue_hi, hue_lo]
    assert hsi_feature(0, 100, 100).hex() == "64640000"
    # 50%-bright magenta → H=300, S=100, I=50 → 0x012C = 300
    assert hsi_feature(300, 100, 50).hex() == "3264012c"
    # hue=360 special case — rolls over to (0,0).
    assert hsi_feature(360, 100, 100).hex() == "64640000"


def test_hsi_feature_zero_sentinel_remap():
    # hue=213 collides with the wire-level ZERO_SENTINEL and is remapped
    # to 361 internally by the Java reference. Verify our port does too.
    assert hsi_feature(213, 100, 100).hex() == "64640169"   # 0x0169 = 361


def test_gel_feature():
    assert gel_feature(100, 0) == b"\x64\x00"
    assert gel_feature(80, 12) == b"\x50\x0c"
    # Clamps gel_num to 0..47.
    assert gel_feature(100, 99) == b"\x64\x2f"


def test_rgb_to_hsi_pure_colors():
    assert rgb_to_hsi(255, 0, 0) == (0, 100, 100)
    assert rgb_to_hsi(0, 255, 0) == (120, 100, 100)
    assert rgb_to_hsi(0, 0, 255) == (240, 100, 100)
    assert rgb_to_hsi(0, 0, 0) == (0, 0, 0)
    assert rgb_to_hsi(255, 255, 255) == (0, 0, 100)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


def test_build_packet_rejects_bad_channel():
    with pytest.raises(ValueError):
        build_packet(
            channel=100, mode=Mode.ALL, feature_type=FeatureType.CCT,
            feature_bytes=cct_feature(0), loop_index=1,
        )


def test_build_packet_rejects_bad_loop_index():
    for bad in (0, 33, -1):
        with pytest.raises(ValueError):
            build_packet(
                channel=4, mode=Mode.ALL, feature_type=FeatureType.CCT,
                feature_bytes=cct_feature(0), loop_index=bad,
            )
