"""MettleBroadcaster — send Mettle commands via the BlueZ mgmt socket.

The Mettle protocol requires a legacy ADV_NONCONN_IND advertisement with a
specific AD layout:

    02 01 01            — Flags AD, value 0x01 (LE Limited Discoverable Mode)
    LL FF 3A 3A <pl>    — Manufacturer Data, cid=0x3A3A, PC1-encrypted payload

BlueZ's high-level LEAdvertisement1 DBus API can't emit this shape (it
auto-injects BR/EDR-Not-Supported into the Flags byte, which the tube
filters out). The btmgmt CLI accepts the right bytes but hangs whenever
stdin/stdout aren't a TTY. So we talk the BlueZ mgmt protocol straight:
AF_BLUETOOTH/BTPROTO_HCI socket bound to HCI_CHANNEL_CONTROL, issuing
Add Advertising (opcode 0x003E) frames with raw AD bytes.

Required permission: CAP_NET_ADMIN. See README.md for the systemd recipe.

Linux only — macOS and Windows have no equivalent API exposing the
needed advertising primitives. See docs/protocol.md §10 for why.
"""

from __future__ import annotations

import asyncio
import ctypes
import ctypes.util
import os
import re
import socket
import struct
from typing import Optional

from .packet import (
    MANUFACTURER_ID,
    FeatureType,
    Mode,
    build_packet,
    cct_feature,
    gel_feature,
    hsi_feature,
    rgb_to_hsi,
)


# ---------------------------------------------------------------------------
# Linux mgmt socket constants and bind helper
# ---------------------------------------------------------------------------

AF_BLUETOOTH = 31
BTPROTO_HCI = 1
HCI_CHANNEL_CONTROL = 3
HCI_DEV_NONE = 0xFFFF

# mgmt opcodes (mgmt-api.txt in the bluez source tree)
MGMT_OP_ADD_ADVERTISING = 0x003E
MGMT_OP_REMOVE_ADVERTISING = 0x003F

# mgmt events
MGMT_EV_CMD_COMPLETE = 0x0001
MGMT_EV_CMD_STATUS = 0x0002

MGMT_STATUS_SUCCESS = 0x00

# AD constants — the on-air wrapper
AD_TYPE_FLAGS = 0x01
AD_TYPE_MANUFACTURER_DATA = 0xFF
# Flags value MUST be exactly 0x01 — LE Limited Discoverable Mode ONLY.
# BlueZ's auto-injection always OR's in 0x04 (BR/EDR Not Supported), which
# the tube filters out. This is why we bypass LEAdvertisement1.
FLAGS_LE_LIMITED_DISCOVERABLE = 0x01

# mgmt supports advertising instances 1..5 per controller; we always use 1
# so back-to-back commands replace rather than queue.
_ADV_INSTANCE = 1


class _SockaddrHCI(ctypes.Structure):
    """Linux sockaddr_hci — see <bluetooth/hci.h>."""

    _fields_ = (
        ("hci_family", ctypes.c_ushort),
        ("hci_dev", ctypes.c_ushort),
        ("hci_channel", ctypes.c_ushort),
    )


_libc = ctypes.CDLL(
    ctypes.util.find_library("c") or "libc.so.6", use_errno=True
)
_libc.bind.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint)
_libc.bind.restype = ctypes.c_int


def _bind_hci_control(sock_fd: int, dev: int = HCI_DEV_NONE) -> None:
    """Bind the given socket fd to HCI_CHANNEL_CONTROL (the mgmt channel).

    Python 3.13's stdlib socket.bind() for BTPROTO_HCI hardcodes the channel
    to HCI_CHANNEL_RAW. There's no path through it to HCI_CHANNEL_CONTROL,
    so we call libc's bind() directly with our own sockaddr_hci.
    """
    addr = _SockaddrHCI(
        hci_family=AF_BLUETOOTH,
        hci_dev=dev,
        hci_channel=HCI_CHANNEL_CONTROL,
    )
    rc = _libc.bind(sock_fd, ctypes.byref(addr), ctypes.sizeof(addr))
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def _adapter_index(name: str) -> int:
    """'hci0' -> 0, 'hci1' -> 1, etc."""
    m = re.match(r"^hci(\d+)$", name.strip(), re.IGNORECASE)
    if not m:
        raise ValueError(f"unrecognized adapter name {name!r}")
    return int(m.group(1))


# ---------------------------------------------------------------------------
# Broadcaster
# ---------------------------------------------------------------------------


class MettleBroadcaster:
    """Send commands to one or more Mettle lights sharing a channel.

    All fixtures configured on the same channel respond to the same
    broadcasts — that is the *only* grouping mechanism in the protocol.
    To split groups, assign distinct channels in the Mettle phone app.

    Parameters
    ----------
    channel : int
        0..99. Must match what you set on the fixture in the phone app.
    adapter : str, default "hci0"
        BlueZ adapter name. The Pi 3 B+'s onboard radio is sufficient —
        Mettle uses legacy BLE 4 advertising.
    duration_s : int, default 1
        How long BlueZ holds the advertisement on-air per command. 1 s
        gives multiple rotations across channels 37/38/39 and decode
        opportunities for the fixture. Larger values are fine; back-to-
        back commands transparently replace the active instance.

    Usage
    -----
    >>> async with MettleBroadcaster(channel=4) as light:
    ...     await light.set_rgb(255, 0, 0)
    ...     await asyncio.sleep(1)
    ...     await light.set_cct(5600, 100)
    ...     await asyncio.sleep(1)
    ...     await light.power_off()
    """

    # Hard cap on the round-trip; healthy Add Advertising completes in <50 ms.
    # Anything past this means the controller is wedged.
    _MGMT_TIMEOUT_S = 2.0

    def __init__(
        self,
        channel: int,
        *,
        adapter: str = "hci0",
        duration_s: int = 1,
    ) -> None:
        if not 0 <= channel <= 99:
            raise ValueError(f"channel out of range (0..99): {channel}")
        self.channel = channel
        self.adapter = adapter
        self._adapter_index = _adapter_index(adapter)
        self.duration_s = max(1, int(duration_s))
        # PC1 loop index, 1..32 then wraps — mirrors Broadcast.java.
        self._loop = 1
        self._sock: Optional[socket.socket] = None
        # Serialize per-instance — mgmt is a shared resource on the adapter.
        self._lock = asyncio.Lock()

    # ----- async context manager -----------------------------------------

    async def __aenter__(self) -> "MettleBroadcaster":
        await self.connect()
        return self

    async def __aexit__(self, *exc_info) -> None:
        await self.disconnect()

    # ----- lifecycle ------------------------------------------------------

    async def connect(self) -> None:
        """Open the BlueZ mgmt socket.

        Raises PermissionError if the process lacks CAP_NET_ADMIN. The
        socket stays open for the broadcaster's lifetime — opening it is
        a single syscall but doing it once saves the perm-check round trip
        on each command.
        """
        if self._sock is not None:
            return
        try:
            sock = socket.socket(AF_BLUETOOTH, socket.SOCK_RAW, BTPROTO_HCI)
            _bind_hci_control(sock.fileno())
            sock.setblocking(False)
        except OSError as exc:
            if exc.errno in (1, 13):  # EPERM, EACCES
                raise PermissionError(
                    "Opening the BlueZ mgmt socket requires CAP_NET_ADMIN. "
                    "Run as root, or set AmbientCapabilities=CAP_NET_ADMIN "
                    "under systemd. See README.md."
                ) from exc
            raise
        self._sock = sock

    async def disconnect(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    # ----- high-level commands -------------------------------------------

    async def power_off(self) -> None:
        """Turn the light off. Equivalent to set_brightness(0)."""
        await self._emit(Mode.ALL, FeatureType.CCT, cct_feature(0))

    async def set_brightness(
        self, percent: int, kelvin: Optional[int] = None
    ) -> None:
        """Set brightness (0..100). Pass kelvin to also set color temperature.

        `percent=0` turns the light off — there is no separate power command.
        """
        await self._emit(
            Mode.ALL, FeatureType.CCT, cct_feature(percent, kelvin)
        )

    async def set_cct(self, kelvin: int, brightness: int = 100) -> None:
        """Set white-mode color temperature (2000..12000 K) and brightness."""
        await self._emit(
            Mode.ALL, FeatureType.CCT, cct_feature(brightness, kelvin)
        )

    async def set_rgb(self, r: int, g: int, b: int) -> None:
        """Set color from 8-bit RGB. Converted to HSI internally."""
        if not (0 <= r <= 255 and 0 <= g <= 255 and 0 <= b <= 255):
            raise ValueError("r/g/b must each be in 0..255")
        h, s, i = rgb_to_hsi(r, g, b)
        await self._emit(Mode.ALL, FeatureType.HSI, hsi_feature(h, s, i))

    async def set_hsi(
        self, hue: int, saturation: int, intensity: int
    ) -> None:
        """Set color directly in HSI space.

        hue: 0..360 degrees, saturation: 0..100, intensity: 0..100.
        """
        await self._emit(
            Mode.ALL,
            FeatureType.HSI,
            hsi_feature(hue, saturation, intensity),
        )

    async def set_gel(self, gel_num: int, brightness: int = 100) -> None:
        """Apply one of the 48 built-in gel filter presets (0..47)."""
        await self._emit(
            Mode.ALL, FeatureType.GEL, gel_feature(brightness, gel_num)
        )

    # ----- internals ------------------------------------------------------

    async def _emit(
        self,
        mode: Mode,
        feature_type: FeatureType,
        feature_bytes: bytes,
    ) -> None:
        if self._sock is None:
            raise RuntimeError(
                "connect() first (or use 'async with MettleBroadcaster(...)')"
            )
        ciphertext = build_packet(
            channel=self.channel,
            mode=mode,
            feature_type=feature_type,
            feature_bytes=feature_bytes,
            loop_index=self._loop,
        )
        self._loop = (self._loop % 32) + 1
        ad_blob = self._wrap_ad(ciphertext)
        async with self._lock:
            await self._mgmt_add_advertising(ad_blob)

    @staticmethod
    def _wrap_ad(payload: bytes) -> bytes:
        """Wrap PC1 ciphertext in the Flags + ManufacturerData AD layout.

        Matches the phone-app on-air structure byte-for-byte (modulo
        cipher state). See docs/protocol.md §2 for the exact byte map.
        """
        flags_ad = bytes(
            [0x02, AD_TYPE_FLAGS, FLAGS_LE_LIMITED_DISCOVERABLE]
        )
        mfg_len = 1 + 2 + len(payload)   # type + 2-byte company + payload
        mfg_ad = (
            bytes([mfg_len, AD_TYPE_MANUFACTURER_DATA])
            + struct.pack("<H", MANUFACTURER_ID)
            + payload
        )
        return flags_ad + mfg_ad

    async def _mgmt_add_advertising(self, ad_blob: bytes) -> None:
        """Issue an Add Advertising mgmt command and await Command Complete.

        Flags=0 in the mgmt parameters: no auto-injected Flags AD (we
        provide it ourselves in ad_blob), no Connectable bit. The on-air
        PDU is legacy ADV_NONCONN_IND with exactly our bytes.
        """
        # Command body per mgmt-api.txt §Add_Advertising:
        #   uint8  instance
        #   uint32 flags
        #   uint16 duration       (seconds; auto-remove on expiry)
        #   uint16 timeout        (seconds; 0 = no advertise-timeout)
        #   uint8  adv_data_len
        #   uint8  scan_rsp_len
        #   adv_data[] then scan_rsp[]
        params = (
            struct.pack(
                "<BIHHBB",
                _ADV_INSTANCE,
                0,                  # mgmt flags
                self.duration_s,
                0,                  # advertise-timeout
                len(ad_blob),
                0,                  # no scan response
            )
            + ad_blob
        )
        # mgmt header: uint16 opcode, uint16 controller_index, uint16 param_len
        header = struct.pack(
            "<HHH",
            MGMT_OP_ADD_ADVERTISING,
            self._adapter_index,
            len(params),
        )

        loop = asyncio.get_running_loop()
        assert self._sock is not None
        await loop.sock_sendall(self._sock, header + params)

        # Drain events until our Command Complete arrives. mgmt is a shared
        # broadcast channel — events for other clients show up here too;
        # filter by command_opcode in the body.
        deadline = loop.time() + self._MGMT_TIMEOUT_S
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise TimeoutError(
                    f"mgmt Add Advertising timed out after "
                    f"{self._MGMT_TIMEOUT_S}s on {self.adapter}"
                )
            data = await asyncio.wait_for(
                loop.sock_recv(self._sock, 1024), timeout=remaining
            )
            if len(data) < 6:
                continue
            ev_op, _ev_idx, ev_len = struct.unpack_from("<HHH", data, 0)
            body = data[6 : 6 + ev_len]
            # CMD_COMPLETE body: uint16 cmd_op + uint8 status + return params
            if ev_op == MGMT_EV_CMD_COMPLETE and len(body) >= 3:
                cmd_op, status = struct.unpack_from("<HB", body, 0)
                if cmd_op == MGMT_OP_ADD_ADVERTISING:
                    if status != MGMT_STATUS_SUCCESS:
                        raise RuntimeError(
                            f"mgmt Add Advertising rejected on "
                            f"{self.adapter}: status 0x{status:02x}"
                        )
                    return
            # CMD_STATUS body: uint16 cmd_op + uint8 status (preflight error)
            elif ev_op == MGMT_EV_CMD_STATUS and len(body) >= 3:
                cmd_op, status = struct.unpack_from("<HB", body, 0)
                if (
                    cmd_op == MGMT_OP_ADD_ADVERTISING
                    and status != MGMT_STATUS_SUCCESS
                ):
                    raise RuntimeError(
                        f"mgmt Add Advertising preflight failed on "
                        f"{self.adapter}: status 0x{status:02x}"
                    )
            # else: an event for someone else (Device Found, etc.) — keep
            # reading.
