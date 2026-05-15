# mettle-driver

Standalone Python driver for **Mettle**-brand BLE stage lights
(Mettlelite line: TLX2, TLX2C, and siblings that share the broadcast
firmware).

The Mettle phone app controls fixtures by emitting PC1-encrypted BLE
advertisements on a 0..99 "channel" — there is no pairing, no GATT
service, no acknowledgement. Each fixture is a passive listener. This
package puts the right bytes on-air so you can do the same from a Linux
host. Verified against a real TLX2C; full byte-level protocol spec in
[`docs/protocol.md`](docs/protocol.md).

## Requirements

- **Linux**. Uses the BlueZ management socket. macOS and Windows have
  no equivalent API that lets you emit legacy `ADV_NONCONN_IND` with a
  custom Flags AD byte — see the spec doc for why.
- **Python 3.10+** (only stdlib — `socket`, `ctypes`, `asyncio`,
  `struct`, `re`).
- A **BLE adapter** that BlueZ recognizes. Mettle uses legacy BLE 4
  advertising, so the Pi 3 B+'s onboard BCM4345C0 is sufficient. No
  BLE 5 dongle needed.
- **`CAP_NET_ADMIN`** on whatever process opens the mgmt socket. The
  three sane ways to grant it:
  - Run as root (fine for testing).
  - Run under systemd with `AmbientCapabilities=CAP_NET_ADMIN`.
  - `sudo setcap cap_net_admin+ep $(which python3)` (heavy-handed —
    grants the cap to *every* Python script run by that interpreter;
    only do this in a controlled environment).

## Install

```bash
pip install mettle-driver
```

Or from a clone:

```bash
git clone <this-repo> mettle-driver
cd mettle-driver
pip install -e .
```

## Quick start

```python
import asyncio
from mettle import MettleBroadcaster

async def main():
    # Channel matches what you set in the Mettle phone app.
    async with MettleBroadcaster(channel=4) as light:
        await light.set_rgb(255, 0, 0)              # solid red
        await asyncio.sleep(2)

        await light.set_cct(kelvin=5600, brightness=100)   # daylight
        await asyncio.sleep(2)

        await light.set_brightness(20)              # dim to 20%
        await asyncio.sleep(2)

        await light.power_off()

asyncio.run(main())
```

If `connect()` raises `PermissionError`, the process doesn't have
`CAP_NET_ADMIN`. See the requirements section above.

## API

```python
class MettleBroadcaster:
    def __init__(self, channel: int, *,
                 adapter: str = "hci0",
                 duration_s: int = 1) -> None: ...

    async def connect(self) -> None: ...
    async def disconnect(self) -> None: ...

    async def power_off(self) -> None
    async def set_brightness(self, percent: int,
                             kelvin: int | None = None) -> None
    async def set_cct(self, kelvin: int, brightness: int = 100) -> None
    async def set_rgb(self, r: int, g: int, b: int) -> None
    async def set_hsi(self, hue: int, saturation: int, intensity: int) -> None
    async def set_gel(self, gel_num: int, brightness: int = 100) -> None
```

Use it as an async context manager (`async with`) or call
`connect()` / `disconnect()` yourself. Back-to-back commands replace
each other on-air — they do not queue.

### Ranges

- `channel`: 0–99 (set per-fixture in the Mettle app)
- `brightness` / `percent` / `intensity`: 0–100 (`0` = off)
- `kelvin`: 2000–12000 K, internally quantized to 50 K steps
- `r`, `g`, `b`: 0–255 (converted to HSI internally)
- `hue`: 0–360 degrees
- `saturation`: 0–100
- `gel_num`: 0–47 (matches the gel-picker order in the Mettle app)

## CLI

A bare-bones one-shot CLI is bundled:

```bash
mettle-set --channel 4 rgb 255 0 0
mettle-set --channel 4 cct 5600 100
mettle-set --channel 4 brightness 50
mettle-set --channel 4 gel 12 80
mettle-set --channel 4 off
```

`--adapter hci1` and `--duration 2` if you need them.

## Channels and grouping

The "channel" is a logical group ID baked into the ciphertext, not an
RF channel. Multiple fixtures sharing the same channel respond to the
same broadcasts — that's the *only* grouping mechanism in the
protocol. To split groups you assign different channels in the app.

There is no broadcast-to-all-channels mechanism. If you have lights on
channels 4, 5, and 6, you broadcast three commands sequentially.

## Security caveats

Read the spec for the full picture, but the short version: **the PC1
key is a global constant baked into every Mettle device**. The
"channel password" is six ASCII characters and the channel space is
100. Anyone in radio range can control any Mettle fixture they can see
once they know its channel. Treat this protocol as "lighting control",
not "private comms".

## Project structure

```
mettle-driver/
├── README.md
├── LICENSE
├── pyproject.toml
├── docs/
│   └── protocol.md            <- full byte-level protocol spec
├── mettle/
│   ├── __init__.py            <- exports MettleBroadcaster
│   ├── pc1.py                 <- PC1 stream cipher
│   ├── packet.py              <- plaintext assembly + feature encoders
│   ├── broadcast.py           <- BlueZ mgmt-socket emitter
│   └── cli.py                 <- mettle-set entry point
├── examples/
│   └── quickstart.py          <- a few colors and a fade
└── tests/
    └── test_vectors.py        <- bit-exact cipher and packet vectors
```

`pc1.py` and `packet.py` are usable on their own (no Linux dependency)
if you only need to build packets and want to emit them through some
other transport.

## Why this exists

I built this for a portable party-lighting controller for my [Mettle
TLX2C](https://www.mettlecorp.com/) and got fed up reverse-engineering
the protocol three times. Sharing the work so the next person doesn't
have to.

## License

MIT — see [LICENSE](LICENSE).

Mettle and the device names are trademarks of their respective owners.
This project is not affiliated with or endorsed by Mettle Corp.
