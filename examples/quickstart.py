"""Quickstart example for mettle-driver.

Cycles a single light through red → green → blue → daylight → a fade
down → off, demonstrating each of the driver's high-level methods.

Run with:
    sudo python examples/quickstart.py --channel 4

(Or grant CAP_NET_ADMIN to your Python interpreter / run via a systemd
unit with AmbientCapabilities=CAP_NET_ADMIN. See README.md.)
"""

from __future__ import annotations

import argparse
import asyncio

from mettle import MettleBroadcaster


async def main(channel: int, adapter: str) -> None:
    async with MettleBroadcaster(channel=channel, adapter=adapter) as light:
        print("red")
        await light.set_rgb(255, 0, 0)
        await asyncio.sleep(1.5)

        print("green")
        await light.set_rgb(0, 255, 0)
        await asyncio.sleep(1.5)

        print("blue")
        await light.set_rgb(0, 0, 255)
        await asyncio.sleep(1.5)

        print("daylight white")
        await light.set_cct(kelvin=5600, brightness=100)
        await asyncio.sleep(1.5)

        print("tungsten white")
        await light.set_cct(kelvin=3200, brightness=100)
        await asyncio.sleep(1.5)

        print("fading down")
        for pct in range(100, -1, -10):
            await light.set_brightness(pct, kelvin=3200)
            await asyncio.sleep(0.15)

        print("off")
        await light.power_off()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--channel", "-c", type=int, default=4,
                    help="Mettle channel (0..99). Default: 4.")
    ap.add_argument("--adapter", "-a", default="hci0",
                    help="BlueZ adapter. Default: hci0.")
    args = ap.parse_args()
    asyncio.run(main(args.channel, args.adapter))
