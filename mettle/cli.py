"""mettle-set — small one-shot CLI for Mettle BLE lights.

Usage:
    mettle-set --channel CH rgb R G B
    mettle-set --channel CH cct KELVIN [BRIGHTNESS]
    mettle-set --channel CH brightness PCT [--kelvin K]
    mettle-set --channel CH gel NUM [BRIGHTNESS]
    mettle-set --channel CH hsi HUE SAT INTENSITY
    mettle-set --channel CH off

Examples:
    mettle-set -c 4 rgb 255 0 0
    mettle-set -c 4 cct 5600
    mettle-set -c 4 brightness 50
    mettle-set -c 4 gel 12 80
    mettle-set -c 4 off

Options:
    -c, --channel CH      Mettle channel (0..99), as set in the phone app.
    -a, --adapter NAME    BlueZ adapter (default: hci0).
    -D, --duration SEC    How long to hold the advertisement on-air (default 1).
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from .broadcast import MettleBroadcaster


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mettle-set",
        description="Send one command to a Mettle BLE light.",
    )
    p.add_argument(
        "-c", "--channel", type=int, required=True,
        help="Mettle channel (0..99). Matches the channel set in the phone app.",
    )
    p.add_argument(
        "-a", "--adapter", default="hci0",
        help="BlueZ adapter (default: hci0).",
    )
    p.add_argument(
        "-D", "--duration", type=int, default=1,
        help="Seconds to hold the advertisement on-air (default: 1).",
    )

    sub = p.add_subparsers(dest="cmd", required=True)

    s_rgb = sub.add_parser("rgb", help="Set color from 8-bit RGB.")
    s_rgb.add_argument("r", type=int)
    s_rgb.add_argument("g", type=int)
    s_rgb.add_argument("b", type=int)

    s_hsi = sub.add_parser("hsi", help="Set color in HSI space.")
    s_hsi.add_argument("hue", type=int, help="0..360 degrees")
    s_hsi.add_argument("saturation", type=int, help="0..100")
    s_hsi.add_argument("intensity", type=int, help="0..100")

    s_cct = sub.add_parser("cct", help="Set white-mode color temperature.")
    s_cct.add_argument("kelvin", type=int, help="2000..12000 K")
    s_cct.add_argument(
        "brightness", type=int, nargs="?", default=100,
        help="0..100 (default 100)",
    )

    s_br = sub.add_parser("brightness", help="Set brightness without changing color.")
    s_br.add_argument("percent", type=int, help="0..100 (0 = off)")
    s_br.add_argument(
        "--kelvin", type=int, default=None,
        help="Optional: also set CCT to this Kelvin.",
    )

    s_gel = sub.add_parser("gel", help="Apply one of the 48 built-in gel filters.")
    s_gel.add_argument("num", type=int, help="0..47")
    s_gel.add_argument(
        "brightness", type=int, nargs="?", default=100,
        help="0..100 (default 100)",
    )

    sub.add_parser("off", help="Turn the light off.")

    return p


async def _run(args: argparse.Namespace) -> None:
    async with MettleBroadcaster(
        channel=args.channel,
        adapter=args.adapter,
        duration_s=args.duration,
    ) as light:
        if args.cmd == "rgb":
            await light.set_rgb(args.r, args.g, args.b)
        elif args.cmd == "hsi":
            await light.set_hsi(args.hue, args.saturation, args.intensity)
        elif args.cmd == "cct":
            await light.set_cct(args.kelvin, args.brightness)
        elif args.cmd == "brightness":
            await light.set_brightness(args.percent, args.kelvin)
        elif args.cmd == "gel":
            await light.set_gel(args.num, args.brightness)
        elif args.cmd == "off":
            await light.power_off()
        else:  # pragma: no cover — argparse already rejects unknown commands
            raise SystemExit(f"unknown command: {args.cmd}")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        asyncio.run(_run(args))
    except PermissionError as exc:
        print(f"mettle-set: {exc}", file=sys.stderr)
        return 1
    except (TimeoutError, RuntimeError, OSError, ValueError) as exc:
        print(f"mettle-set: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
