"""Fixed-size V315 resources for the normal power-on and power-off paths."""

import hashlib
import struct
from pathlib import Path

from inspect_i17 import BASE
from maxbot_resources import check

ART = Path(__file__).resolve().parent / "native"
# Original pointers, slots and GIF lengths. The 0x798d/0x798e alternate
# screen is shared between power states and deliberately left untouched.
SCREENS = (
    (
        0x7982,
        0x8D43C,
        0x8DFA4,
        2911,
        "power_on.gif",
        "c4fecc9f824613f3967df5dd310b59bbb74d64dd445a1111cfa777682c7f3398",
    ),
    (
        0x7983,
        0x8DFA4,
        0x8EAD4,
        2853,
        "power_off.gif",
        "883a21d846972635d0a0e72fc2ca90720e0cfa9a4f30b76c4731671717b38ce0",
    ),
)


def checked_gif(data, size):
    check(
        len(data) == size
        and data[:11] == b"GIF89a\xa0\0\x80\0\x87"
        and data[781:800]
        == bytes.fromhex("21 f9 04 04 0a 00 ff 00 2c 00 00 00 00 a0 00 80 00 00 08"),
        "V315 power screen geometry, palette or timing",
    )
    # Only a single bounded stream of GIF image blocks, no extensions.
    at = 800
    while at < len(data) and data[at]:
        at += data[at] + 1
    check(at + 2 == size and data[at:] == b"\x00;", "GIF length or trailer")


def install_screens(rom, image):
    check(
        struct.unpack_from("<15H", rom, 0x8C1A2)
        == (0, 1, 2, 3, 3, 3, 0x797E, 0x797E, 0, 0x7982, 0x7983, 1, 0x798D, 0x798E, 3),
        "Unexpected power screen IDs",
    )
    check(
        struct.unpack_from("<6I", rom, 0x8F6E0)
        == (BASE + 0x8C1C0, BASE + 0x8D43C, BASE + 0x8DFA4, BASE + 0x8EAD4, 4, BASE + 0x8F6E0),
        "Unexpected image directory",
    )
    for _, start, end, old_size, name, pin in SCREENS:
        header = rom[start : start + 8]
        check(
            header == b"\x03\x01" + old_size.to_bytes(3, "little") + b"\x80\x00\x0a"
            and image[start:end] == rom[start:end],
            "Power screen record",
        )
        checked_gif(rom[start + 8 : start + 8 + old_size], old_size)
        data = (ART / name).read_bytes()
        check(
            hashlib.sha256(data).hexdigest() == pin and len(data) <= old_size, "Power screen asset"
        )
        checked_gif(data, len(data))
        image[start + 2 : start + 5] = len(data).to_bytes(3, "little")
        image[start + 8 : end] = data.ljust(end - start - 8, b"\0")


def verify_screens(rom, image):
    for _, start, end, _, name, pin in SCREENS:
        size = int.from_bytes(image[start + 2 : start + 5], "little")
        check(
            0 < size <= end - start - 8 and not any(image[start + 8 + size : end]),
            "Power screen boundary",
        )
        data = image[start + 8 : start + 8 + size]
        checked_gif(data, size)
        check(
            hashlib.sha256(data).hexdigest() == pin and data == (ART / name).read_bytes(),
            "Incorrect power screen",
        )
        check(
            image[start : start + 2] == rom[start : start + 2]
            and image[start + 5 : start + 8] == rom[start + 5 : start + 8],
            "Image type or dimensions changed",
        )
    for start, end in ((0x8C1A2, 0x8D43C), (0x8EAD4, 0x8F6F8)):
        check(
            image[start:end] == rom[start:end], "Wallpaper, alternate screen or directory changed"
        )
