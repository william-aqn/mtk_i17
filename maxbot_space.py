"""V315 offline application space inside the original ZIMAGE allocation.

The emulator must map the extra section at BASE + EXT_START. The checks
below cover byte layout and decompression on the PC only. They do not
establish that this address is executable on a phone.
"""

import hashlib
import struct

from inspect_i17 import BACKUP, BASE
from maxbot_resources import check
from menu_i17 import section
from zimage_i17 import CAPACITY, HEADER, START, decode_stream, encode_main

EXT_START, EXT_END = 0x19CCA0, 0x19DF20
EXT_SIZE = EXT_END - EXT_START
_FIRST, _END = 0x12C44C, 0x1CC0D8
_LENGTH = START - 12
_LAST = START + CAPACITY
_SHA256 = "6bfdda5f0debb038ada78041246e86d3e20db76c0f0cf5f25963e42ce9095a18"


def _check_inputs(rom, image, ui, code):
    check(len(rom) == len(image) >= _END, "V315 application length")
    check(
        hashlib.sha256(rom[_FIRST:_END]).hexdigest() == _SHA256,
        "Unexpected original V315 ZIMAGE/DCM region",
    )
    check(
        struct.unpack_from("<6I", rom, START - 24) == (1, 3, 24, CAPACITY, 0, 0xC4268)
        and rom[_LAST : _LAST + 9] == b"\x00DCMGBODY",
        "V315 ZIMAGE bounds",
    )
    check(
        START + HEADER.size < EXT_START < EXT_END <= _LAST and not (EXT_START | EXT_END) & 3,
        "Extension alignment or range",
    )
    check(isinstance(ui, (bytes, bytearray)) and len(ui) == 0x2555D4, "Expected linked V315 UI")
    check(
        isinstance(code, (bytes, bytearray)) and 0 < len(code) <= EXT_SIZE,
        f"Expected 1..{EXT_SIZE} bytes of extension code",
    )


def verify_extra(rom, image, ui, code):
    """Validate the entire previously immutable [_FIRST, _END) interval."""
    _check_inputs(rom, image, ui, code)
    check(
        image[_FIRST:_LENGTH] == rom[_FIRST:_LENGTH]
        and image[_LENGTH + 4 : START + HEADER.size] == rom[_LENGTH + 4 : START + HEADER.size]
        and image[_LAST:_END] == rom[_LAST:_END],
        "Unexpected change outside the ZIMAGE stream and its length",
    )
    (packed,) = struct.unpack_from("<I", image, _LENGTH)
    end = START + packed
    check(HEADER.size < packed and end <= EXT_START, "ZIMAGE overlaps extension")
    check(image[end:EXT_START] == bytes(EXT_START - end), "ZIMAGE alignment gap")
    check(
        image[EXT_START : EXT_START + len(code)] == code
        and image[EXT_START + len(code) : _LAST] == bytes(_LAST - EXT_START - len(code)),
        "Extension code or tail padding differs",
    )
    check(
        decode_stream(bytes(image[START:end]), bytes(ui)) == section("main.raw"),
        "Repacked V315 main differs",
    )


def place_extra(rom, image, ui, code):
    """Place code into a bytearray in RAM, returning unused extension bytes."""
    check(isinstance(image, bytearray) and image is not rom, "Use a separate mutable build")
    _check_inputs(rom, image, ui, code)
    check(image[_FIRST:_END] == rom[_FIRST:_END], "ZIMAGE/DCM region already modified")
    stream = encode_main(rom, bytes(ui), section("main.raw"))
    end = START + len(stream)
    check(end <= EXT_START, f"ZIMAGE exceeds extension boundary by {end - EXT_START} bytes")
    # Validate a separate candidate before committing even the length word.
    candidate = image.copy()
    struct.pack_into("<I", candidate, _LENGTH, len(stream))
    candidate[START:EXT_START] = stream.ljust(EXT_START - START, b"\0")
    candidate[EXT_START:_LAST] = bytes(code).ljust(_LAST - EXT_START, b"\0")
    verify_extra(rom, candidate, ui, code)
    image[_LENGTH:_LAST] = candidate[_LENGTH:_LAST]
    return EXT_SIZE - len(code)


def self_test():
    # Read only this application interval. The prefix keeps ROM offsets intact.
    with BACKUP.open("rb") as source:
        source.seek(_FIRST)
        rom = bytes(_FIRST) + source.read(_END - _FIRST)
    ui = section("ui.raw")
    code = bytes(range(256)) * (EXT_SIZE // 256) + bytes(range(EXT_SIZE % 256))
    image = bytearray(rom)
    try:
        place_extra(rom, image, ui, code + b"\0")
    except ValueError:
        check(image == rom, "Oversize rejection was not atomic")
    else:
        raise AssertionError("Oversize extension accepted")
    check(place_extra(rom, image, ui, code) == 0, "Extension capacity")
    (packed,) = struct.unpack_from("<I", image, _LENGTH)
    for pos in (
        _LENGTH + 3,
        START + HEADER.size,
        START + packed,
        EXT_START,
        EXT_END - 1,
        _LAST - 1,
        _LAST + 1,
    ):
        trial = image.copy()
        trial[pos] ^= 1
        try:
            verify_extra(rom, trial, ui, code)
        except ValueError:
            continue
        raise AssertionError(f"Undetected change at {pos:#x}")
    print(f"V315 ZIMAGE {CAPACITY} -> {packed} bytes. Gap: {EXT_START - START - packed} bytes.")
    print(f"Offline extension [{BASE + EXT_START:#x}, {BASE + EXT_END:#x}): {EXT_SIZE} bytes.")
    print("Round trip and boundary checks passed in memory.")


if __name__ == "__main__":
    self_test()
