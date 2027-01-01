"""Reproduce the offline analysis of i17 Air V315. No device I/O or flashing."""

import argparse
import ctypes as ct
import hashlib
import lzma
from pathlib import Path
import struct
import sys

from inspect_i17 import BACKUP, BASE, checked_rom


EXPECTED_OUTPUTS = {
    "alice.raw": "6802fc1cf5f72bf73cafe22f510262d2fae112e82e6d123914c3fa4630a16788",
    "ui.raw": "b14cc05d1be06c78913c67caa5dc7d3ae5a10a5d9d13c69b818f855c148c6680",
    "main.raw": "574fb894edefde17a79656f0bedbe50bd3d6de9be7a7a68bcd8f724050e03ff5",
    "dcm/14.raw": "ac86dfb8d728d9f5136e17e813d3ac0f19b94ea323f39d93615b085e8d42ec40",
}


def decode_alice(rom):
    """Decode 64 halfwords per pair of ALICE_2 blocks, MSB first."""
    header = 0x1CC0B0
    data, mapping, dictionary = (
        addr - BASE for addr in struct.unpack_from("<3I", rom, header + 8)
    )
    widths = (*struct.unpack_from("<7H", rom, header + 20), 16)
    starts = [sum(1 << n for n in widths[:i]) for i in range(8)]
    table = struct.unpack_from(f"<{starts[-1]}H", rom, dictionary)
    boundaries = [addr & 0xFFFFFF for (addr,) in struct.iter_unpack("<I", rom[mapping:dictionary])]
    if boundaries[0] != data or boundaries[-1] > mapping:
        raise ValueError("Invalid ALICE boundaries")
    result = bytearray()
    for left, right in zip(boundaries, boundaries[1:]):
        bits = int.from_bytes(rom[left:right], "big")
        remaining = (right - left) * 8
        for index in range(64):
            if index == 32:
                remaining -= remaining % 8
            remaining -= 3
            group = (bits >> remaining) & 7
            width = widths[group]
            remaining -= width
            item = (bits >> remaining) & ((1 << width) - 1)
            word = item if group == 7 else table[starts[group] + item]
            result.extend(word.to_bytes(2, "little"))
        if not 0 <= remaining < 8:
            raise ValueError(f"Bad ALICE block at {left:#x}")
    return bytes(result)


def translate_calls(data):
    """Recover relative Thumb BL/BLX fields without crossing a block boundary."""
    result = bytearray(data[:0x2555D4])
    for offset in range(0, len(result) - 2, 2):
        if offset % 64 == 62:
            continue
        hi, lo = struct.unpack_from("<HH", result, offset)
        if hi & 0xF800 != 0xF000 or lo & 0xF800 not in (0xF800, 0xE800):
            continue
        target = ((hi & 0x7FF) << 11) | (lo & 0x7FF)
        relative = target - offset // 2 - 1
        struct.pack_into("<HH", result, offset,
                         0xF000 | ((relative >> 11) & 0x7FF),
                         (lo & 0xF800) | (relative & 0x7FF))
    return bytes(result)


def decode_main(rom, ui, library):
    """Reproduce the observed V315 ZIMAGE decode using liblzma's preset_dict."""
    if ct.sizeof(ct.c_void_p) != 8 or sys.byteorder != "little":
        raise ValueError("Use 64-bit little-endian Python")
    lib = ct.CDLL(str(library.resolve(strict=True)))
    lib.lzma_version_number.restype = ct.c_uint32
    if lib.lzma_version_number() < 50040002:
        raise ValueError("liblzma 5.4 or newer is required for LZMA1EXT")
    decode = lib.lzma_raw_buffer_decode
    pos_ptr = ct.POINTER(ct.c_size_t)
    decode.argtypes = [ct.c_void_p, ct.c_void_p, ct.c_void_p, pos_ptr, ct.c_size_t,
                       ct.c_void_p, pos_ptr, ct.c_size_t]
    decode.restype = ct.c_int

    start = 0x12C8B0
    size = struct.unpack_from("<Q", rom, start + 5)[0]
    packed_size = struct.unpack_from("<I", rom, start - 12)[0]
    compressed = rom[start + 13:start + packed_size]
    # Work on a copy. The initial literal context in this image needs zero.
    history = ct.create_string_buffer(ui[:-1] + b"\x00")
    output = ct.create_string_buffer(size)
    # 64-bit lzma_options_lzma layout from lzma/lzma12.h, with reserved
    # fields zeroed. No native encoder or device binaries are executed.
    options = ct.create_string_buffer(256)
    struct.pack_into("<I4xQ4I", options, 0, 1 << 22, ct.addressof(history),
                     len(ui), 2, 0, 2)  # dict_size, preset, length, lc, lp, pb
    struct.pack_into("<3I", options, 48, 1, size, 0)  # ext_flags, size low/high
    filters = struct.pack("<4Q", 0x4000000000000002, ct.addressof(options),
                          0xFFFFFFFFFFFFFFFF, 0)
    consumed, written = ct.c_size_t(), ct.c_size_t()
    code = decode(filters, None, compressed, ct.byref(consumed), len(compressed),
                  output, ct.byref(written), size)
    if code or consumed.value != len(compressed) or written.value != size:
        raise ValueError(f"Unexpected ZIMAGE result {code}, {consumed.value}, {written.value}")
    return output.raw


def decode_dcm(rom):
    base = 0x19DF24
    count = struct.unpack_from("<I", rom, base + 0x88)[0]
    if count != 22 or rom[base:base + 8] != b"DCMGBODY":
        raise ValueError("Unexpected DCM table")
    for i in range(count):
        tag, address, size, packed, offset = struct.unpack_from("<5I", rom, base + 0x8C + i * 20)
        start = base + offset + 12
        part = lzma.decompress(rom[start:start + packed], format=lzma.FORMAT_ALONE,
                               memlimit=16 << 20)
        if len(part) != size or struct.unpack_from("<2I", part, 36) != (tag, address):
            raise ValueError(f"DCM header or length mismatch at index {i}")
        yield f"dcm/{i:02}.raw", part


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Decode in memory, do not write files")
    parser.add_argument("--liblzma", type=Path,
                        default=Path(r"C:\Program Files\Git\mingw64\bin\liblzma-5.dll"))
    args = parser.parse_args()
    rom = checked_rom(BACKUP.read_bytes())
    alice = decode_alice(rom)
    ui = translate_calls(alice)
    outputs = {"alice.raw": alice, "ui.raw": ui, **dict(decode_dcm(rom))}
    outputs["main.raw"] = decode_main(rom, ui, args.liblzma)
    for name, digest in EXPECTED_OUTPUTS.items():
        if hashlib.sha256(outputs[name]).hexdigest() != digest:
            raise ValueError(f"Unexpected output for {name}")
    folder = BACKUP.parent
    for name, data in outputs.items():
        dest = folder / name
        if dest.exists() and dest.read_bytes() != data:
            raise ValueError(f"Existing output differs, left untouched: {name}")
    if not args.check:
        for name, data in outputs.items():
            dest = folder / name
            if not dest.exists():
                dest.parent.mkdir(exist_ok=True)
                with dest.open("xb") as stream:
                    stream.write(data)
    print(f"OK: {len(outputs)} sections, including 22 DCM modules")
    print("No files written" if args.check else f"Output: {folder}")


if __name__ == "__main__":
    main()
