"""Reproduce the original V315 ALICE_2 bytes and block map in memory only."""

import struct

from inspect_i17 import BACKUP, BASE, checked_rom
from menu_i17 import section
from unpack_i17 import translate_calls


def undo_translation(ui, padding):
    """Inverse of translate_calls, including the halfword bias in this build."""
    data = bytearray(ui)
    for pos in range(0, len(ui) - 2, 2):
        if pos % 64 == 62:
            continue
        hi, lo = struct.unpack_from("<HH", ui, pos)
        if hi & 0xF800 != 0xF000 or lo & 0xF800 not in (0xF800, 0xE800):
            continue
        relative = ((hi & 0x7FF) << 11) | (lo & 0x7FF)
        encoded = relative + pos // 2 + 1
        struct.pack_into("<HH", data, pos, 0xF000 | ((encoded >> 11) & 0x7FF),
                         (lo & 0xF800) | (encoded & 0x7FF))
    data.extend(padding)
    return data


def encode_blocks(data, widths, table, start):
    codes = {}
    offset = 0
    for group, bits in enumerate(widths):
        for index in range(1 << bits):
            codes[table[offset + index]] = (bits + 3, (group << bits) | index)
        offset += 1 << bits
    if len(codes) != offset:
        raise ValueError("Non-unique dictionary")
    stream, directory = bytearray(), bytearray()
    for block in struct.iter_unpack("<64H", data):
        block_start = start + len(stream)
        for index, half in enumerate((block[:32], block[32:])):
            value = size = 0
            for word in half:
                bits, item = codes.get(word, (19, (7 << 16) | word))
                value = (value << bits) | item
                size += bits
            stream.extend((value << (-size % 8)).to_bytes((size + 7) // 8, "big"))
            if index == 0:
                # V315: the high byte is four times (first half size minus 13).
                tag = 4 * ((size + 7) // 8 - 13)
                directory.extend(struct.pack("<I", block_start | tag << 24))
    directory.extend(struct.pack("<I", start + len(stream)))
    return stream, directory


def main():
    rom = checked_rom(BACKUP.read_bytes())
    ui, original = section("ui.raw"), section("alice.raw")
    data = undo_translation(ui, original[len(ui):])
    if data != original or translate_calls(data) != ui:
        raise ValueError("Thumb inverse does not reproduce this image")
    header = 0x1CC0B0
    start, mapping, dictionary = (addr - BASE for addr in struct.unpack_from("<3I", rom, header + 8))
    widths = struct.unpack_from("<7H", rom, header + 20)
    entries = sum(1 << size for size in widths)
    table = struct.unpack_from(f"<{entries}H", rom, dictionary)
    stream, directory = encode_blocks(data, widths, table, start)
    end = struct.unpack_from("<I", rom, dictionary - 4)[0]
    if stream != rom[start:end] or directory != rom[mapping:dictionary]:
        raise ValueError("Repacked stream or directory differs from the original")
    print(f"ALICE_2 byte-identical: {len(data) // 128} blocks, {len(stream)} packed bytes,"
          f" {len(directory)} directory bytes. Original dictionary and padding reused.")


if __name__ == "__main__":
    main()
