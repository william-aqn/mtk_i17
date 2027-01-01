"""Re-encode the V315 ZIMAGE stream in memory using the ALICE preset dictionary."""

import argparse
import ctypes as ct
import hashlib
import lzma
from pathlib import Path
import struct
import sys

from inspect_i17 import BACKUP, checked_rom
from unpack_i17 import EXPECTED_OUTPUTS, decode_alice, decode_main, translate_calls


LIBRARY = Path(r"C:\Program Files\Git\mingw64\bin\liblzma-5.dll")
START = 0x12C8B0
HEADER = struct.Struct("<BIQ")
CAPACITY = 0x71673
LZMA1EXT = 0x4000000000000002


def decode_stream(stream, ui, library=LIBRARY):
    """Supply the length and stream fields used by the existing offline decoder."""
    if HEADER.unpack_from(stream) != (0x5C, 1 << 22, 0xC4268):
        raise ValueError("Unexpected V315 ZIMAGE header")
    prefix = bytes(START - 12) + struct.pack("<I8x", len(stream))
    return decode_main(prefix + stream, ui, Path(library))


def encode_main(rom, ui, main, library=LIBRARY):
    """Return one verified ZIMAGE stream, including its 13-byte header, without padding."""
    if ct.sizeof(ct.c_void_p) != 8 or sys.byteorder != "little":
        raise ValueError("Use 64-bit little-endian Python")
    if HEADER.unpack_from(rom, START) != (0x5C, 1 << 22, 0xC4268):
        raise ValueError("Unexpected V315 ZIMAGE header")
    if len(ui) != 0x2555D4 or len(main) != 0xC4268:
        raise ValueError("Unexpected V315 dictionary or main.raw size")
    lib = ct.CDLL(str(Path(library).resolve(strict=True)))
    lib.lzma_version_number.restype = ct.c_uint32
    if lib.lzma_version_number() < 50040002:
        raise ValueError("liblzma 5.4 or newer is required for LZMA1EXT")
    preset = lib.lzma_lzma_preset
    preset.argtypes = (ct.c_void_p, ct.c_uint32)
    preset.restype = ct.c_ubyte
    encode = lib.lzma_raw_buffer_encode
    encode.argtypes = (ct.c_void_p, ct.c_void_p, ct.c_void_p, ct.c_size_t,
                       ct.c_void_p, ct.POINTER(ct.c_size_t), ct.c_size_t)
    encode.restype = ct.c_int

    # 64-bit lzma_options_lzma layout, as used in unpack_i17.decode_main.
    # Use the actual dictionary. The result must also decode with decode_main's
    # zero last-byte context, so a dependency on that different byte is rejected.
    history = ct.create_string_buffer(bytes(ui))
    options = ct.create_string_buffer(256)
    if preset(options, 9):
        raise ValueError("Could not initialize LZMA options")
    struct.pack_into("<I4xQI", options, 0, 1 << 22, ct.addressof(history), len(ui))
    # lc, lp, pb, mode, nice_len, match finder, depth, ext_flags (no end marker).
    struct.pack_into("<8I", options, 20, 2, 0, 2, lzma.MODE_NORMAL,
                     36, lzma.MF_BT2, 512, 0)
    filters = struct.pack("<4Q", LZMA1EXT, ct.addressof(options), 0xFFFFFFFFFFFFFFFF, 0)
    out = ct.create_string_buffer(len(main) * 2)
    written = ct.c_size_t()
    status = encode(filters, None, bytes(main), len(main), out, ct.byref(written), len(out))
    if status:
        raise ValueError(f"ZIMAGE compression failed with liblzma status {status}")
    stream = bytes(rom[START:START + HEADER.size]) + out.raw[:written.value]
    if len(stream) > CAPACITY:
        raise ValueError(f"ZIMAGE exceeds original stream by {len(stream) - CAPACITY} bytes")
    if decode_stream(stream, ui, library) != main:
        raise ValueError("ZIMAGE decompressed data differs from input")
    return stream


def self_test(library=LIBRARY):
    rom = checked_rom(BACKUP.read_bytes())
    if struct.unpack_from("<I", rom, START - 12)[0] != CAPACITY:
        raise ValueError("Unexpected original packed length")
    ui = translate_calls(decode_alice(rom))
    main = decode_main(rom, ui, Path(library))
    for name, data in (("ui.raw", ui), ("main.raw", main)):
        if hashlib.sha256(data).hexdigest() != EXPECTED_OUTPUTS[name]:
            raise ValueError(f"Unexpected data in {name}")
    original = rom[START:START + CAPACITY]
    packed = encode_main(rom, ui, main, library)
    if packed != encode_main(rom, ui, main, library):
        raise ValueError("Two encodings did not match")
    print(f"ZIMAGE, включая заголовок. Было {len(original)}, стало {len(packed)} байт.")
    print(f"Запас в исходном блоке {CAPACITY - len(packed)} байт.")
    print("Сжатый поток совпал с исходным." if original == packed else
          "Сжатый поток отличается от исходного.")
    print(f"Повторное сжатие совпало. После распаковки совпали все {len(main)} байт.")
    print("Файлы не записывались.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--liblzma", type=Path, default=LIBRARY)
    self_test(parser.parse_args().liblzma)
