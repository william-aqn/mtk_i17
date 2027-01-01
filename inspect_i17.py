"""Проверка резервной копии и меню i17 Air V315 без подключения к телефону."""

import hashlib
import lzma
from pathlib import Path
import struct
import sys


BACKUP = Path(__file__).resolve().parent / "private" / "i17_20270101_101512.bin"
EXPECTED = "6cb9694ff24b1a011c9fddba23fc0d4e75abcfab2251b1f3917b52316505921d"
BASE = 0x10000000


def checked_rom(image):
    # Все смещения относятся только к проверенному образу. В других версиях
    # меню, локализация и раздел с пользовательскими данными могут отличаться.
    if len(image) != 4 * 1024 * 1024 or hashlib.sha256(image).hexdigest() != EXPECTED:
        raise ValueError("Размер или SHA-256 не совпадает с исходной копией V315")
    return image[:0x3AE038]


def inspect(image):
    rom = checked_rom(image)
    firmware = rom[0xA0C0:0xA100].split(b"\0")[0].decode("ascii")
    board = rom[0x19DF6C:0x19DF8C].split(b" ")[0].decode("ascii")

    def unpack_resource(descriptor):
        addr, length, packed = struct.unpack_from("<3I", rom, descriptor)
        pos = addr - BASE
        decoder = lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=16 << 20)
        data = decoder.decompress(rom[pos:pos + packed], max_length=length + 1)
        if not decoder.eof or len(data) != length:
            raise ValueError("Не удалось проверить русский языковой пакет")
        return data

    russian = unpack_resource(0x93960).decode("utf-16le")
    offsets = unpack_resource(0x9396C)
    ranges, count = struct.unpack_from("<IH", rom, 0x93988)

    def label(resource):
        for i in range(count):
            low, high, first = struct.unpack_from("<3H", rom, ranges - BASE + 6 * i)
            if low <= resource <= high:
                index = first + resource - low
                start = struct.unpack_from("<H", offsets, 2 * index)[0]
                return russian[start:].split("\0", 1)[0]
        raise ValueError("Неизвестный идентификатор строки")

    def children(menu_id):
        # Реестр меню и таблица переводов используют разные идентификаторы.
        # Само наличие строки в переводе не добавляет пункт в меню.
        pos = 0x91440 + (menu_id - 0x911D) * 16
        parent, size, _, title, _, ptr = struct.unpack_from("<4H2I", rom, pos)
        ids = struct.unpack_from(f"<{size}H", rom, ptr - BASE) if size else ()
        return parent, title, ids

    _, title, ids = children(0x911D)
    entries = [children(k) for k in ids]
    if any(parent != 0x911D for parent, _, _ in entries):
        raise ValueError("Не удалось проверить связи меню")
    lines = [firmware, board, label(title)]
    lines.extend(f"  {n}. {label(t)}" for n, (_, t, _) in enumerate(entries, 1))
    if 0x912B not in [t for _, t, _ in entries]:
        lines.append(f"В переводе есть «{label(0x912B)}», но в этом меню пункта нет.")
    return "\n".join(lines)


if __name__ == "__main__":
    try:
        print(inspect(BACKUP.read_bytes()))
    except (OSError, ValueError, lzma.LZMAError, struct.error) as error:
        sys.exit(f"Проверка не пройдена. {error}")
