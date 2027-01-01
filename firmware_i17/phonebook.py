"""Read the active V315 phone book from a verified, complete NOR snapshot."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .images import Stop, from_snapshot, require, sha
from .storage import Choice, Library

SLOTS = 500


@dataclass(frozen=True, repr=False)
class Contact:
    name: str
    number: str


class PhoneVolume:
    """V315 NOR mapping and FAT12. Fail on ambiguity instead of carving stale pages."""

    def __init__(self, raw: bytes):
        self.raw = bytes(raw)
        self.offset = {}
        # The last two erase blocks do not contain sector maps. Entries in
        # slot 0 of each other block describe its seven 512-byte data pages.
        for block in range(0x3B8000, 0x3FE000, 4096):
            if struct.unpack_from("<H", raw, block + 2)[0] not in (0x3900, 0x3D00):
                continue
            for index in range(1, 8):
                sector, status = struct.unpack_from("<HH", raw, block + 4 * index)
                if status != 0xC000:
                    continue
                require(sector not in self.offset, "Неоднозначная карта секторов в копии.")
                self.offset[sector] = block + 512 * index

        mbr, boot = self.page(0), self.page(1)
        require(
            mbr[510:] == boot[510:] == b"\x55\xaa"
            and mbr[450] == 1
            and struct.unpack_from("<II", mbr, 454) == (1, 453)
            and boot[54:62] == b"FAT12   "
            and struct.unpack_from("<HBHBHHBH", boot, 11) == (512, 1, 1, 1, 128, 453, 248, 2)
            and struct.unpack_from("<I", boot, 28)[0] == 1,
            "Разметка памяти отличается от проверенной V315.",
        )
        self.fat = self.page(2) + self.page(3)
        self.claimed = set()

    def page(self, sector: int):
        require(sector in self.offset, "В копии нет нужной страницы телефонной книги.")
        start = self.offset[sector]
        return self.raw[start : start + 512]

    def chain(self, cluster: int):
        # Root directory uses sectors 4..11, data cluster 2 starts at 12.
        while cluster < 0xFF8:
            require(
                2 <= cluster <= 443 and cluster not in self.claimed,
                "Повреждена цепочка кластеров телефонной книги.",
            )
            self.claimed.add(cluster)
            yield self.page(cluster + 10)
            value = struct.unpack_from("<H", self.fat, cluster + cluster // 2)[0]
            cluster = (value >> 4 if cluster & 1 else value) & 0xFFF

    @staticmethod
    def entries(pages):
        files = {}
        for page in pages:
            for offset in range(0, 512, 32):
                row = page[offset : offset + 32]
                if row[0] == 0:
                    return files
                if row[0] in (0xE5, 0x2E) or row[11] & 8:
                    continue
                key = row[:11].rstrip()
                require(key not in files, "Повтор записи в каталоге телефонной книги.")
                files[key] = (bool(row[11] & 16), *struct.unpack_from("<HI", row, 26))
        return files

    def book_files(self):
        tree = self.entries(self.page(k) for k in range(4, 12))
        for key in (b"NVRAM", b"NVD_DATA"):
            require(key in tree and tree[key][0], "Каталог NVRAM телефонной книги не найден.")
            tree = self.entries(self.chain(tree[key][1]))

        def read(name, length):
            require(name in tree, "В копии отсутствует таблица телефонной книги.")
            folder, first, size = tree[name]
            require(not folder and size == length, "Неизвестный формат таблицы контактов.")
            data = b"".join(self.chain(first))
            require(0 <= len(data) - size < 512, "Неверная длина таблицы контактов.")
            return data[:size]

        return (
            read(b"MP0C_003", SLOTS * 44),
            read(b"MP0H_006", SLOTS * 48),
            read(b"MP0I_002", SLOTS * 4 + 2),
        )


def records(names: bytes, phones: bytes, flags: bytes) -> list[Contact]:
    result = []
    for j in range(SLOTS):
        bits = struct.unpack_from("<I", flags, 4 * j)[0]
        if not bits & 1:
            continue
        # 0xBA, 0xBE: two service bytes per record. Ignore bytes after
        # the first terminator, even for an otherwise valid field.
        name = phone = ""
        try:
            if bits & 2:
                field = names[44 * j : 44 * j + 42]
                stop = next(k for k in range(0, 42, 2) if field[k : k + 2] == b"\0\0")
                name = field[:stop].decode("utf-16le")
            if bits & 8:
                field = phones[48 * j + 4 : 48 * j + 46]
                phone = field[: field.index(0)].decode("ascii")
        except (ValueError, StopIteration):
            raise Stop(f"Не удалось прочитать запись {j + 1}. Копия не изменена.") from None
        require(
            (not bits & 2 or name)
            and (not bits & 8 or phone)
            and all(c.isprintable() for c in name + phone),
            f"Некорректные данные в записи {j + 1}.",
        )
        if name or phone:
            result.append(Contact(name, phone))
    return result


def extract(library: Library, choice: Choice) -> list[Contact]:
    raw = library.read(choice.path)
    require(sha(raw) == choice.digest, "Копия изменилась после выбора.")
    from_snapshot(raw)
    return records(*PhoneVolume(raw).book_files())
