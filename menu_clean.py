"""Автономный фрагмент главного меню V315 без ссылок Facebook и JAVA.

Файл содержит 16 байт описателя и сразу за ними ID дочерних пунктов.
В ROM это два раздельных участка. Указатель внутри описателя оставлен
исходным для сверки. Фрагмент не предназначен для записи на телефон.
"""

import argparse
import lzma
import struct
import sys

from inspect_i17 import BACKUP, BASE, checked_rom
from menu_i17 import ROOT, label_reader, menu, section


OUTPUT = BACKUP.parent / "main_menu_8.fragment"
REMOVED = (0xBCEC, 0xBCEB)
ENTRY = struct.Struct("<4H2I")


def descriptor(rom, key):
    # Не все ID непрерывны. Например, «Сообщения» находятся в другом диапазоне.
    table, ranges, count = struct.unpack_from("<IIH", rom, 0x93250)
    for n in range(count):
        low, high, first = struct.unpack_from("<3H", rom, ranges - BASE + 6 * n)
        if low <= key <= high:
            pos = table - BASE + (first + key - low) * ENTRY.size
            return rom[pos:pos + ENTRY.size]
    raise ValueError(f"В таблице меню нет ID 0x{key:04X}")


def icon_map(rom):
    # ui.raw 0x165030 и 0x2237E2 получают ID и запрашивают значок варианта 8.
    # В main.raw 0x903C8 поиск идёт по ID в записях по 20 байт.
    # Это справочник всех вариантов меню. Его длину менять не нужно.
    main = section("main.raw")
    ui = section("ui.raw")
    if struct.unpack_from("<I", ui, 0x165064)[0] != ROOT:
        raise ValueError("Не подтверждён ID главного меню в коде")
    table, length = struct.unpack_from("<II", main, 0x90454)
    count, = struct.unpack_from("<I", rom, length - BASE)
    if (table, count) != (0x100AE074, 18):
        raise ValueError("Не подтверждена таблица значков V315")
    entries = [struct.unpack_from("<H16xH", rom, table - BASE + 20 * i)
               for i in range(count)]
    if len(dict(entries)) != count:
        raise ValueError("Повторяющийся ID в таблице значков")
    return dict(entries)


def pack(header, ids):
    # main.raw 0x42EEA и 0x431B2 читают число детей по +2 и список по +12.
    return header[:2] + struct.pack("<H", len(ids)) + header[4:] + struct.pack(f"<{len(ids)}H", *ids)


def read_ids(fragment):
    count, = struct.unpack_from("<H", fragment, 2)
    if len(fragment) != ENTRY.size + 2 * count:
        raise ValueError("Размер фрагмента не соответствует числу пунктов")
    return struct.unpack_from(f"<{count}H", fragment, ENTRY.size)


def verify(original, fragment):
    before = read_ids(original)
    after = read_ids(fragment)
    if len(before) != 10 or before[-2:] != REMOVED or len(set(before)) != len(before):
        raise ValueError("Исходный порядок пунктов отличается от V315")
    if after != before[:8] or any(key in after for key in REMOVED):
        raise ValueError("Нарушен состав или порядок оставшихся пунктов")
    restored = pack(fragment[:ENTRY.size], after + REMOVED)
    if restored != original:
        raise ValueError("Обратная сборка не совпала с исходным ресурсом")


def build():
    rom = checked_rom(BACKUP.read_bytes())
    header = descriptor(rom, ROOT)
    _, count, _, _, _, ptr = ENTRY.unpack(header)
    start = ptr - BASE
    original = header + rom[start:start + 2 * count]
    ids = read_ids(original)
    if ids != menu(rom, ROOT)[2]:
        raise ValueError("Разные результаты чтения главного меню")
    fragment = pack(header, tuple(key for key in ids if key not in REMOVED))
    verify(original, fragment)

    label = label_reader(rom)
    icons = icon_map(rom)
    rows = []
    for key in ids:
        title = ENTRY.unpack(descriptor(rom, key))[3]
        if not icons.get(key):
            raise ValueError(f"Нет значка для 0x{key:04X}")
        rows.append((key, label(title), icons[key]))
    if [name for _, name, _ in rows[-2:]] != ["Facebook", "JAVA"]:
        raise ValueError("Не совпадают подписи удаляемых пунктов")
    return original, fragment, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="только проверить существующий фрагмент")
    args = parser.parse_args()
    original, fragment, rows = build()
    if not args.check and not OUTPUT.exists():
        with OUTPUT.open("xb") as stream:
            stream.write(fragment)
    saved = OUTPUT.read_bytes()
    verify(original, saved)
    if saved != fragment:
        raise ValueError("Сохранённый фрагмент отличается от расчётного")
    print("V315. Главное меню до и после удаления ярлыков")
    print("Было  Стало  ID      Значок  Название")
    for number, (key, name, icon) in enumerate(rows, 1):
        now = "—" if key in REMOVED else str(number)
        print(f"{number:4}  {now:>5}  0x{key:04X}  0x{icon:04X}  {name}")
    print(f"Проверено 10 → 8 пунктов. Обратная сборка совпала побайтно ({len(original)} байт).")
    print(f"{OUTPUT.name}, {len(saved)} байт. Только ресурс, не прошивка.")
    print("Видимость отдельных пунктов и отрисовка на телефоне не проверялись.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, struct.error, lzma.LZMAError) as error:
        sys.exit(f"Проверка не пройдена. {error}")
