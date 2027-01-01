"""Проверка веб-ярлыков меню V315 в локальной копии. Адреса не открываются."""

import hashlib
import lzma
import struct
import sys

from inspect_i17 import BACKUP, BASE, checked_rom
from unpack_i17 import EXPECTED_OUTPUTS


UI_BASE = 0x1023C800
ROOT = 0xBCED
SERVICES = 0xBCDD


def section(name):
    data = (BACKUP.parent / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != EXPECTED_OUTPUTS[name]:
        raise ValueError(f"{name} не совпадает с проверенной распаковкой V315")
    return data


def label_reader(rom, language="ru"):
    def unpack(pos):
        address, size, packed = struct.unpack_from("<3I", rom, pos)
        start = address - BASE
        data = lzma.decompress(rom[start:start + packed], format=lzma.FORMAT_ALONE,
                               memlimit=16 << 20)
        if len(data) != size:
            raise ValueError(f"Ошибка размера ресурса ROM 0x{pos:X}")
        return data

    # В V315 17 языковых блоков. Высокие смещения в каждом указывают
    # в один словарь, начинающийся с нулевого символа. Отдельная таблица
    # для общих ID после 1814 локализованных строк остаётся независимой.
    limits = range(0x93750, 0x93A80, 0x30)
    if type(language) is int and 0 <= language < len(limits):
        descriptor = limits[language]
    else:
        descriptor = {"ru": 0x93960, "en": 0x93750}[language]
    boundary = max(struct.unpack_from("<I", rom, pos + 4)[0] for pos in limits) // 2
    local, pool, common = (unpack(pos).decode("utf-16le")
                           for pos in (descriptor, 0x93A80, 0x93AB0))
    local_offsets, shared_offsets = unpack(descriptor + 12), unpack(0x93ABC)
    address, count = struct.unpack_from("<IH", rom, descriptor - 8)
    if (address, count) != struct.unpack_from("<IH", rom, 0x93AA8):
        raise ValueError("Разные диапазоны идентификаторов языковых блоков")
    ranges = [struct.unpack_from("<3H", rom, address - BASE + 6 * j)
              for j in range(count)]

    def label(resource):
        for low, high, first in ranges:
            if low <= resource <= high:
                pos = (first + resource - low) * 2
                if pos >= len(local_offsets):
                    text = common
                    index, = struct.unpack_from("<H", shared_offsets, pos - len(local_offsets))
                else:
                    text = local
                    index, = struct.unpack_from("<H", local_offsets, pos)
                    if index >= boundary:
                        text, index = pool, index - boundary + 1
                return text[index:text.index("\0", index)]
        raise ValueError(f"Нет строки 0x{resource:04X}")

    return label


def menu(rom, menu_id):
    pos = 0x930E0 + (menu_id - ROOT) * 16
    parent, count, _, title, _, ptr = struct.unpack_from("<4H2I", rom, pos)
    ids = struct.unpack_from(f"<{count}H", rom, ptr - BASE) if count else ()
    return parent, title, ids


def thumb_offset(pointer):
    if not pointer & 1 or not UI_BASE <= pointer < UI_BASE + 0x2555D4:
        raise ValueError(f"Некорректный указатель Thumb 0x{pointer:08X}")
    return pointer - UI_BASE - 1


def pc_relative(ui, pos, opcode):
    # Thumb-1 LDR Rt, [pc, #imm] или ADR Rd, #imm, поле imm в словах.
    instr, = struct.unpack_from("<H", ui, pos)
    if instr >> 8 != opcode:
        raise ValueError(f"Неожиданная инструкция ui.raw 0x{pos:X}")
    return ((pos + 4) & ~3) + 4 * (instr & 0xFF)


def bl_target(ui, pos):
    hi, lo = struct.unpack_from("<HH", ui, pos)
    if hi & 0xF800 != 0xF000 or lo & 0xF800 != 0xF800:
        raise ValueError(f"Ожидался Thumb BL в ui.raw 0x{pos:X}")
    delta = (hi & 0x7FF) << 12 | (lo & 0x7FF) << 1
    if delta & 0x400000:
        delta -= 0x800000
    return pos + 4 + delta


def shortcut(ui, handler):
    # Две регистрации одной функции. Внутри неё MOVS r0,#2, ADR r1, BL, POP.
    pos = thumb_offset(handler)
    literal = pc_relative(ui, pos + 2, 0x48)
    if literal != pc_relative(ui, pos + 10, 0x48):
        raise ValueError(f"Разные обработчики клавиш в ui.raw 0x{pos:X}")
    callback, = struct.unpack_from("<I", ui, literal)
    action = thumb_offset(callback)
    if (struct.unpack_from("<2H", ui, action) != (0xB510, 0x2002)
            or struct.unpack_from("<H", ui, action + 10)[0] != 0xBD10):
        raise ValueError(f"Неизвестный обработчик в ui.raw 0x{action:X}")
    start = pc_relative(ui, action + 4, 0xA1)
    end = next((p for p in range(start, start + 256, 2) if ui[p:p + 2] == b"\0\0"), None)
    if end is None:
        raise ValueError(f"Нет конца строки в ui.raw 0x{start:X}")
    url = ui[start:end].decode("utf-16le")
    if not url.startswith(("http://", "https://")) or not url.isascii() or not url.isprintable():
        raise ValueError(f"Не найден адрес в ui.raw 0x{start:X}")
    return pos, action, start, url, bl_target(ui, action + 6)


def inspect():
    rom = checked_rom(BACKUP.read_bytes())
    main, ui = section("main.raw"), section("ui.raw")
    label = label_reader(rom)
    handlers = {}
    for pos in range(0x9CE00, 0x9CEF0, 8):
        key, handler = struct.unpack_from("<II", main, pos)
        handlers[key] = (pos, handler)

    lines = ["i17 Air V315. Локальная проверка веб-ярлыков"]
    calls = set()
    for group, wanted in ((ROOT, {0xBCEB, 0xBCEC}), (SERVICES, set(range(0xBCDE, 0xBCE4)))):
        _, title, children = menu(rom, group)
        if not wanted.issubset(children):
            raise ValueError(f"Не хватает пунктов в меню 0x{group:04X}")
        lines.append("Главное меню" if group == ROOT else label(title))
        for key in children:
            if key not in wanted:
                continue
            parent, resource, submenus = menu(rom, key)
            if parent != group or submenus or key not in handlers:
                raise ValueError(f"Не подтверждена связь с меню 0x{key:04X}")
            entry, handler = handlers[key]
            pos, action, start, url, target = shortcut(ui, handler)
            calls.add(target)
            lines.append(f"  0x{key:04X} {label(resource)} → {url}")
            lines.append(f"    main.raw 0x{entry:X} → ui.raw 0x{pos:X} → "
                         f"0x{action:X} → строка 0x{start:X}")

    if len(calls) != 1:
        raise ValueError("Ярлыки передают ссылки в разные функции")
    call = calls.pop()
    # Проследить обычную ветку с r0=2 до функции со ссылкой на ресурс «Браузер».
    dispatch = bl_target(ui, call + 0x50)
    if struct.unpack_from("<2H", ui, dispatch + 0x42) != (0x2C02, 0xD00D):
        raise ValueError("Не найдена ветка режима 2")
    browser = bl_target(ui, dispatch + 0x64)
    ref = pc_relative(ui, browser + 0x4A, 0x4D)  # LDR r5, [pc, #imm]
    resource, = struct.unpack_from("<I", ui, ref)
    if resource != 0x954F:
        raise ValueError("Не подтверждён ресурс браузера")
    lines.append(f"Общий вызов Thumb BL 0x{UI_BASE + call:08X} → "
                 f"0x{UI_BASE + dispatch:08X} → 0x{UI_BASE + browser:08X} "
                 f"(«{label(resource)}», 0x{resource:04X}).")
    lines.append("Это ссылки для браузера. Доступность сайтов не проверялась.")
    return "\n".join(lines)


if __name__ == "__main__":
    try:
        print(inspect())
    except (OSError, ValueError, struct.error, lzma.LZMAError) as error:
        sys.exit(f"Проверка не пройдена. {error}")
