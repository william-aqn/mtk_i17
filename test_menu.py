"""Исполнить в Unicorn код чтения меню V315. Все изменения только в RAM эмулятора."""

import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (
    UC_CPU_ARM_926, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_SP,
)

from inspect_i17 import BACKUP, BASE, checked_rom
from menu_clean import ENTRY, ROOT, build, read_ids
from menu_i17 import section


MAIN = 0xF02F2A40
COUNT, CHILDREN = 0x42ED8, 0x43160
INDEX, HIDDEN = 0x4E814, 0x49AE0
MENU_TABLE, HIDDEN_BITS = 0xF00C7854, 0xF0135784
RETURN, STACK, OUT = 0x10000, 0x22000, 0x20000
STK = 0xBCDC


def load_code(cpu):
    # В ZIMAGE поля этих BL хранят смещение цели от начала main.raw.
    # Восстанавливаем относительные BL только для четырёх исполняемых функций.
    # Не подменяем поиск ID, проверку видимости и выдачу списка заглушками.
    raw = section("main.raw")
    for start, end, calls in (
        (COUNT, 0x42F24, (0x42EDE, 0x42EF2, 0x42F02)),
        (CHILDREN, 0x431C0, (0x4316C, 0x4317C, 0x43186, 0x431A8)),
        (HIDDEN, 0x49B14, (0x49AE2,)),
        (INDEX, 0x4E868, ()),
    ):
        code = bytearray(raw[start:end])
        for pos in calls:
            hi, lo = struct.unpack_from("<HH", raw, pos)
            target = ((hi & 0x7FF) << 12) | ((lo & 0x7FF) << 1)
            if (hi & 0xF800 != 0xF000 or lo & 0xF800 != 0xF800
                    or target not in (INDEX, HIDDEN)):
                raise ValueError(f"Неизвестный вызов в main.raw 0x{pos:X}")
            delta = target - pos - 4
            struct.pack_into("<HH", code, pos - start,
                             0xF000 | ((delta >> 12) & 0x7FF),
                             0xF800 | ((delta >> 1) & 0x7FF))
        cpu.mem_write(MAIN + start, bytes(code))


def invoke(cpu, function, key):
    cpu.reg_write(UC_ARM_REG_R0, key)
    cpu.reg_write(UC_ARM_REG_R1, OUT)
    cpu.reg_write(UC_ARM_REG_SP, STACK)
    cpu.reg_write(UC_ARM_REG_LR, RETURN | 1)
    cpu.emu_start((MAIN + function) | 1, RETURN, count=12000)
    if cpu.reg_read(UC_ARM_REG_PC) != RETURN or cpu.reg_read(UC_ARM_REG_SP) != STACK:
        raise AssertionError(f"Функция 0x{function:X} не вернулась штатно")
    return cpu.reg_read(UC_ARM_REG_R0)


def test_menu():
    original, clean, _ = build()
    rom = checked_rom(BACKUP.read_bytes())
    from profile_i17 import maxbot_root
    maxbot = maxbot_root(rom)
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    cpu.mem_map(MAIN & ~0xFFF, 0x50000, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(RETURN, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(OUT, STACK - OUT, UC_PROT_READ | UC_PROT_WRITE)
    cpu.mem_map(MENU_TABLE & ~0xFFF, 0x1000, UC_PROT_READ)
    cpu.mem_map(HIDDEN_BITS & ~0xFFF, 0x1000, UC_PROT_READ)
    cpu.mem_map(BASE + 0x8F000, 0x5000, UC_PROT_READ)
    cpu.mem_write(BASE + 0x8F000, rom[0x8F000:0x94000])
    load_code(cpu)

    # Начальное состояние трёх переменных диспетчера меню, без загрузки ОС.
    table, = struct.unpack_from("<I", rom, 0x93250)
    size, = struct.unpack_from("<H", rom, 0x93100)
    cpu.mem_write(MENU_TABLE, struct.pack("<III", table, BASE + 0x93250, size))
    all_ids = read_ids(original)
    indices = {key: invoke(cpu, INDEX, key) for key in (*all_ids, ROOT)}
    if len(set(indices.values())) != len(indices) or max(indices.values()) >= size:
        raise AssertionError("Ошибочные индексы меню")
    header = table + indices[ROOT] * ENTRY.size
    if cpu.mem_read(header, ENTRY.size) != original[:ENTRY.size]:
        raise AssertionError("Выбран неверный описатель")

    cases = 0
    for resource in (original, clean, maxbot):
        # Меняется только число дочерних пунктов. Старые ID остаются за новой
        # границей списка, чтобы обнаружить их ошибочное чтение.
        cpu.mem_write(header + 2, resource[2:4])
        ids = read_ids(resource)
        for mask in range(1 << len(all_ids)):
            hidden = {key for j, key in enumerate(all_ids) if mask & (1 << j)}
            bits = bytearray((size + 7) // 8)
            for key in hidden:
                i = indices[key]
                bits[i // 8] |= 0x80 >> (i % 8)
            cpu.mem_write(HIDDEN_BITS, bytes(bits))
            cpu.mem_write(OUT, b"\xFF" * 24)
            count = invoke(cpu, COUNT, ROOT)
            written = invoke(cpu, CHILDREN, ROOT)
            expected = tuple(key for key in ids if key not in hidden)
            output = struct.pack(f"<{len(expected)}H", *expected).ljust(24, b"\xFF")
            if (count != len(expected) or written != count
                    or cpu.mem_read(OUT, 24) != output):
                raise AssertionError(f"Пунктов в ресурсе {len(ids)}, маска 0x{mask:X}, "
                                     f"ожидалось {expected}, получено {count}/{written}")
            if not hidden or hidden == {STK}:
                actual = struct.unpack(f"<{written}H", cpu.mem_read(OUT, 2 * written))
                print(f"{len(ids)} пунктов, STK {'скрыт' if hidden else 'виден'} → "
                      f"{count} видимых", " ".join(f"{key:04X}" for key in actual))
            cases += 1
    print(f"ARM926 Thumb. Проверено {cases} вариантов подсчёта и чтения ID.")


if __name__ == "__main__":
    test_menu()
