"""V315. Локальная проверка путей SOS, без обращения к SIM, модему и журналам."""

import hashlib
import struct
import sys

sys.dont_write_bytecode = True

from unicorn import (
    UC_ARCH_ARM,
    UC_MODE_THUMB,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
)
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R1, UC_ARM_REG_R4, UC_ARM_REG_R5

from inspect_i17 import BACKUP
from menu_i17 import UI_BASE, label_reader, section
from unpack_i17 import decode_dcm

START, END = 0xA000, 0x3AE038
SOURCE = "5b08e26d606f96e6e4ea332cdd1d1092118cc2ef865e37f5b40aa3c6b99e801f"
SOS = 0xF011DEE0
HANDLER, SEND = 0x163794, 0x22EB04


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def word(data, at):
    return struct.unpack_from("<I", data, at)[0]


def application():
    with BACKUP.open("rb") as source:
        source.seek(START)
        region = source.read(END - START)
    check(hashlib.sha256(region).hexdigest() == SOURCE, "Не совпала область приложения V315")
    return bytes(START) + region


def direct_calls(ui):
    """Scan direct Thumb BL encodings only. This is not a full call graph."""
    expected = {
        0x216EF8: [],
        0x22AC40: [],
        0x22853C: [0x216F24, 0x22AC42],
        0x220590: [0x216F9E],
        0x22C308: [0x22AC98],
        HANDLER: [0xE8924, 0x2205C6, 0x22C346],
        SEND: [0x16385A, 0x2318D8],
        0x139CA4: [0x1ED788, 0x22ACA8, 0x22C366],
    }
    found = {address: [] for address in expected}
    for pos in range(0, len(ui) - 2, 2):
        hi, lo = struct.unpack_from("<HH", ui, pos)
        if hi & 0xF800 != 0xF000 or lo & 0xF800 != 0xF800:
            continue
        delta = (hi & 0x7FF) << 12 | (lo & 0x7FF) << 1
        if delta & 0x400000:
            delta -= 0x800000
        target = pos + 4 + delta
        if target in found:
            found[target].append(pos)
    check(found == expected, "Не совпали прямые вызовы функций SOS и SMS")


def verify_sos(rom, ui, modules):
    english, russian = label_reader(rom, "en"), label_reader(rom)
    help_text = english(0xA897)
    check(
        "5 key for the SOS key" in help_text and "nine group SOS number" in help_text, "Справка SOS"
    )
    check(russian(0xA896) == "Мне нужна помощь!", "Шаблон SOS")
    check(
        ui[0x210C10:0x210C16] == bytes.fromhex("11 48 02 22 05 21")
        and word(ui, 0x210C58) == UI_BASE + 0x216EF9,
        "Регистрация клавиши 5",
    )
    part = modules["dcm/13.raw"]
    check(
        part[0x1D4:0x1D8] == bytes.fromhex("00 f0 d8 e9")
        and struct.unpack_from("<II", part, 0x3B0) == (0xE51FF004, UI_BASE + 0x22AC41),
        "Второй путь с клавиши через DCM 13",
    )
    check(
        ui[0x2285B0:0x2285B4] == bytes.fromhex("09 2c cc d3")
        and ui.startswith(b"---mmi_check_sos_numbers", 0x2285BC),
        "Цикл по девяти записям",
    )
    check(
        ui.startswith(b"---mmi_sos_sms_send_handle", 0x163878)
        and ui.startswith(b"---mmi_begin_sos_cycle_send_sms", 0x2205DC)
        and ui.startswith(b"---mmi_begin_sos_cycle_dial", 0x1ED7A0),
        "Обработчики SOS",
    )
    # The first branch can use the configured text. The other one formats
    # a built-in English literal. Only addresses are read from this image.
    check(
        word(ui, 0x170DB8) + 0x10 == 0xA896
        and ui[0x170D6E:0x170D72] == bytes.fromhex("12 48 10 30")
        and all(word(ui, p) == 0xF011E4F6 for p in (0x170DBC, 0x22060C, 0xE8984)),
        "Буфер редактируемого текста SOS",
    )
    check(
        ui[0x22C322:0x22C324] == bytes.fromhex("13 a1")
        and ui.startswith(english(0xA896).encode("ascii") + b"\0", 0x22C370),
        "Встроенный английский текст SOS",
    )
    check(
        all(word(ui, p) == SOS for p in (0x216FA8, 0x2285B8, 0x2205D8, 0x22C36C))
        and word(ui, 0xE8980) == SOS + 0x10
        and word(ui, 0xE8970) == SOS + 6,
        "Общий массив номеров SOS",
    )
    direct_calls(ui)
    for offset in (HANDLER, SEND):
        pointer = struct.pack("<I", UI_BASE + offset + 1)
        check(
            all(
                pointer not in blob
                for blob in (rom[START:0x12C44C], ui, section("main.raw"), *modules.values())
            ),
            "Неожиданный указатель SMS",
        )


def check_selection(ui, part):
    """Run only comparisons and address arithmetic. Stop before every call."""
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    dcm = word(part, 40)
    for address, code in ((UI_BASE, ui), (dcm, part)):
        base = address & ~4095
        cpu.mem_map(base, (address - base + len(code) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(address, code)
    cpu.mem_map(SOS & ~4095, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
    cpu.reg_write(UC_ARM_REG_R4, SOS)
    for key in range(10):
        for event in range(4):
            cpu.mem_write(SOS + 8, bytes((key, event)))
            cpu.emu_start((dcm + 0x1C8) | 1, dcm + 0x1D8, count=6)
            expected = 0x1D4 if (key, event) == (5, 2) else 0x1D8
            check(cpu.reg_read(UC_ARM_REG_PC) == dcm + expected, "Ветвление по клавише")

    for count in (0, 1, 9):
        cpu.mem_write(SOS + 10, struct.pack("<H", count))
        for start, empty, nonempty in (
            (0x216F28, 0x216F30, 0x216F44),
            (0x22AC46, 0x22AC4E, 0x22AC5C),
        ):
            cpu.emu_start(UI_BASE + start + 1, UI_BASE + nonempty, count=4)
            check(
                cpu.reg_read(UC_ARM_REG_PC) == UI_BASE + (nonempty if count else empty),
                "Проверка количества адресатов",
            )

    for index in range(9):
        cpu.mem_write(SOS + 6, bytes((index, index)))
        for start, end, r4 in (
            (0x2205A4, 0x2205B4, SOS),
            (0x22C332, 0x22C33C, SOS),
            (0xE890E, 0xE891A, SOS + 6),
        ):
            cpu.reg_write(UC_ARM_REG_R4, r4)
            cpu.reg_write(UC_ARM_REG_R5, SOS + 0x10)
            cpu.emu_start(UI_BASE + start + 1, UI_BASE + end, count=8)
            check(
                cpu.reg_read(UC_ARM_REG_PC) == UI_BASE + end
                and cpu.reg_read(UC_ARM_REG_R1) == SOS + 0x10 + index * 0x52,
                "Адрес записи SOS",
            )


def main():
    rom, ui = application(), section("ui.raw")
    modules = dict(decode_dcm(rom))
    verify_sos(rom, ui, modules)
    check_selection(ui, modules["dcm/13.raw"])
    print("V315. Подтверждены ветви SOS от клавиши 5, код события 2.")
    print("Проверены 40 сочетаний, 6 проверок количества и 27 вычислений адреса записи.")
    print("Три прямых вызова UI+0x163794 используют таблицу до девяти адресатов SOS.")
    print("У общей функции UI+0x22EB04 есть и другой вызов из UI+0x2318D8.")
    print("Загрузка, смена SIM, косвенные вызовы и работа модема в тест не входят.")


if __name__ == "__main__":
    main()
