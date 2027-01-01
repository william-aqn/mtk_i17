"""V315. Проверка штатного всплывающего сообщения до создания группы окон.

python -B test_v315_popup.py запускает исходную функцию с синтетическим
текстом. check_screen проверяет точку входа приложения в переданной сборке.
Экран, таймеры и клавиши реального телефона здесь не эмулируются.
"""

import struct
import sys

sys.dont_write_bytecode = True
from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_MODE_THUMB,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R6,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

from check_sms import MAIN, UI, call_target
from inspect_i17 import BACKUP, BASE, checked_rom
from menu_i17 import section

POPUP = UI + 0x16F1B0
DISPATCH = UI + 0x18DC4E
OBJECT = 0xF011EC20
TEXT, STACK = 0x11000, 0x1F000
ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
OPTIONS = struct.pack("<IIHHII", 0, 0, 0xF00, 5, 0, 0)
# В main.raw дальние вызовы записаны смещением цели от начала модуля.
# Это реальные функции копирования, подсчёта длины и добавления многоточия.
CALLS = {0x91948: 0x84CC5, 0x43A32: 0x48113, 0x91634: 0x84CA5}


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def _emulate(rom, ui, main, entry, expected, *, button=None, hide_stk=False):
    require(
        expected and "\0" not in expected and all(ord(c) <= 0xFFFF for c in expected),
        "Ожидается непустая строка UCS-2 без внутреннего нуля",
    )
    raw = (expected + "\0").encode("utf-16le")
    visible = expected if len(expected) <= 51 else expected[:51] + "..."
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    # Адрес распакованного UI пересекается с областью упакованных ресурсов.
    # Из ROM нужны только исполняемая часть и встроенные строки.
    for address, code in ((BASE, rom[:0x12C44C]), (UI, ui), (MAIN, main)):
        page = address & ~4095
        size = (address - page + len(code) + 4095) & ~4095
        cpu.mem_map(page, size, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(address, bytes(code))
    cpu.mem_map(0xF0000000, 0x200000, UC_PROT_READ | UC_PROT_WRITE)
    cpu.mem_map(0x10000, 4096, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(0x11000, 0x11000, UC_PROT_READ | UC_PROT_WRITE)
    start = entry
    if button is not None:
        from maxbot_buttons import ITEM, bind_loaded, load_main

        require(button in (0, 2), "Клавиша выбора")
        load_main(cpu, mapped=True)
        cpu.mem_write(BASE + 0x4297A, b"\x70\x47")  # Stub the key logger only.
        bind_loaded(cpu, rom, ITEM, entry, hide_stk=hide_stk)
        cpu.reg_write(UC_ARM_REG_R0, 1)
        cpu.reg_write(UC_ARM_REG_R1, button)
        start = UI + 0x15A549
    cpu.reg_write(UC_ARM_REG_SP, STACK)
    cpu.reg_write(UC_ARM_REG_LR, 0x20001)
    if entry == POPUP + 1:
        # Самотест исходной прошивки, без подмены её кода и ресурсов.
        cpu.mem_write(TEXT, raw)
        for reg, value in zip(ARGS, (TEXT, 3, 5, 0)):
            cpu.reg_write(reg, value)

    def args():
        return tuple(cpu.reg_read(reg) for reg in ARGS)

    trace = []

    def step(machine, pc, size, data):
        require(pc not in (UI + 0x18CEFC, UI + 0x15E820), "Вызван старый ярлык")
        if button is not None and pc in (UI + 0x15A5A4, entry & ~1):
            trace.append(pc)
        if pc == POPUP:
            pointer, event, group, extra = args()
            require((event, group, extra) == (3, 5, 0), "Параметры вызова MMI")
            require(
                not (pointer & 1) and machine.mem_read(pointer, len(raw)) == raw,
                "Текст на входе MMI",
            )
            trace.append(pc)
        elif pc == UI + 0x16A8A0:
            require(machine.mem_read(args()[2], 20) == OPTIONS, "Параметры окна")
            trace.append(pc)
        elif pc - MAIN in CALLS:
            offset = pc - MAIN
            target = call_target(main, offset, absolute=True)
            require(target == CALLS[offset], f"Вызов main.raw+0x{offset:X}")
            trace.append(pc)
            machine.reg_write(UC_ARM_REG_LR, pc + 5)
            machine.reg_write(UC_ARM_REG_PC, MAIN + target)
        elif pc == UI + 0x18DC28:
            trace.append(pc)

    cpu.hook_add(UC_HOOK_CODE, step)
    try:
        cpu.emu_start(start, DISPATCH, count=30000)
    except UcError as error:
        raise ValueError(
            f"Ошибка эмуляции по адресу 0x{cpu.reg_read(UC_ARM_REG_PC):08X}"
        ) from error
    require(cpu.reg_read(UC_ARM_REG_PC) == DISPATCH, "Не достигнут вызов диспетчера окон")
    path = [POPUP, UI + 0x16A8A0, MAIN + 0x91948, MAIN + 0x43A32]
    if button is not None:
        path[:0] = [UI + 0x15A5A4, entry & ~1]
    if len(expected) > 51:
        path.append(MAIN + 0x91634)
    require(trace == path + [UI + 0x18DC28], "Неверная последовательность вызовов MMI")
    require(args() == (5, 0x1701, UI + 0x18E41D, OBJECT), "Регистрация группы окон")
    require(cpu.reg_read(UC_ARM_REG_R6) == UI + 0x19038D, "Обработчик показа окна")
    record = cpu.mem_read(OBJECT, 0xAC)
    require(
        record[4:6] == b"\0\x03"
        and record[0x78:0x7A] == b"\x01\x17"
        and record[0x7C:0x90] == OPTIONS,
        "Поля объекта MMI",
    )
    text = record[6:0x76].decode("utf-16le")
    require(text.startswith(visible + "\0"), "Текст, переданный диспетчеру окон")
    return text.split("\0", 1)[0]


def check_screen(rom, ui, main, entry, expected, *, button=None, hide_stk=False):
    """Запустить обработчик Thumb без аргументов. Вернуть текст буфера MMI."""
    require(0x100CFD00 <= entry < 0x100D07D4 and entry & 1, "Точка входа приложения")
    return _emulate(rom, ui, main, entry, expected, button=button, hide_stk=hide_stk)


def selftest():
    rom = checked_rom(BACKUP.read_bytes())
    ui, main = section("ui.raw"), section("main.raw")
    for message in ("МАКС БОТ\nТы дома?", "Ё" * 51, "я" * 52):
        _emulate(rom, ui, main, POPUP + 1, message)
    print("V315. Штатный обработчик MMI дошёл до UI+0x18DC4E во всех трёх проверках.")
    print("Проверены перенос строки, 51 символ и сокращение строки из 52 символов.")


if __name__ == "__main__":
    selftest()
