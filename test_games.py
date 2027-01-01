"""V315. Выполнить выбор обеих строк «Игры» без экрана, сети и телефона."""

import struct

from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                               UC_ARM_REG_R1, UC_ARM_REG_SP)

from check_sms import require
from maxbot_buttons import RX, RW, invoke, word
from inspect_i17 import BACKUP, BASE, checked_rom
from menu_i17 import ROOT, UI_BASE as UI, label_reader, menu, section, thumb_offset
from test_arm import CODE, LIST, RAM_END


def settings(rom, address, label):
    """В форме чередуются описатели подписи и списка значений."""
    count, title, rows = struct.unpack_from("<HH12xI", rom, address - BASE)
    require((count, title) == (6, 0xB611), "Форма настроек игры")
    result = {}
    for index in range(3):
        pos = rows - BASE + 32 * index
        caption, choice = struct.unpack_from("<I12xI", rom, pos + 12)
        name, = struct.unpack_from("<H", rom, caption - BASE)
        size, ptr = struct.unpack_from("<II", rom, choice - BASE)
        ids = struct.unpack_from(f"<{size}H", rom, ptr - BASE)
        result[label(name)] = tuple(map(label, ids))
    return result


def test_games():
    rom = checked_rom(BACKUP.read_bytes())
    main, ui = section("main.raw"), section("ui.raw")
    ru, en = label_reader(rom), label_reader(rom, "en")
    require(0xBCE4 in menu(rom, ROOT)[2] and 0x23E9 in menu(rom, 0xBCE4)[2],
            "Организатор → Игры")
    key, handler = struct.unpack_from("<II", main, 0x9CC88)
    require(key == 0x23E9, "Регистрация Игр")
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    cpu.mem_map(CODE, 4096, RX)
    cpu.mem_map(LIST, RAM_END - LIST, RW)
    cpu.mem_map(UI & ~4095, ((UI & 4095) + len(ui) + 4095) & ~4095, RX)
    cpu.mem_write(UI, ui)
    for page in (0xF00E0000, 0xF0119000, 0xF0168000):
        cpu.mem_map(page, 4096, RW)

    # Моделируем успешное открытие экрана, сравнение языка и системные
    # службы. Код формирования списка и выбора обработчиков выполняет CPU.
    calls = {}
    stubs = {0x16A11A, 0x1629D8, 0x16B01E, 0x16A108, 0x12C188, 0x12C190,
             0x163748, 0x12C308, 0x12C0E8, 0x1687A4, 0x169FB4, 0x144298,
             0x16AE18, 0x197BF0, 0x19C234, 0x160D00, 0x15F42C, 0x1402A8, 0x160D0A}
    # Два внешних вызова до построения меню. Перехват до выхода за ui.raw.
    def trace(uc, address, size, _):
        pos = address - UI
        if pos in (0x18F692, 0x18F6B0):
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, (address + 4) | 1)
        elif pos in stubs:
            calls[pos] = (uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1))
            if pos == 0x144298:
                sp = uc.reg_read(UC_ARM_REG_SP)
                count, ptr = word(uc, sp), word(uc, sp + 4)
                require(count == 2, "Число строк в Играх")
                calls[pos] = struct.unpack("<2H", uc.mem_read(ptr, 4))
            uc.reg_write(UC_ARM_REG_R0, int(pos in (0x12C188, 0x12C308)))
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    cpu.hook_add(UC_HOOK_CODE, trace)

    def action():
        require(calls[0x16B01E] == calls[0x16A108], "Разные действия левой клавиши и OK")
        return thumb_offset(calls[0x16A108][0])

    invoke(cpu, thumb_offset(handler), 0)
    invoke(cpu, action(), 0)
    rows = calls[0x144298]
    require(rows == (0xB603, 0xB611), "Строки экрана Игры")
    select = thumb_offset(calls[0x1687A4][0])
    for index, row in enumerate(rows):
        calls.clear()
        invoke(cpu, select, index)
        invoke(cpu, action(), 0)
        print(f"{ru(row)} ({en(row)})")
        if index == 0:
            require(0x19C234 in calls and word(cpu, 0xF01680BC + 0x38) == UI + 0x19A511,
                    "Обработчик Змейки")
            require("2,4,6,8" in ru(0xB607), "Управление в подсказке Змейки")
            print("  " + ", ".join(ru(k).strip() for k in (0xB604, 0xB605, 0xB606)))
        else:
            form = settings(rom, calls[0x160D00][1], ru)
            require(form == {"Аудио": ("Выкл.", "Вкл."), "Вибрация": ("Выкл.", "Вкл."),
                             "Громкость": tuple("1234567")}, "Параметры игры")
            for name, options in form.items():
                print(f"  {name} — {', '.join(options)}")


if __name__ == "__main__":
    test_games()
