"""V315. Проверка штатных функций списка, просмотра текста и редактора UCS-2.

python -B test_v315_mmi.py

В Unicorn выполняются исходные фрагменты V315. Выделение памяти, поиск
групп, очередь событий, ввод с клавиатуры и вывод на экран заменены
синтетическими данными. Это проверка соглашений вызова, не тест телефона.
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
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

from check_sms import MAIN, UI, call_target, require
from inspect_i17 import BACKUP, BASE, checked_rom
from menu_i17 import section

ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
STACK, END = 0x1F000, 0x20000
PARENT, CHILD, SCREEN, APP, EDIT = 0x11000, 0x11100, 0x11200, 0x11300, 0x11700
TITLE, SOFTKEY, BODY, ARRAY, ROWS, OUT = 0x12000, 0x12100, 0x12200, 0x12400, 0x12500, 0x13000
GID, EDITOR, SID = 0x4001, 0x4002, 0x16F3
PARENT_CALLBACK = 0x14001

# Разрешаем только нужные перемещаемые вызовы main.raw в памяти эмулятора.
CALLS = {
    0x8C268: 0x85921,
    0x8592C: 0x5AA8D,
    0x518AE: 0x8706D,
    0x52BC2: 0x51491,
    0x8BABC: 0x52BC1,
    0x49006: 0x51065,
    0x8C272: 0x86599,
    0x865A2: 0x5AA8D,
    0x865D0: 0x4D36C,
    0x439C6: 0x42F91,
    0x42F96: 0x54021,
    0x54022: 0x58C01,
    0x42FA6: 0x43443,
    0x48C9C: 0x50DFD,
}


def ucs2(text):
    return (text + "\0").encode("utf-16le")


class Fixture:
    def __init__(self):
        cpu = self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
        rom = checked_rom(BACKUP.read_bytes())[:0x12C44C]
        self.main = section("main.raw")
        for address, data in ((BASE, rom), (UI, section("ui.raw")), (MAIN, self.main)):
            page = address & ~4095
            cpu.mem_map(
                page, (address - page + len(data) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC
            )
            cpu.mem_write(address, data)
        cpu.mem_map(0xF0000000, 0x200000, UC_PROT_READ | UC_PROT_WRITE)
        cpu.mem_map(0x10000, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        cpu.mem_protect(PARENT_CALLBACK & ~4095, 4096, UC_PROT_READ | UC_PROT_EXEC)
        self.stub = {}
        self.seen = []
        cpu.hook_add(UC_HOOK_CODE, self.step)
        self.put(PARENT + 0x10, GID)
        self.put(PARENT + 0x18, APP, PARENT_CALLBACK)
        self.put(CHILD + 0x0C, PARENT, EDITOR)
        self.put(CHILD + 0x18, EDIT)
        self.put(SCREEN + 0x0C, CHILD, (EDITOR << 16) | SID)
        self.put(SCREEN + 0x18, 0, 0, UI + 0x191C95)
        cpu.mem_write(TITLE, ucs2("МАКС БОТ"))
        cpu.mem_write(SOFTKEY, ucs2("ОК"))
        self.stub[MAIN + 0x5AA8C] = lambda r: {GID: PARENT, EDITOR: CHILD}[r[0]]
        self.stub[UI + 0x12C2F0] = lambda r: TITLE if r[0] == 0x60 else SOFTKEY

    def put(self, address, *values):
        self.cpu.mem_write(address, struct.pack(f"<{len(values)}I", *values))

    def get(self, address, fmt="I"):
        return struct.unpack("<" + fmt, self.cpu.mem_read(address, struct.calcsize("<" + fmt)))

    def args(self, count=4):
        regs = tuple(self.cpu.reg_read(reg) for reg in ARGS)
        return (
            regs[:count]
            if count <= 4
            else regs + self.get(self.cpu.reg_read(UC_ARM_REG_SP), f"{count - 4}I")
        )

    def step(self, cpu, pc, size, data):
        # Явная остановка работает и при повторном входе в уже скомпилированный
        # блок с другой конечной точкой.
        if pc == self.until:
            cpu.emu_stop()
        elif pc - MAIN in CALLS:
            target = call_target(self.main, pc - MAIN, absolute=True)
            require(target == CALLS[pc - MAIN], "Переход main.raw")
            cpu.reg_write(UC_ARM_REG_LR, pc + 5)
            cpu.reg_write(UC_ARM_REG_PC, MAIN + target)
        elif pc in self.stub:
            args = self.args()
            self.seen.append((pc, args))
            result = self.stub[pc]
            cpu.reg_write(UC_ARM_REG_R0, result(args) if callable(result) else result)
            cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def run(self, start, *values, until=END):
        cpu = self.cpu
        self.until = until
        self.seen.clear()
        for reg, value in zip(ARGS, values):
            cpu.reg_write(reg, value)
        if len(values) > 4:
            self.put(STACK, *values[4:])
        cpu.reg_write(UC_ARM_REG_SP, STACK)
        cpu.reg_write(UC_ARM_REG_LR, END | 1)
        try:
            cpu.emu_start(start | 1, END, count=30000)
        except UcError as error:
            raise ValueError(f"Ошибка при PC={cpu.reg_read(UC_ARM_REG_PC):#x}") from error
        require(cpu.reg_read(UC_ARM_REG_PC) == until, "Не достигнута контрольная точка")
        if until == END:
            require(cpu.reg_read(UC_ARM_REG_SP) == STACK, "Стек после возврата")
        return cpu.reg_read(UC_ARM_REG_R0)


def check_views(f):
    f.stub.update(
        {
            BASE + 0x36EA0: 0,
            UI + 0x1595A8: 0,
            UI + 0x1606FC: 0,
            UI + 0x166EC8: 0,
            UI + 0x12C1C8: 0,
            UI + 0x167C20: 0,
        }
    )
    f.put(0xF012DBF4, 0x12440)
    f.put(0xF0088944, ROWS)
    names = ("Мама", "Папа", "Черновик")
    pointers = tuple(BODY + i * 0x40 for i in range(len(names)))
    for pointer, name in zip(pointers, names):
        f.cpu.mem_write(pointer, ucs2(name))
    f.put(ARRAY, *pointers)
    f.run(
        UI + 0x165A90, TITLE, 0, 0x96, 0x1D, len(names), ARRAY, 0, 0, 0, 1, 0, until=UI + 0x160738
    )
    require((UI + 0x1595A8, (TITLE, 0, SOFTKEY, SOFTKEY)) in f.seen, "Заголовок")
    require((UI + 0x1606FC, (3, 1, 0, 0x1E)) in f.seen, "Индекс меню")
    require(f.get(0x12440) == (len(names),), "Размер списка")
    for i, pointer in enumerate(pointers):
        require(f.get(ROWS + 32 * i + 16) == (pointer,), "Указатель на строку списка")
    text = "МАКС БОТ\nТы дома?"
    f.cpu.mem_write(BODY, ucs2(text))
    f.run(UI + 0x1692C8, 0x60, 0, 0x96, 0x1D, BODY, len(text) + 1, 0, until=UI + 0x15A2DC)
    require(f.args(9)[5:] == (BODY, len(ucs2(text)), len(ucs2(text)), 0), "Размеры буфера текста")


def check_editor(f):
    f.stub.update(
        {
            UI + 0x12C2A8: EDIT,
            UI + 0x12C188: EDITOR,
            UI + 0x12BF68: 0,
            UI + 0x155308: 0,
            UI + 0x159C0C: 0,
            UI + 0x12C190: 0,
            UI + 0x12C308: 1,
            UI + 0x12C0E8: 0,
            UI + 0x199628: 0,
            UI + 0x199640: 0,
            UI + 0x162794: 0,
            UI + 0x199634: 0,
            UI + 0x12C218: 0,
        }
    )
    require(f.run(UI + 0x167950, GID) == EDITOR, "Создание редактора")
    require((UI + 0x12C188, (GID, 4, UI + 0x19AC29, EDIT)) in f.seen, "Группа редактора")
    f.run(UI + 0x1679D8, EDITOR, 0x60, 0)
    f.run(UI + 0x167A0E, EDITOR, 0x80, 0, 0)
    f.run(UI + 0x161CD8, EDITOR, 0, 0x96)
    f.run(UI + 0x161CD8, EDITOR, 2, 0x96)
    f.run(UI + 0x167A30, EDITOR, until=UI + 0x12C1B8)
    require(f.args() == (EDITOR, SID, UI + 0x191C95, 0), "Вызов экрана редактора")
    for text in ("", "Привет, Ёж! 123", "Я" * 96):
        f.cpu.mem_write(BODY, ucs2(text))
        f.cpu.mem_write(OUT, b"\xaa" * 196)
        f.run(UI + 0x16795C, EDITOR, BODY, 194, 96)
        f.run(MAIN + 0x53B98, SCREEN, until=UI + 0x1954EC)
        require(
            f.args(10) == (0x60, 0, 0x96, 0x1D, 0x80, EDIT + 0x34, 97, 0, 0, 0),
            "Аргументы штатного редактора",
        )
        require(f.run(UI + 0x167A50, EDITOR, OUT, 194) == len(text), "Длина черновика")
        require(f.cpu.mem_read(OUT, len(ucs2(text))) == ucs2(text), "Текст черновика")
        require(f.cpu.mem_read(OUT + 194, 2) == b"\xaa\xaa", "Граница буфера")
    # Test the exact mode, capacity and title used by native/access_ui.c.
    f.run(UI + 0x1679D8, EDITOR, 0x912B, 0)
    f.run(UI + 0x167A0E, EDITOR, 0x20000002, 0, 0)
    for text in ("", "89000000001", "+123456789012345"):
        f.cpu.mem_write(BODY, ucs2(text))
        f.cpu.mem_write(OUT, b"\xaa" * 36)
        f.run(UI + 0x16795C, EDITOR, BODY, 34, 16)
        f.run(MAIN + 0x53B98, SCREEN, until=UI + 0x1954EC)
        require(
            f.args(10) == (0x912B, 0, 0x96, 0x1D, 0x20000002, EDIT + 0x34, 17, 0, 0, 0),
            "Аргументы редактора белого списка",
        )
        require(f.run(UI + 0x167A50, EDITOR, OUT, 34) == len(text), "Длина номера")
        require(f.cpu.mem_read(OUT, len(ucs2(text))) == ucs2(text), "Цифры номера")
        require(f.cpu.mem_read(OUT + 34, 2) == b"\xaa\xaa", "Граница номера")
    f.run(UI + 0x1679D8, EDITOR, 0x60, 0)
    f.run(UI + 0x167A0E, EDITOR, 0x80, 0, 0)
    # Пропускаем рендеринг, затем исполняем оригинальную регистрацию клавиш.
    # Левая клавиша требует непустой подписи. Отмена хранится в поле редактора.
    f.put(0xF013045C, SOFTKEY)
    f.stub.update({UI + 0x1954EC: 0, UI + 0x156E8C: 0, BASE + 0x4297A: 0, UI + 0x12BF18: 0})
    f.run(MAIN + 0x53B98, SCREEN)
    require(
        f.get(0xF01306CC) == (UI + 0x1959ED,) and f.get(0xF01306EC) == (UI + 0x1958F9,),
        "Назначение левой и центральной клавиш",
    )
    addr = f.run(UI + 0x15A548, 1, 0, until=PARENT_CALLBACK & ~1)
    require(f.get(addr, "HHIH") == (0x657E, 12, APP, EDITOR), "Подтверждение редактора")
    (cancel,) = f.get(0xF00E017C)
    require(cancel == UI + 0x195A0D, "Назначение отмены")
    addr = f.run(cancel, until=PARENT_CALLBACK & ~1)
    require(f.get(addr, "HHIH") == (0x657F, 12, APP, EDITOR), "Отмена редактора")
    f.run(UI + 0x15A548, 1, 2, until=UI + 0x12BF18)
    require(
        f.args(1) == (EDITOR,) and f.get(f.args()[1], "HHIH") == (0x6589, 12, 0, EDITOR),
        "Центральная клавиша до помещения в очередь",
    )
    f.run(UI + 0x167A8C, EDITOR)
    require(f.seen[-1][0] == UI + 0x12C218 and f.seen[-1][1][0] == EDITOR, "Закрытие редактора")


def check_lifetime(f):
    # В штатном примере UI+0xEC48C данные группы содержат второй буфер по +8.
    # Привязка контента заменена целиком. В тесте нет данных телефона.
    f.stub.update(
        {
            BASE + 0x45D3E: lambda r: {64: APP, 240: BODY}[r[0]],
            BASE + 0x45D30: 0,
            UI + 0x12C188: GID,
            UI + 0x170BD8: 0,
            UI + 0x12C190: 0,
            UI + 0x12C308: 1,
            UI + 0x16A11A: 0,
            UI + 0x178048: 0,
        }
    )
    f.run(UI + 0xEC48C, 5, until=UI + 0x12C1B8)
    require((UI + 0x12C188, (5, 4, UI + 0x170CC5, APP)) in f.seen, "Создание группы")
    require(f.get(APP, "H") == (GID,) and f.get(APP + 8) == (BODY,), "Память группы")
    require(f.args() == (GID, 0xB087, UI + 0x170C65, APP), "Параметры экрана")
    f.put(SCREEN + 0x0C, PARENT, (GID << 16) | 0xB087)
    f.put(SCREEN + 0x18, APP, 0, UI + 0x170C65)
    f.put(0xF00D91B8, PARENT, SCREEN)
    f.put(SCREEN + 0x3C, 0x13800)
    f.cpu.mem_write(BODY, ucs2("Синтетический текст"))
    f.run(MAIN + 0x53B98, SCREEN, until=UI + 0x1692C8)
    require((UI + 0x12C308, (GID, 0xB087, 0, UI + 0x170C65)) in f.seen, "Вход в форму")
    require(f.args(7)[4:] == (BODY, 120, 0x13800), "Содержание и история формы")

    f.run(MAIN + 0x48C84, until=MAIN + 0x50DFC)
    require(f.args(2) == (GID, 0xB087), "Возврат с текущей формы")

    def temporary_screen(args):
        require(args == (GID, 2, MAIN + 0x85EC5, 0), "Служебное окно")
        # Вместо создания настоящего окна меняется лишь активный объект модели.
        f.put(SCREEN + 0x10, (GID << 16) | 2)
        return 0

    f.stub[MAIN + 0x43442] = temporary_screen
    f.run(UI + 0x105EA8, until=MAIN + 0x50DFC)
    require(f.args(2) == (GID, 2), "При обновлении закрывается служебное окно")
    for event in (6, 7, 15):
        f.put(ARRAY, event | (16 << 16), APP)
        require(f.run(UI + 0x170CC4, ARRAY) == 0, "Результат обработчика")
        freed = [args[0] for pc, args in f.seen if pc == BASE + 0x45D30]
        require(freed == ([BODY, APP] if event == 15 else []), "Срок жизни данных")


def selftest():
    f = Fixture()
    check_views(f)
    check_editor(f)
    check_lifetime(f)
    print(
        "V315. Проверены список, просмотр текста, редактор до 96 символов, "
        "события и освобождение данных штатного примера в Unicorn."
    )


if __name__ == "__main__":
    selftest()
