"""Run the linked V315 MAX Bot handler, screens and editor in one emulated CPU."""

import struct

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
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

import maxbot_transport as mx
from access_fixture import MemoryFiles
from build_v315 import BASE, check
from build_v315 import UI_BASE as UI
from maxbot_buttons import RW, RX, bind_loaded, load_main, word
from maxbot_space import EXT_END
from menu_clean import ENTRY, descriptor
from menu_i17 import ROOT, label_reader, menu
from profile_i17 import MAXBOT
from test_arm import RETURN, STACK
from test_menu import MAIN

STATE, ARG, EDITBUF = 0x17000, 0x18000, 0x19000
TASK = STATE + 1300
ID, EDITOR = 0x4001, 0x4002
HOME, SETTINGS, READ, VERIFY, QUICK, GUIDE, UNLINK = range(0xBCEC, 0xBCF3)
ADAPTER, ADDRESS, PIN, PEER, FIELD, DRAFT = (STATE + n for n in (400, 408, 602, 628, 680, 684))
WRITE, EDIT_ADDRESS = 1, 2
REGS = UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3


class Handset:
    def __init__(self, build, hide_stk=False, *, worker=None):
        self.build = build
        self.stack = []
        self.editing = False
        self.notice = ""
        self.worker = worker or mx.Worker(build=build)
        self._secret = bytearray()
        self._root = b""
        self.protocol = ""
        self.keys = tuple(k for k in menu(build.rom, ROOT)[2] if not (hide_stk and k == 0xBCDC))
        label = label_reader(build.rom)
        self.labels = tuple(label(ENTRY.unpack(descriptor(build.rom, k))[3]) for k in self.keys)
        cpu = self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
        for start, data in ((BASE, build.rom[:EXT_END]), (UI, build.ui), (MAIN, build.main)):
            page = start & ~4095
            cpu.mem_map(page, (start - page + len(data) + 4095) & ~4095, RX)
            cpu.mem_write(start, data)
        cpu.mem_map(0xF0000000, 0x200000, RW)
        cpu.mem_map(0x10000, 4096, RX)
        cpu.mem_map(0x11000, 0x11000, RW)
        load_main(cpu, mapped=True)
        cpu.mem_write(BASE + 0x4297A, b"\x70\x47")
        bind_loaded(cpu, build.rom, MAXBOT, build.symbols["maxbot_open"], hide_stk=hide_stk)
        self.active = False
        self.files = MemoryFiles().bind(cpu)
        cpu.hook_add(UC_HOOK_CODE, self._stub)

    def number(self, address):
        return int.from_bytes(self.cpu.mem_read(address, 2), "little")

    def read(self, address, limit=96):
        text = self.cpu.mem_read(address, (limit + 1) * 2).decode(
            "utf-16le", errors="surrogatepass"
        )
        check("\0" in text, "Не найдена граница текста")
        return text.split("\0", 1)[0]

    def write(self, address, text, limit=96):
        raw = text.encode("utf-16le")
        check(len(raw) <= 2 * limit and "\0" not in text, "Слишком длинная строка")
        self.cpu.mem_write(address, raw.ljust((limit + 1) * 2, b"\0"))

    @property
    def is_open(self):
        return bool(self.stack)

    @property
    def screen(self):
        return self.stack[-1][0] if self.stack else None

    @property
    def command(self):
        return word(self.cpu, TASK)

    @property
    def online(self):
        return self.active and bool(self.number(ADAPTER + 2))

    @property
    def address(self):
        return self.read(ADDRESS)

    @property
    def pin(self):
        return self.read(PIN, 12)

    @property
    def peer(self):
        return self.read(PEER, 23)

    @property
    def field(self):
        return self.number(FIELD)

    @property
    def draft(self):
        return self.read(DRAFT)

    @property
    def pending(self):
        return bool(self.number(STATE + 4))

    @property
    def unread(self):
        return bool(self.number(ADAPTER + 4))

    def _stub(self, cpu, pc, size, _):
        check(pc not in (UI + 0x18CEFC, UI + 0x15E820), "Вызов старой ссылки")
        if pc == self.build.symbols["maxbot_open"] - 1:
            self.active = True
        if not self.active or UI + 0x15A548 <= pc < UI + 0x15A600:
            return
        pos = pc - UI
        if not (0 <= pos < len(self.build.ui) or pc in (BASE + 0x45D3E, BASE + 0x45D30)):
            return
        a, b, c, d = (cpu.reg_read(reg) for reg in REGS)
        sp = cpu.reg_read(UC_ARM_REG_SP)
        result = 0
        if pc == BASE + 0x45D3E:
            check(a == 3712 and b == c == 0, "Память формы")
            self.size = a
            result = STATE
        elif pc == BASE + 0x45D30:
            check(a == STATE and not any(cpu.mem_read(STATE, self.size)), "Очистка формы")
            self.active = False
        elif pos == 0x12C188:
            check((a, b, d) == (5, 0xBD22, STATE), "Группа МАКС БОТ")
            self.proc = c
            result = ID
        elif pos == 0x12C1B8:
            check(a == ID and d == STATE and HOME <= b <= UNLINK, "Экран МАКС БОТ")
            self.stack.append((b, c))
        elif pos == 0x12C190:
            result = a
        elif pos == 0x12C308:
            check(a == ID and (b, d) == self.stack[-1] and word(cpu, sp) == 2, "Вход в экран")
            result = 1
        elif pos == 0x12C220:
            result = self.screen
        elif pos == 0x12C1C0:
            result = ID
        elif pos == 0x12C018:
            result = STATE if a == ID else 0
        elif pos == 0x12C208:
            self.stack.pop()
        elif pos == 0x1687A4:
            self.highlight = a
        elif pos == 0x165A90:
            count, rows = word(cpu, sp), word(cpu, sp + 4)
            check(1 <= count <= 8 and (c, d) == (0x96, 0x1D), "Параметры списка")
            self.title = self.read(a)
            self.rows = [self.read(word(cpu, rows + 4 * i)) for i in range(count)]
        elif pos == 0x1692C8:
            check(a == 0xBCF9 and word(cpu, sp + 4) == 97, "Просмотр сообщения")
            self.body = self.read(word(cpu, sp))
        elif pos == 0x16B01E:
            self.ok = a
        elif pos == 0x16A108:
            check(a == self.ok, "Разные действия клавиши OK")
        elif pos == 0x16AE18:
            self.back_action = a
        elif pos == 0x16F1B0:
            self.notice = self.read(a)
        elif pos == 0x167950:
            check(a == ID, "Родитель редактора")
            result = EDITOR
        elif pos == 0x16795C:
            check(a == EDITOR and c == (d + 1) * 2 and d == 96, "Буфер редактора")
            self.initial, self.limit = self.read(b), d
        elif pos == 0x167A0E:
            expected = 0x100 if self.field == EDIT_ADDRESS else 0x80
            check((a, b, c, d) == (EDITOR, expected, 0, 0), "Тип ввода")
        elif pos == 0x167A30:
            self.editing = True
        elif pos == 0x167A50:
            check(a == EDITOR and c == 194, "Получение текста")
            text = self.read(EDITBUF)
            self.write(b, text)
            result = len(text)
        elif pos == 0x167A8C:
            self.editing = False
        elif pos not in (0x12C1B0, 0x16A11A, 0x1679D8, 0x161CD8):
            raise ValueError(f"Неизвестный вызов MMI +{pos:x}")
        cpu.reg_write(UC_ARM_REG_R0, result)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def call(self, entry, *args):
        cpu = self.cpu
        for reg, value in zip(REGS, args):
            cpu.reg_write(reg, value)
        cpu.reg_write(UC_ARM_REG_SP, STACK)
        cpu.reg_write(UC_ARM_REG_LR, RETURN | 1)
        cpu.emu_start(entry, RETURN, count=50000)
        check(
            cpu.reg_read(UC_ARM_REG_PC) == RETURN and cpu.reg_read(UC_ARM_REG_SP) == STACK,
            "Возврат из ARM",
        )
        return cpu.reg_read(UC_ARM_REG_R0)

    def open_maxbot(self, button=2):
        check(button in (0, 2) and not self.active, "Клавиша запуска")
        self.call(UI + 0x15A549, 1, button)
        check(self.screen == HOME, "Не открыт чат")
        self.cpu.mem_write(ADAPTER, b"\1\0")
        self.redraw()

    def forget(self):
        self._secret[:] = bytes(len(self._secret))
        self._secret.clear()
        self._root = b""
        self.protocol = ""

    def redraw(self):
        if not self.stack:
            self.event(15)
            self.forget()
            self.rows = []
            self.initial = self.title = self.body = self.notice = ""
            return
        if not self.editing:
            self.rows, self.body = [], ""
            self.cpu.mem_write(ARG, struct.pack("<III", ID, self.screen, STATE))
            self.call(self.stack[-1][1], ARG)

    def event(self, event):
        self.cpu.mem_write(ARG, struct.pack("<HHII", event, 12, STATE, EDITOR))
        self.call(self.proc, ARG)

    def choose(self, index=0):
        check(not self.editing and not self.command, "Есть незавершённое действие")
        self.notice = ""
        if self.rows:
            check(0 <= index < len(self.rows), "Выбор пункта")
            self.call(self.highlight, index)
        self.call(self.ok)
        if not self.online and self._secret:
            self.forget()
        self.redraw()

    def back(self):
        if self.editing:
            self.finish(None)
        else:
            check(not self.command, "Ожидается ответ")
            self.notice = ""
            self.call(self.back_action)
            self.redraw()

    def finish(self, text):
        check(self.editing, "Редактор закрыт")
        self.notice = ""
        if text is not None:
            check(len(text.encode("utf-16le")) <= 2 * self.limit, "Превышен лимит ввода")
            if self.field == WRITE and text:
                check(
                    all(
                        32 <= ord(ch) <= 126 or "А" <= ch <= "я" or ch in "Ёё£¤¥§€\n" for ch in text
                    ),
                    "Используйте буквы и символы телефона.",
                )
            self.write(EDITBUF, text)
        self.event(0x657F if text is None else 0x657E)
        self.write(EDITBUF, "")
        self.initial = ""
        self.redraw()

    def exchange(self, *, token=None, root=None):
        """One native command. Actual user interaction is blocked while the worker runs."""
        cmd = self.command
        check(cmd in (mx.NEW_PIN, mx.PAIR, mx.POLL, mx.POST), "Нет запроса")
        if cmd == mx.PAIR:
            self.forget()
            if token:
                self._secret.extend(token)
            self._root = root or b""
        elif cmd == mx.NEW_PIN:
            self.forget()
        state = self.cpu.mem_read(STATE, self.size)
        try:
            result = self.worker.execute(state, root=self._root, token=self._secret, native=True)
            self.cpu.mem_write(STATE, result.payload)
            check(not self.command, "Нет результата команды ARM")
            if result.protocol:
                self.protocol = result.protocol
            if result.code:
                self.notice = result.message
            elif cmd == mx.PAIR:
                self.notice = "Подключено"
            elif cmd == mx.NEW_PIN:
                self.notice = "Отправьте код боту за 5 минут"
            elif cmd == mx.POST:
                self.notice = "MAX принял сообщение"
            else:
                self.notice = "Новое сообщение" if self.unread else "Новых сообщений нет"
            self.redraw()
            return result
        except BaseException:
            # Stop the session, do not replay requests after a halted worker.
            self.stack.clear()
            self.redraw()
            raise
        finally:
            if not self.online:
                self.forget()

    def close(self):
        self.forget()
        if self.active:
            self.stack.clear()
            self.redraw()
