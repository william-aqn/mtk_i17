"""V315 phonebook round trips. No physical phone, live SIM, real card or traffic."""

import struct
import unittest
from unittest.mock import patch

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

from access_fixture import CLOSE, OPEN, READ, SEEK, SIZE, WRITE
from build_v315 import assemble, check, policy_table
from firmware_i17.phonebook import Contact
from firmware_i17.vcard import checked, encode
from maxbot_handset import ARG, BASE, ID, REGS, STATE, UI, word
from maxbot_resources import BOOK_MENU
from test_access_v315 import BOOK, CACHE, DIR, INDEX, Settings, phonebook, set_word
from test_stock import restore_main_bl

HOME, EXPORT, PREVIEW, INFO = range(0xBD00, 0xBD04)
FIRST = "E:\\BOOK01.VCF"
SECOND = "E:\\BOOK02.VCF"
FILE = "E:\\IMPORT.VCF"
SAVE = 0x20A7
GROUP_PTR = 0xF016CE9C
A = Contact("Тест, А; №1", "+79000000001")
B = Contact("Контакт Б", "89000000002")
C = Contact("Иван\\Иванов", "+44123456789")


def args(cpu):
    return [cpu.reg_read(reg) for reg in REGS]


def ret(cpu, v):
    cpu.reg_write(UC_ARM_REG_R0, v & 0xFFFFFFFF)
    cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))


class Card:
    def __init__(self):
        self.data = {}
        self.open = None
        self.fail = ""
        self.writes = []
        self.inserted = True
        self.pos = 0

    def bind(self, cpu):
        for addr in [OPEN, SIZE, SEEK, READ, WRITE, CLOSE, BASE + 0x5E00C, BASE + 0x444BC]:
            cpu.hook_add(UC_HOOK_CODE, self.step, begin=addr, end=addr)
        return self

    def step(self, cpu, pc, size, user):
        a, b, c, d = args(cpu)
        rc = 0
        if pc == BASE + 0x5E00C:
            check((a, b, c) == (16, 1, 1), "Removable only")
            rc = ord("E") if self.inserted else -26
        elif pc == BASE + 0x444BC:
            check(a == ord("E") and b == 0, "Drive status")
            rc = -26 if self.fail == "status" else 0
        elif pc == OPEN:
            name = bytes(cpu.mem_read(a, 32)).decode("utf-16le").split("\0")[0]
            check(
                self.open is None and b in (0x100, 0x10000) and name.startswith("E:\\"),
                "Only removable files",
            )
            self.pos = 0
            if self.fail == "open":
                rc = -3
            elif b == 0x100 and name not in self.data:
                rc = -9
            else:
                if b == 0x10000:
                    check(name.startswith("E:\\BOOK") and name.endswith(".VCF"), "Output name")
                    if self.fail == "race":
                        self.data[name] = b"previous"
                    self.data.setdefault(name, b"")
                self.open = (name, b)
                rc = 6
        else:
            check(a == 6 and self.open is not None, "Valid descriptor")
            name, mode = self.open
            if pc == CLOSE:
                self.open = None
                rc = -1 if self.fail == "close" else 0
            elif pc == SIZE:
                set_word(cpu, b, len(self.data[name]))
                rc = -4 if self.fail == "size" else 0
            elif pc == SEEK:
                check(mode == 0x100 and c == 0 and b < len(self.data[name]), "Valid seek")
                self.pos = b
                rc = -5 if self.fail == "seek" else b
            elif pc == WRITE:
                check(mode == 0x10000 and self.pos == len(self.data[name]), "Only append")
                if self.fail == "write":
                    c -= 1
                self.writes.append(name)
                self.data[name] += bytes(cpu.mem_read(b, c))
                self.pos += c
                set_word(cpu, d, c)
            elif pc == READ:
                check(mode == 0x100 and self.pos + c <= len(self.data[name]), "Valid read")
                if self.fail == "short":
                    c -= 1
                raw = self.data[name][self.pos : self.pos + c]
                if self.fail == "corrupt":
                    raw = raw[:2] + b"\0" + raw[3:]
                cpu.mem_write(b, raw)
                self.pos += c
                set_word(cpu, d, c)
        ret(cpu, rc)


class Book(Settings):
    def __init__(self, build, people=(), lang="ru"):
        with patch("maxbot_handset.MemoryFiles", Card):
            super().__init__(build, lang=lang)
        restore_main_bl(self.cpu, 0x91948, 0x84CC4)
        source, dest, n = struct.unpack_from("<III", build.rom, 0x63588)
        check((source, dest, n) == (BASE + 0x12B878, 0x70008000, 0xBC4), "IRAM switch")
        self.cpu.mem_map(dest, 4096, 5)
        self.cpu.mem_write(dest, build.rom[source - BASE : source - BASE + n])
        self.people = list(people)
        self.forms = []
        self.init_book()
        set_word(self.cpu, 0xF008B1F4, 0x1D000)
        set_word(self.cpu, 0x1D000, 0x1D100)
        self.heap = 0x1E000
        self.cui = False
        self.bad_mode = False
        self.denied = False
        self.menu(BOOK_MENU)

    def init_book(self):
        cpu = self.cpu
        cpu.mem_write(BOOK, bytes(0x5208 + 2000))
        cpu.mem_write(CACHE, bytes(0xF40))
        phonebook(cpu, {})
        set_word(cpu, BOOK - 4, 500 + (len(self.people) << 16))
        self.nvram = {}
        index = 0
        for j, person in enumerate(self.people):
            name, number = person.name, person.number
            self.write(BOOK + j * 42, name, 20)
            mask = 1 + (2 if name else 0) + (8 if number else 0)
            set_word(cpu, BOOK + 0x5208 + 4 * j, mask)
            if number:
                self.nvram[j] = number
                digits = number.removeprefix("+")
                if digits.isdigit():
                    cpu.mem_write(INDEX + 8 * index, struct.pack("<H2xI", j, int(digits[-9:])))
                    index += 1
        cpu.mem_write(DIR + 4, struct.pack("<HH", index, len(self.people)))

    def _stub(self, cpu, pc, size, user):
        p = pc - UI
        if p not in (
            0x12C1B8,
            0x1692C8,
            0x123EAC,
            0x12C188,
            0x12C190,
            0x12C218,
            0x23CB54,
            0x139340,
            0x168084,
        ):
            return super()._stub(cpu, pc, size, user)
        a, b, c, d = args(cpu)
        result = 0
        if p == 0x12C1B8:
            check(a == ID and HOME <= b <= INFO and d == STATE, "Book group screen")
            self.stack.append((b, c))
        elif p == 0x1692C8:
            sp = cpu.reg_read(UC_ARM_REG_SP)
            check(a == 0x6E01 and word(cpu, sp + 4) == 241, "Contact text")
            self.body = self.read(word(cpu, sp), 240)
        elif p == 0x123EAC:
            check(a in (28, 260, 1176) and b == 1, "PHB allocator")
            result = self.heap
            self.heap += a
            check(self.heap <= 0x21100, "Bounded PHB memory")
        elif p == 0x12C188 and a == ID:
            check(b == SAVE and c == UI + 0x235AD9 and self.number(d) == b, "Real save CUI")
            self.cui = True
            if self.bad_mode:
                cpu.mem_write(d + 0x31, b"\2")
            result = b
        elif p == 0x12C190 and a == SAVE:
            check(b == 1 and self.cui, "Activate editor")
            result = a
        elif p == 0x12C218:
            if a:
                check(a == SAVE and self.cui, "Close matching CUI only")
                self.editing = self.cui = False
                set_word(cpu, GROUP_PTR, 0)
                self.heap = 0x1E000
        elif p == 0x23CB54:
            # Stock save CUI after real create, prefill, launch, ready,
            # capacity and storage routing. Stop before the physical screen.
            form = word(cpu, 0xF016CF1C)
            check(
                self.number(form) == SAVE
                and self.number(form + 2) == ID
                and self.number(form + 0x1A) == 65535,
                "Fresh entry",
            )
            check(bytes(cpu.mem_read(form + 0x30, 2)) == b"\1\1", "Phone-only ADD mode")
            data = word(cpu, form + 0x2C)
            self.forms.append(Contact(self.read(data, 20), self.read(data + 42, 41)))
            self.editing = True
        elif p == 0x139340 and self.denied:
            result = 0
        else:
            return super()._stub(cpu, pc, size, user)
        ret(cpu, result)

    def answer(self, ok=True, *, failure=False, sender=SAVE):
        check(self.editing, "Editor not active")
        j = len(self.people)
        if ok and not failure and sender == SAVE:
            self.people.append(self.forms[-1])
            self.init_book()
        self.cpu.mem_write(
            ARG,
            struct.pack(
                "<HHIHHihH",
                0x2063 if ok else 0x2064,
                20,
                STATE,
                sender,
                0,
                -1 if failure or not ok else 0,
                j,
                0,
            ),
        )
        self.call(self.proc, ARG)
        self.redraw()

    def export(self):
        self.choose(0)
        check(self.screen == EXPORT and not self.files.open, "Confirmation first")
        self.choose()
        check(self.files.open is None, "Output closed")

    def start(self, people):
        self.files.data[FILE] = encode(people)
        self.choose(1)
        check(self.files.open is None, "Input closed")


class TestHandsetBook(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = assemble(policy=policy_table())

    def test_backup_canonical_and_new_file_only(self):
        rows = [
            A,
            B,
            C,
            Contact("字" * 20, "+" + "9" * 40),
            Contact("", "123"),
            Contact("Без номера", ""),
        ]
        q = Book(self.build, rows)
        self.assertEqual(q.title, "Контакты")
        q.choose(0)
        self.assertIn("SIM", q.body)
        self.assertEqual(q.files.writes, [])
        q.back()
        q.export()
        self.assertIn("BOOK01.VCF", q.body)
        self.assertEqual(q.files.data[FIRST], encode(rows))
        q.back()
        q.export()
        self.assertIn("BOOK02.VCF", q.body)
        self.assertEqual(q.files.data, {FIRST: encode(rows), SECOND: encode(rows)})
        q.back()
        q.choose(2)
        self.assertIn("Пропущено: 6", q.body)
        q.back()
        q.back()
        self.assertFalse(q.active)

    def test_actual_save_editor_cancel_retry_and_skip(self):
        q = Book(self.build, [A])
        q.start([Contact("Уже есть", "89000000001"), B, C])
        self.assertEqual(q.title, "2/3")
        self.assertEqual(q.rows[:2], [B.name, B.number])
        self.assertFalse(q.files.writes)
        q.choose(2)
        self.assertEqual(q.forms, [B])
        q.answer(sender=0x40F0)
        self.assertTrue(q.editing)
        q.answer(False)
        self.assertEqual(q.title, "2/3")
        q.choose()
        q.answer(failure=True)
        self.assertEqual(q.title, "2/3")
        q.choose()
        q.answer()
        self.assertEqual(q.title, "3/3")
        self.assertEqual(q.people, [A, B])
        q.choose(3)
        self.assertIn("Пропущено: 2", q.body)
        self.assertIn("Сохранено: 1", q.body)
        q.back()
        q.back()
        self.assertFalse(q.active)

    def test_import_uses_latest_card_export(self):
        source = Book(self.build, [B, C])
        source.export()
        q = Book(self.build, lang="en")
        q.files.data = {FIRST: encode([A]), SECOND: source.files.data[FIRST]}
        q.choose(2)
        self.assertEqual(q.rows[:2], [B.name, B.number])
        for wanted in [B, C]:
            q.choose()
            self.assertEqual(q.forms[-1], wanted)
            q.answer()
        self.assertIn("Saved: 2", q.body)
        self.assertEqual(q.people, [B, C])
        self.assertFalse(q.files.writes)

    def test_bad_card_is_not_a_partial_import(self):
        src = encode([A, B])
        for damaged in (
            src[:-1],
            src[: len(encode([A]))],
            src + b"<",
            src[:-34] + b"\0" + src[-33:],
            b"",
            b"BEGIN:VCARD\r\n" * 15,
            src[1:],
        ):
            q = Book(self.build)
            q.files.data[FILE] = damaged
            q.choose(1)
            self.assertIn("VCF", q.body)
            self.assertEqual(q.forms, [])
            self.assertFalse(q.files.writes)
            self.assertIsNone(q.files.open)

    def test_recoverable_errors(self):
        for fault in (
            "open",
            "close",
            "write",
            "size",
            "seek",
            "short",
            "race",
            "corrupt",
            "status",
        ):
            q = Book(self.build, [A])
            q.files.fail = fault
            q.export()
            self.assertNotIn("Сохранено", q.body)
            self.assertFalse(q.editing)
            if fault == "race":
                self.assertEqual(q.files.data[FIRST], b"previous")
                self.assertFalse(q.files.writes)
        q = Book(self.build)
        q.export()
        self.assertIn("нет контактов", q.body)
        q.back()
        q.choose(1)
        self.assertIn("IMPORT.VCF", q.body)
        q.back()
        q.files.inserted = False
        q.choose(1)
        self.assertIn("Вставьте", q.body)

    def test_conflicts_before_editor(self):
        for fault in ("busy", "full", "wrong", "denied", "slot", "not-ready"):
            q = Book(self.build)
            q.start([A])
            if fault == "busy":
                q.cpu.mem_write(0xF016CE95, b"\1")
            if fault == "full":
                set_word(q.cpu, BOOK - 4, 500 + (500 << 16))
            if fault == "wrong":
                q.bad_mode = True
            if fault == "denied":
                q.denied = True
            if fault == "slot":
                set_word(q.cpu, GROUP_PTR, 0x1D100)
            if fault == "not-ready":
                q.cpu.mem_write(DIR, b"\0")
            q.choose()
            self.assertFalse(q.editing)
            self.assertFalse(q.forms)
            self.assertTrue(q.body)
            self.assertFalse(q.files.writes)

    def test_card_removed_between_contacts(self):
        q = Book(self.build)
        q.start([A, B])
        q.choose()
        q.files.inserted = False
        q.answer()
        self.assertIn("Вставьте", q.body)
        self.assertEqual(q.people, [A])
        self.assertFalse(q.editing)
        self.assertIsNone(q.files.open)

    def test_phone_only_no_sim_and_no_overwrite(self):
        q = Book(self.build, [A])
        phonebook(q.cpu, {0: A.number, 500: B.number, 899: C.number})
        set_word(q.cpu, BOOK + 0x5208, 11)
        q.export()
        self.assertEqual(checked(q.files.data[FIRST]), [A])
        q.back()
        q.files.data["E:\\BOOK99.VCF"] = b"preserve"
        q.export()
        self.assertIn("BOOK99", q.body)
        self.assertEqual(q.files.data["E:\\BOOK99.VCF"], b"preserve")


if __name__ == "__main__":
    unittest.main()
