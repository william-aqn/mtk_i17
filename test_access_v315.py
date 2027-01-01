"""V315 whitelist integration tests: real rebuilt ARM, synthetic RAM and no radio.

All MMI display, file, network queue and allocator boundaries are emulated.
Never connect a device or originate a real call or message from this test.
"""

import struct
import unittest

from unicorn import UcError
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)

from build_v315 import assemble, check, policy_table
from maxbot_handset import (
    ARG,
    BASE,
    EDITBUF,
    EDITOR,
    ID,
    REGS,
    RETURN,
    STACK,
    STATE,
    UI,
    Handset,
    word,
)
from menu_clean import ENTRY, descriptor
from menu_i17 import label_reader
from test_stock import restore_main_bl

PARENT, PICKER = 0x4000, 0x4003
MENU, LABEL, DIAL, RECIPIENT, HANDLE, MESSAGE, CONTEXT, RESULT = range(0x1A000, 0x1A800, 0x100)
CALLBACK = 0x10081
SMS_ID, DRAFT, TO = 0x4210, 0x1C000, 0x1D000
BOOK, CACHE, DIR, INDEX, SIM = 0xF01800BC, 0xF0185A94, 0xF01885F8, 0xF01869D8, 0xF0198B7C
HOME, MODES, NUMBERS, ITEM, REMOVE, RESTRICT, HELP, RESET = range(0xBCF4, 0xBCFC)
MOM, DAD, OTHER, SUFFIX = "79000000001", "79000000002", "79000000003", "44000000001"
VOICE_CONTINUE, SMS_CONTINUE = UI + 0x1662A0, UI + 0x2318DC
PRESERVED = UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7


def set_word(cpu, addr, value):
    cpu.mem_write(addr, struct.pack("<I", value))


def phonebook(cpu, entries, digits=9, ready=True):
    """Populate the stock numeric index, cached phone records and SIM BCD."""
    cpu.mem_write(0xF01894F6, bytes([ready]))
    cpu.mem_write(0xF0172598, b"\x07")
    cpu.mem_write(DIR, struct.pack("<4BHH", int(ready), 0, digits, 0, len(entries), len(entries)))
    for slot in range(2):
        cpu.mem_write(SIM + 2 + 4 * slot, struct.pack("<H", 200))
        set_word(cpu, SIM + 8 + 4 * slot, 0xF01B0000 + slot * 0x4000)
    for i, (ident, number) in enumerate(entries.items()):
        raw = number.removeprefix("+")
        cpu.mem_write(INDEX + 8 * i, struct.pack("<H2xI", ident, int(raw[-digits:])))
        if ident < 500:
            page, index = divmod(ident, 42)
            assert page < 2
            set_word(cpu, BOOK + 0x5208 + 4 * ident, 9)
            cpu.mem_write(CACHE + 0xF1C + 2 * page, struct.pack("<H", page + 1))
            address = CACHE + page * 0x78E
            cpu.mem_write(address, struct.pack("<H", page * 42 + 1))
            cpu.mem_write(address + 2 + 0x2E * index + 4, number.encode().ljust(42, b"\0"))
        else:
            slot, index = divmod(ident - 500, 200)
            address = word(cpu, SIM + 8 + 4 * slot) + 0x44 * index
            set_word(cpu, address + 0x40, 9)
            nibbles = raw + ("F" if len(raw) % 2 else "")
            bcd = bytes(int(nibbles[k + 1] + nibbles[k], 16) for k in range(0, len(nibbles), 2))
            cpu.mem_write(
                address + 0x2A,
                (b"\x91" if number.startswith("+") else b"\x81") + bcd.ljust(20, b"\xff"),
            )


class Settings(Handset):
    def __init__(self, build, data=None, lang="ru"):
        super().__init__(build, worker=object())
        # Decode the two ZIMAGE BLs for V315's UCS2 copy and length wrappers.
        restore_main_bl(self.cpu, 0x518AE, 0x8706C)
        restore_main_bl(self.cpu, 0x52BC2, 0x51490)
        restore_main_bl(self.cpu, 0x43A3A, 0x42B70)
        restore_main_bl(self.cpu, 0x42B88, 0x5103C)
        # ROM atoi saves errno and checks the locale's whitespace flag.
        set_word(self.cpu, 0xF0086524, 0x1B000)
        set_word(self.cpu, 0xF01A45E4, 0x1B100)
        if data is not None:
            self.files.data.update(data)
        self.write(LABEL, label_reader(build.rom, lang)(0x912B))
        self.stock = []
        self.picker = False
        self.freed = []
        self.submitted = []
        self.errors = []
        self.getter = []
        self.ecc = 0
        self.nvram = {}
        self.page_reads = []
        self.prepared = False

    @property
    def command(self):
        return 0

    def _stub(self, cpu, pc, size, _):
        p = pc - UI
        if pc == VOICE_CONTINUE:
            cpu.emu_stop()
            return
        if p == 0x16DC08:
            self.ecc += 1
            return
        if p not in (
            0x19E430,
            0x169B48,
            0x12C1C0,
            0x12C018,
            0x12C2F0,
            0x12BDB0,
            0x22EB04,
            0x12B600,
            0x12B64C,
            0x12C188,
            0x12C1B8,
            0x165A90,
            0x1692C8,
            0x16795C,
            0x167A0E,
            0x167A50,
            0x11A278,
            0x11A254,
            0x11A230,
            0x1559F6,
            0x12C190,
            0x12C308,
            0x12C220,
            0x12C208,
            0x1687A4,
            0x16B01E,
            0x16A108,
            0x16AE18,
            0x16F1B0,
            0x167950,
            0x167A30,
            0x167A8C,
            0x12C1B0,
            0x16A11A,
            0x1679D8,
            0x161CD8,
        ) and pc not in (BASE + 0x45D3E, BASE + 0x45D30, CALLBACK - 1):
            return
        a, b, c, d = (cpu.reg_read(reg) for reg in REGS)
        sp = cpu.reg_read(UC_ARM_REG_SP)
        result = 0
        if p == 0x19E430:
            self.stock.append(a)
        elif p == 0x169B48:
            # V315 itself computes the page and cache destination. Only the
            # read of 42 consecutive NVRAM rows is supplied by the test.
            check(a == 0xBE and d == 0x78C and word(cpu, sp) == 42, "PHB NVRAM shape")
            check(c in (CACHE + 2, CACHE + 0x790), "PHB cache page")
            check((b - 1) % 42 == 0, "PHB first record")
            self.page_reads.append(b)
            cpu.mem_write(c, bytes(d))
            for record in range(42):
                text = self.nvram.get(b - 1 + record)
                if text is not None:
                    cpu.mem_write(c + 46 * record + 4, text.encode("ascii") + b"\0")
            result = d
        elif p == 0x12C1C0:
            result = ID if self.active else PARENT
        elif p == 0x12C018:
            result = STATE if a == ID else MENU if a == PARENT else CONTEXT if a == SMS_ID else 0
        elif p == 0x12C2F0:
            check(a == 0x912B, "String ID")
            result = LABEL
        elif p == 0x12BDB0:
            self.getter.append(a)
            result = 0x5890
        elif p == 0x22EB04:
            self.submitted.append((a, b, c))
        elif p == 0x12B64C:
            check(a in (0x24, 0xC8) and not b and not c, "SMS allocation")
            result = HANDLE if a == 0x24 else MESSAGE
            cpu.mem_write(result, b"\xcc" * a)
        elif p == 0x12B600:
            self.freed.append(a)
        elif pc == CALLBACK - 1:
            self.errors.append(struct.unpack("<BBH4xI", cpu.mem_read(a, 12)))
        elif pc == BASE + 0x45D3E:
            check(0 < a < 2048 and b == c == 0, "Group allocation")
            self.size = a
            self.active = True
            result = STATE
        elif p == 0x12C188:
            check((a, b, d) == (PARENT, 4, STATE), "Parent group")
            self.proc = c
            result = ID
        elif p == 0x12C1B8:
            check(a == ID and d == STATE and HOME <= b <= RESET + 2, "Group screen")
            self.stack.append((b, c))
        elif p == 0x165A90:
            count, rows = word(cpu, sp), word(cpu, sp + 4)
            check(1 <= count <= 22 and (c, d) == (0x96, 0x1D), "Whitelist rows")
            self.title = self.read(a)
            self.rows = [self.read(word(cpu, rows + 4 * i)) for i in range(count)]
        elif p == 0x1692C8:
            check(a in (0x912B, 0x12CF) and word(cpu, sp + 4) == 241, "Viewer")
            self.body = self.read(word(cpu, sp), 240)
        elif p == 0x16795C:
            check(a == EDITOR and c == 34 and d == 16, "Numeric buffer")
            self.initial, self.limit = self.read(b, 16), d
        elif p == 0x167A0E:
            check((a, b, c, d) == (EDITOR, 0x20000002, 0, 0), "Phone-number input")
        elif p == 0x167A50:
            check(a == EDITOR and c == 34, "Editor length")
            value = self.read(EDITBUF, 16)
            self.write(b, value, 16)
            result = len(value)
        elif p == 0x11A278:
            check(a == ID, "Picker parent")
            self.prepared = False
            result = PICKER
        elif p == 0x11A254:
            check((a, b) == (PICKER, 4), "Select contact number")
            self.prepared = True
        elif p == 0x11A230:
            check(a == PICKER and self.prepared, "Display picker")
            self.picker = self.editing = True
        elif p == 0x1559F6:
            check(a == PICKER and self.picker, "Close picker")
            self.picker = self.editing = False
        else:
            return super()._stub(cpu, pc, size, _)
        cpu.reg_write(UC_ARM_REG_R0, result)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def execute(self, entry, stop, *args):
        cpu = self.cpu
        for reg, value in zip(REGS, args):
            cpu.reg_write(reg, value)
        cpu.reg_write(UC_ARM_REG_SP, STACK)
        cpu.reg_write(UC_ARM_REG_LR, RETURN | 1)
        try:
            cpu.emu_start(entry, stop, count=500000)
        except UcError as ex:
            raise RuntimeError(
                f"Unmapped CPU path PC={cpu.reg_read(UC_ARM_REG_PC):#x} LR={cpu.reg_read(UC_ARM_REG_LR):#x}"
            ) from ex
        return cpu.reg_read(UC_ARM_REG_PC), cpu.reg_read(UC_ARM_REG_SP)

    def call(self, entry, *args):
        state = self.execute(entry, RETURN, *args)
        check(state == (RETURN, STACK), f"ARM return {state!r}")
        return self.cpu.reg_read(UC_ARM_REG_R0)

    def menu(self, selection=0x9582, parent=0x9119):
        self.cpu.mem_write(MENU + 0x14, struct.pack("<H2xH", parent, selection))
        self.call(UI + 0x19B461)
        if self.stack:
            self.redraw()

    def finish(self, text, sender=EDITOR, evt=None):
        check(self.editing and not self.picker, "Number editor")
        self.notice = ""
        if text is not None:
            self.write(EDITBUF, text, 16)
        self.cpu.mem_write(
            ARG,
            struct.pack("<HHII", evt or (0x657F if text is None else 0x657E), 12, STATE, sender),
        )
        self.call(self.proc, ARG)
        self.redraw()

    def picked(self, idx, number, sender=PICKER):
        check(self.picker, "Phonebook picker")
        if number:
            self.write(RECIPIENT, number, 41)
        self.cpu.mem_write(
            ARG,
            struct.pack(
                "<HHIHHIII", 0x2065 if number else 0x2066, 24, STATE, sender, idx, 0, RECIPIENT, 4
            ),
        )
        self.call(self.proc, ARG)
        self.redraw()

    def voice(self, text, mask=0x7FFF):
        self.notice = ""
        self.write(RECIPIENT, text, 40)
        self.cpu.mem_write(DIAL, struct.pack("<H2xI", mask, RECIPIENT))
        values = [0x1234 + i for i in range(4)]
        for reg, val in zip(PRESERVED, values):
            self.cpu.reg_write(reg, val)
        self.getter.clear()
        pc, sp = self.execute(UI + 0x166291, RETURN, 0, DIAL)
        if pc == VOICE_CONTINUE:
            check(
                self.getter == [ID if self.active else PARENT]
                and self.cpu.reg_read(UC_ARM_REG_R0) == 0x5890
                and sp == STACK - 112,
                "Original getter and frame",
            )
            return True
        check(
            pc == RETURN
            and sp == STACK
            and not self.getter
            and self.cpu.reg_read(UC_ARM_REG_R0) == 0
            and self.notice
            and [self.cpu.reg_read(reg) for reg in PRESERVED] == values,
            f"Declined call {pc:x}",
        )
        return False

    def send(self, text):
        self.submitted.clear()
        self.errors.clear()
        self.freed.clear()
        self.write(RECIPIENT, text, 21)
        self.cpu.mem_write(HANDLE, struct.pack("<B3xI", 1, MESSAGE))
        self.cpu.mem_write(MESSAGE, bytes(0xC8))
        self.cpu.mem_write(MESSAGE + 0x2D, b"\x02")
        # Use the stock V315 recipient setter including its length check.
        self.call(UI + 0x14C9C1, HANDLE, RECIPIENT)
        check(self.read(MESSAGE + 0x30, 21) == text, "Stored SMS number")
        args = (HANDLE, CALLBACK, CONTEXT)
        pc, sp = self.execute(UI + 0x2318D9, SMS_CONTINUE, *args)
        check((pc, sp) == (SMS_CONTINUE, STACK), "SMS stack")
        if self.submitted:
            check(
                self.submitted == [args] and not self.errors and not self.freed, "Forward unchanged"
            )
            return True
        check(
            self.errors == [(0, 1, 0x15C, CONTEXT)] and self.freed == [MESSAGE, HANDLE],
            f"Failure callback and frees: {self.errors!r}, {self.freed!r}",
        )
        return False

    def incoming(self, digits, toa=0x91):
        self.cpu.mem_write(DIAL, bytes((toa, len(digits))) + digits.encode() + b"\0")
        self.write(RECIPIENT, digits, 40)
        voice = self.call(self.build.symbols["access_voice"], DIAL, RECIPIENT, len(digits))
        sms = self.call(self.build.symbols["access_sms"], DIAL)
        return not voice, not sms

    def submit_recipients(self, recipients):
        cpu = self.cpu
        cpu.mem_write(CONTEXT, struct.pack("<H6xII", SMS_ID, DRAFT, 0))
        cpu.mem_write(DRAFT, bytes(0x140))
        cpu.mem_write(DRAFT + 0xD4, b"\xff\xff")
        for i, number in enumerate(recipients):
            set_word(cpu, DRAFT + 0x60 + i * 4, TO + 32 * i)
            cpu.mem_write(TO + 32 * i, number.encode("ascii") + b"\0")
        for index, number in enumerate(recipients):
            self.submitted.clear()
            self.errors.clear()
            self.freed.clear()
            cpu.mem_write(DRAFT + 0x5C, struct.pack("<HH", index, len(recipients)))
            self.call(UI + 0x2317D5, SMS_ID, CALLBACK)
            check(self.read(MESSAGE + 0x30, 21) == number, "SMS address from recipient list")
            check(
                cpu.mem_read(MESSAGE + 0xC, 1) == bytes([index < len(recipients) - 1]),
                "More recipients",
            )
            if self.submitted:
                check(
                    self.submitted == [(HANDLE, CALLBACK, CONTEXT)]
                    and not self.errors
                    and not self.freed,
                    "Forward to vendor transport",
                )
                yield True
            else:
                check(
                    self.errors == [(0, 1, 0x15C, CONTEXT)] and self.freed == [MESSAGE, HANDLE],
                    "Stock failure for this recipient",
                )
                yield False


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = assemble(policy=policy_table())

    def setUp(self):
        self.app = Settings(self.build)
        self.app.menu()
        self.assertEqual(self.app.screen, HOME)

    def manual(self, enabled=True):
        app = self.app
        app.choose(1)
        app.choose(0)
        app.finish("+" + MOM)
        app.back()
        app.choose(0)
        app.choose(1)
        if enabled:
            app.choose(2)
            app.choose()
        self.assertEqual(app.screen, HOME)

    def book(self, enabled=True):
        app = self.app
        phonebook(app.cpu, {0: "+" + MOM, 43: "8" + DAD[1:], 500: "+" + OTHER, 899: "84951234567"})
        app.choose(0)
        app.choose(2)
        self.assertIn("книга", app.rows[0])
        if enabled:
            app.choose(2)
            app.choose()
        self.assertEqual(app.screen, HOME)

    def test_select_only_the_new_row(self):
        from test_menu import CHILDREN, COUNT, MAIN

        # Execute V315's own two menu-index readers, including the hidden bitset.
        n = self.app.call((MAIN + COUNT) | 1, 0x9119, RESULT)
        written = self.app.call((MAIN + CHILDREN) | 1, 0x9119, RESULT)
        self.assertEqual((n, written), (6, 6))
        self.assertEqual(
            struct.unpack("<6H", self.app.cpu.mem_read(RESULT, 12)),
            (0x911D, 0x9582, 0x97F7, 0x657F, 0x202D, 0x911A),
        )
        meta = ENTRY.unpack(descriptor(self.build.rom, 0x9119))
        self.assertEqual(
            struct.unpack_from("<6H", self.build.rom, meta[-1] - BASE),
            (0x911D, 0x9582, 0x97F7, 0x657F, 0x202D, 0x911A),
        )
        app = Settings(self.build, lang="en")
        app.menu(0x911D)
        app.menu(0x911A)
        app.menu(parent=0xBCED)
        self.assertEqual(app.stock, [0x63BE] * 3)
        self.assertFalse(app.is_open)
        app.menu()
        self.assertEqual(app.title, "Whitelist")
        self.assertEqual(
            app.rows, ["Mode (off)", "Numbers (0/20)", "[ ] Restrict outgoing", "Help"]
        )
        app.choose(3)
        self.assertIn("Calls and SMS", app.body)
        app.back()
        app.back()
        self.assertFalse(app.active)

    def test_incoming_call_and_sms_routes_with_stored_settings(self):
        from unicorn import UC_PROT_READ, UC_PROT_WRITE

        from access_fixture import MemoryFiles
        from test_build_v315 import messages, voice

        app = self.app
        entries = {0: "+" + MOM, 500: "+442079460000", 701: "+123456789012345"}

        def setup(cpu):
            MemoryFiles(app.files.data).bind(cpu)
            for page in [
                0xF0086000,
                0xF0172000,
                *range(0xF0185000, 0xF018A000, 4096),
                0xF0198000,
                0xF01A4000,
                0xF01B0000,
                0xF01B4000,
            ]:
                if not any(start <= page <= end for start, end, _ in cpu.mem_regions()):
                    cpu.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
            set_word(cpu, 0xF0086524, 0xF0086100)
            set_word(cpu, 0xF01A45E4, 0xF0086200)
            phonebook(cpu, entries, digits=7)

        app.choose(1)
        for number in entries.values():
            app.choose(0)
            app.finish(number)
        app.back()
        phonebook(app.cpu, entries)
        for mode in (1, 2):
            app.choose(0)
            app.choose(mode)
            with self.subTest(mode=mode):
                self.assertEqual(voice(self.build, True, setup=setup), 108)
                self.assertEqual(messages(self.build, True, setup=setup), 124)

    def test_empty_off_and_cancel(self):
        app = self.app
        self.assertEqual(app.title, "Белый список")
        app.choose(2)
        self.assertIn("режим", app.notice)
        app.choose(0)
        app.choose(1)
        self.assertEqual(app.notice, "Добавьте номер")
        app.choose(2)
        self.assertIn("не готова", app.notice)
        phonebook(app.cpu, {})
        app.choose(2)
        self.assertIn("пуста", app.notice)
        app.back()
        app.choose(1)
        app.choose()
        app.finish(MOM, sender=PICKER)
        self.assertTrue(app.editing)
        app.finish(None)
        app.back()
        self.assertEqual(app.files.writes, [])
        self.assertEqual(app.incoming(OTHER), (True, True))
        self.assertTrue(app.voice(OTHER))
        self.assertTrue(app.send(OTHER))

    def test_edit_duplicate_delete_and_restart(self):
        app = self.app
        app.choose(1)
        for bad in ("", "900", "+123", "1234567890123456", "12#456789", "012345678", "*31#" + MOM):
            app.choose()
            app.finish(bad)
            self.assertIn("Проверьте", app.notice)
        app.choose()
        app.finish("8" + MOM[1:], evt=0x6589)
        self.assertEqual(app.rows[2], "+" + MOM)
        app.choose()
        app.finish("+" + MOM)
        self.assertIn("Уже", app.notice)
        app.choose()
        app.finish("+123456789012345")
        self.assertEqual(app.rows[3], "+123456789012345")
        app.choose(2)
        app.choose(0)
        self.assertEqual(app.initial, "+" + MOM)
        app.finish(DAD)
        self.assertEqual(app.title, "+" + DAD)
        app.choose(1)
        app.choose(0)
        self.assertEqual(app.screen, ITEM)
        app.choose(1)
        app.choose(1)
        self.assertEqual(app.screen, NUMBERS)
        self.assertEqual(app.rows[2:], ["+123456789012345"])
        app.back()
        app.choose(0)
        app.choose(1)
        app.choose(1)
        app.choose(2)
        app.choose(1)
        self.assertEqual(app.screen, ITEM)
        self.assertIn("режим", app.notice)
        app.back()
        app.back()
        app.back()
        self.assertFalse(app.active)
        self.assertEqual(app.files.writes, [0, 1, 0, 1, 0])
        fresh = Settings(self.build, app.files.data)
        fresh.menu()
        self.assertIn("список", fresh.rows[0])
        self.assertEqual(fresh.rows[1], "Номера (1/20)")
        self.assertEqual(fresh.incoming("123456789012345"), (True, True))
        self.assertEqual(fresh.incoming(DAD), (False, False))

    def test_picker_phone_and_sim(self):
        app = self.app
        phonebook(app.cpu, {0: "+" + MOM, 501: "+" + DAD, 702: "8" + OTHER[1:]})
        app.choose(1)
        app.choose(1)
        app.picked(0, None)
        self.assertEqual(app.files.writes, [])
        for ident, value in ((0, MOM), (501, DAD), (702, OTHER)):
            app.choose(1)
            app.picked(ident, value, sender=EDITOR)
            self.assertTrue(app.picker)
            app.picked(ident, value)
            self.assertEqual(app.rows[-1], "+" + value)
        app.choose(1)
        app.picked(900, OTHER)
        self.assertIn("Проверьте", app.notice)
        app.choose(1)
        app.picked(0, DAD)
        self.assertIn("Проверьте", app.notice)
        self.assertEqual(len(app.files.writes), 3)

    def test_capacity(self):
        app = self.app
        app.choose(1)
        for i in range(20):
            app.choose(0)
            app.finish(f"79000000{i:03d}")
        self.assertEqual(app.title, "Номера (20/20)")
        self.assertEqual(len(app.rows), 22)
        for i in (0, 1):
            app.choose(i)
            self.assertEqual(app.notice, "Список заполнен")
        app.choose(21)
        app.choose(0)
        app.finish(DAD)
        self.assertIn("Уже", app.notice)
        app.back()
        app.back()
        app.choose(0)
        app.choose(1)
        self.assertEqual(app.incoming("79000000019"), (True, True))
        self.assertEqual(app.incoming("79000000020"), (False, False))

    def test_outgoing_manual_and_mode_transition(self):
        self.manual(enabled=False)
        app = self.app
        self.assertEqual(app.incoming(OTHER), (False, False))
        self.assertTrue(app.voice(OTHER))
        self.assertTrue(app.send(OTHER))
        app.choose(2)
        self.assertIn("SMS", app.body)
        app.back()
        self.assertTrue(app.voice(OTHER))
        app.choose(2)
        app.choose()
        self.assertIn("[x]", app.rows[2])
        for number in (MOM, "+" + MOM, "8" + MOM[1:]):
            self.assertTrue(app.voice(number))
            self.assertTrue(app.send(number))
        for number in (
            OTHER,
            SUFFIX,
            "+8" + MOM[1:],
            "900",
            "1120",
            "0112",
            "*31#" + MOM,
            MOM + "p1",
            MOM + "#",
            "",
        ):
            with self.subTest(number=number):
                self.assertFalse(app.voice(number))
                self.assertFalse(app.send(number))
        phonebook(app.cpu, {0: "+" + OTHER})
        app.choose(0)
        app.choose(2)
        self.assertIn("[x]", app.rows[2])
        self.assertTrue(app.voice(OTHER))
        self.assertTrue(app.send(OTHER))
        self.assertFalse(app.voice(MOM))
        self.assertFalse(app.send(MOM))
        app.choose(0)
        app.choose(0)
        self.assertIn("[ ]", app.rows[2])
        self.assertTrue(app.send(MOM))
        self.assertTrue(app.voice(MOM))
        self.assertEqual(app.incoming(MOM), (True, True))
        app.choose(0)
        app.choose(1)
        self.assertIn("[ ]", app.rows[2])
        self.assertEqual(app.incoming(OTHER), (False, False))
        self.assertTrue(app.send(OTHER))
        app.choose(2)
        app.choose()
        app.choose(2)
        self.assertIn("Снять", app.body)
        app.choose()
        self.assertTrue(app.voice(OTHER))
        self.assertEqual(app.incoming(OTHER), (False, False))

    def test_multi_recipient_editor_independent_decisions(self):
        self.manual()
        targets = [OTHER, "+" + MOM, "1120", "8" + MOM[1:], SUFFIX, "112"]
        self.assertEqual(
            list(self.app.submit_recipients(targets)), [False, True, False, True, False, True]
        )

    def test_real_phonebook_cache_miss_and_refill(self):
        app = self.app
        app.nvram = {0: "+" + MOM, 43: "+" + DAD, 499: "+" + OTHER}
        phonebook(app.cpu, {0: "+" + MOM, 43: "+" + DAD})
        app.cpu.mem_write(CACHE, bytes(0xF40))
        set_word(app.cpu, BOOK + 0x5208 + 4 * 499, 9)
        app.cpu.mem_write(INDEX + 16, struct.pack("<H2xI", 499, int(OTHER[-9:])))
        app.cpu.mem_write(DIR + 4, struct.pack("<2H", 3, 3))
        app.choose(0)
        app.choose(2)
        app.choose(2)
        app.choose()
        self.assertTrue(app.voice(MOM))
        self.assertTrue(app.send(MOM))
        self.assertEqual(app.page_reads, [1])
        self.assertTrue(app.send(DAD))
        self.assertEqual(app.incoming(OTHER), (True, True))
        self.assertEqual(app.page_reads, [1, 43, 463])
        self.assertFalse(app.send(SUFFIX))
        self.assertEqual(app.page_reads, [1, 43, 463, 1])

    def test_book_complete_number_and_live_updates(self):
        self.book()
        app = self.app
        for number in (MOM, DAD, OTHER, "74951234567"):
            with self.subTest(number=number):
                self.assertEqual(app.incoming(number), (True, True))
                self.assertTrue(app.voice("+" + number))
                self.assertTrue(app.send("8" + number[1:]))
        self.assertEqual(app.incoming("84951234567", 0xA1), (True, True))
        self.assertEqual(app.incoming("84951234567", 0x91), (False, False))
        self.assertEqual(app.incoming(SUFFIX), (False, False))
        self.assertFalse(app.send(SUFFIX))
        self.assertFalse(app.voice(SUFFIX))
        phonebook(app.cpu, {0: "+" + SUFFIX, 1: "+" + MOM}, digits=7)
        self.assertTrue(app.send(SUFFIX))
        self.assertTrue(app.voice(MOM))
        self.assertEqual(app.incoming(DAD), (False, False))
        set_word(app.cpu, BOOK + 0x5208 + 4, 0)
        self.assertFalse(app.voice(MOM))
        phonebook(app.cpu, {0: "+" + MOM}, ready=False)
        self.assertFalse(app.send(MOM))
        self.assertEqual(app.incoming(MOM), (False, False))
        phonebook(app.cpu, {0: "+" + MOM})
        app.cpu.mem_write(DIR + 4, struct.pack("<H", 901))
        self.assertFalse(app.voice(MOM))

    def test_factory_key_events_and_dial_wrappers(self):
        self.manual()
        app = self.app
        # Execute both factory confirmation callbacks with their embedded
        # 112 literal. Stop at return from the second UI getter, before
        # there can be any call setup or interaction with a modem.
        app.cpu.mem_write(ARG, struct.pack("<H12xB", 0x16F3, 4))
        before = app.files.reads
        for callback in (0x2250ED, 0x243D25):
            app.getter.clear()
            pc, _ = app.execute(UI + callback, RETURN, ARG)
            self.assertEqual(pc, VOICE_CONTINUE)
            request = app.cpu.reg_read(UC_ARM_REG_R4)
            self.assertEqual(app.number(request), 0x1221)
            self.assertEqual(app.read(word(app.cpu, request + 4), 3), "112")
            self.assertEqual(app.getter, [ID])
        self.assertEqual(app.files.reads, before)
        for wrapper in (0x23DEBD, 0x24EAF5):
            for mask in (1, 2):
                app.write(RECIPIENT, "+" + OTHER, 40)
                self.assertEqual(app.call(UI + wrapper, mask, RECIPIENT), 0)
                app.write(RECIPIENT, "+" + MOM, 40)
                pc, _ = app.execute(UI + wrapper, RETURN, mask, RECIPIENT)
                self.assertEqual(pc, VOICE_CONTINUE)

    def test_emergencies_skip_settings_and_match_stock_classifier(self):
        self.book()
        app = self.app
        app.write(0xF01647FA, "116", 6)
        app.write(0xF0164840, "117", 6)
        app.cpu.mem_write(0xF0159A1B, b"\x01")
        phonebook(app.cpu, {}, ready=False)
        before = app.files.reads
        for number in (
            "101",
            "102",
            "103",
            "104",
            "112",
            "911",
            "+112",
            "116",
            "117",
            "000",
            "08",
            "110",
            "999",
            "118",
            "119",
        ):
            for mask in (1, 2, 0x1221):
                self.assertTrue(app.voice(number, mask))
        self.assertTrue(app.send("112"))
        self.assertEqual(app.files.reads, before)
        self.assertGreater(app.ecc, 0)
        for number in ("1160", "1112", "1120", OTHER):
            self.assertFalse(app.voice(number))
        self.assertFalse(app.send("1120"))
        self.assertFalse(app.send("116"))
        app.files.fail = "read"
        before = app.files.reads
        self.assertTrue(app.voice("112"))
        self.assertTrue(app.voice("117"))
        self.assertEqual(app.files.reads, before)

    def test_torn_write_fallback_and_reset(self):
        self.manual()
        app = self.app
        data = dict(app.files.data)
        self.assertEqual(set(data), {0, 1})
        app.files.partial = True
        app.choose(0)
        app.choose(0)
        self.assertIn("Проверьте", app.notice)
        self.assertEqual(app.files.data[0], data[0])
        self.assertIn("[x]", app.rows[2])
        self.assertIn("копия", app.rows[-1])
        self.assertFalse(app.voice(OTHER))
        self.assertFalse(app.send(OTHER))
        app.files.partial = False
        app.choose(0)
        app.choose(0)
        self.assertIn("выкл.", app.rows[0])
        self.assertEqual(len(app.rows), 4)
        damaged = Settings(self.build, {0: data[0][:-1] + bytes([data[0][-1] ^ 1]), 1: b"torn"})
        damaged.menu()
        self.assertIn("Ошибка", damaged.title)
        self.assertEqual(damaged.incoming(MOM), (False, False))
        self.assertTrue(damaged.voice(OTHER))
        damaged.choose(1)
        damaged.choose(0)
        self.assertFalse(damaged.files.writes)
        damaged.choose(1)
        damaged.choose(1)
        self.assertIn("выкл.", damaged.rows[0])
        self.assertEqual(damaged.incoming(OTHER), (True, True))

    def test_io_errors_no_invented_lock_or_overwrite(self):
        self.manual()
        app = self.app
        original = app.files.data.copy()
        for fail in ("read", "size", "close", "short"):
            fresh = Settings(self.build, original)
            fresh.files.fail = fail
            fresh.menu()
            self.assertIn("Ошибка", fresh.title)
            self.assertEqual(fresh.rows, ["Назад"])
            self.assertEqual(fresh.incoming(MOM), (False, False))
            self.assertTrue(fresh.voice(OTHER))
            self.assertTrue(fresh.send(OTHER))
            fresh.choose()
            self.assertFalse(fresh.files.writes)
        app.files.fail = "write"
        app.choose(0)
        app.choose(0)
        self.assertIn("Проверьте", app.notice)
        self.assertEqual(app.files.data, original)
        self.assertFalse(app.voice(OTHER))
        app.files.fail = ("read", 1)
        app.redraw()
        self.assertIn("копия", app.rows[-1])
        self.assertFalse(app.voice(OTHER))
        self.assertTrue(app.voice(MOM))
        app.choose(0)
        app.choose(0)
        self.assertEqual(app.files.data, original)

    def test_phone_settings_override_first_run_template(self):
        from dataclasses import replace

        seed = policy_table([OTHER], True)
        at = self.build.symbols["v315_permissions"] - BASE
        rom = self.build.rom
        seeded = replace(self.build, rom=rom[:at] + seed + rom[at + len(seed) :])
        app = Settings(seeded)
        app.menu()
        self.assertIn("список", app.rows[0])
        self.assertEqual(app.incoming(OTHER), (True, True))
        self.assertEqual(app.incoming(MOM), (False, False))
        self.assertTrue(app.voice(MOM))
        self.manual()
        app = Settings(seeded, self.app.files.data)
        app.menu()
        self.assertEqual(app.incoming(OTHER), (False, False))
        self.assertEqual(app.incoming(MOM), (True, True))
        self.assertFalse(app.send(OTHER))
        self.assertTrue(app.voice(MOM))


if __name__ == "__main__":
    unittest.main()
