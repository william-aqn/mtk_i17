"""V315 local-time and profile code on ARM, synthetic file storage and activation."""

import datetime as dt
import struct
import unittest

from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0

from access_fixture import QUIET
from build_v315 import UI_BASE as UI
from build_v315 import assemble, check, policy_table
from maxbot_handset import ARG, EDITBUF, EDITOR, ID, REGS, STATE
from maxbot_resources import SCHOOL_MENU
from menu_i17 import bl_target
from test_access_v315 import Settings
from unpack_i17 import decode_dcm

CLOCK, PROFILE = 0xF015E060, 0xF01309F8
MONDAY = dt.date(2027, 1, 4)
HOME, DAYS = 0xBD04, 0xBD05


class Hours(Settings):
    def __init__(self, build, data=None, lang="ru", profile=1):
        super().__init__(build, data, lang)
        self.changes = []
        self.profile = profile
        self.fail = False
        self.at(7, 50)

    def at(self, h, m, day=0):
        d = MONDAY + dt.timedelta(days=day)
        self.cpu.mem_write(CLOCK, bytes((0, m, h, d.day, d.month, 0xFF, d.year - 2000)))

    def tick(self, h, m, day=0):
        self.at(h, m, day)
        self.call(self.build.symbols["v315_quiet_tick"])

    def configure(self, enabled=1, days=31, begin=(8, 0), end=(15, 0)):
        self.cpu.mem_write(ARG, bytes((*begin, *end, days, enabled)))
        return self.call(self.build.symbols["quiet_commit"], ARG)

    @property
    def profile(self):
        return self.cpu.mem_read(PROFILE, 1)[0]

    @profile.setter
    def profile(self, n):
        self.cpu.mem_write(PROFILE, bytes([n]))

    def _stub(self, cpu, pc, size, user):
        off = pc - UI
        a, b, c, d = (cpu.reg_read(reg) for reg in REGS)
        result = 0
        if off == 0x164EC8:
            self.redraws += 1
        elif off in (0x1661E8, 0x1661E0, 0x1661C8):
            check(a == (0x9F0D if off == 0x1661E0 else 0x129), "V315 profile module")
        elif off == 0x12A774:
            check(a in (1, 2, 3, 4) and b == 0, "V315 activation arguments")
            self.changes.append(a)
            if not self.fail:
                self.profile = a
        elif off == 0x12C1B8:
            check(a == ID and b in (HOME, DAYS) and d == STATE, "Quiet screen")
            self.stack.append((b, c))
        elif off == 0x16795C:
            check(a == EDITOR and c == 10 and d == 4, "HHMM input")
            self.initial, self.limit = self.read(b, 4), d
        elif off == 0x167A50:
            check(a == EDITOR and c == 10, "HHMM return")
            value = self.read(EDITBUF, 4)
            self.write(b, value, 4)
            result = len(value)
        else:
            return super()._stub(cpu, pc, size, user)
        cpu.reg_write(UC_ARM_REG_R0, result)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))


class NativeHours(Hours):
    """Run the DCM14 activation and stock profile state machine with fake NVRAM."""

    def __init__(self, build):
        super().__init__(build, profile=4)
        self.writes = []
        self.loaded = []
        self.events = []
        data = next(
            d for _, d in decode_dcm(build.rom) if struct.unpack_from("<H", d, 36)[0] == 0x129
        )
        base = struct.unpack_from("<I", data, 40)[0]
        self.cpu.mem_map(base & ~4095, 0x6000, UC_PROT_READ | UC_PROT_EXEC)
        self.cpu.mem_write(base, data)
        for start, end in ((0x4826, 0x2752), (0x4834, 0x3B94)):
            hi, lo = struct.unpack_from("<HH", data, start)
            check((hi & 2047) << 12 | (lo & 2047) << 1 == end, "DCM14 original call")
            delta = end - start - 4
            self.cpu.mem_write(
                base + start,
                struct.pack(
                    "<HH", 0xF000 | (delta >> 12 & 2047), lo & 0xF800 | (delta >> 1 & 2047)
                ),
            )
        self.popup = base + 0x3B94

    def _stub(self, cpu, pc, size, user):
        off = pc - UI
        a, b, c, _ = (cpu.reg_read(reg) for reg in REGS)
        if off == 0x12A774:
            check(a in (1, 2, 3, 4) and not b, "silent DCM activation")
            self.changes.append(a)
            return
        if pc == self.popup:
            raise AssertionError("Unexpected profile popup")
        if off == 0x16421C:
            check(b == PROFILE + 24, "profile record address")
            self.loaded.append(a)
        elif off == 0x16AAD0:
            check(a in (0x1E54, 0x1E55) and c == 1, "stock profile NVRAM only")
            self.writes.append((a, cpu.mem_read(b, 1)[0]))
        elif off == 0x16B9A6:
            self.events.append(struct.unpack("<HH", cpu.mem_read(a, 4)))
        elif off not in (0x16B06C, 0x152A50, 0x211B58):
            return super()._stub(cpu, pc, size, user)
        cpu.reg_write(UC_ARM_REG_R0, 0)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))


class QuietHours(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = assemble(policy=policy_table())

    def setUp(self):
        self.app = Hours(self.build)

    def test_real_v315_profile_transition(self):
        a = NativeHours(self.build)
        self.assertEqual(a.configure(), 1)
        a.tick(8, 0)
        self.assertEqual(a.profile, 2)
        a.tick(14, 59)
        a.tick(15, 0)
        self.assertEqual(a.profile, 4)
        self.assertEqual(a.loaded, [2, 4])
        self.assertEqual(a.writes, [(0x1E54, 2), (0x1E55, 4), (0x1E54, 4), (0x1E55, 0)])
        self.assertEqual(a.events, [(0x1E54, 8)] * 2)

    def test_calendar_links_and_weekday(self):
        a = self.app
        for site in (0xD7F72, 0x1DA930, 0x203466):
            self.assertEqual(
                UI + bl_target(self.build.ui, site) + 1, self.build.symbols["v315_quiet_tick"]
            )
        for j in range(7):
            a.at(8, 12, j)
            a.call(UI + 0x163749, ARG)
            self.assertEqual(
                struct.unpack("<H6B", a.cpu.mem_read(ARG, 8)),
                (2027, 1, 4 + j, 8, 12, 0, (j + 1) % 7),
            )
        a.tick(9, 0)
        self.assertFalse(a.changes)
        self.assertFalse(a.files.writes)

    def test_clock_event_when_idle_and_background(self):
        for hidden in (0, 1):
            a = Hours(self.build)
            a.redraws = 0
            self.assertEqual(a.configure(), 1)
            a.cpu.mem_write(0xF0132D48, bytes([hidden]))
            entry = int.from_bytes(self.build.ui[0x167D80:0x167D84], "little")
            self.assertEqual(entry, UI + 0x20344D)
            for hour, minute, profile in ((7, 59, 1), (8, 0, 2), (14, 59, 2), (15, 0, 1)):
                stamp = bytes((0, minute, hour, 4, 1, 1, 27))
                a.cpu.mem_write(ARG, bytes(5) + stamp)
                a.call(entry, ARG)
                self.assertEqual(a.cpu.mem_read(CLOCK, 7), stamp)
                self.assertEqual(a.profile, profile)
            self.assertEqual(a.redraws, 0 if hidden else 4)
            self.assertEqual(a.changes, [2, 1])

    def test_selected_days_and_cancel(self):
        for d in range(7):
            a = Hours(self.build)
            self.assertEqual(a.configure(days=1 << d, begin=(11, 36), end=(11, 37)), 1)
            for i in range(7):
                a.tick(11, 36, i)
                self.assertEqual(a.profile, 2 if i == d else 1)
                a.tick(11, 37, i)
                self.assertEqual(a.profile, 1)
            self.assertEqual(a.changes, [2, 1])
        a = self.app
        a.menu(SCHOOL_MENU)
        a.choose(0)
        a.choose(3)
        for i in range(5):
            a.choose(i)
        a.choose(7)
        a.choose(4)
        self.assertIn("Выберите дни", a.notice)
        a.back()
        self.assertFalse(a.files.writes)

    def test_profile_preserved_after_restart(self):
        for old in (1, 2, 3, 4):
            a = Hours(self.build, profile=old)
            self.assertEqual(a.configure(), 1)
            a.tick(7, 59)
            self.assertEqual(a.profile, old)
            a.tick(8, 0)
            self.assertEqual(a.profile, 2)
            n = len(a.files.writes)
            a.tick(9, 45)
            a.tick(14, 59)
            self.assertEqual(len(a.files.writes), n)
            b = Hours(self.build, data=a.files.data, profile=a.profile)
            b.tick(14, 59)
            b.tick(15, 0)
            self.assertEqual(b.profile, old)
            self.assertEqual(b.changes, [] if old == 2 else [old])
            b.tick(9, 0, 5)
            b.tick(9, 0, 6)
            self.assertEqual(b.profile, old)

    def test_override_and_disable(self):
        a = self.app
        a.configure()
        a.tick(8, 1)
        a.profile = 4
        a.tick(8, 2)
        a.tick(12, 1)
        a.tick(15, 0)
        self.assertEqual(a.changes, [2])
        self.assertEqual(a.profile, 4)
        a.tick(9, 4, 1)
        self.assertEqual(a.profile, 2)
        a.configure(enabled=0)
        self.assertEqual(a.profile, 4)
        self.assertEqual(a.changes, [2, 2, 4])

    def test_overnight_and_year_change(self):
        a = self.app
        self.assertEqual(a.configure(days=1 << 3, begin=(22, 30), end=(6, 15)), 1)
        a.tick(22, 29, -4)
        self.assertEqual(a.profile, 1)
        a.tick(22, 30, -4)
        a.tick(0, 0, -3)
        a.tick(6, 14, -3)
        self.assertEqual(a.changes, [2])
        a.tick(6, 15, -3)
        a.tick(22, 30, -3)
        self.assertEqual(a.changes, [2, 1])

    def test_bounds_and_failed_storage(self):
        a = self.app
        for changes in (
            {"days": 0},
            {"days": 128},
            {"begin": (24, 0)},
            {"end": (8, 0)},
            {"end": (0, 60)},
        ):
            self.assertEqual(a.configure(**changes), 0)
        self.assertFalse(a.files.writes)
        a.configure()
        a.files.partial = True
        a.tick(8, 10)
        self.assertEqual(a.changes, [])
        a.files.partial = False
        a.tick(8, 11)
        self.assertEqual(a.profile, 2)
        a.fail = True
        a.tick(15, 0)
        self.assertEqual(a.profile, 2)
        a.fail = False
        a.tick(15, 1)
        self.assertEqual(a.profile, 1)
        self.assertTrue(all(i in (QUIET, QUIET + 1) for i in a.files.writes))

    def test_native_menu_and_validation(self):
        a = self.app
        a.menu(SCHOOL_MENU)
        self.assertEqual(
            a.rows, ["[ ] Без звука", "С 08:00", "До 15:00", "Дни недели", "Сохранить"]
        )
        a.choose(0)
        a.choose(1)
        self.assertEqual(a.initial, "0800")
        a.finish("0850")
        self.assertEqual(a.rows[1], "С 08:50")
        for bad in ("2460", "122", "12a0", "1260"):
            a.choose(2)
            a.finish(bad)
            self.assertIn("ЧЧММ", a.notice)
            self.assertEqual(a.rows[2], "До 15:00")
        a.choose(2)
        a.finish("1410")
        a.choose(3)
        self.assertEqual(a.rows[5], "[ ] Сб")
        a.choose(5)
        self.assertEqual(a.rows[5], "[x] Сб")
        a.choose(7)
        a.choose(4)
        self.assertFalse(a.active)
        b = Hours(self.build, data=a.files.data, lang="en")
        b.menu(SCHOOL_MENU)
        self.assertEqual(b.rows[:3], ["[x] Silent", "From 08:50", "Until 14:10"])
        b.tick(8, 49, 5)
        b.tick(8, 50, 5)
        b.tick(14, 9, 5)
        self.assertEqual(b.changes, [2])
        b.tick(14, 10, 5)
        self.assertEqual(b.changes, [2, 1])


if __name__ == "__main__":
    unittest.main()
