"""V315's actual idle loop and signal icon handlers on ARM, with synthetic slots."""

import unittest

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

from build_v315 import BASE, assemble, policy_table
from build_v315 import UI_BASE as UI

SIM = 0xF0189554
ICONS = 0xF00E05E8
CTX = 0x11000
ROW = 0x74
ICON = 0x24
RETURN = 0x10000


class SimDisplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = assemble(policy=policy_table())

    def setUp(self):
        c = self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        c.ctl_set_cpu_model(UC_CPU_ARM_926)
        for start, n in [
            (RETURN, 0x10000),
            (BASE, 0x500000),
            (0xF0000000, 0x200000),
            (0x70008000, 4096),
        ]:
            c.mem_map(start, n)
        c.mem_write(BASE, self.build.rom[:0x12C44C])
        c.mem_write(UI, self.build.ui)
        c.mem_write(0x70008000, self.build.rom[0x12B878:0x12C43C])
        self.drawn = []
        self.rows = []
        for off in (0x2170E0, 0x18BCA4, 0x15FAD8, 0x16AB94, 0x16B044, 0x16F13C):
            c.hook_add(UC_HOOK_CODE, self.hook, begin=UI + off, end=UI + off)
        # Execute the real dual-meter initializer, including show_icon().
        self.call(0xEC0B0)
        self.drawn.clear()
        c.mem_write(ICONS + ICON, b"\x55" * ICON)

    def hook(self, c, pc, size, user):
        off = pc - UI
        a, b = c.reg_read(UC_ARM_REG_R0), c.reg_read(UC_ARM_REG_R1)
        if off == 0x2170E0:
            self.assertEqual(b, CTX + 12 + (a - 1) * ROW)
            self.rows.append(a)
            c.mem_write(b, bytes([a]) * ROW)
        if off == 0x15FAD8:
            self.drawn.append((a, b))
        c.reg_write(UC_ARM_REG_R0, 3 if off == 0x16AB94 else 0)
        c.reg_write(UC_ARM_REG_PC, c.reg_read(UC_ARM_REG_LR))

    def call(self, off, a=0, b=0):
        c = self.cpu
        c.reg_write(UC_ARM_REG_LR, RETURN + 1)
        c.reg_write(UC_ARM_REG_SP, 0x1FF00)
        c.reg_write(UC_ARM_REG_R0, a)
        c.reg_write(UC_ARM_REG_R1, b)
        c.emu_start((UI + off) | 1, RETURN, count=100000)
        self.assertEqual(c.reg_read(UC_ARM_REG_PC), RETURN)
        self.assertEqual(c.reg_read(UC_ARM_REG_SP), 0x1FF00)
        return c.reg_read(UC_ARM_REG_R0)

    def pair(self, left, right, hide=0):
        c = self.cpu
        for slot, state in enumerate((left, right)):
            c.mem_write(SIM + slot * 0x29 + 1, bytes([int(state == 0), state]))
        old = c.mem_read(SIM, 0x52)
        self.rows.clear()
        self.drawn.clear()
        expected = [s for s in (1, 2) if s != hide]
        # Independent event path, including the stock SIM count and image branch.
        for s in (1, 2):
            c.mem_write(0x12008, bytes([s]))
            self.call(0xD8538, 0x12000)
        self.assertEqual([x for x, _ in self.drawn], [2 * (s - 1) for s in expected])
        self.assertEqual(c.mem_read(ICONS + ICON, ICON), b"\x55" * ICON)
        self.assertEqual(
            [c.mem_read(ICONS + (s - 1) * 2 * ICON + 28, 1)[0] & 1 for s in (1, 2)],
            [int(s in expected) for s in (1, 2)],
        )
        # Force the boot layout back. A redraw alone must restore the right icons.
        self.call(0xEC0B0)
        c.mem_write(CTX, b"\xaa" * (2 * ROW + 24))
        self.call(0x210C66, CTX)
        self.assertEqual(self.rows, expected)
        self.assertEqual(c.mem_read(CTX, 12), b"\xaa" * 12)
        self.assertEqual(c.mem_read(CTX + 12 + 2 * ROW, 12), b"\xaa" * 12)
        for s in (1, 2):
            self.assertEqual(
                c.mem_read(CTX + 12 + (s - 1) * ROW, ROW), bytes([s if s in expected else 0]) * ROW
            )
            self.assertEqual(
                c.mem_read(ICONS + (s - 1) * 2 * ICON + 28, 1)[0] & 1, int(s in expected)
            )
        self.assertEqual(c.mem_read(SIM, 0x52), old)
        self.assertEqual(c.mem_read(ICONS + ICON, ICON), b"\x55" * ICON)

    def test_insert_sim_is_the_only_hidden_status(self):
        for state in range(13):
            self.cpu.mem_write(SIM + 1, bytes([0, state]))
            self.assertEqual(self.call(0x228E74, 1) == 0x6E18, state in (3, 11))

    def test_both_directions_and_transitions(self):
        for absent in (3, 11):
            self.pair(absent, 0, 1)
            self.pair(0, absent, 2)
            self.pair(0, 0)
            self.pair(0, absent, 2)
            self.pair(absent, absent)
        self.pair(3, 11)

    def test_other_statuses_survive(self):
        for code in (1, 2, 4, 5, 6, 7, 8, 9, 10, 12):
            with self.subTest(status=code):
                self.pair(0, code)
                self.pair(code, 0)
                self.pair(3, code, 1)
                self.pair(code, 11, 2)


if __name__ == "__main__":
    unittest.main()
