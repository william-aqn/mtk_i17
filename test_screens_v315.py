"""Run both V315 power picture selectors and the original image lookup offline."""

import struct
import unittest

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
)

from build_v315 import assemble, policy_table
from inspect_i17 import BACKUP, BASE, checked_rom
from maxbot_handset import UI, Handset
from screens_v315 import ART, SCREENS, verify_screens
from test_menu import MAIN
from test_stock import restore_main_bl


class PowerScreens(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = assemble(policy=policy_table())
        cls.original = checked_rom(BACKUP.read_bytes())

    def test_selectors(self):
        image = self.build.rom
        handset = Handset(self.build, worker=object())
        cpu = handset.cpu
        # The initialized data in ROM+123080 is copied to F00854C0.
        # DCM10+BCC installs the image pointers for the main lookup.
        self.assertEqual(
            struct.unpack_from("<3I", image, 0x634C4), (BASE + 0x123080, 0xF00854C0, 0x75F0)
        )

        def pointer(ram):
            return struct.unpack_from("<I", image, 0x123080 + ram - 0xF00854C0)[0]

        self.assertEqual(pointer(0xF00867B0), BASE + 0x8F6F0)
        cpu.mem_write(0xF00C783C, struct.pack("<I", pointer(0xF0086B64)))
        cpu.mem_write(0xF00C7878, image[0x8F6F4:0x8F6F8])
        for site in (0x84488, 0x844A0):
            restore_main_bl(cpu, site, 0x84C0C)
        reads = []

        def setting(machine, pc, size, _):
            name, dst, n, err = (
                machine.reg_read(reg)
                for reg in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
            )
            self.assertEqual((name, n), (0x8186, 1))
            reads.append(name)
            machine.mem_write(dst, bytes([alternate]))
            machine.mem_write(err, b"\0\0")
            machine.reg_write(UC_ARM_REG_R0, 1)
            machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

        cpu.hook_add(UC_HOOK_CODE, setting, begin=UI + 0x16742E, end=UI + 0x16742E)
        for alternate in (0, 1):
            for (resource, start, _, _, name, _), callback in zip(SCREENS, (0x17013D, 0x170B8D)):
                key = handset.call(UI + callback)
                self.assertEqual(key, resource + (11 if alternate else 0))
                pointer_in_rom = handset.call(MAIN + 0x84475, key)
                offset = pointer_in_rom - BASE
                self.assertEqual(offset, 0x8EAD4 if alternate else start)
                size = int.from_bytes(image[offset + 2 : offset + 5], "little")
                payload = bytes(cpu.mem_read(pointer_in_rom + 8, size))
                expected = (
                    self.original[offset + 8 : offset + 8 + size]
                    if alternate
                    else (ART / name).read_bytes()
                )
                self.assertEqual(payload, expected)
        self.assertEqual(reads, [0x8186] * 4)

    def test_resource_guard(self):
        original = self.original
        for offset in (
            0x8C1A8,
            0x8D43C,
            0x8D43E,
            0x8D444,
            0x8DFA3,
            0x8DFA6,
            0x8EAD3,
            0x8EAD4,
            0x8F6E4,
        ):
            with self.subTest(offset=hex(offset)):
                changed = bytearray(self.build.rom)
                changed[offset] ^= 1
                with self.assertRaises(ValueError):
                    verify_screens(original, changed)


if __name__ == "__main__":
    unittest.main()
