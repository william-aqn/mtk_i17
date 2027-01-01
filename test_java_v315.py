"""Заводская V315. Проверка ярлыка JAVA и регистрации задач без телефона и сети."""

import struct
import unittest

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R4,
    UC_ARM_REG_R6,
    UC_CPU_ARM_926,
)

from inspect_i17 import BACKUP, BASE, checked_rom
from maxbot_buttons import RW, RX, invoke
from menu_i17 import ROOT, UI_BASE, inspect, menu, section, shortcut, thumb_offset
from test_arm import CODE, LIST, RAM_END
from unpack_i17 import decode_dcm


def arm926():
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    cpu.mem_map(CODE, 4096, RX)
    cpu.mem_map(LIST, RAM_END - LIST, RW)
    return cpu


class JavaV315(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rom = checked_rom(BACKUP.read_bytes())

    def test_java_softkeys_open_browser(self):
        main, ui = section("main.raw"), section("ui.raw")
        key, handler = struct.unpack_from("<II", main, 0x9CEE0)
        self.assertIn(key, menu(self.rom, ROOT)[2])
        self.assertEqual(key, 0xBCEB)
        parent, title, children = menu(self.rom, key)
        self.assertEqual((parent, title, len(children)), (ROOT, 0xBCF8, 0))
        url = "https://www.java.com/"
        self.assertEqual(shortcut(ui, handler), (0x189D40, 0x18CBD8, 0x18CBE4, url, 0x15E820))
        inspect()  # Общий путь с другими ссылками до ресурса «Браузер» 0x954F.

        cpu = arm926()
        cpu.mem_map(UI_BASE & ~4095, ((UI_BASE & 4095) + len(ui) + 4095) & ~4095, RX)
        cpu.mem_write(UI_BASE, ui)
        keys, opens = {}, []
        raw = (url + "\0").encode("utf-16le")

        def trace(uc, address, size, data):
            pos = address - UI_BASE
            arg, arg2 = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)
            if pos in (0x16B01E, 0x16A108, 0x16AE18):
                keys[pos] = (arg, arg2)
            elif pos == 0x15E820:
                opens.append((arg, bytes(uc.mem_read(arg2, len(raw)))))
            else:
                return
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        cpu.hook_add(UC_HOOK_CODE, trace)
        invoke(cpu, thumb_offset(handler), 0)
        for key_entry in (0x16B01E, 0x16A108):
            callback, event = keys[key_entry]
            self.assertEqual((thumb_offset(callback), event), (0x18CBD8, 1))
            invoke(cpu, thumb_offset(callback), 0)
        self.assertEqual(opens, [(2, raw), (2, raw)])

    def test_task_dispatch_skips_java(self):
        # Одна итерация подлинного цикла инициализации. Остановиться перед
        # BLX конструктора задачи или перед переходом к следующей строке.
        boot = dict(decode_dcm(self.rom))["dcm/10.raw"]
        cpu = arm926()
        cpu.mem_write(CODE, boot[:4096])
        cpu.mem_map(BASE + 0x6A000, 0x2000, RX)
        cpu.mem_write(BASE + 0x6A000, self.rom[0x6A000:0x6C000])
        cpu.mem_write(LIST, struct.pack("<I", LIST + 0x100))
        cpu.reg_write(UC_ARM_REG_R6, LIST)

        def stop(uc, address, size, data):
            if address - CODE in (0x4A0, 0x55C):
                uc.emu_stop()

        cpu.hook_add(UC_HOOK_CODE, stop)
        for index, name, create in (
            (57, b"MMI", 0x1023D015),
            (61, b"WAP", 0x1023D0B1),
            (64, b"JVM", None),
            (65, b"JAM", None),
            (66, b"JDAEMON", None),
        ):
            with self.subTest(task=name):
                row = 0x6AF88 + 24 * index
                label, factory = struct.unpack_from("<I12xI", self.rom, row)
                self.assertEqual(
                    self.rom[label - BASE : label - BASE + len(name) + 1], name + b"\0"
                )
                self.assertEqual(factory, create if create is not None else 0xF0F0F0F0)
                cpu.reg_write(UC_ARM_REG_R4, index)
                cpu.emu_start((CODE + 0x432) | 1, CODE + 0x566, count=100)
                self.assertEqual(cpu.reg_read(UC_ARM_REG_PC) - CODE, 0x4A0 if create else 0x55C)
                self.assertEqual(cpu.reg_read(UC_ARM_REG_R1), factory)

    def test_browser_mime_records(self):
        # Расширения и MIME-коды действительно соответствуют друг другу.
        for ext_row, mime_row, ext, mime in (
            (0x111994, 0x112118, b"jad", b"text/vnd.sun.j2me.app-descriptor"),
            (0x11199C, 0x112128, b"jar", b"application/java-archive"),
            (0x1119A4, 0x112120, b"jar", b"application/java"),
        ):
            ep, code = struct.unpack_from("<II", self.rom, ext_row)
            mp, mime_code = struct.unpack_from("<II", self.rom, mime_row)
            self.assertEqual(code, mime_code)
            self.assertTrue(self.rom.startswith(ext + b"\0", ep - BASE))
            self.assertTrue(self.rom.startswith(mime + b"\0", mp - BASE))


if __name__ == "__main__":
    unittest.main()
