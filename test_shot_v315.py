"""V315 user command, idle timer, RGB565 framebuffer and COM receiver.
All files, LCD and USB replies are synthetic. No real serial port is opened.
"""

import datetime
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0

from build_v315 import assemble, policy_table
from firmware_i17 import screenshot as lcd
from maxbot_build import LCD_ENTRY
from maxbot_resources import check
from test_admin_v315 import ADMIN, Model
from test_maxbot_v315 import Device
from test_radio_v315 import HEAP, Player, v, write32

PATH = "Z:\\@I17LCD.DAT"
LAYER, PIXELS = 0xF00D14E8, 0xF0200000
DELAY, CLEAN = 0xBD25, 0xBD26
TEST = struct.pack("<HHHH", 0xF800, 0x7E0, 0x1F, 0xFFFF) + bytes(range(256)) * 159 + bytes(248)
assert len(TEST) == lcd.SIZE


class DebugPhone(Player):
    PATHS = (PATH,)
    PRIVATE_FILE = None

    def launch_menu(self, build):
        self.lock = 0
        self.timers = {}
        self.lines = []
        self.original_calls = 0
        self.cpu.mem_map(0xF00D1000, 4096)
        self.cpu.mem_map(0xF0117000, 4096)
        self.cpu.mem_map(PIXELS, lcd.SIZE)
        self.cpu.mem_write(PIXELS, TEST)
        self.cpu.mem_write(LAYER, b"\x01\x01\0\0\xa0\0\x80\0\x03\0\x10")
        write32(self.cpu, LAYER + 0x20, PIXELS)
        write32(self.cpu, 0xF01179C8, v.CTX + 0x3000)
        self.cpu.mem_write(v.CTX + 0x3000, b"\1")
        check(v.word(self.cpu, v.ROM + 0xC190C) == LCD_ENTRY, "AT%CUSTOM pointer")

    def services(self, cpu, pc, size, user):
        off = pc - v.UI
        rom = pc - v.ROM
        a, b, c, _d = (cpu.reg_read(reg) for reg in v.REGS)
        value = 0

        def string(addr):
            return bytes(cpu.mem_read(addr, 183)).split(b"\0", 1)[0]

        if off == 0x16BA8C and a in (DELAY, CLEAN):
            check((a, b) in ((DELAY, 12000), (CLEAN, 120000)), "local capture timer")
            self.timers[a] = c
        elif off == 0xDAB4A and a in (DELAY, CLEAN):
            self.timers.pop(a, None)
        elif rom == 0x44A28:
            check(self.lock == 0, "GDI lock")
            self.lock = 1
        elif rom == 0x44B34:
            check(self.lock == 1, "GDI release")
            self.lock = 0
        elif rom == 0x4588C:
            value = len(string(a))
        elif rom == 0x47044:
            value = int(string(a).upper() != string(b).upper())
        elif rom == 0x3BEFC:
            check(c == 181, "bounded AT copy")
            cpu.mem_write(a, bytes(cpu.mem_read(b, c)))
            value = a
        elif rom == 0x45074:
            buf = string(b)
            check(buf in (b"OK", b"ERROR"), "AT result")
            cpu.mem_write(a, buf + b"\0")
            value = len(buf)
        elif off == 0x714E0:
            self.original_calls += 1
            return
        elif off == 0x154A24:
            check(c == 1 and b < 188 and not self.lock and not self.fd, "AT response scope")
            self.lines.append(bytes(cpu.mem_read(a, b)))
        else:
            return super().services(cpu, pc, size, user)
        cpu.reg_write(UC_ARM_REG_R0, value)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def arm(self):
        self.call(LCD_ENTRY, 0)
        check(DELAY in self.timers, self.notice or "no delay")

    def take(self):
        self.arm()
        self.call(self.timers.pop(DELAY))
        check(self.lock == 0 and not self.used and not self.fd, "capture left buffers open")
        check(not any(self.cpu.mem_read(HEAP, lcd.SIZE + 16)), "app heap cleared")

    def request(self, command):
        self.lines = []
        self.cpu.mem_write(v.BUFFER, (command + b"\r\0").ljust(192, b"\0"))
        check(self.call(v.UI + 0x387ED, v.BUFFER) == 1, "AT command dispatch")
        return self.lines


class DisplayWithMax(DebugPhone, Device):
    PATHS = (*Device.PATHS, PATH)
    PRIVATE_FILE = Device.PRIVATE_FILE

    def launch_menu(self, build):
        DebugPhone.launch_menu(self, build)
        self.arm()
        Device.launch_menu(self, build)


class Cable:
    def __init__(self, device):
        self.device = device
        self.pending = []
        self.packets = 0

    def write(self, data):
        check(not self.pending and data.endswith(b"\r"), "one request at a time")
        cmd = data[:-1]
        if cmd == b"AT":
            lines = [b"OK"]
        elif cmd == b"AT+CGMR":
            lines = [b"T39_JHD_X27_HCL_i16Pro_V315_20260608", b"OK"]
        else:
            lines = self.device.request(cmd)
        self.packets += 1
        self.pending = [data] + [x + b"\r\n" for x in lines]
        return len(data)

    def readline(self, limit):
        check(self.pending and len(self.pending[0]) < limit, "expected bounded response")
        return self.pending.pop(0)


class Display(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = assemble(policy=policy_table())

    def test_capture_during_max_key_entry(self):
        p = DisplayWithMax(self.build)
        p.setup()
        p.choose(1, 1)
        self.assertTrue(p.editor and p.field_len == 256)
        p.call(p.timers.pop(DELAY))
        cable = Cable(p)
        lcd.identify(cable)
        frame, tag = lcd.receive(cable)
        self.assertEqual(frame, TEST)
        self.assertTrue(p.editor)
        self.assertFalse(p.dns_seen)
        self.assertEqual(lcd.exchange(cable, lcd.QUERY + b"D" + tag), [b"+I17:CLEARED"])
        self.assertFalse(p.files[PATH])
        p.event(0x657F)
        p.redraw()
        p.back()
        p.back()
        self.assertFalse(p.used or p.editor)

    def test_local_menu_to_png(self):
        m = Model(self.build)
        armed = []

        def start(cpu, pc, size, user):
            check(cpu.reg_read(UC_ARM_REG_R0) == 0, "local arm")
            armed.append(1)
            cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

        m.cpu.hook_add(UC_HOOK_CODE, start, begin=LCD_ENTRY - 1, end=LCD_ENTRY - 1)
        m.menu(ADMIN)
        self.assertEqual(m.rows[5], "Снимок на ПК")
        m.choose(5)
        self.assertEqual(armed, [1])
        p = DebugPhone(self.build, card=False)
        cable = Cable(p)
        lcd.identify(cable)
        self.assertEqual(p.request(lcd.QUERY + b"S000"), [b"+I17:WAIT", b"OK"])
        self.assertFalse(p.files or p.timers)
        p.take()
        self.assertIn(CLEAN, p.timers)
        self.assertEqual(p.files[PATH][16:], TEST)
        p.cpu.mem_write(PIXELS, bytes(lcd.SIZE))
        frame, tag = lcd.receive(cable)
        self.assertEqual(frame, TEST)
        self.assertEqual(cable.packets, 515)
        with tempfile.TemporaryDirectory() as work:
            path = lcd.save_image(frame, Path(work))
            png = path.read_bytes()
            self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
            self.assertEqual(struct.unpack_from(">II", png, 16), (160, 128))
            raw = zlib.decompress(png[41:-16])
            self.assertEqual(len(raw), 128 * 481)
            self.assertEqual(raw[:13], b"\0\xff\0\0\0\xff\0\0\0\xff\xff\xff\xff")
            self.assertNotEqual(path, lcd.save_image(frame, Path(work)))
        self.assertEqual(lcd.exchange(cable, lcd.QUERY + b"D" + tag), [b"+I17:CLEARED"])
        self.assertEqual(p.files[PATH], b"")
        self.assertEqual(p.request(lcd.QUERY + b"S000"), [b"+I17:WAIT", b"OK"])
        p.call(p.timers.pop(CLEAN))
        self.assertFalse(p.lock or p.timers or p.fd)

    def test_strict_scope_and_expiry(self):
        p = DebugPhone(self.build)
        ctl = lcd.QUERY
        self.assertEqual(p.request(b"AT%CUSTOM=?"), [b"OK"])
        self.assertEqual(p.original_calls, 1)
        for tail in (b"S200", b"SFFE", b"S0", b"S0000", b"S-A0", b"X000", b"Q0", b"D0", b"S010;"):
            self.assertEqual(p.request(ctl + tail), [b"ERROR"])
        self.assertFalse(p.files or p.timers)
        p.take()
        p.cpu.mem_write(v.CTX + 0x3000, b"\n")
        self.assertEqual(p.request(ctl + b"S000"), [b"ERROR"])
        p.cpu.mem_write(v.CTX + 0x3000, b"\x01")
        self.assertEqual(p.request(ctl + b"D00000000"), [b"ERROR"])
        self.assertEqual(len(p.files[PATH]), lcd.SIZE + 16)
        p.wall += datetime.timedelta(seconds=120)
        self.assertEqual(p.request(ctl + b"S000"), [b"+I17:WAIT", b"OK"])
        p.call(p.timers.pop(CLEAN))
        self.assertEqual(p.files[PATH], b"")

    def test_bad_geometry_memory_and_foreign_files(self):
        p = DebugPhone(self.build, files={PATH: b"not the i17 spool"})
        p.call(LCD_ENTRY, 0)
        self.assertFalse(p.timers)
        self.assertEqual(p.files[PATH], b"not the i17 spool")
        p.files.clear()
        for addr, raw in (
            (LAYER + 4, b"\x80\0"),
            (LAYER + 10, b"\x20"),
            (LAYER + 1, b"\0"),
            (LAYER + 32, struct.pack("<I", 0x10000000)),
            (LAYER + 32, struct.pack("<I", PIXELS + 1)),
        ):
            old = bytes(p.cpu.mem_read(addr, len(raw)))
            p.cpu.mem_write(addr, raw)
            p.take()
            self.assertFalse(p.files or p.timers)
            p.cpu.mem_write(addr, old)
        p.short = True
        p.take()
        self.assertFalse(p.timers or p.files[PATH])
        p.limit = 10000
        p.arm()
        p.call(p.timers.pop(DELAY))
        self.assertIn("памяти", p.notice)

    def test_pc_limits(self):
        good = SimpleNamespace(device="COM88", vid=0xE8D, pid=3)
        other = SimpleNamespace(device="COM89", vid=5, pid=3)
        self.assertEqual(lcd.select_device([other, good]), "COM88")
        for devices in ([], [other], [good, good]):
            with self.assertRaises(lcd.Stop):
                lcd.select_device(devices)
        for bad in (b"AT+CKPD", b"AT%CUSTOM=I17S200", b"AT%CUSTOM=I17D12345678\r", b"ATH"):
            with self.assertRaises(lcd.Stop):
                lcd.exchange(None, bad)
        with self.assertRaises(lcd.Stop):
            lcd.png(b"incomplete")
        p = DebugPhone(self.build)
        p.take()
        buf = bytearray(p.files[PATH])
        buf[-2] ^= 1
        p.files[PATH] = bytes(buf)
        with self.assertRaisesRegex(lcd.Stop, "Проверка снимка"):
            lcd.receive(Cable(p))
