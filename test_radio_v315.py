"""V315 radio through the original multimedia shortcut on ARM926.

Use stock CBM, socket, MMI event and media buffer code. Only synthetic
contacts-free RAM, local files, TCP/IP responses, media task and buttons.
"""

import datetime
import struct
import unittest

from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UcError
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R9,
    UC_ARM_REG_SP,
)

import test_v315_soc as v
from access_fixture import CLOSE, OPEN, READ, SEEK, SIZE, WRITE
from build_v315 import assemble, policy_table
from firmware_i17.images import seed_record
from maxbot_build import RADIO_EXECUTE, RADIO_OPEN, radio_roots
from maxbot_resources import check
from test_radio_stream import AAC, MP3, Station, response
from tls_fixture import authority

GID = 0xBD20
HOME, ACTIONS, EDIT, REMOVE, RESET, SIM, PLAY, GUIDE = range(0xBD10, 0xBD18)
WAVE = 0xF0132D64
PROFILE = 0xF01309F8
SLOTS = 0xF00D94AC
PROFILES = 0xF019E9E0
CBM = 0xF00C8338
LIST0, LIST1 = (f"Z:\\@I17R{i}.DAT" for i in range(2))
SESSIONS = tuple(f"Z:\\@I17T{i}.DAT" for i in range(2))
PRESETS = ("gpm.hostingradio.ru", "nashe1.hostingradio.ru")
BOOT = v.ROM + 0x10AF10
HEAP = 0x71000000
FILE_FUNCS = (SEEK, OPEN, SIZE, READ, WRITE, CLOSE)
CLOCK = datetime.datetime(2027, 1, 4, 9, 10, 11, tzinfo=datetime.UTC)


def write32(cpu, addr, value):
    cpu.mem_write(addr, struct.pack("<I", value))


class Player(v.Lab):
    GROUP, TIMER = GID, 0xBD21
    FIRST, LAST = HOME, GUIDE
    PATHS, PRIVATE_FILE = (LIST0, LIST1, *SESSIONS), None

    def __init__(self, build, files=None, card=True, english=False):
        self.stack = []
        self.titles = []
        self.group = 0
        self.proc = 0
        self.editor = False
        self.timer = 0
        self.current = 0
        self.short = False
        self.last = 0
        self.stop_count = 0
        self.sd_checks = 0
        self.card = card
        self.ui_lang = english
        self.files = files if files is not None else {}
        self.fd = None
        self.notice = ""
        self.rows = []
        self.seed = 0
        self.limit = 192 * 1024
        self.used = {}
        self.peak = 0
        self.socket = -1
        self.output = []
        self.paused = False
        self.blocked = False
        self.wire = b""
        self.channel = None
        self.receiving = b""
        self.dns_seen = 0
        self.wall = CLOCK
        self.other_events = 0
        self.errors = []
        self.force_media_fail = False
        self.close_calls = 0
        super().__init__(v.MMI)
        cpu = self.cpu
        cpu.mem_write(v.ROM, build.rom[:0x12C44C])
        cpu.mem_write(v.UI, build.ui)
        for page in (
            0xF011B000,
            0xF011C000,
            0xF0130000,
            0xF0132000,
            0xF019E000,
            0xF0189000,
            0xF0119000,
        ):
            cpu.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
        cpu.mem_map(HEAP, 256 * 1024, UC_PROT_READ | UC_PROT_WRITE)
        for i in range(2):
            cpu.mem_write(0xF0189554 + 41 * i, bytes([0, 1, 0]))
            write32(cpu, PROFILES + 8 * i, 0x3E07 + i * 0x10000)
        cpu.mem_write(PROFILE, b"\1")
        cpu.mem_write(
            v.BUFFER + 0x80, ("Whitelist\0" if english else "Белый список\0").encode("utf-16le")
        )
        for k in (0x3C3E, 0x3C3D):
            self.call(v.UI + 0x16F1D6, k, v.CALLBACK + 5)
        self.launch_menu(build)

    def launch_menu(self, build):
        self.cpu.mem_write(BOOT, seed_record(bytes(range(48))))
        self.call(v.UI + 0x189D40)
        check(self.ok == RADIO_OPEN, "V315 radio button")
        self.call(self.ok)
        self.redraw()

    def bind_services(self):
        for start, end in (
            (v.ROM + 0x38000, v.ROM + 0x60000),
            (v.UI, v.UI + 0x255610),
            (v.MAIN, v.MAIN + 0xCF000),
        ):
            self.cpu.hook_add(UC_HOOK_CODE, self.services, begin=start, end=end)

    def call(self, entry, *args):
        cpu = self.cpu
        for reg, value in zip(v.REGS, (*args, 0, 0, 0, 0)):
            cpu.reg_write(reg, value)
        if len(args) > 4:
            cpu.mem_write(v.STACK, struct.pack(f"<{len(args) - 4}I", *args[4:]))
        cpu.reg_write(UC_ARM_REG_SP, v.STACK)
        cpu.reg_write(UC_ARM_REG_LR, v.STOP | 1)
        cpu.reg_write(UC_ARM_REG_R9, 0x47901020)
        try:
            if self.channel:
                cpu.emu_start(entry | 1, v.STOP, timeout=40_000_000)
            else:
                cpu.emu_start(entry | 1, v.STOP, count=9_000_000)
        except UcError as ex:
            raise AssertionError(
                f"V315 entered {entry:#x}, PC {cpu.reg_read(UC_ARM_REG_PC):#x}, LR {cpu.reg_read(UC_ARM_REG_LR):#x}"
            ) from ex
        check(
            cpu.reg_read(UC_ARM_REG_PC) == v.STOP
            and cpu.reg_read(UC_ARM_REG_SP) == v.STACK
            and cpu.reg_read(UC_ARM_REG_R9) == 0x47901020,
            f"return and R9 at {entry:#x}, pc={cpu.reg_read(UC_ARM_REG_PC):#x} sp={cpu.reg_read(UC_ARM_REG_SP):#x} r9={cpu.reg_read(UC_ARM_REG_R9):#x}",
        )
        return struct.unpack("<i", struct.pack("<I", cpu.reg_read(UC_ARM_REG_R0)))[0]

    def read(self, ptr):
        return self.cpu.mem_read(ptr, 240).decode("utf-16le", errors="surrogatepass").split("\0")[0]

    def disk(self, pc, a, b, c, d):
        cpu = self.cpu
        if pc == OPEN:
            path = self.read(a)
            check(self.fd is None and path in self.PATHS, "expected file paths")
            if path == self.PRIVATE_FILE:
                check(b in (0, 0x100), "TLS flags")
            else:
                check(b in (0x100, 0x10000, 0x20000), "catalog flags")
            if path not in self.files and b in (0, 0x100):
                return -9
            if b == 0x10000 and path in self.files:
                return -8
            if b in (0x10000, 0x20000):
                self.files[path] = b""
            self.fd = path
            self.mode = b
            self.pos = 0
            return 15
        check(self.fd and a == 15, "open handle")
        contents = self.files[self.fd]
        if pc == CLOSE:
            self.fd = None
        elif pc == SIZE:
            write32(cpu, b, len(contents))
        elif pc == SEEK:
            check(c == 0 and b <= len(contents), "absolute seek")
            self.pos = b
        elif pc == READ:
            check(self.mode in (0, 0x100), "readable")
            part = contents[self.pos : self.pos + c]
            if part:
                cpu.mem_write(b, part)
            self.pos += len(part)
            write32(cpu, d, len(part))
        elif pc == WRITE:
            check(self.mode != 0x100, "writable")
            if self.short:
                c -= 1
            self.files[self.fd] = (
                contents[: self.pos] + bytes(cpu.mem_read(b, c)) + contents[self.pos + c :]
            )
            self.pos += c
            write32(cpu, d, c)
        return 0

    def mem(self, n):
        check(0 < n <= 98312, "application heap request")
        ptr = HEAP
        for other, count in sorted(self.used.items()):
            if ptr + n <= other:
                break
            ptr = other + ((count + 7) & ~7)
        if ptr + n > HEAP + self.limit:
            return 0
        self.used[ptr] = n
        self.peak = max(self.peak, sum(self.used.values()))
        self.cpu.mem_write(ptr, b"\xa3" * n)
        return ptr

    def services(self, cpu, pc, size, user):
        off = pc - v.UI
        a, b, c, d = (cpu.reg_read(reg) for reg in v.REGS)
        sp = cpu.reg_read(UC_ARM_REG_SP)
        res = 0
        if pc in FILE_FUNCS:
            res = self.disk(pc, a, b, c, d)
        elif pc == v.ROM + 0x5E00C:
            self.sd_checks += 1
            check((a, b, c) == (16, 1, 1), "SD selector")
            res = ord("E") if self.card else -1
        elif pc == v.ROM + 0x444BC:
            check(a == ord("E"), "SD volume")
        elif off == 0x12B878:
            check(a == 0x14F1 and c == d == 0, "generic application allocation")
            res = self.mem(b)
        elif off == 0x12BD38:
            check(a != self.current, "audio buffer freed while playing")
            n = self.used.pop(a)
            if a == HEAP:
                check(not any(cpu.mem_read(a, n)), "menu wipe")
                self.group = 0
        elif off == 0x12C238:
            check(a == self.GROUP, "group query")
            res = self.group
        elif off == 0x12C2F0:
            res = v.BUFFER + 0x80
        elif off == 0x12C188:
            check((a, b, d) == (5, self.GROUP, HEAP), "radio group")
            self.proc = c
            self.group = res = b
        elif off == 0x12C190:
            res = a
        elif off == 0x12C1B8:
            check(a == self.GROUP and d == HEAP and self.FIRST <= b <= self.LAST, "screen")
            self.stack.append((b, c))
        elif off == 0x12C308:
            check(a == self.GROUP and (b, d) == self.stack[-1], "MMI enter")
            res = 1
        elif off == 0x12C220:
            res = self.screen
        elif off == 0x12C1C0:
            res = self.GROUP
        elif off == 0x12C018:
            check(a == self.GROUP, "user data")
            res = HEAP if self.group else 0
        elif off == 0x12C208:
            self.stack.pop()
        elif off == 0x1687A4:
            self.highlight = a
        elif off == 0x165A90:
            n, rows = v.word(cpu, sp), v.word(cpu, sp + 4)
            self.titles.append(self.read(a))
            check(1 <= n <= 12 and (c, d) == (0x96, 0x1D), "list size")
            self.rows = [self.read(v.word(cpu, rows + 4 * j)) for j in range(n)]
        elif off == 0x16B01E:
            self.ok = a
        elif off == 0x16A108:
            check(a == self.ok, "radio OK and center")
        elif off == 0x16AE18:
            self.previous = a
        elif off == 0x16F1B0:
            self.notice = self.read(a)
        elif off == 0x167950:
            res = 0xBE00
        elif off == 0x16795C:
            self.initial = self.read(b)
            self.field_len = d
            check(d in (24, 96) and c == (d + 1) * 2, "radio input")
        elif off == 0x167A0E:
            check(b == (0x100 if self.field_len == 96 else 0x80), "station editor")
        elif off == 0x167A30:
            self.editor = True
        elif off == 0x167A50:
            check(len(self.value) <= self.field_len, "editor capacity")
            cpu.mem_write(b, (self.value + "\0").encode("utf-16le"))
            res = len(self.value)
        elif off == 0x167A8C:
            self.editor = False
        elif off in (0x12C1B0, 0x1679D8, 0x161CD8):
            pass
        elif off == 0x163748:
            t = self.wall
            cpu.mem_write(
                a,
                struct.pack(
                    "<H6B",
                    t.year,
                    t.month,
                    t.day,
                    t.hour,
                    t.minute,
                    t.second,
                    (t.weekday() + 1) % 7,
                ),
            )
        elif off == 0x16BA8C:
            check((a, b) == (self.TIMER, 45), "timer")
            self.timer = c
        elif off == 0xDAB4A:
            if a == self.TIMER:
                self.timer = 0
            else:
                check(a == 0x1DB7, "media timer")
        elif off == 0x16171C:
            res = int(self.force_media_fail)  # the native busy check before enqueue
        elif off in (
            0x1C2814,
            0x16A9BC,
            0x156288,
            0x157E5C,
            0x15C110,
            0x1594F8,
            0x1613FC,
            0x166F94,
        ):
            pass
        elif off == 0x16F484:
            check(a == 0xC0 and b == 0x4572, "stock media task")
            data = cpu.mem_read(c, 40)
            ptr, n = struct.unpack_from("<II", data, 16)
            check(
                not self.current and n <= 8192 and ptr in self.used and self.used[ptr] == 8192,
                "double buffer ownership",
            )
            self.last = int.from_bytes(data[32:34], "little")
            check(data[35] in (5, 6) and data[36] == 2 and data[37] == 6, "codec, style, route")
            self.output.append((data[35], bytes(cpu.mem_read(ptr, n)), data[8]))
            self.current = ptr
            check(data[38] == 0, "asynchronous media request")
        elif off == 0x17469C:
            check(a == v.MMI and self.current, "stop own media")
            self.stop_count += 1
            self.current = 0
        elif pc == v.CALLBACK + 4:
            self.other_events += 1
        elif pc == v.ROM + 0x42A06:
            res = self.alloc(a)
            cpu.mem_write(res, struct.pack("<BxH", 1, a))
        elif pc == v.MAIN + 0x8CA7C:
            ptr, n = struct.unpack("<II", cpu.mem_read(b, 8))
            part = bytes(cpu.mem_read(ptr, min(n, 160)))
            self.wire += part
            res = self.channel.send(part) if self.channel else len(part)
        elif pc == v.MAIN + 0x8B3AC:
            ptr, n = struct.unpack("<II", cpu.mem_read(b, 8))
            if self.blocked:
                res = -2
            else:
                if self.channel:
                    part = self.channel.recv(n)
                else:
                    part = self.receiving[:n]
                    self.receiving = self.receiving[len(part) :]
                if part:
                    cpu.mem_write(ptr, part)
                res = len(part)
        else:
            if pc == v.MAIN + 0x88334:
                self.close_calls += 1
                self.socket = -1
                if self.channel:
                    self.channel.close()
                    self.channel = None
            return super().services(cpu, pc, size, user)
        cpu.reg_write(UC_ARM_REG_R0, res & 0xFFFFFFFF)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    @property
    def screen(self):
        return self.stack[-1][0] if self.stack else 0

    @property
    def slots(self):
        return struct.unpack("<HH", self.cpu.mem_read(SLOTS, 4))

    def event(self, kind):
        self.cpu.mem_write(v.BUFFER, struct.pack("<HHII", kind, 12, HEAP, 0xBE00))
        self.call(self.proc, v.BUFFER)

    def redraw(self):
        if not self.stack:
            self.event(15)
            return
        if not self.editor:
            self.cpu.mem_write(v.BUFFER, struct.pack("<III", self.GROUP, self.screen, HEAP))
            self.call(self.stack[-1][1], v.BUFFER)

    def choose(self, *indices):
        for i in indices:
            check(not self.editor and 0 <= i < len(self.rows), "row")
            self.notice = ""
            self.call(self.highlight, i)
            self.call(self.ok)
            self.redraw()

    def edit(self, field, value):
        self.choose(field)
        check(self.editor, "station editor opened")
        self.value = value
        self.event(0x657F if value is None else 0x657E)
        self.redraw()

    def back(self):
        self.call(self.previous)
        self.redraw()

    def tick(self, n=1):
        for i in range(n):
            check(self.timer, "no timer: " + self.notice)
            ptr, self.timer = self.timer, 0
            self.call(ptr)
            if not self.timer:
                self.redraw()
                break

    def notify(self, kind, foreign=False):
        check(self.messages[-1][:4] == (0x94, v.MMI, 0x61, kind), "MMI reply")
        ptr = self.messages[-1][4]
        length = struct.unpack("<H", self.cpu.mem_read(ptr + 2, 2))[0]
        check(length >= (43 if kind == 0x3C3E else 8), f"event length {length}")
        old = self.cpu.mem_read(ptr + 4, 1)[0]
        if foreign:
            self.cpu.mem_write(ptr + 4, bytes([old ^ 1]))
        self.cpu.mem_write(v.MMI_QUEUE, b"\0\0\1\0" + struct.pack("<4HII", *self.messages[-1]))
        self.cpu.reg_write(UC_ARM_REG_SP, v.STACK)
        self.cpu.emu_start(v.UI + 0x1301, v.UI + 0x13B8, count=30000)
        check(self.cpu.reg_read(UC_ARM_REG_PC) == v.UI + 0x13B8, "MMI chain dispatch")
        self.cpu.mem_write(ptr + 4, bytes([old]))

    def dns(self, succeed=True, foreign=False, address=v.ADDRESS):
        req = v.word(self.cpu, 0xF015CF1C)
        check(req, "DNS submitted")
        self.dns_seen += 1
        self.cpu.mem_write(v.IP, address)
        self.call(
            v.MAIN + 0x8C35C, int(succeed), v.IP, 4 if succeed else 0, v.CTX + 0x300, req, 0, 0
        )
        if foreign:
            self.notify(0x3C3E, True)
            self.tick()
            check(self.messages[-1][3] == 0x3C3E, "foreign DNS ignored")
        self.notify(0x3C3E)

    def connected(self, port=80):
        candidates = [i for i in range(14) if v.word(self.cpu, v.SOC + 0x48 * i + 0x34)]
        check(len(candidates) == 1, f"opened descriptor count {len(candidates)}")
        self.socket = candidates[0]
        h = v.SOC + 0x48 * self.socket
        addr = v.word(self.cpu, h + 0x34)
        check(
            self.cpu.mem_read(addr + 2, 8) == struct.pack("<HH4s", 4, port, v.ADDRESS),
            "destination",
        )
        self.wake(8)

    def wake(self, bit):
        self.call(v.MAIN + 0x60894, v.SOC + 0x48 * self.socket, bit, 0, 0)
        self.notify(0x3C3D)

    def complete(self, result=0):
        check(
            self.current
            and self.cpu.mem_read(self.current, len(self.output[-1][1])) == self.output[-1][1],
            "no changes under decoder",
        )
        self.current = 0
        self.cpu.mem_write(v.BUFFER, struct.pack("<IHBB", 0, self.last, result, 0))
        self.call(v.UI + 0x1A4708, v.BUFFER)

    def drain(self):
        for _ in range(80):
            if self.current:
                self.complete()
            if not self.timer:
                return
            self.tick()
        raise AssertionError("radio timer did not finish")


class Radio(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = assemble(policy=policy_table())

    def app(self, **kwargs):
        return Player(self.build, **kwargs)

    def test_list(self):
        p = self.app(card=False)
        self.assertEqual(p.rows, ["Детское радио", "ROCK FM, Москва", "+ Станция", "Настройки"])
        self.assertEqual(p.titles[-1], "Интернет-радио")
        self.assertEqual(p.slots, (2, 2))
        p.choose(2)
        p.edit(0, "Новая")
        p.edit(1, "http://example.org/news")
        p.choose(2)
        self.assertEqual(p.rows[2], "Новая")
        self.assertEqual(p.notice, "Сохранено")
        self.assertEqual(len(p.files[LIST1]), 1496)
        p.choose(2, 1)
        p.edit(0, "Новости")
        p.edit(1, "https://news.invalid/live")
        p.choose(2)
        self.assertEqual(p.rows[2], "Новости")
        self.assertEqual(len(p.files[LIST0]), 1496)
        p.back()
        self.assertFalse(p.used)
        self.assertEqual(p.sd_checks, 0)
        q = self.app(files=p.files, card=False)
        self.assertEqual(q.rows[2], "Новости")
        q.choose(2, 2, 1)
        self.assertEqual(q.rows[2], "+ Станция")
        q.choose(0, 2, 1)
        self.assertEqual(q.rows[0], "ROCK FM, Москва")
        q.choose(2, 1, 1)
        self.assertEqual(q.rows[0], "Детское радио")
        self.assertEqual(q.slots, (2, 2))
        self.assertFalse(q.timer)

    def test_http(self):
        p = self.app(card=False)
        p.receiving = response(MP3 * 91)
        p.choose(1, 3)
        self.assertIn("64", p.titles[-1])
        self.assertFalse(p.timer)
        p.choose(2)
        self.assertEqual(p.screen, PLAY, p.notice)
        self.assertEqual(p.slots, (4, 4))
        p.tick()
        p.dns(foreign=True)
        p.tick()
        p.connected()
        p.drain()
        self.assertGreaterEqual(p.other_events, 3)
        # The stock media routine keeps its own 457A handler.
        kinds = struct.unpack(f"<{p.slots[0]}H", p.cpu.mem_read(0xF00DA2C0, 2 * p.slots[0]))
        self.assertEqual([i for i in kinds if i], [0x3C3E, 0x3C3D, 0x457A])
        self.assertEqual(p.screen, ACTIONS, p.notice)
        self.assertEqual(p.close_calls, 1)
        self.assertIn(b"GET /rock-64.mp3 ", p.wire)
        self.assertIn(b"Host: nashe1.hostingradio.ru\r\n", p.wire)
        self.assertTrue(all(c == 5 and vol == 0xC2 for c, _, vol in p.output))
        self.assertEqual(b"".join(v for _, v, _ in p.output), MP3 * 91)
        self.assertEqual(len(p.used), 1)
        self.assertFalse(p.files)
        p.back()
        p.back()
        self.assertFalse(p.used)

    def trust_fixture(self, p, root):
        # Only the loopback fixture owns this disposable CA. Inspect the
        # on-device selection before supplying the fixture's test anchor.
        def observe(cpu, pc, size, user):
            port = cpu.reg_read(v.REGS[1])
            ptr, n = struct.unpack("<II", cpu.mem_read(port + 12, 8))
            self.assertEqual(cpu.mem_read(ptr, n), b"".join(radio_roots()))
            self.assertEqual(cpu.mem_read(port + 20, 8), bytes(8))
            if root is not None:
                addr = HEAP + 240 * 1024
                cpu.mem_write(addr, root)
                cpu.mem_write(port + 12, struct.pack("<II", addr, len(root)))

        p.cpu.hook_add(UC_HOOK_CODE, observe, begin=RADIO_EXECUTE - 1, end=RADIO_EXECUTE - 1)

    def test_https(self):
        for slot, ver in ((0, 6), (1, 5)):
            host = PRESETS[slot]
            with authority(san="DNS:" + host) as (issue, client, _):
                ctx, _ = issue(2)
                root = client.get_ca_certs(binary_form=True)[0]
                body = AAC * 125 if slot == 0 else MP3 * 64
                stream = Station(ctx, response(body, b"audio/aac" if slot == 0 else b"audio/mpeg"))
                p = self.app(card=False)
                self.trust_fixture(p, root)
                p.wall = datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=3)
                p.choose(slot, 0, 1)
                self.assertEqual(p.screen, PLAY, p.notice)
                p.tick()
                self.assertEqual(set(p.files), set(SESSIONS))
                self.assertTrue(all(len(r) == 96 for r in p.files.values()))
                self.assertEqual(p.sd_checks, 0)
                p.dns()
                p.tick()
                p.connected(443)
                p.channel = stream.connect()
                p.drain()
                stream.verify()
                self.assertEqual(len(stream.requests), 1, p.notice)
                self.assertEqual(stream.sni, [host])
                self.assertNotIn(b"Authorization", stream.requests[0])
                self.assertNotIn(b"GET /", p.wire)
                self.assertEqual(b"".join(v for _, v, _ in p.output), body, p.notice)
                self.assertTrue(all(c == ver for c, _, _ in p.output))
                self.assertEqual(len(p.used), 1)
                self.assertEqual(p.close_calls, 1)
                self.assertLess(p.peak, 150000)

    def test_no_downgrade(self):
        # Actual built-in trust store. The private test CA is not in it.
        with authority(san="DNS:" + PRESETS[0]) as (issue, _client, _):
            ctx, _ = issue(2)
            server = Station(ctx, response(AAC * 4, b"audio/aac"))
            p = self.app(card=False)
            self.trust_fixture(p, None)
            p.wall = datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=3)
            p.choose(0, 0, 1)
            p.tick()
            p.dns()
            p.tick()
            p.connected(443)
            p.channel = server.connect()
            p.drain()
            server.verify()
            self.assertEqual(server.sni, [PRESETS[0]])
            self.assertEqual(server.requests, [])
            self.assertNotIn(b"GET /", p.wire)
            self.assertFalse(p.output or p.timer or p.sd_checks)
            self.assertIn("сертификат", p.notice)
            self.assertEqual(p.close_calls, 1)

    def test_internal_tls_preconditions(self):
        for fault, hint in (
            ("clock", "часы"),
            ("public", "установку"),
            ("short", "память"),
            ("foreign", "память"),
        ):
            with self.subTest(fault=fault):
                p = self.app(card=False)
                if fault == "clock":
                    p.wall = p.wall.replace(year=2010)
                if fault == "public":
                    p.cpu.mem_write(BOOT, bytes(80))
                if fault == "short":
                    p.short = True
                if fault == "foreign":
                    p.files[SESSIONS[0]] = b"unrelated"
                p.choose(0, 0, 1)
                p.tick()
                self.assertIn(hint, p.notice)
                self.assertEqual(p.slots, (2, 2))
                self.assertFalse(p.timer or p.wire or p.sd_checks or p.fd)
                self.assertEqual(len(p.used), 1)
                if fault == "foreign":
                    self.assertEqual(p.files, {SESSIONS[0]: b"unrelated"})

    def test_fresh_sessions_and_recovery(self):
        p = self.app(card=False)
        p.choose(0, 0, 1)
        p.tick()
        state = p.files[SESSIONS[0]]
        self.assertEqual(state[16:64], p.files[SESSIONS[1]][16:64])
        self.assertNotEqual(state[16:64], bytes(48))
        p.back()
        p.back()
        p.back()
        self.assertFalse(p.used)
        # Reopen at the very same wall time with one interrupted copy.
        p.files[SESSIONS[0]] = state[:56]
        q = self.app(card=False, files=p.files)
        q.choose(1, 0, 2)
        q.tick()
        self.assertNotEqual(state[16:64], q.files[SESSIONS[0]][16:64])
        self.assertEqual(q.files[SESSIONS[1]][16:64], q.files[SESSIONS[0]][16:64])
        self.assertFalse(q.sd_checks)
        q.back()

    def test_repeated_https_attempts_without_card(self):
        # Restart the modeled OS between batches. Its message allocator is a
        # fixed test arena. Only the two journal files persist across boots.
        files, sessions = {}, set()
        for _ in range(3):
            p = self.app(card=False, files=files)
            p.choose(0)
            for _ in range(22):
                p.choose(0, 1)
                p.tick()
                left, right = (p.files[name] for name in SESSIONS)
                self.assertEqual(left[16:64], right[16:64])
                self.assertNotIn(left[16:64], sessions)
                sessions.add(left[16:64])
                self.assertEqual(struct.unpack_from("<I", left, 4)[0], 2 * len(sessions))
                p.dns(succeed=False)
                p.tick()
                self.assertEqual(p.screen, ACTIONS)
                self.assertFalse(p.timer)
            p.back()
            p.back()
            self.assertFalse(p.used)
            self.assertFalse(p.sd_checks)
            self.assertEqual(set(p.files), set(SESSIONS))
            files = p.files
        self.assertEqual(len(sessions), 66)

    def test_local_settings_survive_reopening(self):
        p = self.app(card=False)
        p.choose(3)
        self.assertEqual(p.rows[3], "Часы UTC +3")
        p.choose(0, 3, 3)
        self.assertEqual((p.rows[0], p.rows[3]), ("Громкость 3", "Часы UTC +5"))
        self.assertFalse(p.files)
        p.back()
        self.assertEqual(set(p.files), {LIST1})
        q = self.app(card=False, files=p.files)
        q.choose(3)
        self.assertEqual((q.rows[0], q.rows[3]), ("Громкость 3", "Часы UTC +5"))
        q.choose(1, 1)
        q.choose(3)
        self.assertEqual((q.rows[0], q.rows[3]), ("Громкость 3", "Часы UTC +5"))
        q.choose(*([3] * 10))
        self.assertEqual(q.rows[3], "Часы UTC -12")
        q.back()
        self.assertFalse(q.sd_checks)

    def test_disable_and_abort(self):
        p = self.app()
        p.choose(0, 3, 1)
        p.tick()
        p.back()
        self.assertFalse(p.timer)
        self.assertEqual(len(p.used), 1)
        self.assertEqual(p.slots, (2, 2))
        for _ in range(13):
            p.choose(3, 1)
            self.assertTrue(p.timer, p.notice)
            p.choose(0)
            self.assertFalse(p.timer)
        self.assertEqual(sum(p.cpu.mem_read(CBM + 0x24 + 40 * i, 1)[0] for i in range(9)), 1)
        p.cpu.mem_write(PROFILE, b"\2")
        p.choose(3, 1)
        self.assertEqual(p.screen, ACTIONS)
        self.assertFalse(p.timer)

    def test_school_and_wait(self):
        p = self.app(card=False)
        p.receiving = response(AAC * 95, b"audio/aac")
        p.choose(0, 3, 1)
        p.tick()
        p.dns()
        p.tick()
        p.connected()
        p.blocked = True
        p.tick(3)
        self.assertEqual(p.output, [])
        p.blocked = False
        p.wake(1)
        p.tick(12)
        self.assertTrue(p.current)
        self.assertEqual(p.rows, ["Стоп"])
        p.cpu.mem_write(PROFILE, b"\2")
        p.tick()
        self.assertEqual((p.timer, p.stop_count, p.close_calls), (0, 1, 1))
        self.assertFalse(p.current)
        self.assertEqual(p.screen, ACTIONS)
        self.assertEqual(len(p.used), 1)

    def test_failed_connection(self):
        for ip in (v.ADDRESS, bytes((127, 0, 0, 1))):
            p = self.app()
            p.choose(1, 3, 1)
            p.tick()
            p.dns(succeed=ip != v.ADDRESS, address=ip)
            p.tick()
            self.assertEqual(p.screen, ACTIONS)
            self.assertFalse(p.wire or p.current or p.timer)
            self.assertEqual(len(p.used), 1)
        p = self.app()
        p.choose(0, 3, 2)
        p.tick(675)
        self.assertFalse(p.timer)
        self.assertIn("Ошибка сети", p.notice)
        self.assertEqual(p.slots, (2, 2))

    def test_audio_failures(self):
        for immediate in (True, False):
            p = self.app()
            p.receiving = response(MP3 * 60)
            p.force_media_fail = immediate
            p.choose(1, 3, 1)
            p.tick()
            p.dns()
            p.tick()
            p.connected()
            p.tick(14)
            if not immediate:
                p.complete(3)
                p.tick()
            self.assertEqual(
                p.notice,
                "Аудио недоступно",
                (immediate, p.timer, p.current, p.screen, len(p.output), p.stop_count),
            )
            self.assertFalse(p.timer or p.current)
            self.assertEqual(p.close_calls, 1)

    def test_no_resources(self):
        p = self.app()
        p.limit = 20000
        p.choose(0, 3, 1)
        self.assertEqual(p.notice, "Нет памяти")
        self.assertFalse(p.timer)
        self.assertEqual(len(p.used), 1)
        write32(p.cpu, PROFILES + 8, 0x3E07)
        p.choose(3, 2)
        self.assertIn("APN", p.notice)
        self.assertFalse(p.timer)
        p.limit = 150000
        # Simulate the stock single, exclusive owner of a DNS event.
        p.cpu.mem_write(0xF00DA9C8, b"\0")
        p.choose(3, 1)
        self.assertFalse(p.timer)
        self.assertEqual(p.slots, (2, 2))
        self.assertEqual(len(p.used), 1)

    def test_unrelated_file_never_overwritten(self):
        for files, card in (({LIST1: b"unrelated"}, False), ({LIST0: b"unrelated"}, True)):
            p = self.app(card=card, files=files.copy(), english=True)
            p.choose(2)
            p.edit(0, None)
            p.edit(0, "#3")
            p.edit(1, "http://host.invalid/3")
            p.choose(2)
            self.assertIn("Session only", p.notice)
            self.assertEqual(p.files, files)
            self.assertIn("#3", p.rows)
            p.choose(2, 1)
            p.edit(1, "http://a@host.ru/song")
            self.assertIn("Check URL", p.notice)
            p.edit(1, "https://gpm.hostingradio.ru/detifm32.aacp")
            p.choose(2)
            self.assertEqual(p.notice, "Already listed")
            self.assertFalse(p.timer)

    def test_full_list(self):
        p = self.app()
        for i in range(2, 10):
            p.choose(i)
            p.edit(0, "Ст " + str(i))
            p.edit(1, f"https://s.invalid/{i}")
            p.choose(2)
            self.assertIn("Сохранено", p.notice)
        self.assertEqual(len(p.rows), 11)
        self.assertNotIn("+ Станция", p.rows)
        self.assertEqual(p.rows[-1], "Настройки")
        # Simulate interruption of the last station save before changing
        # volume. A setting change is another catalog revision.
        f = p.files.copy()
        f[LIST0] = f[LIST0][:50]
        p.choose(10, 0)
        self.assertIn("3", p.rows[0])
        p.back()
        current = self.app(files=p.files)
        self.assertIn("Ст 9", current.rows)
        current.choose(10)
        self.assertEqual(current.rows[0], "Громкость 3")
        q = self.app(files=f)
        self.assertIn("Ст 8", q.rows)
        self.assertNotIn("Ст 9", q.rows)
        q.choose(9)
        q.edit(0, "Замена")
        q.edit(1, "https://s.invalid/retry")
        q.choose(2)
        self.assertEqual(q.notice, "Сохранено")
        self.assertEqual(self.app(files=f).rows[9], "Замена")


if __name__ == "__main__":
    unittest.main()
