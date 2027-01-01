"""V315 SMS-DELIVER through real ARM code. All devices and radio boundaries are synthetic."""

import struct
import unittest

from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

from access_fixture import SD, MemoryFiles
from build_v315 import assemble, check, policy_table
from cells_v315 import CARD, SNAPSHOT, card_bytes, read_card
from check_sms import MAIN, call_target, deliver
from maxbot_handset import BASE, REGS, UI, word
from test_access_v315 import (
    DAD,
    HANDLE,
    MESSAGE,
    MOM,
    OTHER,
    RESULT,
    Settings,
    phonebook,
)

ADMIN = 0x97F7
PROTOCOL, ALLOC, REPLY = 0x11000, 0x12000, 0x16000
QUIET, ORDINARY = UI + 0xE059E, UI + 0xE05B6
A, B = (250, 2, 9020, 63000), (250, 99, 9030, 509)
TEST_DATA = {A: (557558, 376173), B: (599449, 303354)}
GSM = 0xF01178A0
QUERY = "координаты"


class Model(Settings):
    def __init__(self, build, data=None, lang="ru", sd=True):
        super().__init__(build, data, lang)
        src, dest, size = struct.unpack_from("<III", build.rom, 0x63588)
        check((src, dest, size) == (BASE + 0x12B878, 0x70008000, 0xBC4), "IRAM switch helper")
        self.cpu.mem_map(dest, 4096, 5)
        self.cpu.mem_write(dest, build.rom[src - BASE : src - BASE + size])
        self.present = sd
        self.lang = lang
        self.alerts = []
        self.observed = []
        self.blocked = False
        self.alter = None
        self.alloc = 0
        self.outstanding = False
        self.reply_pending = None
        if data is None and sd:
            self.files.data[SD] = card_bytes(TEST_DATA, SNAPSHOT)
        self.cell(0, A)
        self.cell(1, B)

    def cell(self, slot, k, *, service=1, rat=0, ready=1):
        mcc, mnc, lac, ci = k
        ram = bytearray(0x90)
        ram[8:14] = bytes([int(c) for c in f"{mcc:03d}{mnc:02d}"] + [15])
        ram[14:16] = struct.pack(">H", lac)
        struct.pack_into("<I", ram, 0x14, ci)
        ram[0x18], ram[0x73], ram[0x89] = rat, service, slot
        self.cpu.mem_write(GSM + slot * 0x90, bytes(ram))
        self.cpu.mem_write(0xF0189554 + slot * 0x29 + 1, bytes([ready]))

    def _stub(self, cpu, pc, size, user):
        p = pc - UI
        result = 0
        if MAIN <= pc < MAIN + len(self.build.main) and cpu.reg_read(UC_ARM_REG_CPSR) & 32:
            off = pc - MAIN
            if struct.unpack_from("<H", self.build.main, off)[0] & 0xF800 == 0xF000:
                cpu.reg_write(UC_ARM_REG_LR, pc + 5)
                cpu.reg_write(
                    UC_ARM_REG_PC, MAIN + call_target(self.build.main, off, absolute=True)
                )
            return
        if pc in (ORDINARY, QUIET):
            cpu.emu_stop()
            return
        if p not in (
            0x15840C,
            0x16B7F0,
            0x16F1B0,
            0x13C04C,
            0xE0582,
            0x22EB04,
        ) and pc - BASE not in (0x5E00C, 0x444BC, 0x45D3E, 0x45D30, 0x5CF5E):
            return super()._stub(cpu, pc, size, user)
        a, b, c, _d = (cpu.reg_read(reg) for reg in REGS)
        if pc == BASE + 0x5E00C:
            check((a, b, c) == (16, 1, 1), "Removable drive")
            result = ord("E")
        elif pc == BASE + 0x444BC:
            check((a, b) == (ord("E"), 0), "Read removable status")
            result = 0 if self.present else -26
        elif p == 0x15840C:
            check(a == 0xFFFFFFE6, "Stock card alert")
            result = 3
        elif p == 0x16B7F0:
            check((a, b, c) == (0xEA, 3, 0), "Insert memory card")
            self.alerts.append(a)
        elif p == 0x16F1B0:
            self.alerts.append(self.read(a))
            self.notice = self.alerts[-1]
        elif p == 0x13C04C:
            result = 4 if self.blocked else 0
        elif pc == BASE + 0x45D3E and self.alloc:
            check(not b and not c and a > 0, "Reply or SMS allocation")
            if a == 144 and self.alloc >= ALLOC + 0x188 and self.decoded:
                check(not self.outstanding, "Reply lifetime")
                result = REPLY
                self.outstanding = True
                cpu.mem_write(REPLY, b"\xcc" * 144)
            else:
                result = self.alloc
                self.alloc += (a + 7) & ~7
                check(self.alloc < REPLY, "Synthetic PDU heap")
        elif pc == BASE + 0x45D30 and a == REPLY:
            check(self.outstanding and not any(cpu.mem_read(REPLY, 144)), "Wipe and free reply")
            self.outstanding = False
        elif p == 0xE0582:
            self.decoded = True
            return
        elif pc == BASE + 0x5CF5E and self.alter:
            fn, self.alter = self.alter, None
            fn(self)
            return
        elif p == 0x22EB04:
            check(a == HANDLE and b & 1 and c == REPLY and self.outstanding, "Send context")
            check(word(cpu, HANDLE + 4) == MESSAGE, "Send body")
            to = self.read(MESSAGE + 0x30, 21)
            text = self.read(REPLY, 70)
            check(self.number(MESSAGE + 0xA) in (0x101, 0x102), "Origin SIM")
            check(
                word(cpu, MESSAGE + 0xA8) == REPLY
                and self.number(MESSAGE + 0xA4) == len(text) * 2
                and cpu.mem_read(MESSAGE + 0xA1, 1) == b"\x08",
                "Persistent UCS2 body",
            )
            self.observed.append((self.number(MESSAGE + 0xA), to, text))
            self.reply_pending = b, c
            cpu.mem_write(MESSAGE + 0xC0, struct.pack("<II", b, c))
        else:
            return super()._stub(cpu, pc, size, user)
        cpu.reg_write(UC_ARM_REG_R0, result & 0xFFFFFFFF)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def enable(self, number=MOM):
        self.menu(ADMIN)
        self.choose(1)
        self.choose(0)
        self.finish("+" + number)
        self.back()
        self.choose()
        self.choose()
        check(self.rows[0].startswith("[x]"), "Consent")
        self.back()
        return self

    def receive(
        self,
        text=QUERY,
        *,
        sim=0x101,
        sender=MOM,
        toa=0x91,
        dcs=8,
        pid=0,
        when="62 01 60 41 00 00 21",
        flags=0,
        finish=True,
    ):
        body = text.encode("utf-16be")
        original = bytearray(deliver(sender.encode("ascii"), toa, dcs, pid))
        original[5] = flags
        original[-9:-2] = bytes.fromhex(when)
        pdu = original[:-2] + bytes([len(body)]) + body
        self.cpu.mem_write(PROTOCOL, struct.pack("<6xH", len(pdu)) + bytes(pdu).ljust(176, b"\xff"))
        self.alloc = ALLOC
        self.decoded = False
        self.cpu.mem_write(ALLOC, bytes(0x400))
        pc, _ = self.execute(UI + 0xE0555, ORDINARY, sim, PROTOCOL)
        self.alloc = 0
        check(not self.files.fd and self.decoded, "End of SMS hook")
        if finish and self.reply_pending:
            self.complete()
        return pc

    def complete(self, success=True):
        check(self.outstanding and self.reply_pending, "Pending request")
        # Run the real V315 completion constructor, cleanup and native callback.
        self.call(UI + 0x11CEEF, HANDLE, int(success), 0 if success else 0x15C)
        check(
            not self.outstanding and self.freed[-2:] == [MESSAGE, HANDLE], "Release after callback"
        )
        self.reply_pending = None


class AdminTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = assemble(policy=policy_table())
        cls.example = Model(cls.build).enable().files.data

    def enabled(self, lang="ru", sd=True):
        return Model(self.build, self.example, lang, sd)

    def test_insert_alert_card_and_bad_header(self):
        app = Model(self.build, sd=False)
        app.menu(ADMIN)
        self.assertEqual((app.title, app.alerts), ("Администраторы", [0xEA]))
        self.assertEqual(
            app.rows,
            [
                "[ ] Автоответ SMS",
                "Номера (0/20)",
                "Проверить SIM1",
                "Проверить SIM2",
                "Справка",
                "Снимок на ПК",
            ],
        )
        app.choose()
        self.assertIn("Добавьте", app.notice)
        app.choose(4)
        self.assertIn("OpenCellID", app.body)
        app.back()
        self.assertEqual(app.alerts.count(0xEA), 1)
        app.back()
        self.assertEqual(app.files.writes, [])
        app.present = True
        app.menu(ADMIN)
        self.assertEqual(app.alerts[-1], "Нужен I17GSM.BIN")
        app.back()
        app.files.data[SD] = bytes(40)
        app.menu(ADMIN)
        self.assertEqual(app.alerts[-1], "Ошибка I17GSM.BIN")
        app.back()
        app.files.data[SD] = card_bytes(TEST_DATA, SNAPSHOT)
        before = app.alerts.copy()
        app.menu(ADMIN)
        self.assertEqual(app.alerts, before)
        for index, tag in [(2, "250-02-9020-63000"), (3, "250-99-9030-509")]:
            app.choose(index)
            self.assertIn(tag, app.body)
            self.assertIn("Карта памяти", app.body)
            app.back()
        self.assertEqual(app.files.writes, [])
        self.assertFalse(app.observed)

    def test_phonebook_enable_cancel_disable_revoke(self):
        app = Model(self.build, lang="en")
        self.assertEqual(app.receive(), ORDINARY)
        app.menu(ADMIN)
        self.assertEqual(app.title, "Administrators")
        phonebook(app.cpu, {0: "+" + MOM})
        app.choose(1)
        app.choose(1)
        app.picked(0, "+" + MOM)
        self.assertEqual(app.rows[-1], "+" + MOM)
        app.back()
        app.choose()
        self.assertIn("SMS rates", app.body)
        app.back()
        app.back()
        self.assertEqual(app.receive(), ORDINARY)
        self.assertFalse(app.observed)
        app.menu(ADMIN)
        app.choose()
        app.choose()
        self.assertIn("[x]", app.rows[0])
        app.choose()
        self.assertIn("[ ]", app.rows[0])
        app.choose()
        app.choose()
        app.choose(1)
        app.choose(2)
        app.choose(1)
        app.choose(1)
        app.back()
        self.assertIn("[ ]", app.rows[0])
        self.assertIn("0/20", app.rows[1])
        app.back()
        self.assertEqual(app.receive(), ORDINARY)
        self.assertFalse(app.observed)
        self.assertEqual(set(app.files.writes), {2, 3})

    def test_command_on_each_sim_and_async_result(self):
        for sim, text, coords in [
            (0x101, QUERY, "37.6173,55.7558"),
            (0x102, QUERY.upper(), "30.3354,59.9449"),
        ]:
            app = self.enabled()
            self.assertEqual(app.receive(text, sim=sim, finish=False), ORDINARY)
            result = "Примерно по соте\nhttps://yandex.ru/maps/?pt=" + coords + "&z=11"
            self.assertEqual(app.observed, [(sim, "+" + MOM, result)])
            self.assertIn("Автоответ", app.notice)
            self.assertTrue(app.outstanding)
            app.cpu.mem_write(ALLOC, b"\xcc" * 0x400)
            self.assertEqual(app.read(REPLY, 70), result)
            app.complete(sim == 0x101)
            self.assertEqual(
                app.notice, "Район отправлен по SMS" if sim == 0x101 else "Ошибка автоответа SMS"
            )
            self.assertEqual(app.files.writes, [2, 3])
            self.assertEqual(app.files.data[2], app.files.data[3])
            self.assertNotIn(b"yandex", app.files.data[2])

    def test_no_forward_no_reply_for_other_senders_or_contents(self):
        app = self.enabled()
        for case in [
            {"sender": OTHER},
            {"sender": "449000000001"},
            {"sender": "900"},
            {"sender": "ALERT", "toa": 0xD0},
            {"toa": 0x81},
            {"toa": 0xA1},
            {"sim": 0x103},
            {"sim": 0},
            {"text": QUERY + " +" + OTHER},
            {"text": "x" + QUERY},
            {"text": QUERY + "\n"},
            {"text": QUERY[:-1]},
            {"text": "кoординаты"},
            {"text": "кООРДИНАТЫ" + chr(0)},
            {"text": "Где ты?"},
            {"dcs": 4},
            {"pid": 1},
            {"flags": 128},
            {"when": "62 31 60 41 00 00 21"},
        ]:
            with self.subTest(case=case):
                self.assertEqual(app.receive(**case), ORDINARY)
                self.assertFalse(app.observed)
        self.assertEqual(app.receive(pid=0x40), QUIET)
        app.blocked = True
        self.assertEqual(app.receive(), ORDINARY)
        self.assertFalse(app.observed)
        self.assertEqual(app.files.writes, [])
        self.assertFalse(app.alerts)

    def test_incoming_filter_takes_precedence(self):
        app = self.enabled()
        app.menu()
        app.choose(1)
        app.choose(0)
        app.finish("+" + DAD)
        app.back()
        app.choose(0)
        app.choose(1)
        app.choose(2)
        app.choose()
        app.back()
        self.assertEqual(app.receive(), QUIET)
        self.assertEqual(app.receive(sender=DAD), ORDINARY)
        self.assertFalse(app.observed)
        self.assertFalse(set(app.files.writes) & {2, 3})

    def test_rate_across_sim_and_restart(self):
        app = self.enabled()
        self.assertEqual(app.receive(), ORDINARY)
        app = Model(self.build, app.files.data)
        for t in (
            "62 01 60 41 00 00 21",
            "62 01 60 41 40 95 21",
            "62 01 60 51 00 00 61",
            "62 01 60 31 95 00 21",
        ):
            self.assertEqual(app.receive(when=t, sim=0x102), ORDINARY)
        self.assertFalse(app.observed)
        self.assertFalse(app.files.writes)
        self.assertEqual(app.receive(when="62 01 60 41 50 00 21", sim=0x102), ORDINARY)
        self.assertEqual(len(app.observed), 1)

    def test_admin_files_must_agree_and_be_writable(self):
        for case in ("missing", "changed", "read", "write", "partial"):
            with self.subTest(case=case):
                app = self.enabled()
                if case == "missing":
                    del app.files.data[2]
                elif case == "changed":
                    app.files.data[3] = app.files.data[3][:-4] + bytes(4)
                elif case == "partial":
                    app.files.partial = True
                elif case == "write":
                    app.files.fail = "write"
                else:
                    app.files.fail = ("read", 3)
                self.assertEqual(app.receive(), ORDINARY)
                self.assertFalse(app.observed)
                self.assertFalse(app.outstanding)
                if case == "partial":
                    app.files.partial = False
                    self.assertEqual(app.receive(), ORDINARY)
                    self.assertFalse(app.observed)

    def test_registration_cache_matches_stock_sat_encoder(self):
        # UI+249B0 sets the active context. UI+24E94 receives new cell
        # details. Disable only the outbound OS notification in the fixture.
        app = self.enabled()
        for slot in (0, 1):
            app.cell(0, A)
            app.cell(1, B)
            src = GSM + (1 - slot) * 0x90
            target = GSM + slot * 0x90
            app.call(UI + 0x249B1, slot)
            self.assertEqual(word(app.cpu, GSM - 4), target)
            app.cpu.mem_write(target + 0x84, b"\1")
            app.cpu.mem_write(PROTOCOL, bytes(app.cpu.mem_read(src, 0x20)))
            app.call(UI + 0x24E95, PROTOCOL)
            app.call(UI + 0x61CC1, RESULT)
            expected = (
                b"\x02\x52\xf0\x99" + struct.pack(">HH", *B[2:])
                if slot == 0
                else b"\x02\x52\xf0\x20" + struct.pack(">HH", *A[2:])
            )
            self.assertEqual(app.cpu.mem_read(RESULT + 4, 8), expected)
            self.assertEqual(app.call(self.build.symbols["admin_reply"], RESULT, 0, slot), 1)
            self.assertIn("30.3354" if slot == 0 else "37.6173", app.read(RESULT))

    def test_service_lost_stale_radio_unmatched_and_partial_reads(self):
        for case in (
            "network",
            "slot",
            "sim",
            "mnc",
            "ci",
            "lac",
            "unknown",
            "switch",
            "corrupt",
            "short",
            "seek",
            "badheader",
            "foreign",
            "rat",
        ):
            with self.subTest(case=case):
                app = self.enabled()
                sim = 1
                start = GSM + 0x90
                if case == "network":
                    app.cell(sim, B, service=7)
                    app.call(UI + 0x249B1, sim)
                    app.call(UI + 0x61CC1, RESULT)
                    self.assertNotEqual(app.cpu.mem_read(RESULT + 4, 1), b"\2")
                elif case == "slot":
                    app.cpu.mem_write(start + 0x89, b"\0")
                elif case == "sim":
                    app.cell(sim, B, ready=0)
                elif case == "mnc":
                    app.cpu.mem_write(start + 13, b"\0")
                elif case == "ci":
                    app.cell(sim, (*B[:3], 0xFFFF))
                elif case == "lac":
                    app.cell(sim, (*B[:2], 0xFFFE, B[3]))
                elif case == "foreign":
                    app.cell(sim, (251, *B[1:]))
                elif case == "rat":
                    app.cell(sim, B, rat=2)
                elif case == "unknown":
                    app.cell(sim, (*B[:3], B[3] + 1))
                elif case == "switch":
                    app.alter = lambda phone, slot=sim: phone.cell(slot, A)
                elif case == "corrupt":
                    app.files.data[SD] = app.files.data[SD][:-1] + b"\0"
                elif case == "badheader":
                    app.files.data[SD] = bytes(20)
                elif case == "seek":
                    app.files.fail = "seek"
                elif case == "short":
                    app.files.data[SD] = app.files.data[SD][:-1]
                self.assertEqual(app.receive(sim=0x102), ORDINARY)
                self.assertEqual(
                    app.observed, [(0x102, "+" + MOM, "Не удалось определить район по соте GSM.")]
                )
                self.assertIn("без координат", app.notice)

    def test_sd_real_index_first_last_and_unavailable(self):
        # Do not log any key or coordinates. These are public database
        # samples only, never measurements from a phone.
        app = self.enabled()
        key = (250, 2, 805, 129)

        def reply(k):
            app.cell(0, k)
            state = app.call(self.build.symbols["admin_reply"], RESULT, 1, 0)
            return state, app.read(RESULT, 70)

        app.present = False
        self.assertEqual(reply(key)[0], 0)
        self.assertEqual(reply(B)[0], 0)
        app.present = True
        app.files.data[SD] = card_bytes({key: (-900000, -1800000)}, SNAPSHOT)
        result, text = reply(key)
        self.assertEqual(result, 1)
        self.assertIn("pt=-180.0000,-90.0000", text)
        self.assertLessEqual(len(text), 70)
        app.files.data[SD] = card_bytes({A: (0, 1)}, SNAPSHOT)
        self.assertEqual(reply(key)[0], 0)
        self.assertIn("0.0001,0.0000", reply(A)[1])
        app.files.data[SD] = CARD.read_bytes()
        _, rows = read_card(app.files.data[SD])
        for k in (next(iter(rows)), list(rows)[len(rows) // 2], list(rows)[-1]):
            app.files.seeks = []
            status, text = reply(k)
            self.assertTrue(status)
            lat, lon = rows[k]
            self.assertIn(f"pt={lon / 10000:.4f},{lat / 10000:.4f}", text)
            self.assertGreater(len(app.files.seeks), 0)
            self.assertLessEqual(len(app.files.seeks), len(rows).bit_length())

    def test_every_map_link(self):
        # Scan the entire card index without a per-instruction
        # monitor. Failures report only the row offset, never location data.
        dst = 0x11000
        stop = 0x10000
        sp = 0x1F000
        c = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        c.ctl_set_cpu_model(UC_CPU_ARM_926)
        for addr, size in ((0x10000, 0x10000), (BASE, 0x500000), (0xF0000000, 0x200000)):
            c.mem_map(addr, size)
        c.mem_write(BASE, self.build.rom[:0x12C44C])
        c.mem_write(UI, self.build.ui)
        c.mem_write(0xF0189555, b"\1")
        c.mem_write(0xF018957E, b"\1")
        # Only stub the removable-drive and card-presence calls. The stock
        # per-SIM availability test and the binary search execute.
        c.mem_write(BASE + 0x5E00C, b"\x45\x20\x70\x47")
        c.mem_write(BASE + 0x444BC, b"\x00\x20\x70\x47")
        files = MemoryFiles().bind(c)
        files.data[SD] = CARD.read_bytes()
        _, rows = read_card(files.data[SD])
        longest = 0
        deepest = 0
        for j, (key, (lat, lon)) in enumerate(rows.items()):
            slot = j & 1
            english = (j >> 1) & 1
            mcc, mnc, lac, ci = key
            buf = bytearray(0x90)
            buf[8:14] = bytes([int(x) for x in f"{mcc:03d}{mnc:02d}"] + [15])
            struct.pack_into(">H", buf, 14, lac)
            struct.pack_into("<I", buf, 0x14, ci)
            buf[0x73] = 1
            buf[0x89] = slot
            c.mem_write(GSM + slot * 0x90, bytes(buf))
            c.mem_write(dst, b"\xcc" * 146)
            for reg, val in (
                (UC_ARM_REG_SP, sp),
                (UC_ARM_REG_LR, stop | 1),
                (UC_ARM_REG_R0, dst),
                (UC_ARM_REG_R1, english),
                (UC_ARM_REG_R2, slot),
            ):
                c.reg_write(reg, val)
            c.emu_start(self.build.symbols["admin_reply"], stop)
            assert c.reg_read(UC_ARM_REG_PC) == stop and c.reg_read(UC_ARM_REG_SP) == sp
            assert c.reg_read(UC_ARM_REG_R0) == 1, j
            raw = c.mem_read(dst, 146)
            p = raw.decode("utf-16le").split("\0", 1)[0]
            expected = (
                "GSM area estimate\n" if english else "Примерно по соте\n"
            ) + f"https://yandex.ru/maps/?pt={lon / 10000:.4f},{lat / 10000:.4f}&z=11"
            assert p == expected and len(p) <= 70 and raw[142:] == b"\xcc" * 4, j
            assert files.fd is None and not files.writes
            longest = max(longest, len(p))
            deepest = max(deepest, len(files.seeks))
            files.seeks.clear()
        self.assertLessEqual(longest, 70)
        self.assertLessEqual(deepest, len(rows).bit_length())

    def test_map_requires_card_even_for_known_megafon_cells(self):
        # A future card update may omit this network. Test with a synthetic
        # 250-02 record in that case, without changing the file on disk.
        _, rows = read_card(CARD.read_bytes())
        key = next((k for k in rows if k[1] == 2), A)
        data = card_bytes({key: TEST_DATA[A]}, SNAPSHOT)
        for missing, reason in [
            ("removed", "Вставьте карту памяти"),
            ("file", "Нужен I17GSM.BIN"),
            ("header", "Ошибка I17GSM.BIN"),
            ("seek", "Ошибка I17GSM.BIN"),
        ]:
            with self.subTest(fault=missing):
                app = self.enabled()
                app.cell(0, key)
                app.files.data[SD] = data
                app.menu(ADMIN)
                app.choose(2)
                self.assertIn("pt=37.6173,55.7558", app.body)
                app.back()
                if missing == "removed":
                    app.present = False
                elif missing == "file":
                    del app.files.data[SD]
                elif missing == "header":
                    app.files.data[SD] = bytes(20)
                else:
                    app.files.fail = "seek"
                app.choose(2)
                self.assertIn(reason, app.body)
                self.assertNotIn("https:", app.body)
                app.back()
                app.back()
                self.assertEqual(app.receive(), ORDINARY)
                self.assertEqual(
                    app.observed, [(0x101, "+" + MOM, "Не удалось определить район по соте GSM.")]
                )
                self.assertFalse(app.outstanding)
                # The replacement card has a different point for the same cell.
                app.present = True
                app.files.fail = None
                app.files.data[SD] = card_bytes({key: TEST_DATA[B]}, SNAPSHOT)
                self.assertEqual(app.call(self.build.symbols["admin_reply"], RESULT, 0, 0), 1)
                self.assertIn("pt=30.3354,59.9449", app.read(RESULT, 70))

    def test_no_coordinates_in_firmware(self):
        from maxbot_resources import FILTER_START, TLS_START

        worker = self.build.manifest["maxbot"]
        self.assertEqual(self.build.manifest["administrators"]["storage"], "microSD")
        end = TLS_START + worker["bytes"]
        self.assertEqual(self.build.rom[end:FILTER_START], bytes(FILTER_START - end))
        self.assertEqual(worker["free_bytes"], FILTER_START - end)
        self.assertNotIn(struct.pack("<4s3I", b"I17M", SNAPSHOT, 5554, 382), self.build.rom)
        self.assertNotIn(CARD.read_bytes(), self.build.rom)


class Wire(Model):
    """Run stock encoding, routing and completion with a synthetic SMSC."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for i in [0, 1]:
            x = 0xF018A538 + 0xF2 * i + 2
            self.cpu.mem_write(x + 0x3E, b"+12345\0")
        self.sent = []
        self.events = []
        self.tx = False
        self.call(UI + 0x1781C9)

    def _stub(self, cpu, pc, size, user):
        p = pc - UI
        if p == 0x22EB04:
            self.tx = True
            return
        if p not in (
            0x1671B2,
            0x16AD84,
            0x12B64C,
            0x166BAC,
            0x12B6A0,
            0x16BC04,
        ) and pc - BASE not in (0x45D30, 0x45D3E):
            return super()._stub(cpu, pc, size, user)
        a, b, c, d = (cpu.reg_read(reg) for reg in REGS)
        result = 0
        if p == 0x1671B2:
            result = 1
        elif p == 0x16AD84:
            cpu.mem_write(a, b"\x1a\x01\x01" + bytes(17))
        elif p == 0x12B64C and a == 4:
            result = 0x14300
        elif p == 0x166BAC:
            check(a == 0x2508, "Stock SMS UI event")
            self.events.append((self.number(b), cpu.mem_read(b + 2, 1)[0]))
        elif pc == BASE + 0x45D30 and ALLOC <= a < REPLY:
            check(not b and not c, "Temporary buffer released")
        elif pc == BASE + 0x45D3E and self.tx:
            result = self.alloc
            self.alloc += (a + 7) & ~7
            check(ALLOC <= result < self.alloc < REPLY and not b and not c, "Encoder allocation")
        elif p == 0x12B6A0:
            check((a, b, c, d) == (190, 1, 0, 0), "SMS protocol envelope")
            result = 0x14800
        elif p == 0x16BC04:
            check(b == 0x377E and c == 0x14800 and not d, "Exactly one SMS request type")
            self.sent.append((a, bytes(cpu.mem_read(c + 14, self.number(c + 12)))))
        else:
            return super()._stub(cpu, pc, size, user)
        cpu.reg_write(UC_ARM_REG_R0, result)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def result(self, slot, success):
        # The modem never runs. Supply its success or error to the exact
        # callback and handle the stock encoder registered for this slot.
        entry = 0xF0199DCC + 0x30 * slot
        check(word(self.cpu, entry + 4) == 0x377E, "SMS registration")
        self.alloc = 0x14A00
        self.cpu.mem_write(
            RESULT,
            struct.pack("<II", RESULT + 8, word(self.cpu, entry + 12))
            + struct.pack("<4xBxHBB", int(success), 0 if success else 0x15C, 0, 1),
        )
        self.call(word(self.cpu, entry + 8), RESULT)
        self.alloc = 0


class WireTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = assemble(policy=policy_table())

    def test_submit_one_ucs2_message_and_finish(self):
        for slot in (0, 1):
            app = Wire(self.build).enable()
            sim = 0x101 + slot
            self.assertEqual(app.receive(sim=sim), ORDINARY)
            self.assertTrue(app.outstanding)
            self.assertEqual(app.events, [(sim, 1)])
            self.assertEqual(len(app.sent), 1)
            module, pdu = app.sent[0]
            self.assertEqual(module, 0x19 + slot)
            self.assertEqual(
                pdu[:18], bytes.fromhex("04 91 21 43 f5 11 00 0b 91 97 00 00 00 00 f1 00 08 00")
            )
            self.assertEqual(pdu[18], len(pdu) - 19)
            self.assertLessEqual(pdu[18], 140)
            point = ("37.6173,55.7558", "30.3354,59.9449")[slot]
            self.assertEqual(
                pdu[19:].decode("utf-16be"),
                "Примерно по соте\nhttps://yandex.ru/maps/?pt=" + point + "&z=11",
            )
            app.result(slot, slot == 0)
            self.assertFalse(app.outstanding)
            self.assertEqual(app.events, [(sim, 1), (sim, 0)])
            self.assertEqual(
                app.notice, "Ошибка автоответа SMS" if slot else "Район отправлен по SMS"
            )

    def test_busy_or_unconfigured_sender(self):
        for busy in [True, False]:
            app = Wire(self.build).enable()
            if busy:
                app.cpu.mem_write(0xF018A270, b"\1\0")
            else:
                app.cpu.mem_write(0xF018A578, bytes(22))
            self.assertEqual(app.receive(), ORDINARY)
            self.assertEqual(app.sent, [])
            self.assertFalse(app.outstanding)
            self.assertEqual(app.notice, "Ошибка автоответа SMS")


if __name__ == "__main__":
    unittest.main()
