"""V315 MAX menu to encrypted card, original network event handlers and local TLS.
Never read a PC/phone credential, SIM, real card, serial port or external socket.
"""

import datetime
import hashlib
import struct
import time
import unittest

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

import test_v315_soc as v
from build_v315 import assemble, policy_table
from firmware_i17.images import seed_record
from maxbot_build import MOBILE_SMS
from maxbot_fixture import BOT, NAME, PARENT, TOKEN, event, mock_max
from maxbot_resources import check
from maxbot_space import EXT_END, EXT_START
from test_admin_v315 import ALLOC, MOM, ORDINARY, OTHER, PROTOCOL, QUIET, Model, deliver
from test_radio_v315 import HEAP, Player

ROOT = "E:\\I17MAX.CER"
PERSONAL = ("E:\\I17MAX0.DAT", "E:\\I17MAX1.DAT")
POLICY = tuple(f"Z:\\@I17{form}{i}.DAT" for form in "WA" for i in range(2))
BOOT = v.ROM + 0x10AF10
CA_FILES = tuple(f"Z:\\@I17C{i}.CER" for i in range(2))
SMS_TIMER = 0xBD24
LOCAL = tuple(f"Z:\\@I17M{i}.DAT" for i in range(2))
HOME, SETTINGS, READ, VERIFY, QUICK, GUIDE, UNLINK = range(0xBCEC, 0xBCF3)


class Device(Player):
    GROUP, TIMER = 0xBD22, 0xBD23
    FIRST, LAST = HOME, UNLINK
    PATHS, PRIVATE_FILE = (ROOT, *PERSONAL, *LOCAL, *POLICY, *CA_FILES), ROOT

    def launch_menu(self, build):
        self.wall = datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=3)
        self.cpu.mem_write(v.ROM + EXT_START, build.rom[EXT_START:EXT_END])
        self.sms_timer = 0
        self.blocked_sms = False
        self.quiet = build.symbols["v315_quiet"]
        self.cpu.mem_write(BOOT, seed_record(bytes(range(48))))
        self.body = ""
        self.call(build.symbols["maxbot_open"])
        self.redraw()

    def authorize_ca(self):
        # Exercise the actual on-screen trust ceremony for the disposable
        # CA of this local TLS server, never modify the module trust store.
        self.choose(4, 1)
        self.tick()
        check(self.rows[0] == "Сверьте SHA-256", (self.notice, self.rows))
        check(
            "".join(self.rows[1:5]) == hashlib.sha256(self.files[ROOT]).hexdigest().upper(),
            "full fingerprint",
        )
        self.choose(6)
        self.tick()
        check(self.notice == "Сертификат с карты", (self.notice, self.rows))

    def services(self, cpu, pc, size, user):
        off = pc - v.UI
        a, b, c, d = (cpu.reg_read(reg) for reg in v.REGS)
        sp = cpu.reg_read(UC_ARM_REG_SP)
        res = 0
        if pc == v.ROM + 0x45D3E and a == 3712:
            check(a == 3712 and b == c == 0, "MAX screen size")
            res = self.mem(a)
        elif pc == v.ROM + 0x45D30 and a == HEAP:
            check(
                a == HEAP and not any(cpu.mem_read(a, self.used.pop(a))),
                "V315 MAX form not cleared",
            )
            self.group = 0
        elif off == 0x16A11A:
            pass
        elif off == 0x16795C:
            self.initial = self.read(b)
            self.field_len = d
            check(d in (65, 96, 256) and c == (d + 1) * 2, "MAX input length")
        elif off == 0x167A0E:
            check(b == (0x80 if self.field_len == 96 else 0x100), "MAX text editor")
        elif off == 0x16BA8C and a == SMS_TIMER:
            check(b == 120000 and not self.sms_timer, "two-minute consent")
            self.sms_timer = c
        elif off == 0xDAB4A and a == SMS_TIMER:
            self.sms_timer = 0
        elif off == 0x252478:
            res = int(self.blocked_sms)
        elif off == 0x1692C8:
            check(a == 0xBCF9 and v.word(cpu, sp + 4) == 97, "MAX viewer")
            self.body = self.read(v.word(cpu, sp))
        else:
            return super().services(cpu, pc, size, user)
        cpu.reg_write(UC_ARM_REG_R0, res)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def setup(self):
        check(self.timer, "auto-open job")
        self.tick()
        check(self.rows[:2] == ["Настроить по SMS", "Ввести вручную"], (self.notice, self.rows))
        check(not self.dns_seen and not self.timer, "network before consent")

    def manual(self, who=str(BOT), token=None):
        if token is None:
            token = TOKEN.decode()
        self.choose(1)
        self.edit(0, who)
        self.edit(1, token)
        check(token not in str(self.rows), "credential echo")
        self.choose(2)
        check("Проверить" in self.rows, (self.rows, self.notice))

    def discover(self, server, *, text="Мой зелёный рюкзак"):
        msg = event(text, mid="i17.1")
        msg["message"]["timestamp"] = int(time.time() * 1000)
        server.bot.events = [msg]
        self.choose(2)
        self.run_api(server, 3)
        check(
            "Подтвердить чат" in self.rows and text in self.rows[2] and str(PARENT) in self.rows[1],
            (self.rows, self.notice),
        )

    def save(self):
        self.choose(3)
        self.tick()
        check(
            self.rows[0] == "Входящих нет" and self.notice == "Чат сохранён",
            (self.rows, self.notice),
        )

    def login(self):
        check(
            self.timer and self.rows[0] == "Открытие чата...", self.notice or "no local auto-open"
        )
        self.tick()
        check(
            self.timer == 0 and self.dns_seen == 0 and self.rows[0] == "Входящих нет",
            self.notice or "offline auto-open",
        )

    def connected(self, port=443):
        req = next(d for d in reversed(self.messages) if d[3] == 0x3C96)
        self.socket = self.cpu.mem_read(req[4] + 4, 1)[0]
        check(0 <= self.socket < 14, "allocated descriptor")
        h = v.SOC + 0x48 * self.socket
        address = v.word(self.cpu, h + 0x34)
        check(
            address
            and self.cpu.mem_read(address + 2, 8) == struct.pack("<HH4s", 4, port, v.ADDRESS),
            "MAX TLS destination",
        )
        self.wake(8)

    def run_api(self, server, n, *, foreign=False):
        self.tick()
        for _ in range(n):
            req = v.word(self.cpu, 0xF015CF1C)
            check(req, f"no DNS. {self.notice}")
            addr = v.word(self.cpu, req + 0x4C)
            question = b"\rplatform-api2\x03max\x02ru\0\0\1\0\1"
            check(self.cpu.mem_read(addr + 12, len(question)) == question, "MAX host")
            self.dns(foreign=foreign)
            self.tick()
            self.connected(443)
            self.channel = server.connect()
            self.tick()
            check(self.socket == -1 and self.channel is None, "close")
        server.verify()
        check(not self.timer and self.slots[0] == 2, "unfinished job or extra event listener")
        check(
            not any(t in self.wire for t in (b"Authorization", TOKEN, b"GET /", b"POST /")),
            "cleartext over SOC",
        )


class Delivery(Model):
    """Route the decoded V315 event into the running MAX handset CPU."""

    def __init__(self, build, phone):
        super().__init__(build)
        self.phone = phone
        self.accept = []
        self.enable()
        self.cpu.hook_add(UC_HOOK_CODE, self.forward, begin=MOBILE_SMS - 1, end=MOBILE_SMS - 1)

    def forward(self, cpu, pc, size, user):
        address, authorized = (cpu.reg_read(reg) for reg in v.REGS[:2])
        self.accept.append(authorized)
        # One synthetic SMS buffer, no other memory shared by these two
        # emulated tasks. The sender filter and the UI both execute as ARM.
        part = bytes(cpu.mem_read(address, 0xDE + 160))
        scratch = v.CTX + 0x1000
        self.phone.cpu.mem_write(scratch, part)
        value = self.phone.call(MOBILE_SMS, scratch, authorized)
        self.phone.cpu.mem_write(scratch, bytes(len(part)))
        cpu.reg_write(UC_ARM_REG_R0, value)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def gsm(self, txt, *, sender=MOM, sim=0x101, flags=0, pid=0, toa=0x91):
        header = bytearray(deliver(sender.encode("ascii"), toa, 0, pid))
        header[5] = flags
        raw = txt.encode("ascii").replace(b"_", b"\x11").replace(b"@", b"\0")
        check(0 < len(raw) <= 160, "GSM-7 size")
        packed = sum(x << (7 * i) for i, x in enumerate(raw))
        body = packed.to_bytes((7 * len(raw) + 7) // 8, "little")
        pdu = header[:-2] + bytes([len(raw)]) + body
        self.cpu.mem_write(PROTOCOL, struct.pack("<6xH", len(pdu)) + bytes(pdu).ljust(176, b"\xff"))
        self.alloc = ALLOC
        self.decoded = False
        self.cpu.mem_write(ALLOC, bytes(0x400))
        pc, _ = self.execute(v.UI + 0xE0555, ORDINARY, sim, PROTOCOL)
        self.alloc = 0
        check(not self.files.fd and self.decoded, "decoded GSM payload")
        return pc


class OnDeviceMax(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = assemble(policy=policy_table())

    def phone(self, ca=None, *, files=None, card_present=True):
        if files is None:
            files = {ROOT: ca or b"\x30" + bytes(256)}
        return Device(self.build, files=files, card=card_present)

    def test_auto_open(self):
        with mock_max() as server:
            phone = self.phone(server.root)
            phone.setup()
            phone.authorize_ca()
            phone.manual()
            phone.discover(server)
            self.assertTrue(all(f not in phone.files for f in PERSONAL))
            self.assertNotIn(TOKEN, phone.cpu.mem_read(HEAP, phone.limit))
            phone.save()
            self.assertTrue(all(f in phone.files for f in LOCAL))
            key = phone.files[LOCAL[0]][8:40]
            self.assertTrue(any(key))
            self.assertNotIn(key, phone.files[PERSONAL[0]])
            phone.back()
            self.assertFalse(phone.used)
            for value in phone.files.values():
                self.assertNotIn(TOKEN, value)
            self.assertNotIn(key, phone.cpu.mem_read(HEAP, phone.limit))
            other = self.phone(files=phone.files)
            other.login()
            other.back()
            self.assertFalse(other.used)
            stolen = self.phone(files={ROOT: server.root, PERSONAL[0]: phone.files[PERSONAL[0]]})
            stolen.setup()
            stolen.back()
            self.assertFalse(stolen.used)

    def test_full_path(self):
        with mock_max() as server:
            phone = self.phone(server.root)
            phone.setup()
            phone.authorize_ca()
            phone.manual("@" + NAME)
            phone.discover(server)
            phone.save()
            key = phone.files[LOCAL[0]][8:40]
            server.bot.events = [event("Как уроки?", mid="i17.2")]
            phone.choose(4)
            phone.run_api(server, 1)
            self.assertEqual(phone.rows[0], "Новое сообщение", phone.notice)
            phone.choose(0)
            self.assertEqual(phone.body, "Как уроки?")
            phone.back()
            phone.edit(1, "Уже дома")
            phone.choose(3)
            self.assertEqual(phone.body, "Уже дома")
            phone.call(phone.ok)
            phone.redraw()
            phone.run_api(server, 1)
            self.assertEqual(server.bot.received, ["Уже дома"], phone.notice)
            self.assertEqual(phone.notice, "MAX принял сообщение")
            self.assertNotIn(TOKEN, phone.cpu.mem_read(HEAP, phone.limit))
            phone.back()
            self.assertFalse(phone.used)
            self.assertNotIn(key, phone.cpu.mem_read(HEAP, phone.limit))
            other = self.phone(files=phone.files)
            other.login()
            self.assertEqual(other.rows[0], "Входящих нет", other.notice)
            server.bot.events = [event("Проверка", mid="i17.3")]
            other.choose(4)
            other.run_api(server, 1)
            self.assertEqual(other.rows[0], "Новое сообщение", other.notice)
            other.back()
            self.assertFalse(other.used)

    def test_admin_sms(self):
        with mock_max() as server:
            phone = self.phone(server.root)
            phone.setup()
            phone.authorize_ca()
            rx = Delivery(self.build, phone)
            # Configuring a bot never grants permission to report a location.
            rx.menu(0x97F7)
            rx.choose(0)
            self.assertTrue(rx.rows[0].startswith("[ ]"))
            rx.back()
            msg = f"MAX {BOT} {TOKEN.decode()}"
            self.assertEqual(rx.gsm(msg), QUIET)
            self.assertEqual(phone.rows[0], "Настроить по SMS")
            self.assertNotIn(TOKEN, phone.cpu.mem_read(HEAP, phone.limit))
            phone.choose(0)
            self.assertTrue(phone.sms_timer)
            self.assertEqual(rx.gsm(msg, sender=OTHER), QUIET)
            self.assertEqual(rx.accept[-1], 0)
            rx.blocked = True
            self.assertEqual(rx.gsm(msg), QUIET)
            self.assertEqual(rx.accept[-1], 0)
            rx.blocked = False
            self.assertEqual(rx.gsm("MAX today text message"), ORDINARY)
            self.assertEqual(rx.gsm("MAX 123 no"), ORDINARY)
            self.assertNotIn(TOKEN, phone.cpu.mem_read(HEAP, phone.limit))
            self.assertEqual(rx.gsm(msg, sim=0x102), QUIET)
            self.assertEqual(rx.accept[-1], 1)
            self.assertEqual(phone.sms_timer, 0)
            self.assertEqual(phone.rows[0], str(BOT))
            self.assertNotIn(TOKEN.decode(), str(phone.rows))
            self.assertFalse(phone.dns_seen or rx.observed or server.bot.calls)
            self.assertEqual(rx.gsm("MAX 123 " + TOKEN.decode()), QUIET)
            self.assertEqual(phone.rows[0], str(BOT))
            phone.discover(server)
            self.assertFalse(server.bot.received)
            self.assertNotIn(TOKEN, phone.cpu.mem_read(HEAP, phone.limit))
            phone.save()
            phone.back()
            self.assertFalse(phone.used)
            self.assertFalse(rx.observed)
            again = self.phone(files=phone.files)
            again.login()
            again.back()
            self.assertFalse(again.used)

    def test_sms_formats_expiry_and_cancel(self):
        phone = self.phone()
        phone.setup()
        rx = Delivery(self.build, phone)
        phone.choose(0)
        expired, phone.sms_timer = phone.sms_timer, 0
        phone.call(expired)
        self.assertEqual(phone.rows[0], "Настроить по SMS")
        msg = "MAX @" + NAME + " " + TOKEN.decode()
        self.assertEqual(rx.gsm(msg), QUIET)
        self.assertNotIn(TOKEN, phone.cpu.mem_read(HEAP, phone.limit))
        phone.choose(0)
        self.assertEqual(rx.gsm(msg), QUIET)
        self.assertEqual(phone.rows[0], NAME)
        phone.back()
        self.assertNotIn(TOKEN, phone.cpu.mem_read(HEAP, phone.limit))
        phone.choose(0)
        self.assertEqual(rx.receive(text=msg), QUIET)
        self.assertEqual(phone.rows[0], NAME)
        phone.choose(3, 0)
        self.assertEqual(rx.gsm("MAX 12345 " + "a" * 150), QUIET)
        self.assertEqual(phone.rows[0], "12345")
        phone.back()
        phone.back()
        self.assertFalse(phone.used or phone.dns_seen or phone.sms_timer or rx.observed)

    def test_no_card_or_unpersonalized_image(self):
        phone = self.phone(card_present=False)
        phone.setup()
        for i in [0, 1]:
            phone.choose(i)
            self.assertEqual(phone.notice, "Вставьте карту памяти")
        phone.back()
        empty = self.phone()
        empty.cpu.mem_write(BOOT, bytes(80))
        empty.tick()
        self.assertEqual(empty.rows[0], "Проверьте установку")
        self.assertFalse(empty.dns_seen)
        empty.back()

    def test_ca_substitution_and_invalid_file(self):
        with mock_max() as server:
            p = self.phone(server.root)
            p.setup()
            p.choose(4, 1)
            p.tick()
            self.assertEqual(p.rows[0], "Сверьте SHA-256")
            p.files[ROOT] = bytes(len(server.root))
            p.choose(6)
            p.tick()
            self.assertIn("I17MAX.CER", p.notice)
            self.assertFalse(any(f in p.files for f in LOCAL))
            p.back()
            p.choose(4, 1)
            p.tick()
            self.assertIn("I17MAX.CER", p.notice)
            p.back()
            p.files[ROOT] = server.root
            p.authorize_ca()
            self.assertEqual(p.files[CA_FILES[1]], server.root)
            p.files[CA_FILES[1]] = bytes(len(server.root))
            p.manual()
            p.choose(2)
            p.tick()
            self.assertIn("I17MAX.CER", p.notice)
            self.assertFalse(p.dns_seen)
            p.back()
            p.choose(4, 2)
            p.tick()
            self.assertEqual(p.notice, "Встроенный НУЦ")
            p.back()
            self.assertFalse(p.used)

    def test_in_app_ca_help_without_rebinding(self):
        with mock_max() as server:
            p = self.phone(server.root)
            p.setup()
            p.choose(4, 3)
            self.assertTrue(
                all(x in " ".join(p.rows) for x in ("DER", "microSD", "I17MAX.CER", "SHA-256"))
            )
            p.back()
            self.assertIn("Обновить с карты", p.rows)
            p.back()
            p.authorize_ca()
            del p.files[ROOT]
            p.manual()
            p.discover(server)
            p.save()
            p.edit(1, "Черновик")
            p.choose(5)
            self.assertEqual(p.rows[6], "Сертификат MAX")
            p.choose(6, 3)
            self.assertIn("I17MAX.CER", p.rows[1])
            p.back()
            p.choose(2)
            p.tick()
            self.assertEqual(p.notice, "Встроенный НУЦ")
            self.assertEqual(p.rows[1], "Черновик")
            p.choose(5, 6)
            self.assertEqual(p.rows[0], "Встроенный НУЦ")
            p.files[ROOT] = server.root
            p.choose(1)
            p.tick()
            p.choose(6)
            p.tick()
            self.assertEqual(p.notice, "Сертификат с карты")
            self.assertEqual(p.files[CA_FILES[0]], server.root)
            del p.files[ROOT]
            p.choose(5, 4)
            p.tick()
            self.assertEqual(p.notice, "Интернет SIM 2")
            p.back()
            self.assertFalse(p.used)
            again = self.phone(files=p.files)
            again.login()
            again.choose(5)
            self.assertIn("SIM 2", again.rows[4])
            again.back()
            again.choose(4)
            again.run_api(server, 1)
            self.assertEqual(again.notice, "Новых сообщений нет")
            again.back()
            self.assertFalse(again.used)

    def test_wrong_bot_webhook_stale_and_group_never_bind(self):
        with mock_max() as server:
            p = self.phone(server.root)
            p.setup()
            p.authorize_ca()
            p.manual(str(BOT + 1))
            p.choose(2)
            p.run_api(server, 1)
            self.assertEqual(p.notice, "Другой ID бота")
            p.back()
            p.manual()
            server.bot.subscriptions = [{"url": "https://example.invalid/"}]
            p.choose(2)
            p.run_api(server, 2)
            self.assertEqual(p.notice, "У бота есть вебхук")
            server.bot.subscriptions = []
            for kind in ("stale", "group"):
                note = event("Привет")
                note["message"]["timestamp"] = int(time.time() * 1000) - (
                    900000 if kind == "stale" else 0
                )
                if kind == "group":
                    note["message"]["recipient"]["chat_type"] = "chat"
                server.bot.events = [note]
                p.choose(2)
                p.run_api(server, 3)
                self.assertIn("Напишите", p.notice)
                self.assertFalse(any(f in p.files for f in PERSONAL))
            self.assertFalse(server.bot.received)
            p.back()
            p.back()
            self.assertFalse(p.used)
            self.assertNotIn(TOKEN, p.cpu.mem_read(HEAP, p.limit))

    def test_rebind_cancel_short_write_tamper_and_unlink(self):
        with mock_max() as server:
            p = self.phone(server.root)
            p.setup()
            p.authorize_ca()
            p.manual()
            p.discover(server)
            p.save()
            initial = p.files[PERSONAL[0]]
            p.choose(5, 5)
            self.assertIn("Настроить по SMS", p.rows)
            p.manual()
            p.discover(server)
            p.short = True
            p.choose(3)
            p.tick()
            p.short = False
            self.assertIn("Ошибка файла", p.notice)
            self.assertEqual(initial, p.files[PERSONAL[0]])
            p.back()
            p.back()
            self.assertFalse(p.used)
            replacement = self.phone(files=p.files)
            replacement.login()
            replacement.choose(5, 5)
            replacement.manual()
            replacement.discover(server)
            replacement.save()
            self.assertNotEqual(initial[:16], replacement.files[PERSONAL[1]][:16])
            replacement.back()
            self.assertFalse(replacement.used)
            damaged = p.files.copy()
            corrupted = bytearray(damaged[PERSONAL[1]])
            corrupted[180] ^= 1
            damaged[PERSONAL[1]] = bytes(corrupted)
            bad = self.phone(files=damaged)
            bad.tick()
            self.assertEqual(bad.rows[0], "Другая запись MAX")
            self.assertFalse(bad.dns_seen)
            bad.back()
            ok = self.phone(files=p.files)
            ok.login()
            ok.choose(5, 3, 1)
            ok.tick()
            self.assertEqual(ok.notice, "Привязка удалена")
            self.assertTrue(all(not any(ok.files[f][8:40]) for f in LOCAL))
            ok.tick()
            self.assertEqual(ok.rows[0], "Настроить по SMS")
            ok.back()
            self.assertFalse(ok.used)

    def test_reset_after_full_restore_keeps_card_and_admins(self):
        p = self.phone()
        p.files[LOCAL[0]] = b"corrupt"
        p.files[LOCAL[1]] = b"corrupt too"
        p.files[PERSONAL[0]] = b"existing"
        p.files[POLICY[2]] = b"admin"
        p.tick()
        self.assertIn("Сброс MAX", p.rows)
        p.choose(2)
        p.back()
        self.assertEqual(p.files[LOCAL[0]], b"corrupt")
        p.choose(2, 1)
        p.tick()
        self.assertEqual(p.notice, "Сброс MAX выполнен")
        self.assertEqual(p.rows[0], "Настроить по SMS")
        self.assertEqual(p.files[PERSONAL[0]], b"existing")
        self.assertEqual(p.files[POLICY[2]], b"admin")
        self.assertTrue(all(len(p.files[path]) == 232 for path in LOCAL))
        p.back()
        other = self.phone(files=p.files)
        other.setup()
        other.back()

    def test_manual_editor_cancellation_wipes_buffers(self):
        p = self.phone()
        p.setup()
        p.choose(1)
        p.edit(1, None)
        self.assertEqual(p.rows[1], "Ввести ключ")
        p.edit(1, "123")
        self.assertEqual(p.rows[1], "Ввести ключ")
        p.edit(1, TOKEN.decode())
        self.assertEqual(p.rows[1], "Ключ введён")
        p.back()
        self.assertNotIn(TOKEN, p.cpu.mem_read(HEAP, p.limit))
        p.back()
        self.assertFalse(p.used or p.dns_seen)
