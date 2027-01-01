"""V315 PS accounts on ARM926. No phone, modem, file system or live SIM access.

Run the linked, unpacked image. Simulate the SIM service's public operator
codes, in-memory storage, helper routines and completion notifications. The
factory iterator, refresh, cleanup, add, serialization and default lookup
routines, including their two patched call sites, execute in Unicorn.
"""

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC

from build_v315 import assemble, policy_table
from check_sms import MAIN, UI, call_target, require, section
from inspect_i17 import BACKUP, BASE, checked_rom
from telemetry_i17 import WAP, profiles
from test_v315_http import V315HTTP

STATUS, CODES, CARDS = 0xF00F2B18, 0xF00F2BA8, 0xF0189554
REGISTRY, SIZE = 0xF0170D10, 0x518
BUFFER, RESULT = 0x12400, 0x11700
LIST, LABELS = 0x11800, 0xF0163E70
CONVERTER_CALLS = {0x43A3A: 0x42B71, 0x42B88: 0x5103D}
EXPECTED = {
    "25001": ("МТС", "internet.mts.ru", "mts"),
    "25002": ("МегаФон", "internet", ""),
    "25011": ("Yota", "internet.yota", ""),
    "25020": ("t2", "internet", ""),
    "25026": ("ВТБ Мобайл", "vtb", ""),
    "25027": ("Летай", "internet.letai.ru", ""),
    "25032": ("Win Mobile", "internet", ""),
    "25035": ("МОТИВ", "inet.ycc.ru", "motiv"),
    "25047": ("NEXT", "next", ""),
    "25050": ("СберМобайл", "internet.sberbank-tele.com", ""),
    "25060": ("Волна", "internet", "internet"),
    "25062": ("Т-Мобайл", "m.tinkoff", ""),
    "25099": ("билайн", "internet.beeline.ru", "beeline"),
}


def plmn(code):
    return code.encode("ascii").ljust(7, b"\0")


class Accounts(V315HTTP):
    def _step(self, cpu, pc, size, data):
        # The PS menu uses MAIN's ASCII -> UCS-2 converter. Its two BL
        # targets are module offsets, as in the HTTP harness's socket code.
        if pc >= MAIN:
            offset = pc - MAIN
            if offset in CONVERTER_CALLS:
                target = call_target(self.main, offset, absolute=True)
                require(target == CONVERTER_CALLS[offset], "PS menu string conversion")
                cpu.reg_write(UC_ARM_REG_LR, pc + 5)
                cpu.reg_write(UC_ARM_REG_PC, MAIN + target)
                return
            if (
                0x43A38 <= offset <= 0x43A3E
                or 0x42B70 <= offset <= 0x42BB6
                or 0x5103C <= offset <= 0x51062
            ):
                return
        super()._step(cpu, pc, size, data)

    def __init__(self, build):
        super().__init__()
        self.cpu.mem_write(BASE, build.rom[:0x12C44C])
        self.cpu.mem_write(UI, build.ui)
        self.cached = bytes(28)
        self.saves = []
        self.extras = []
        self.rows = []
        self.fail_write = False
        self._put(REGISTRY + 8, 0xFFFFFFFF)
        self.cpu.mem_write(0xF0196228, b"\2")
        self.stub.update(
            {
                UI + 0x168150: lambda: self.nvram(False),
                UI + 0x16B09C: lambda: self.nvram(True),
                UI + 0x1127A0: lambda: self.wide_len(self._args(1)[0]),
                UI + 0x10611C: self.wide_copy,
                UI + 0x12C0A8: self.copy_string,
                UI - 0x1F6AC2: lambda: BUFFER,
                UI - 0x1FD658: self.save,
                UI + 0x129252: self.save_extra,
            }
        )
        for offset in (
            0x14FD04,
            -0x1DF8A2,
            0x130530,
            0x194A9C,
            0x126508,
            -0x1F778C,
            0x12C1D8,
            -0x1DFCD4,
            -0x1F6AD0,
            0x18687C,
            0x1868F0,
            0xE911C,
        ):
            self.stub[UI + offset] = lambda: 0

        self.cpu.hook_add(UC_HOOK_CODE, self.record, begin=UI + 0xE7BA0, end=UI + 0xE7BA0)

    def record(self, cpu, pc, size, data):
        self.rows.append(self._args(1)[0])

    def nvram(self, write):
        key, index, buf, size = self._args()
        require((key, index, size) == (0x160, 1, 28), "PLMN record")
        if write:
            self.cached = bytes(self.cpu.mem_read(buf, size))
        else:
            self.cpu.mem_write(buf, self.cached)
        return size

    def wide_len(self, ptr):
        return next(i for i in range(32) if self._get(ptr + 2 * i, "H")[0] == 0)

    def wide_copy(self):
        dst, src, limit = self._args(3)
        size = min(limit, self.wide_len(src)) * 2
        self.cpu.mem_write(dst, bytes(self.cpu.mem_read(src, size)))
        return dst

    def copy_string(self):
        dst, src, limit = self._args(3)
        raw = bytes(self.cpu.mem_read(src, limit)).split(b"\0")[0]
        self.cpu.mem_write(dst, raw[: limit - 1] + b"\0")
        return len(raw)

    def save(self):
        _, buf, size, done = self._args()
        require((buf, size) == (REGISTRY, SIZE), "Registry write")
        if self.fail_write:
            self._put(done, 0)
            return -1
        self.saves.append(bytes(self.cpu.mem_read(buf, size)))
        self._put(done, size)
        return 0

    def save_extra(self):
        _, buf, size, mode = self._args()
        if buf == BUFFER:
            require(mode == 3 and 0 < size < 1024, "PS extras")
            self.extras.append(bytes(self.cpu.mem_read(buf, size)))
        return 0

    def init(self, first="", second="", *, ready_after=0):
        self.rows.clear()
        for slot, code in enumerate((first, second)):
            ptr = CARDS + slot * 0x29
            self.cpu.mem_write(ptr + 1, bytes([int(bool(code))]))
            self.cpu.mem_write(ptr + 0x18, plmn(code))
        # The registry is already in RAM. Simulate storage readiness and
        # notifications, leaving V315 to count SIMs and set the change flags.
        for offset in (0x1765A4, 0x17669C, 0x1661E8, 0x174C7C):
            self.stub[UI + offset] = lambda: 0
        # A cold start clears the volatile status and six 12-byte list
        # descriptors. Only the saved registry and NVRAM survive a reboot.
        self.cpu.mem_write(STATUS, bytes(0x20 + 6 * 12))
        self.cpu.mem_write(CODES, bytes(14))
        self.cpu.mem_write(0xF008729D, b"\1")
        events = [0xE7CD4] * (bool(first) + bool(second))
        events.insert(ready_after, 0x17053C)
        writes_before = len(self.saves)
        for pos, event in enumerate(events):
            self._run(event, 0)
            if pos + 1 < len(events):
                require(not self.rows and len(self.saves) == writes_before, "Premature import")
        require(self._word(STATUS) == 1, "Account task completion")
        require(self._word(STATUS + 0x14) == self._word(REGISTRY), "Published account count")
        require(self.cpu.mem_read(CODES, 14) == plmn(first) + plmn(second), "SIM codes")
        if self.rows:
            require(self.rows == [BASE + r for r in WAP] + [0], "Original iterator order")

    def get(self, slot):
        require(self._run(0xF1790, slot, RESULT) == 1, f"Default for SIM{slot}")
        index = self._word(RESULT)
        require(index < 6 and self._word(REGISTRY + 0x4EC + slot * 4) == index + 1, "Default index")
        offset = 0x10 + index * 0xD0
        record = self.saves[-1][offset : offset + 0xD0]
        require(record == self.cpu.mem_read(REGISTRY + offset, 0xD0), "Persisted PS record")
        require(record[2] == index and record[0x7C] == slot, "PS index/slot")
        return record

    def menu(self, slot, index, title, apn):
        # Ask V315 to enumerate PS accounts for just this SIM. The title
        # and subtitle are read from the actual output of the menu builder.
        self.cpu.mem_write(LIST, bytes(0x200))
        self.cpu.mem_write(LIST + 2, b"\2")
        self.cpu.mem_write(LIST + 0x11, bytes([slot]))
        self.cpu.mem_write(LIST + 0x3C, b"\1")
        self._run(0x17411C, LIST)
        require(self._word(LIST + 0x14) == 1, f"One menu entry for SIM{slot}")
        require(self._word(LIST + 0x24) == index, "Displayed default")
        for offset, size, text in ((0, 64, title), (0x4E, 62, apn)):
            raw = bytes(self.cpu.mem_read(LABELS + offset, size))
            require(raw.decode("utf-16le").split("\0")[0] == text, "PS menu label")

    def manual(self):
        # DCM14 +0x474..0x60A sets source=0, type=2 and mask=UINT32_MAX
        # for a new hand-entered PS account. Let V315 serialize it itself.
        args, row, name, apn = 0x11000, 0x11100, 0x11500, 0x11540
        self.cpu.mem_write(name, "inet\0".encode("utf-16le"))
        self.cpu.mem_write(apn, b"custom.apn\0")
        self.cpu.mem_write(row, bytes(0x228))
        self.cpu.mem_write(row + 3, b"\1")
        self._put(row + 4, name)
        self.cpu.mem_write(row + 0x14B, b"\7")
        self._put(row + 0x210, 1)
        self._put(row + 0x220, apn)
        self._put(args, row, 0xFFFFFFFF, 2)
        require(self._run(0x188B4C, args, RESULT) == 0, "Manual profile creation")
        require(self._word(RESULT) == 0 and len(self.saves) == 1, "Manual PS saved")
        return self.saves[0]

    def check(self, slot, code):
        title, apn, auth = EXPECTED[code]
        record = self.get(slot)
        require(record[0] == 1 and record[3] == 0 and record[0xC8] & 1, "Active, no proxy, default")
        require(record[4:68] == title.encode("utf-16le").ljust(64, b"\0"), f"Title {code}")
        require(record[68:99] == apn.encode().ljust(31, b"\0"), f"APN {code}")
        require(record[0x7B:0x80] == bytes([2, slot, 7, 2, 0]), f"PS flags {code}")
        require(record[0x80:0xC0] == auth.encode().ljust(32, b"\0") * 2, f"APN credentials {code}")
        self.menu(slot, record[2], title, apn)
        return record


def catalog(build):
    require(build.manifest["ps_sim_codes"] == list(EXPECTED), "Published PLMN table")
    original = checked_rom(BACKUP.read_bytes())
    require(
        list(profiles(original, section("ui.raw"))) == list(profiles(build.rom, build.ui)),
        "Original factory network list",
    )
    require(all(original[r : r + 0x228] == build.rom[r : r + 0x228] for r in WAP), "Original rows")
    require(len(WAP) == 74 and len(EXPECTED) == 13, "Catalog size")
    codes = list(EXPECTED)
    for first, second in zip(codes, codes[1:] + codes[:1]):
        vm = Accounts(build)
        vm.init(first, second)
        require(len(vm.rows) == 75 and vm._word(REGISTRY) == 2, "Two new SIMs")
        require(vm.cached[:14] == plmn(first) + plmn(second), "Saved codes")
        require(len(vm.saves) == len(vm.extras) == 2, "Two complete writes")
        require(all(len(s) == 62 and b"http" not in s for s in vm.extras), "Empty homepages")
        vm.check(1, first)
        vm.check(2, second)
        before = vm.saves[-1]
        # A late duplicate notification in the same boot must be harmless.
        vm._run(0xE7CD4, 0)
        require(vm._word(STATUS + 0x14) == 2 and len(vm.saves) == 2, "Duplicate SIM event")
        vm.init(first, second)
        require(not vm.rows and len(vm.saves) == len(vm.extras) == 2, "No repeated writes")
        require(vm.cpu.mem_read(REGISTRY, SIZE) == before, "No duplicate profiles")


def transitions(build):
    vm = Accounts(build)
    vm.init("25001", "25002")
    kept = vm.check(2, "25002")
    vm.init("25099", "25002", ready_after=1)
    vm.check(1, "25099")
    require(vm.check(2, "25002") == kept and vm._word(REGISTRY) == 2, "SIM1 changed")
    vm.init("25002", "25002", ready_after=2)
    vm.check(1, "25002")
    require(vm.check(2, "25002") == kept and vm._word(REGISTRY) == 2, "Same operator")
    vm.init("", "25002", ready_after=1)
    require(vm.check(2, "25002") == kept and vm._word(REGISTRY) == 1, "SIM1 removed")

    vm = Accounts(build)
    vm.cached = plmn("25002") + bytes(21)
    vm.init("25002")
    vm.check(1, "25002")
    require(vm._get(STATUS + 8, "H") == (0,), "Repair without SIM change flags")
    vm = Accounts(build)
    vm.cached = plmn("25002") + bytes(21)
    custom = vm.manual()
    vm.init("25002")
    require(len(vm.saves) == 1 and vm.cpu.mem_read(REGISTRY, SIZE) == custom, "Manual PS")
    vm.init("25002", "25020")
    require(vm.get(1) == custom[0x10:0xE0] and len(vm.saves) == 2, "Manual PS stays")
    vm.menu(1, 0, "inet", "custom.apn")
    vm.check(2, "25020")
    vm.init("25099", "25020")
    require(vm.get(1) == custom[0x10:0xE0] and len(vm.saves) == 2, "Surviving account wins")
    vm.menu(1, 0, "inet", "custom.apn")
    vm.check(2, "25020")

    vm = Accounts(build)
    vm.init()
    vm.init("250021", "2500")
    vm.init("25000", "25039")
    require(not vm.saves and not vm.extras and vm._word(REGISTRY) == 0, "No guessing")
    vm.init("63001", "25002")
    require(vm.get(1)[68:77] == b"internet\0" and vm._word(REGISTRY) == 2, "Stock PS")
    vm.check(2, "25002")

    vm = Accounts(build)
    vm.fail_write = True
    vm.init("", "25002")
    require(not vm.saves and vm._word(REGISTRY) == 0, "Write error rollback")
    vm.fail_write = False
    vm.init("", "25002")
    vm.check(2, "25002")
    require(len(vm.saves) == vm._word(REGISTRY) == 1, "Retry without SIM change")


if __name__ == "__main__":
    build = assemble(policy=policy_table())
    catalog(build)
    transitions(build)
    print("V315 ARM926: 13 RU profiles x 2 slots, 74 stock rows, swap, manual PS, retry OK")
