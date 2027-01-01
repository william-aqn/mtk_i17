"""V315 SOC, DNS, WAP and MMI event queues on an offline ARM926.

Only the firmware's executable areas and synthetic RAM are used. The scheduler,
memory allocator, TCP/IP task, bearer and peer are simulated. No sockets,
resolver, modem, SIM, real profiles or credentials are accessed.
"""

import struct

from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

import test_stock as stock
from inspect_i17 import BACKUP, checked_rom

ROM, UI, MAIN = stock.ROM_BASE, stock.UI_BASE, stock.MAIN_BASE
SOC, CLIENTS, OWNER = 0xF015C804, 0xF015CC48, 0xF0156DA4
QUEUE, SPECIAL = 0xF0156C80, 0xF008A2CC
CTX, STACK, STOP = stock.CTX, stock.STACK, stock.STOP
NAME, IP, BUFFER, CALLBACK = CTX + 0x500, CTX + 0x600, CTX + 0x700, UI + 0x255600
MMI, WAP, MMI_QUEUE = 0x91, 0x95, 0xF012CA5C
REGS = UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3
ADDRESS = bytes([192, 0, 2, 9])  # Documentation address, only stored in RAM.


def check(ok, where):
    if not ok:
        raise AssertionError(where)


def word(cpu, addr):
    return int.from_bytes(cpu.mem_read(addr, 4), "little")


def load_soc(cpu):
    # In main.raw the BL/BLX fields are module offsets. Restore PC-relative
    # calls only within the selected ranges of the verified image in RAM.
    # Include the V315 case-insensitive hostname comparison for repeated DNS queries.
    blocks = (
        (0x434A4, 0x434DA),
        (0x46FCC, 0x46FD4),
        (0x48AE4, 0x48B24),
        (0x4B51C, 0x4B538),
        (0x4BFFC, 0x4C004),
        (0x4C904, 0x4C934),
        (0x4CAAC, 0x4CAB4),
        (0x4D390, 0x4DA68),
        (0x5ECA4, 0x5ECE0),
        (0x60894, 0x608D8),
        (0x609A4, 0x609E4),
        (0x60A48, 0x60AC0),
        (0x6127C, 0x612D0),
        (0x61B64, 0x61BBC),
        (0x87D8C, 0x87DC0),
        (0x88334, 0x883B0),
        (0x885FC, 0x8862C),
        (0x889C0, 0x88AD0),
        (0x88C84, 0x88D5C),
        (0x88DB8, 0x88E40),
        (0x89090, 0x89164),
        (0x89748, 0x897D8),
        (0x8982C, 0x89898),
        (0x898D4, 0x89940),
        (0x899B0, 0x89BD4),
        (0x89E2C, 0x89FB4),
        (0x8A238, 0x8A46C),
        (0x8A8C4, 0x8A970),
        (0x8AA90, 0x8ACB4),
        (0x8AF20, 0x8B084),
        (0x8B0CC, 0x8B1DC),
        (0x8B248, 0x8B338),
        (0x8B5C8, 0x8B84C),
        (0x8BE4C, 0x8BEA8),
        (0x8C35C, 0x8C424),
        (0x8C670, 0x8C762),
        (0x8D600, 0x8D644),
        (0x8D8BC, 0x8D8F4),
    )
    stock.load_main(cpu, *blocks)
    for start, end in blocks:
        raw = cpu.mem_read(MAIN + start, end - start)
        for i in range(0, len(raw) - 2, 2):
            hi, lo = struct.unpack_from("<HH", raw, i)
            if hi & 0xF800 != 0xF000 or lo & 0xF800 not in (0xE800, 0xF800):
                continue
            src = start + i
            dst = ((hi & 2047) << 12) | ((lo & 2047) << 1)
            # The stock relocation applies to matching data words too.
            # At 0x89882 it restores the socket table pointer at 0x89880.
            rel = dst - src - 4
            cpu.mem_write(
                MAIN + src,
                struct.pack("<HH", 0xF000 | (rel >> 12 & 2047), lo & 0xF800 | (rel >> 1 & 2047)),
            )
    check(word(cpu, MAIN + 0x89880) == SOC, "SOC table relocation")


class Lab:
    def __init__(self, module=WAP):
        cpu = self.cpu = stock.stock_cpu()
        rom = checked_rom(BACKUP.read_bytes())[:0x12C44C]
        cpu.mem_write(ROM, rom)
        stock.load_ui(cpu, (0, 0x2555D4))
        load_soc(cpu)
        for page in (
            0xF0085000,
            0xF0088000,
            0xF008A000,
            0xF00C8000,
            0xF00D9000,
            0xF00DA000,
            0xF00DD000,
            0xF00E1000,
            0xF012C000,
            0xF0156000,
            0xF015C000,
        ):
            cpu.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
        mapping = rom[0x123188 : 0x123188 + 0xCD]
        for i, name in enumerate((b"MMI", b"ABM", b"TCPIP", b"SOC", b"WAP"), MMI):
            pointer = word(cpu, ROM + 0x6AF88 + mapping[i] * 24)
            check(cpu.mem_read(pointer, len(name) + 1) == name + b"\0", "task name")
        cpu.mem_write(0xF00855C8, mapping)
        self.module = module
        self.messages, self.callbacks, self.data = [], [], []
        self.heap = CTX + 0x5000
        # Model the process-local C character table and one active WAP queue.
        cpu.mem_write(CTX + 0x800, struct.pack("<I", CTX + 0x900))
        cpu.mem_write(CTX + 0x930, b"\x20" * 10)
        cpu.mem_write(QUEUE + 0x14 + 8, struct.pack("<I", 1))
        cpu.mem_write(SPECIAL, b"\xff")
        for i in range(14):
            cpu.mem_write(SOC + 0x48 * i, bytes([i]))
        cpu.mem_write(NAME, b"chat.invalid\0")
        cpu.mem_write(IP, ADDRESS)
        self.bind_services()
        self.call(UI + 0x9E80)
        for i in range(7):
            self.call(MAIN + 0x61B64, CLIENTS + 0x44 * i)

    def bind_services(self):
        self.cpu.hook_add(UC_HOOK_CODE, self.services)

    def alloc(self, size):
        result = self.heap
        self.heap += (size + 7) & ~7
        check(0 < size and self.heap < STACK - 0x1000, "test heap")
        return result

    def services(self, cpu, pc, size, _):
        if pc in (
            ROM + 0x45650,
            ROM + 0x45682,
            ROM + 0x4297A,
            ROM + 0x45D30,
            UI + 0x16EC44,
            UI + 0x1B06AC,
            UI + 0x18278,
        ):
            result = 0  # Locks, trace, free and inactive special receiver.
        elif pc in (MAIN + 0x88E40, MAIN + 0x4A0E8):
            # The stock SOC_Close entry has validated a descriptor and taken
            # its lock. TCPIP is absent in this harness. Model its teardown,
            # without falling through unloaded code into a DNS query.
            sock = cpu.reg_read(REGS[0])
            if pc == MAIN + 0x4A0E8:
                # DNS owns a UDP descriptor even if resolution failed.
                sock = SOC + cpu.mem_read(sock + 0x63, 1)[0] * 0x48
            check(SOC <= sock < SOC + 14 * 0x48 and (sock - SOC) % 0x48 == 0, "SOC close pointer")
            # Mirror the counters used by V315+0x612d0 after the simulated
            # lower task reports a closed socket. Leave the slot ID intact.
            owner = word(cpu, sock + 0x28)
            for ptr in (0xF015CBF4, 0xF015CBF5, owner):
                n = cpu.mem_read(ptr, 1)[0]
                check(n > 0, "V315 descriptor accounting")
                cpu.mem_write(ptr, bytes([n - 1]))
            cpu.mem_write(sock + 1, bytes(0x47))
            result = 0
        elif pc == ROM + 0x44080:
            result = self.module
        elif pc == ROM + 0x41434:
            result = CTX + 0x800
        elif pc in (ROM + 0x42A06, ROM + 0x45D3E):
            result = self.alloc(cpu.reg_read(REGS[0]))
        elif pc == UI + 0x16EAA8:
            result = self.alloc(cpu.reg_read(REGS[1]))
        elif pc == ROM + 0x42A46:
            result = self.alloc(16)
        elif pc in (ROM + 0x42DFC, ROM + 0x42E04):
            msg = cpu.reg_read(REGS[0])
            self.messages.append(struct.unpack("<4HII", cpu.mem_read(msg, 16)))
            result = 1
        elif pc == ROM + 0x45794:
            # Complete only a simulated TCPIP task's socket creation.
            src, dst, sap, kind, body, _ = self.messages[-1]
            check((src, dst, sap, kind) == (self.module, 0x93, 0x59, 0x3C96), "socket request")
            fd = cpu.mem_read(body + 4, 1)[0]
            cpu.mem_write(0xF015CF38 + 4 * fd, struct.pack("<I", 1))
            result = 0
        elif pc in (MAIN + 0x8CA7C, MAIN + 0x8B3AC):
            # Synthetic data plane, after descriptor and argument checks.
            ptr, length = struct.unpack("<II", cpu.mem_read(cpu.reg_read(REGS[1]), 8))
            if pc == MAIN + 0x8CA7C:
                self.data.append(bytes(cpu.mem_read(ptr, length)))
                result = length
            else:
                check(length >= 2, "receive capacity")
                cpu.mem_write(ptr, b"OK")
                result = 2
        elif pc == CALLBACK:
            source, event, data = (cpu.reg_read(reg) for reg in REGS[:3])
            self.callbacks.append(
                (source, event, bytes(cpu.mem_read(data, 24 if event == 15 else 8)))
            )
            result = 0
        elif pc == CALLBACK + 4:
            local, source, ilm = (cpu.reg_read(reg) for reg in REGS[:3])
            check((local, source, ilm) == (self.messages[-1][4], 0x94, STACK), "MMI callback ABI")
            self.callbacks.append(local)
            result = 0
        else:
            return
        cpu.reg_write(REGS[0], result)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def call(self, entry, *args):
        cpu = self.cpu
        for reg, value in zip(REGS, (*args, 0, 0, 0, 0)):
            cpu.reg_write(reg, value)
        if len(args) > 4:
            cpu.mem_write(STACK, struct.pack(f"<{len(args) - 4}I", *args[4:]))
        cpu.reg_write(UC_ARM_REG_SP, STACK)
        cpu.reg_write(UC_ARM_REG_LR, STOP | 1)
        cpu.emu_start(entry | 1, STOP, count=30000)
        check(
            cpu.reg_read(UC_ARM_REG_PC) == STOP and cpu.reg_read(UC_ARM_REG_SP) == STACK,
            f"bad return from {entry:#x} at {cpu.reg_read(UC_ARM_REG_PC):#x}",
        )
        return struct.unpack("<i", struct.pack("<I", cpu.reg_read(REGS[0])))[0]

    def dispatch(self, kind, event):
        check(self.messages[-1][:4] == (0x94, 0x95, 0x61, kind), "SOC completion ILM")
        self.cpu.mem_write(CTX + 0x400, struct.pack("<4HII", *self.messages[-1]))
        check(self.call(UI + 0x9EB4, CTX + 0x400) == 1, "WAP dispatch")
        check(self.call(UI + 0x105F24, 1) == 1, "one notification")
        check(self.call(UI + 0x105F04, 1, CALLBACK | 1) == 1, "callback")
        check(self.call(UI + 0x105F04, 1, CALLBACK | 1) == 0, "queue drained")
        source, code, payload = self.callbacks.pop()
        check((source, code) == (0, event), "wrong notification")
        return payload

    def mmi_dispatch(self, kind):
        # Feed one ILM to the real MMI ring buffer. Stop before OS cleanup.
        check(self.messages[-1][:4] == (0x94, MMI, 0x61, kind), "MMI destination")
        cpu = self.cpu
        cpu.mem_write(MMI_QUEUE, b"\0\0\1\0" + struct.pack("<4HII", *self.messages[-1]))
        cpu.reg_write(UC_ARM_REG_SP, STACK)
        cpu.emu_start(UI + 0x1301, UI + 0x13B8, count=5000)
        check(
            cpu.reg_read(UC_ARM_REG_PC) == UI + 0x13B8
            and cpu.reg_read(UC_ARM_REG_SP) == STACK
            and len(self.callbacks) == 1,
            "MMI event",
        )
        return self.callbacks.pop()


def profile(lab):
    # Register a throwaway application ID and combine it with fake account 7.
    check(lab.call(UI + 0x1CAECC, BUFFER) == 0, "application ID")
    app_id = lab.cpu.mem_read(BUFFER, 1)[0]
    # One synthetic entry (flag, index, account), no secondary entry.
    lab.cpu.mem_write(BUFFER + 8, bytes([0, 1, 7, 0, 0, 0x3E, 1, app_id]))
    check(lab.call(UI + 0x16BE26, 0, BUFFER, BUFFER + 8) == 0, "encode profile")
    encoded = word(lab.cpu, BUFFER)
    check(
        app_id == 1
        and encoded == 0x1013E07
        and lab.call(UI + 0x16D28A, 0x13E07, app_id) == encoded,
        "synthetic profile",
    )
    return encoded


def dns(success=True):
    lab = Lab()
    cpu = lab.cpu
    lab.call(UI + 0x1D43E2, 1, 123, NAME, profile(lab))
    check([m[3] for m in lab.messages] == [0x3C96, 0x3BD2], "DNS request and bearer")
    check(cpu.mem_read(lab.messages[0][4] + 5, 1) == b"\x11", "DNS uses UDP")
    request = word(cpu, 0xF015CF1C)
    packet = word(cpu, request + 0x4C)
    check(cpu.mem_read(packet + 12, 18) == b"\x04chat\x07invalid\0\0\1\0\1", "DNS question")
    check(lab.call(UI + 0x105F24, 1) == 0, "no early DNS completion")
    # Supply a synthetic resolved address to the stock confirmation builder.
    lab.call(MAIN + 0x8C35C, int(success), IP, 4 if success else 0, CTX + 0x300, request, 0, 0)
    body = lab.dispatch(0x3C3E, 15)
    if success:
        check(body[:12] == struct.pack("<IHH4s", 123, 0, 4, ADDRESS), "DNS callback")
    else:
        check(body[:8] == struct.pack("<IhH", 123, -7, 0), "failed DNS")


def channel(success=True):
    lab = Lab()
    cpu = lab.cpu
    account = profile(lab)
    check(lab.call(UI + 0x1BED80, 1, 2, 7) < 0 and not lab.messages, "missing app ID")
    # Context fields consumed by the stock open/connect sequence.
    cpu.mem_write(CTX + 0x1C, struct.pack("<II", 1, account))
    cpu.mem_write(CTX + 0x54, struct.pack("<H4s24xH", 4, ADDRESS, 4321))
    lab.call(UI + 0x1CFE24, CTX)
    fd = word(cpu, CTX + 0x10)
    check(0 <= fd < 11 and [m[3] for m in lab.messages] == [0x3C96, 0x3BD2], "open/connect")
    sock = SOC + fd * 0x48
    check(cpu.mem_read(lab.messages[0][4] + 4, 2) == bytes([fd, 6]), "TCP")
    check(word(cpu, lab.messages[1][4] + 4) == account, "bearer profile")
    check(
        cpu.mem_read(OWNER + fd, 1) == b"\1" and word(cpu, sock + 0x18) & 12 == 12,
        "owner and nonblocking options",
    )
    check(cpu.mem_read(sock + 9, 1) == b"\x1c", "initial events")
    check(
        cpu.mem_read(word(cpu, sock + 0x34) + 2, 8) == struct.pack("<HH4s", 4, 4321, ADDRESS),
        "pending IPv4 destination",
    )
    check(lab.call(UI + 0x105F24, 1) == 0, "no early connect callback")
    # The lower task is absent. Exercise its event builder with synthetic completions.
    if not success:
        lab.call(MAIN + 0x60894, sock, 8, 0xFFFFFFF2, 123)
        check(lab.dispatch(0x3C3D, 13)[:6] == struct.pack("<Ih", fd, -6), "failed connect")
        check(word(cpu, OWNER - 4) == 123, "bearer error")
        return
    lab.call(MAIN + 0x60894, sock, 8, 0, 0)
    check(lab.dispatch(0x3C3D, 13)[:6] == struct.pack("<IH", fd, 0), "connect callback")
    for bit, operation in ((1, 4), (2, 5)):
        before = len(lab.messages)
        lab.call(MAIN + 0x60894, sock, bit, 0, 0)
        check(len(lab.messages) == before, "unarmed notification")
        check(lab.call(UI + 0x111E08, fd, operation) == 0, "arm readiness event")
        lab.call(MAIN + 0x60894, sock, bit, 0, 0)
        check(lab.dispatch(0x3C3D, 14)[:6] == struct.pack("<IH", fd, operation), "readiness")
        check(cpu.mem_read(sock + 9, 1) == b"\x1c", "one-shot readiness")
    cpu.mem_write(BUFFER, b"test")
    check(lab.call(UI + 0x11E628, fd, BUFFER, 4) == 4 and lab.data == [b"test"], "send")
    check(
        lab.call(UI + 0x1D44E8, fd, BUFFER, 4) == 2 and cpu.mem_read(BUFFER, 2) == b"OK", "receive"
    )
    lab.call(MAIN + 0x60894, sock, 16, 0, 0)
    check(lab.dispatch(0x3C3D, 14)[:6] == struct.pack("<IH", fd, 2), "close notification")


def mmi():
    # Direct SOC APIs can address MMI instead of the browser. The callback
    # table here is empty at entry, unlike a running handset's shared table.
    lab = Lab(MMI)
    cpu = lab.cpu
    account = profile(lab)
    lab.call(UI + 0x16F1D6, 0x3C3E, CALLBACK + 5)
    lab.call(UI + 0x16F1D6, 0x3C3D, CALLBACK + 5)
    check(
        lab.call(MAIN + 0x88C84, 0, MMI, 123, NAME, BUFFER, BUFFER + 16, 5, account) == -2,
        "asynchronous DNS",
    )
    request = word(cpu, 0xF015CF1C)
    lab.call(MAIN + 0x8C35C, 1, IP, 4, CTX + 0x300, request, 0, 0)
    response = lab.mmi_dispatch(0x3C3E)
    check(
        word(cpu, response + 4) == 123
        and word(cpu, response + 8) == account
        and cpu.mem_read(response + 36, 7) == b"\1\5\4" + ADDRESS,
        "MMI DNS payload",
    )
    fd = lab.call(MAIN + 0x87D8C, 0, 0, 0, MMI, account)
    check(0 <= fd < 11, "MMI TCP descriptor")
    for option, value in ((4, 1), (8, 0x1C)):
        cpu.mem_write(BUFFER, bytes([value]))
        check(lab.call(MAIN + 0x885FC, fd, option, BUFFER, 1) == 0, "SOC option")
    cpu.mem_write(BUFFER, struct.pack("<HHH4s24x", 0, 4, 4321, ADDRESS))
    check(lab.call(MAIN + 0x889C0, fd, BUFFER) == -2, "asynchronous connect")
    lab.call(MAIN + 0x60894, SOC + fd * 0x48, 8, 0, 0)
    response = lab.mmi_dispatch(0x3C3D)
    check(cpu.mem_read(response + 4, 4) == bytes([fd, 8, 1, 0]), "MMI connect payload")
    check(lab.call(UI + 0x105F24, 1) == 0, "no WAP callback in the MMI path")


if __name__ == "__main__":
    for success in (True, False):
        dns(success)
        channel(success)
    mmi()
    print(
        "V315 offline SOC: DNS, TCP open, bearer requests, WAP/MMI callbacks, mock send/receive OK"
    )
