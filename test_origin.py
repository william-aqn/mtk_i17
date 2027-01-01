"""V315 BCD source, message construction, SIM dispatch and two call checks.

Offline ARM926 model. The OS message queue is replaced by a checked handoff
to the registered handler. No SIM, modem, phonebook or user data is used.
"""

import argparse
from pathlib import Path
import struct

from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                               UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                               UC_ARM_REG_R4, UC_ARM_REG_SP)

from check_sms import BASE, MAIN, UI, section
from inspect_i17 import BACKUP, checked_rom
import test_arm as arm
from test_routes import TRUSTED, adapter, require
import test_stock as stock


EVENT, UCM = stock.CTX + 0x2000, stock.CTX + 0x5000
RAW, STATE, EMPTY = EVENT + 0x100, EVENT + 0x400, EVENT + 0x200
CURRENT, SWITCH = 0xF017169C, 0x70008BAC
SLOTS = (CURRENT + 4, CURRENT + 4 + 0x51C)
HANDLERS = {0x39C8: 0x17C896, 0x39BB: 0x17C8AE, 0x39BA: 0x17C922}
CALLS = {0x39C8: UI + 0x2519CC, 0x39BB: UI + 0x252152, 0x39BA: UI + 0x252152}
ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


def word(cpu, addr):
    return struct.unpack("<I", cpu.mem_read(addr, 4))[0]


def origin_cpu():
    """Create one reusable CPU. Additional code can be loaded after this call."""
    cpu = stock.stock_cpu()
    rom = checked_rom(BACKUP.read_bytes())[:0x12C44C]
    cpu.mem_write(BASE, rom)
    cpu.mem_write(UI, section("ui.raw"))
    for page in (0xF0088000, 0xF0116000, 0xF0117000, 0xF0168000, 0xF0171000, 0xF0172000):
        cpu.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
    cpu.mem_write(0xF0088B98, struct.pack("<I", UCM))
    # ARM switch helper used by the stock Thumb dispatchers.
    require(struct.unpack_from("<III", rom, 0x63588) ==
            (BASE + 0x12B878, 0x70008000, 0xBC4), "V315 switch region")
    cpu.mem_write(SWITCH, rom[0x12C424:0x12C43C])
    cpu.mem_protect(SWITCH & ~4095, 4096, UC_PROT_READ | UC_PROT_EXEC)
    stock.load_main(cpu, (0x42B70, 0x42BB8), (0x43A38, 0x43A40), (0x4373C, 0x4378C),
                    (0x4B574, 0x4B57C), (0x5103C, 0x510AE), (0x49004, 0x4900C),
                    (0x52BC0, 0x52BC8), (0x51490, 0x514B0))
    for src, dst in ((0x4B576, 0x4373C), (0x43752, 0x5103C), (0x52BC2, 0x51490),
                     (0x49006, 0x51064), (0x43A3A, 0x42B70), (0x42B88, 0x5103C)):
        stock.restore_main_bl(cpu, src, dst)

    # Peripheral state, contact/display data and OS services. All address
    # decoding, number formatting, slot selection and call gates remain V315.
    stubs = {UI + off: 0 for off in (0x5B7B8, 0x126688, 0x10E5DC, 0x251700, 0x2514C0,
                                     0x165F0C, 0x165EF0, 0x105DB4, 0x105CE0)}
    stubs[MAIN + 0x52390] = EMPTY
    stubs[BASE + 0x42A06] = EVENT
    registered = []

    def services(machine, pc, size, _):
        if pc == UI + 0x167C74:
            registered.append((machine.reg_read(UC_ARM_REG_R1),
                               machine.reg_read(UC_ARM_REG_R0)))
        elif pc in stubs:
            if pc == BASE + 0x42A06:
                require(machine.reg_read(UC_ARM_REG_R0) in (0xB6, 0x60), "Event allocation")
            machine.reg_write(UC_ARM_REG_R0, stubs[pc])
        else:
            return
        machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

    cpu.hook_add(UC_HOOK_CODE, services)
    cpu.reg_write(UC_ARM_REG_SP, stock.STACK)
    cpu.emu_start(UI + 0x176B1F, UI + 0x176B3A, count=100)
    require(registered == [(key, UI + offset + 1) for key, offset in HANDLERS.items()],
            "Call handler registration")
    return cpu


def _event(cpu, event_id, sim, toa, digits, extension, flags, present):
    """Execute the V315 event builder from a synthetic lower-layer record."""
    require(len(digits) <= 40 and len(extension) <= 40, "Synthetic address size")
    raw = bytearray(0xA0)
    raw[5] = 3  # Synthetic call ID.
    raw[0x0A] = int(event_id == 0x39BA)
    raw[0x0C:0x10] = bytes([1, 1, int(present), flags])
    raw[0x11] = toa
    alphabet = b"0123456789*#abc"
    packed = [alphabet.index(c) for c in digits] + [15] * (40 - len(digits))
    raw[0x12:0x26] = bytes(lo | (hi << 4) for lo, hi in zip(packed[::2], packed[1::2]))
    cpu.mem_write(0xF0116E38, struct.pack("<II", 0x19 + sim, STATE))
    cpu.mem_write(0xF01179C8, struct.pack("<I", STATE + 0x400))
    cpu.mem_write(STATE + 6, b"\x01")
    cpu.mem_write(RAW, bytes(raw))
    cpu.mem_write(EVENT, bytes(0xB6))
    cpu.reg_write(UC_ARM_REG_R0, RAW)
    start = 0x3AEC8 if event_id == 0x39C8 else 0x3B34C
    cpu.emu_start((UI + start) | 1, UI + 0x13E410, count=18000)
    require(cpu.reg_read(UC_ARM_REG_PC) == UI + 0x13E410 and
            [cpu.reg_read(reg) for reg in ARGS] == [0x19 + sim, 0x91, event_id, EVENT],
            "Call event handoff")
    require(cpu.mem_read(EVENT + 5, 3 + len(digits)) == bytes([toa, len(digits)]) + digits + b"\0",
            "BCD conversion and digit count")
    offset = 0x55 if event_id == 0x39BA else 0xAB
    require(cpu.mem_read(EVENT + offset, 2) == bytes([int(present), flags]), "Event flags")
    if extension:
        # None of these builders populated the extension in the ordinary
        # fixtures. Supply it explicitly at the message boundary for this test.
        require(event_id != 0x39BA and extension.isdigit(), "Unsupported extension")
        cpu.mem_write(EVENT + 0x30, bytes([0x81, len(extension)]) + extension)


def at_check(cpu, event_id, sim, toa, digits, extension=b"", flags=0,
             stop_pc=stock.CALL_CHECK, *, present=True):
    """Run one independent input through V315 up to the BL or predicate entry.

    sim is 0 or 1. The returned pointer addresses the original 43-byte
    type/length/ASCII field available in the live predicate caller's frame.
    """
    require(event_id in HANDLERS and sim in (0, 1), "Synthetic event or SIM")
    require(stop_pc in (stock.CALL_CHECK, CALLS[event_id]), "Call stop point")
    cpu.ctl_flush_tb()
    cpu.mem_write(CURRENT, bytes(4 + 2 * 0x51C))
    for i, slot in enumerate(SLOTS):
        cpu.mem_write(slot, bytes([i + 1]))
        cpu.mem_write(slot + 0x46D, b"\x60")  # Stale bits must be cleared on event 3.
    stock.prepare(cpu, "", "+" + TRUSTED.decode())
    _event(cpu, event_id, sim, toa, digits, extension, flags, present)
    cpu.reg_write(UC_ARM_REG_SP, stock.STACK)
    cpu.reg_write(UC_ARM_REG_LR, stock.STOP | 1)
    cpu.reg_write(UC_ARM_REG_R0, EVENT)
    cpu.reg_write(UC_ARM_REG_R1, 0x19 + sim)
    cpu.emu_start((UI + HANDLERS[event_id]) | 1, stop_pc, count=18000)
    require(cpu.reg_read(UC_ARM_REG_PC) == stop_pc and word(cpu, CURRENT) == SLOTS[sim],
            "Call dispatch and SIM selection")
    if stop_pc == stock.CALL_CHECK:
        require(cpu.reg_read(UC_ARM_REG_LR) == CALLS[event_id] + 5, "Call return address")

    sp = cpu.reg_read(UC_ARM_REG_SP)
    first = event_id == 0x39C8
    if first:
        addr = word(cpu, sp + 0x6C) + 5
        require(addr == EVENT + 5, "Saved message pointer")
    else:
        addr = cpu.reg_read(UC_ARM_REG_R4) + 0xD0
        slot = SLOTS[sim]
        require(cpu.mem_read(slot + 0x442, 43) == cpu.mem_read(EVENT + 5, 43),
                "Per-SIM raw address copy")
        require(cpu.mem_read(slot + 0x46D, 1)[0] == (flags & 0x60 if present else 0),
                "Stale or incorrect presentation bits")
    require(cpu.mem_read(addr, 43) == cpu.mem_read(EVENT + 5, 43), "Original source at check")
    display = digits
    if not first:
        if digits and (toa & 0x70) == 0x10:
            display = b"+" + digits
        if extension and len(display) + len(extension) < 41:
            display += b"-" + extension
    data = (display[:41].decode("ascii") + "\0").encode("utf-16le")
    ptr = sp + (12 if first else 0)
    require([cpu.reg_read(reg) for reg in ARGS[:3]] == [len(data) // 2 - 1, ptr, 0] and
            cpu.mem_read(ptr, len(data)) == data, "V315 display form at call predicate")
    return addr


def checks(allow):
    cpu = origin_cpu()
    count = 0
    for event_id in HANDLERS:
        for sim in (0, 1):
            for toa, digits, flags, present, wanted in (
                (0x91, TRUSTED, 0, True, True),
                (0x91, TRUSTED, 0x20, True, False),
                (0x91, TRUSTED, 0x40, True, False),
                (0x91, TRUSTED, 0x60, True, False),
                (0x91, TRUSTED, 0x60, False, True),
                (0x91, b"79990000001", 0, True, False),
                (0x91, b"89000000001", 0, True, False),
                (0x91, b"", 0, True, False),
                (0x91, b"900", 0, True, False),
                (0x91, b"123456789012345", 0, True, False),
                (0x91, b"1234567890123456", 0, True, False),
                (0x91, b"*31#" + TRUSTED, 0, True, False),
                (0x81, TRUSTED, 0, True, False),
                (0xA1, b"89000000001", 0, True, False),
                (0x90, TRUSTED, 0, True, False),
                (0xD0, TRUSTED, 0, True, False),
            ):
                field = at_check(cpu, event_id, sim, toa, digits, flags=flags, present=present)
                raw = cpu.mem_read(field, 43)
                if event_id == 0x39C8:
                    flag, value = cpu.mem_read(field - 5 + 0xAB, 2)
                    bits = value & 0x60 if flag else 0
                else:
                    bits = cpu.mem_read(word(cpu, CURRENT) + 0x46D, 1)[0]
                # Conservative model. Test the separate adapter with the
                # actual UCS-2 data and context recovered from the event.
                source = arm.INTERNATIONAL if raw[0] == 0x91 and not bits else arm.UNAVAILABLE
                units, ptr = (cpu.reg_read(reg) for reg in ARGS[:2])
                data = bytes(cpu.mem_read(ptr, 84))
                require(allow(data, units, len(data), source) == wanted, "Call origin policy")
                count += 1
            at_check(cpu, event_id, sim, 0x91, TRUSTED,
                     extension=b"34" if event_id == 0x39BB else b"", stop_pc=CALLS[event_id])
            count += 1
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-dir", type=Path, default=arm.DEFAULT_LLVM)
    llvm = parser.parse_args().llvm_dir.resolve()
    print("V315 call origin and fields:", checks(adapter(llvm, "wl_v315_call")), "passed")
