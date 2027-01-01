"""V315 only. Check the receive path and emulate decoding synthetic SMS-DELIVER.

Run with python -B check_sms.py and unicorn==2.1.4. No device I/O, persistence,
user messages, firmware modifications or simulation of the modem are involved.
"""

import hashlib
import struct
import sys

sys.dont_write_bytecode = True
from inspect_i17 import BACKUP, BASE, checked_rom
from unpack_i17 import EXPECTED_OUTPUTS
from unicorn import (Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB,
                     UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE)
from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC,
                               UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                               UC_ARM_REG_R5, UC_ARM_REG_SP, UC_CPU_ARM_926)


UI, MAIN = 0x1023C800, 0xF02F2A40
INPUT, OUTPUT, HEAP, STACK, RETURN = 0x11000, 0x12000, 0x14000, 0x1F000, 0x20000


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def section(name):
    data = (BACKUP.parent / name).read_bytes()
    require(hashlib.sha256(data).hexdigest() == EXPECTED_OUTPUTS[name], name)
    return data


def call_target(code, offset, absolute=False):
    """ui.raw contains relative calls. In main.raw these fields are module offsets."""
    high, low = struct.unpack_from("<HH", code, offset)
    require(high & 0xF800 == 0xF000 and low & 0xF800 in (0xE800, 0xF800),
            f"Expected BL or BLX at {offset:#x}")
    delta = (high & 0x7FF) << 12 | (low & 0x7FF) << 1
    if delta & 0x400000:
        delta -= 0x800000
    target = delta if absolute else offset + 4 + delta
    return target & ~3 if low < 0xF800 else target | 1


def check_path(rom, ui, main):
    # ID -> list of Thumb callbacks. 0x2514 wraps protocol message 0x3A2A.
    for pos, event, table, callbacks in (
        (0x126FFC, 0x2514, 0xAD904, (0xDA7C1,)),
        (0x126EE8, 0x24FD, 0xAD848, (0xD8ED5, 0xD8F61)),
    ):
        require(struct.unpack_from("<II", rom, pos) == (event, BASE + table), "Event map")
        expected = tuple(UI + offset for offset in callbacks) + (0,)
        require(struct.unpack_from(f"<{len(expected)}I", rom, table) == expected, "Callbacks")
    require(struct.unpack_from("<II", ui, 0x1777D0) == (UI + 0x17E371, 0x3A2A), "Registration")
    require(struct.unpack_from("<III", ui, 0x17E3C4) == (0x3A2A, 0xFFFFC5E6, 0x2514), "Event IDs")
    require(struct.unpack_from("<I", ui, 0xDA804)[0] == 0xFFFFC5E0, "0x3A20 base")
    for offset, target in (
        (0xDA7D2, 0xE0555), (0xE0574, 0x12C260), (0xE057E, 0x12C118),
        (0xE05D6, 0xE50C1), (0xE0634, 0x16A27D), (0xE06D8, 0xE95A5),
        (0xE9640, 0x172E31), (0xE96C2, 0x1A8D85), (0xE9816, 0x166BAD),
        (0xD8EE0, 0xDE5AD), (0xD8EE6, 0xDE6FD), (0xDE72C, 0xE3B65),
        (0xE3BB8, 0x169FFD), (0xE3BE2, 0xE81BD),
    ):
        require(call_target(ui, offset) == target, f"UI call at {offset:#x}")
    for stub, target in ((0x12C260, 0x42FB1), (0x12C118, 0x59A5D)):
        require(struct.unpack_from("<II", ui, stub) == (0xE51FF004, MAIN + target), "Main entry")
    for offset in (0x43008, 0x59CB6):
        require(call_target(main, offset, True) == 0x87F91, "Address decoder")


def deliver(sender, toa, dcs, pid=0, part=None):
    """Synthetic centre +12345, a separate originator and one GSM-7 letter A."""
    if toa == 0xD0:
        # Test letters and digits have identical GSM default alphabet and ASCII codes.
        bits = len(sender) * 7
        packed = sum(char << (7 * i) for i, char in enumerate(sender))
        address = bytes([(bits + 3) // 4, toa]) + packed.to_bytes((bits + 7) // 8, "little")
    else:
        digits = sender.decode("ascii") + ("F" if len(sender) % 2 else "")
        bcd = bytes(int(digits[i:i + 2][::-1], 16) for i in range(0, len(digits), 2))
        address = bytes([len(sender), toa]) + bcd
    header = (bytes.fromhex("04 91 21 43 F5") + bytes([0x40 if part is not None else 0])
              + address + bytes([pid, dcs]) + bytes.fromhex("62 10 10 00 00 00 00"))
    if part is None:
        return header + b"\x01A"
    require(part in (1, 2), "Expected segment 1 or 2")
    # Six UDH octets occupy seven septets. Shift the single A by one fill bit.
    return header + bytes.fromhex("08 05 00 03 19 02") + bytes([part, 0x82])


def emulate(rom, ui, main, sim, sender, toa, dcs, *, pid=0, after_decode=None, part=None):
    """Validate a synthetic message and run either a continuation or the formatter."""
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    regions = [(BASE, rom), (UI, ui), (MAIN, main)]
    if part is not None:
        # The UDH parser uses the internal RAM switch helper at 0x70008BAC.
        src, dst, size = struct.unpack_from("<III", rom, 0x63588)
        require((src, dst, size) == (BASE + 0x12B878, 0x70008000, 0xBC4),
                "V315 switch region")
        regions.append((dst, rom[src - BASE:src - BASE + size]))
    for address, code in regions:
        page = address & ~4095
        size = (address - page + len(code) + 4095) & ~4095
        cpu.mem_map(page, size, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(address, code)
    cpu.mem_map(0x10000, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
    cpu.mem_map(RETURN, 4096, UC_PROT_EXEC)
    heap_top = HEAP
    decoded = []

    def step(machine, pc, size, _):
        nonlocal heap_top
        if pc == BASE + 0x45D3E:
            # Only model the OS allocator. All decoding is done by the V315 routines.
            length = machine.reg_read(UC_ARM_REG_R0)
            require(0 < length < 0x400 and heap_top + length < STACK - 4096, "Heap")
            machine.reg_write(UC_ARM_REG_R0, heap_top)
            heap_top += (length + 7) & ~7
            machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))
        elif pc == UI + 0xE0578:
            decoded.append(machine.reg_read(UC_ARM_REG_R0))
        elif MAIN <= pc < MAIN + len(main) and machine.reg_read(UC_ARM_REG_CPSR) & 32:
            # Resolve packed calls in the emulated CPU without rewriting the code.
            offset = pc - MAIN
            if struct.unpack_from("<H", main, offset)[0] & 0xF800 == 0xF000:
                target = call_target(main, offset, absolute=True)
                machine.reg_write(UC_ARM_REG_LR, pc + 5)
                machine.reg_write(UC_ARM_REG_PC, MAIN + target)

    cpu.hook_add(UC_HOOK_CODE, step)
    pdu = deliver(sender, toa, dcs, pid, part)
    cpu.mem_write(INPUT, struct.pack("<6xH", len(pdu)) + pdu.ljust(176, b"\xff"))
    cpu.reg_write(UC_ARM_REG_R0, sim)
    cpu.reg_write(UC_ARM_REG_R1, INPUT)
    cpu.reg_write(UC_ARM_REG_SP, STACK)
    cpu.reg_write(UC_ARM_REG_LR, RETURN | 1)
    cpu.emu_start(UI + 0xE0555, UI + 0xE0582, count=20000)
    require(cpu.reg_read(UC_ARM_REG_PC) == UI + 0xE0582, "Decoder did not finish")
    require(decoded == [0] and cpu.reg_read(UC_ARM_REG_R0) == 0, "Decode result")
    record = cpu.reg_read(UC_ARM_REG_R5)
    require(record == HEAP, "Unexpected message buffer")
    data = cpu.mem_read(record, 0x188)
    require(data[0x38] == pid, "Protocol identifier")
    expected_class = dcs - 0x10 if 0x10 <= dcs <= 0x13 else 4
    require(data[0x58] == 0 and data[0x62] == expected_class, "Message type/class")
    require(data[0x86:0x8D] == b"\x91\x0512345", "SMSC")
    expected = bytes([toa, len(sender)]) + sender
    field = bytes(data[0xB1:0xB3 + data[0xB2]])
    require(field == expected, "Sender address")
    if part is None:
        require(data[0xDC:0xDF] == b"\x01\x00A", "Synthetic payload")
    else:
        require(data[0x59] & 0x40 and data[0x5C:0x62] == struct.pack("<HHBB", 6, 0x19, 2, part),
                "UDH size, reference, total and segment number")
        require(data[0xDC:0xE5] == b"\x07\x00\x05\x00\x03\x19\x02" + bytes([part]) + b"A",
                "Synthetic UDH and decoded letter")
    if after_decode is not None:
        # A continuation can consume and release the decoded message.
        after_decode(cpu, record, field)
        return field

    # Exercise the formatter separately. Do not enter storage or notification code.
    cpu.reg_write(UC_ARM_REG_R0, OUTPUT)
    cpu.reg_write(UC_ARM_REG_R1, record + 0xB1)
    cpu.reg_write(UC_ARM_REG_R2, 21)
    cpu.reg_write(UC_ARM_REG_SP, STACK)
    cpu.reg_write(UC_ARM_REG_LR, RETURN | 1)
    cpu.emu_start(UI + 0x16A27D, RETURN, count=2000)
    require(cpu.reg_read(UC_ARM_REG_PC) == RETURN, "Formatter did not return")
    visible = (b"+" if toa == 0x91 else b"") + sender + b"\0"
    require(cpu.mem_read(OUTPUT, len(visible)) == visible, "Display address")
    return field


def decoded_senders():
    """Yield (expected TOA, decoded bytes including TOA and length, expected raw text)."""
    rom = checked_rom(BACKUP.read_bytes())[:0x12C44C]
    ui, core = section("ui.raw"), section("main.raw")
    check_path(rom, ui, core)
    cases = (
        (b"79000000001", 0x91, 0), (b"89000000001", 0x81, 0),
        (b"79000000001", 0x81, 0), (b"79000000001", 0xA1, 0),
        (b"89000000001", 0xA1, 0),
        (b"442079460000", 0x91, 0), (b"123456789012345", 0x91, 0),
        (b"900", 0x81, 0), (b"BANK", 0xD0, 0),
        (b"79000000001", 0xD0, 0), (b"79000000001", 0x91, 0x10),
    )
    for sender, toa, dcs in cases:
        for sim in (0x101, 0x102):
            yield toa, emulate(rom, ui, core, sim, sender, toa, dcs), sender


def main():
    count = sum(1 for _ in decoded_senders())
    print("V315 event tables and calls OK: 0x3A2A -> 0x2514, notification 0x24FD")
    print(f"{count} synthetic decodes passed, including alphanumeric and class 0")
    rom = checked_rom(BACKUP.read_bytes())[:0x12C44C]
    ui, core = section("ui.raw"), section("main.raw")
    extra = 0
    for sim in (0x101, 0x102):
        for dcs in (0, 0x10, 0x11, 0x12, 0x13):
            for part in (None, 1, 2):
                if part is None and dcs in (0, 0x10):
                    continue  # Covered by decoded_senders().
                emulate(rom, ui, core, sim, b"79000000001", 0x91, dcs, part=part)
                extra += 1
    print(f"{extra} extra decodes passed, including both segments and classes 1-3 on both SIMs")
    print("Sender at R5+0xB1: type, length, bytes. No storage or device tests.")


if __name__ == "__main__":
    main()
