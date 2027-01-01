"""Emulate the stock i17 V315 call check on synthetic, preloaded settings.

The test never reads the phone or extracts settings from the backup. It runs
only the selected code and uses a synthetic context in Unicorn's private RAM.
"""

from functools import cache
import hashlib
from itertools import product
import struct

from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.arm_const import (
    UC_CPU_ARM_926, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP,
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
)

from inspect_i17 import BACKUP, BASE as ROM_BASE, checked_rom
from unpack_i17 import EXPECTED_OUTPUTS


UI_BASE = 0x1023C800
MAIN_BASE = 0xF02F2A40
CALL_CHECK = UI_BASE + 0x252478
CONTEXT_PTR, SUFFIX_LENGTH = 0xF008B71C, 0xF01885FA
CTX = 0x70000000
NUMBER, STOP, STACK = CTX + 0x1000, CTX + 0x4000, CTX + 0xF000
SLOTS, SLOT_SIZE = 20, 0x54


@cache
def _verified(name):
    data = (BACKUP.parent / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != EXPECTED_OUTPUTS[name]:
        raise ValueError(f"V315 checksum mismatch for {name}")
    return data


def _load(cpu, base, data, ranges):
    for start, end in ranges:
        if not 0 <= start < end <= len(data):
            raise ValueError("Invalid code range")
        cpu.mem_write(base + start, data[start:end])


def load_ui(cpu, *ranges):
    """Load additional (start, end) offset pairs from verified ui.raw."""
    _load(cpu, UI_BASE, _verified("ui.raw"), ranges)


def load_main(cpu, *ranges):
    """Load raw main.raw ranges. Their encoded calls need separate translation."""
    _load(cpu, MAIN_BASE, _verified("main.raw"), ranges)


def restore_main_bl(cpu, src, dst):
    # These Thumb BL instructions store a module offset in main.raw.
    # Restore their PC-relative fields exclusively in the emulator.
    hi, lo = struct.unpack_from("<HH", _verified("main.raw"), src)
    if hi != (0xF000 | (dst >> 12)) or lo != (0xF800 | ((dst >> 1) & 0x7FF)):
        raise ValueError(f"Unexpected BL target at main+{src:#x}")
    rel = dst - src - 4
    fields = 0xF000 | ((rel >> 12) & 0x7FF), 0xF800 | ((rel >> 1) & 0x7FF)
    cpu.mem_write(MAIN_BASE + src, struct.pack("<HH", *fields))


def stock_cpu():
    """Return an ARM926 with the stock call predicate and its dependencies."""
    rom = checked_rom(BACKUP.read_bytes())
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    rx = UC_PROT_READ | UC_PROT_EXEC
    rw = UC_PROT_READ | UC_PROT_WRITE
    cpu.mem_map(ROM_BASE, 0x500000, rx)
    cpu.mem_map(0xF02F2000, 0xD0000, rx)
    cpu.mem_map(CONTEXT_PTR & ~0xFFF, 0x1000, rw)
    cpu.mem_map(SUFFIX_LENGTH & ~0xFFF, 0x1000, rw)
    cpu.mem_map(CTX, 0x10000, rw)
    cpu.mem_write(CONTEXT_PTR, struct.pack("<I", CTX))

    _load(cpu, ROM_BASE, rom, ((0x3712C, 0x3714E), (0x47130, 0x47200)))
    load_ui(cpu,
            (0x252478, 0x2524CA),  # call predicate
            (0x13C04C, 0x13C06C), (0x114FAC, 0x114FF0),  # settings and entry
            (0x169D18, 0x169D56), (0x11DB28, 0x11DB94), (0x239E00, 0x239E74),
            (0x10611C, 0x106124), (0x12C038, 0x12C040))  # ARM veneers
    load_main(cpu, (0x91A94, 0x91A9C), (0x9019C, 0x901C0),
              (0x518AC, 0x518B4), (0x8706C, 0x870AE))
    restore_main_bl(cpu, 0x91A96, 0x9019C)
    restore_main_bl(cpu, 0x518AE, 0x8706C)
    return cpu


def _ucs2(text):
    if "\0" in text or not text.isascii() or len(text) > 41:
        raise ValueError("Expected at most 41 ASCII characters without NUL")
    return text.encode("utf-16le").ljust(SLOT_SIZE, b"\0")


def prepare(cpu, number, entry, mask=1, n=7, slot=0, sim=0):
    """Populate synthetic settings and ABI registers. 'sim' is just R2 here."""
    if not (0 <= slot < SLOTS and 0 <= mask < 8 and 6 <= n <= 20):
        raise ValueError("Invalid slot, mask or suffix length")
    cpu.mem_write(CTX + 0x20, bytes([1, mask]) + bytes(SLOTS * SLOT_SIZE))
    cpu.mem_write(CTX + 0x22 + slot * SLOT_SIZE, _ucs2(entry))
    cpu.mem_write(NUMBER, _ucs2(number))
    cpu.mem_write(SUFFIX_LENGTH, bytes([n]))
    cpu.reg_write(UC_ARM_REG_R0, len(number))
    cpu.reg_write(UC_ARM_REG_R1, NUMBER)
    cpu.reg_write(UC_ARM_REG_R2, sim)
    cpu.reg_write(UC_ARM_REG_SP, STACK)
    cpu.reg_write(UC_ARM_REG_LR, STOP | 1)


def run_stock(cpu):
    """Execute the unmodified V315 predicate on a prepared CPU."""
    cpu.emu_start(CALL_CHECK | 1, STOP, count=180000)
    if cpu.reg_read(UC_ARM_REG_PC) != STOP or cpu.reg_read(UC_ARM_REG_SP) != STACK:
        raise AssertionError("Call check did not return normally")
    return cpu.reg_read(UC_ARM_REG_R0)


def run_checks():
    cpu = stock_cpu()
    entry = "+79001112233"
    numbers = (entry, "+79991112233", "+79991112234", "", "89001112233",
               "1112233", "79001112233")
    count = 0
    for n, mask, slot, sim, number in product((7, 11, 20), range(8), (0, 19), range(3), numbers):
        prepare(cpu, number, entry, mask, n, slot, sim)
        result = run_stock(cpu)
        # Model the stock suffix rule only for the numeric examples above.
        match = number.removeprefix("+")[-n:] == entry[1:][-n:]
        expected = int(bool(mask & 4) or (bool(mask & 1) and match))
        if result != expected:
            raise AssertionError(f"{n=} {mask=} {slot=} {sim=} {number=} {expected=} {result=}")
        count += 1
    print(f"V315 stock call check, {count} synthetic scenarios passed")


if __name__ == "__main__":
    run_checks()
