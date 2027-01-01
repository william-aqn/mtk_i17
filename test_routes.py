"""V315 call sites and SMS decoder feeding a separate ARM model, entirely offline."""

import argparse
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (
    UC_CPU_ARM_926, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP,
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
)

from check_sms import decoded_senders
import test_arm as arm
import test_stock as stock


TRUSTED = b"79000000001"


def require(condition, label):
    if not condition:
        raise AssertionError(label)


def adapter(llvm, name):
    code, entry = arm.build(llvm, name, adapters=True)
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    cpu.mem_map(arm.CODE, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(arm.LIST, arm.RAM_END - arm.LIST, UC_PROT_READ | UC_PROT_WRITE)
    cpu.mem_write(arm.CODE, code)
    cpu.mem_write(arm.LIST, TRUSTED.ljust(16, b"\0"))

    def run(data, *arguments):
        # Place the field at the end of RAM so overreads cause a fault.
        ptr = arm.RAM_END - len(data)
        if data:
            cpu.mem_write(ptr, data)
        cpu.reg_write(UC_ARM_REG_R0, arm.LIST)
        cpu.reg_write(UC_ARM_REG_R1, 1)
        cpu.reg_write(UC_ARM_REG_R2, ptr)
        cpu.reg_write(UC_ARM_REG_R3, arguments[0])
        cpu.mem_write(arm.STACK, struct.pack("<%dI" % (len(arguments) - 1), *arguments[1:]))
        cpu.reg_write(UC_ARM_REG_SP, arm.STACK)
        cpu.reg_write(UC_ARM_REG_LR, arm.RETURN | 1)
        cpu.emu_start(entry, arm.RETURN, count=5000)
        require(cpu.reg_read(UC_ARM_REG_PC) == arm.RETURN and
                cpu.reg_read(UC_ARM_REG_SP) == arm.STACK, name)
        return cpu.reg_read(UC_ARM_REG_R0)

    return run


def check_branch(cpu, ret, value, allowed):
    # Replay just the decision after the call. No firmware code is replaced.
    cpu.reg_write(UC_ARM_REG_R0, value)
    if ret == 0x2519D0:
        cpu.emu_start((stock.UI_BASE + ret) | 1, stock.UI_BASE + 0x2519DA, count=8)
        require(cpu.reg_read(UC_ARM_REG_PC) == stock.UI_BASE + 0x2519DA, "First return")
        require(cpu.reg_read(UC_ARM_REG_R0) == allowed, "First branch")
    else:
        cpu.emu_start((stock.UI_BASE + ret) | 1, stock.UI_BASE + 0x25215A, count=2)
        end = 0x25215A if allowed else 0x25210C
        require(cpu.reg_read(UC_ARM_REG_PC) == stock.UI_BASE + end, "Second branch")


def calls(allow):
    cpu = stock.stock_cpu()
    stock.load_ui(cpu, (0x2519BE, 0x2519DA), (0x252144, 0x25215A),
                  (0x1127A0, 0x1127A8))
    stock.load_main(cpu, (0x52BC0, 0x52BC8), (0x51490, 0x514B0))
    stock.restore_main_bl(cpu, 0x52BC2, 0x51490)
    cases = (
        # Number, externally specified source, stock blacklist hit at N=7, full match.
        ("+79000000001", arm.INTERNATIONAL, True, True),
        ("79000000001", arm.INTERNATIONAL, True, True),
        ("+79990000001", arm.INTERNATIONAL, True, False),
        ("+79000000002", arm.INTERNATIONAL, False, False),
        ("89000000001", arm.RU_DOMESTIC, True, True),
        ("89000000001", arm.UNAVAILABLE, True, False),
        ("+89000000001", arm.INTERNATIONAL, True, False),
        ("", arm.UNAVAILABLE, False, False),
    )
    count = 0
    for start, offset, ret in ((0x2519BE, 12, 0x2519D0), (0x252144, 0, 0x252156)):
        for number, source, hit, wanted in cases:
            stock.prepare(cpu, number, "+" + TRUSTED.decode(), mask=1, n=7)
            addr = stock.STACK + offset
            data = (number + "\0").encode("utf-16le")
            cpu.mem_write(addr, data)
            # The predicate is an exit here and an entry below. Unicorn caches
            # translated blocks with the previous run's stop address.
            cpu.ctl_flush_tb()
            cpu.emu_start((stock.UI_BASE + start) | 1, stock.CALL_CHECK, count=1000)
            regs = [cpu.reg_read(reg) for reg in (
                UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_LR)]
            require(regs == [stock.CALL_CHECK, len(number), addr, 0,
                             (stock.UI_BASE + ret) | 1], "Call ABI")
            raw = bytes(cpu.mem_read(regs[2], len(data)))
            decision = allow(raw, regs[1], len(raw), source)
            require(decision == wanted, "Call policy")
            cpu.emu_start(stock.CALL_CHECK | 1, stock.UI_BASE + ret, count=180000)
            require(cpu.reg_read(UC_ARM_REG_PC) == stock.UI_BASE + ret, "Stock return")
            blocked = cpu.reg_read(UC_ARM_REG_R0)
            require(blocked == hit, "Stock match")
            check_branch(cpu, ret, blocked, not hit)
            check_branch(cpu, ret, 1 - decision, wanted)
            count += 1
    valid = ("+" + TRUSTED.decode() + "\0").encode("utf-16le")
    for raw, units in ((valid[:-1], 12), (valid[:-1] + b"\1", 12), (valid, 11),
                       (valid[:3] + b"\1" + valid[4:], 12), (valid, 0xFFFFFFFF)):
        require(allow(raw, units, len(raw), arm.INTERNATIONAL) == 0, "Invalid UCS-2")
        count += 1
    return count


def messages(allow):
    count = 0
    for toa, raw, address in decoded_senders():
        for ru in (0, 1):
            wanted = (toa == 0x91 and address == TRUSTED or
                      toa == 0xA1 and ru == 1 and address == b"89000000001")
            require(allow(raw, len(raw), ru) == wanted, "SMS sender")
            count += 1
    for raw in (b"", b"\x91", b"\x91\x00", b"\x91\x0b" + TRUSTED[:-1],
                b"\x91\x0c+" + TRUSTED, b"\x91\x0b" + TRUSTED[:-1] + b"\0"):
        require(allow(raw, len(raw), 1) == 0, "Invalid originator")
        count += 1
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-dir", type=Path, default=arm.DEFAULT_LLVM)
    llvm = parser.parse_args().llvm_dir.resolve()
    print("V315 call paths and bounds:", calls(adapter(llvm, "wl_v315_call")), "passed")
    print("V315 SMS fields and bounds:", messages(adapter(llvm, "wl_v315_sms")), "passed")
