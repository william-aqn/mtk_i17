"""V315 SMS continuation test with synthetic messages and a mocked OS.

Type 0 (PID 0x40) follows the stock branch. For PID 0 the separate ARM
policy selects a stopping point or a replay of the same quiet branch.
No storage, notification, modem or delivery outcome is simulated.
"""

import argparse
import struct
from functools import partial
from pathlib import Path

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_SP,
)

import test_arm as arm
from access_fixture import MemoryFiles
from check_sms import (
    BACKUP,
    BASE,
    HEAP,
    RETURN,
    STACK,
    UI,
    check_path,
    checked_rom,
    emulate,
    require,
    section,
)
from test_routes import TRUSTED, adapter

ALLOC, SEND, FREE = BASE + 0x42A06, UI + 0x16BC04, BASE + 0x45D30
QUIET, ORDINARY = UI + 0xE059E, UI + 0xE05B6
REPLY = HEAP - 0x100
ARGUMENTS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


def continuation(
    sim, pid, dcs, allow, wanted, counts, cpu, record, field, *, native=None, setup=None
):
    if setup is not None:
        setup(cpu)
    elif native is not None:
        MemoryFiles().bind(cpu)
    child1, child2 = struct.unpack("<I12xI", cpu.mem_read(record + 0x34, 20))
    require(record < child1 < child2 < STACK, "Nested message buffers")
    msg_class = dcs & 3 if dcs & 0x10 else 4
    decision = UI + 0xE059A if native is None else native & ~1
    expected = [
        decision,
        QUIET,
        UI + 0x10BE74,
        ALLOC,
        SEND,
        UI + 0xE0724,
        UI + 0x16DF14,
        FREE,
        FREE,
        FREE,
        UI + 0xE05DA,
    ]
    trace, freed = [], []

    def step(machine, pc, size, _):
        require(
            pc not in (ORDINARY, UI + 0xE50C0, UI + 0xE95A4, UI + 0xDE5AC),
            "Unexpected ordinary, flash SMS, storage or notification path",
        )
        if pc in expected:
            trace.append(pc)
        if pc not in (ALLOC, SEND, FREE):
            return
        args = tuple(machine.reg_read(reg) for reg in ARGUMENTS)
        if pc == ALLOC:
            require(args == (24, 1, 0, 0), "Protocol response allocation")
            machine.mem_write(REPLY, b"\xcc" * 24)
            machine.reg_write(UC_ARM_REG_R0, REPLY)
        elif pc == SEND:
            require(
                args == ({0x101: 0x19, 0x102: 0x1A}[sim], 0x3780, REPLY, 0),
                "Protocol message route",
            )
            # Only inspect fields initialized by the response builder.
            response = struct.unpack("<4xB3xIB3xIxBBB", machine.mem_read(REPLY, 24))
            require(response == (1, 0, 7, 0xFFFF, msg_class, 1, 0), "Protocol response")
            machine.reg_write(UC_ARM_REG_R0, 0)
        else:
            require(args[1:3] == (0, 0), "Free arguments")
            freed.append(args[0])
            if args[0] == record:
                require(not any(machine.mem_read(record, 0x188)), "Message not cleared")
            machine.reg_write(UC_ARM_REG_R0, 0)
        machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

    cpu.hook_add(UC_HOOK_CODE, step)
    # The decoder's stop address becomes this run's entry point.
    cpu.ctl_flush_tb()
    stop = RETURN if pid == 0x40 or (native is not None and not wanted) else ORDINARY
    cpu.emu_start(UI + 0xE0583, stop, count=300000 if setup else 30000)
    if native is not None and stop == ORDINARY:
        require(
            cpu.reg_read(UC_ARM_REG_PC) == ORDINARY and trace == [decision],
            "Native pass through the original handler",
        )
        counts[1] += 1
        return
    if native is None and pid == 0:
        require(
            cpu.reg_read(UC_ARM_REG_PC) == ORDINARY and trace == expected[:1], "Stock PID 0 route"
        )
        require(
            cpu.reg_read(UC_ARM_REG_R4) == record + 0x60 and cpu.reg_read(UC_ARM_REG_R5) == record,
            "Branch register state",
        )
        allowed = allow(field, len(field), 0)
        require(allowed == wanted, "SMS sender policy")
        if allowed:
            counts[1] += 1
            return
        # Replay the stock quiet branch with the original PID 0 record and frame.
        cpu.emu_start(QUIET | 1, RETURN, count=12000)
    require(
        cpu.reg_read(UC_ARM_REG_PC) == RETURN and cpu.reg_read(UC_ARM_REG_SP) == STACK,
        "Receive handler did not return cleanly",
    )
    require(trace == expected and freed == [child1, child2, record], "Quiet path and cleanup")
    counts[0 if pid == 0x40 else 2] += 1


def delivery(allow):
    rom = checked_rom(BACKUP.read_bytes())[:0x12C44C]
    ui, core = section("ui.raw"), section("main.raw")
    check_path(rom, ui, core)
    counts = [0, 0, 0]
    for sender, toa, wanted in (
        (TRUSTED, 0x91, True),
        (b"79000000002", 0x91, False),
        (b"900", 0x81, False),
        (b"BANK", 0xD0, False),
    ):
        for sim in (0x101, 0x102):
            for dcs in (0, 0x10):
                for pid in (0x40, 0):
                    resume = partial(continuation, sim, pid, dcs, allow, wanted, counts)
                    emulate(rom, ui, core, sim, sender, toa, dcs, pid=pid, after_decode=resume)
    require(counts == [16, 4, 12], "Continuation counts")
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-dir", type=Path, default=arm.DEFAULT_LLVM)
    llvm = parser.parse_args().llvm_dir.resolve()
    native, ordinary, replay = delivery(adapter(llvm, "wl_v315_sms"))
    print(
        f"V315 stock PID 0x40: {native}, stop at ordinary path: {ordinary}, quiet replays: {replay}"
    )
    print("Mocked OS and protocol handoff. No device or network delivery test.")
