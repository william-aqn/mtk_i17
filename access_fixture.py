"""Volatile V315 file API fixture. No access to real files or devices."""

import struct

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
)

from inspect_i17 import BASE

REGS = UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3
NAMES = [(f"Z:\\@I17{k}{i}.DAT\0").encode("utf-16le") for k in ("W", "A") for i in range(2)]
SD = len(NAMES)
NAMES.append("E:\\I17GSM.BIN\0".encode("utf-16le"))
QUIET = len(NAMES)
NAMES.extend(f"Z:\\@I17Q{i}.DAT\0".encode("utf-16le") for i in range(2))
SEEK = BASE + 0x5CF5E
OPEN, SIZE, READ, WRITE, CLOSE = (BASE + i for i in (0x43910, 0x40B18, 0x41EB6, 0x3F1A8, 0x4391A))
LENGTH = 180


class MemoryFiles:
    def __init__(self, data=None):
        self.data = {} if data is None else dict(data)
        self.writes = []
        self.reads = 0
        self.fail = None
        self.partial = False
        self.fd = None
        self.pos = 0
        self.seeks = []

    def bind(self, cpu):
        for addr in (OPEN, SIZE, READ, WRITE, CLOSE, SEEK):
            cpu.hook_add(UC_HOOK_CODE, self._step, begin=addr, end=addr)
        return self

    def _step(self, cpu, pc, size, _):
        a, b, c, d = (cpu.reg_read(reg) for reg in REGS)
        result = 0
        if pc == OPEN:
            assert self.fd is None and b in (0x100, 0x20000)
            key = NAMES.index(bytes(cpu.mem_read(a, len(NAMES[0]))))
            self.pos = 0
            assert key != SD or b == 0x100
            if b == 0x100:
                self.reads += 1
            if self.fail == ("read" if b == 0x100 else "write") or self.fail == ("read", key):
                result = -3
            elif b == 0x100 and key not in self.data:
                result = -9
            else:
                self.fd = (key, b)
                result = key + 7
                if b == 0x20000:
                    self.data[key] = b""
        else:
            assert self.fd is not None
            key, mode = self.fd
            assert a == key + 7
            if pc == SIZE:
                assert mode == 0x100
                cpu.mem_write(b, struct.pack("<I", len(self.data[key])))
                if self.fail == "size":
                    result = -12
            elif pc == CLOSE:
                self.fd = None
                if self.fail == "close":
                    result = -8
            elif pc == SEEK:
                assert key == SD and c == 0 and b % 20 == 0 and 20 <= b < len(self.data[key])
                self.pos = b
                self.seeks.append(b)
                result = b if self.fail != "seek" else -5
            else:
                assert c == (20 if key == SD else 24 if key >= QUIET else LENGTH)
                if pc == READ:
                    assert mode == 0x100 and self.pos + c <= len(self.data[key])
                    cpu.mem_write(b, self.data[key][self.pos : self.pos + c])
                    self.pos += c
                    if self.fail == "short":
                        c -= 1
                elif pc == WRITE:
                    assert mode == 0x20000
                    if self.partial:
                        c = min(c // 2, 41)
                    self.data[key] = bytes(cpu.mem_read(b, c))
                    self.writes.append(key)
                else:
                    raise AssertionError("Unexpected FS entry point")
                cpu.mem_write(d, struct.pack("<I", c))
        cpu.reg_write(UC_ARM_REG_R0, result & 0xFFFFFFFF)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))
