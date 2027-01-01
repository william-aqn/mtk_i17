"""Build whitelist.c and run the Thumb code in Unicorn, without a phone."""

import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (
    UC_CPU_ARM_926, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP,
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
)

DEFAULT_LLVM = Path(r"C:\tools\android-sdk\ndk\28.2.13676358\toolchains\llvm\prebuilt\windows-x86_64\bin")
CODE, RETURN, LIST, STACK, RAM_END = 0x10000, 0x10F00, 0x20000, 0x21FF8, 0x23000
CALL, SMS = 1, 2
UNAVAILABLE, INTERNATIONAL, RU_DOMESTIC, ALPHANUMERIC = range(4)
ENTRIES = (b"79000000001", b"442079460000", b"123456789012345")


def build(llvm_dir, entry="wl_allow", adapters=False):
    source = Path(__file__).resolve().with_name("whitelist.c")
    sources = [source, source.with_name("v315.c")] if adapters else [source]
    return compile_thumb(llvm_dir, entry, sources)


def compile_thumb(llvm_dir, entry, sources):
    """Build freestanding functions that use no external data sections."""
    code, symbols = compile_thumb_symbols(llvm_dir, entry, sources)
    return code, symbols[entry]


def compile_thumb_symbols(llvm_dir, entry, sources, *, flags=()):
    """Return one linked text section and all its public Thumb entry points."""
    with tempfile.TemporaryDirectory() as work:
        def run(tool, *args):
            return subprocess.check_output([llvm_dir / tool, *args], cwd=work, text=True)

        objects = []
        for src in sources:
            obj = src.stem + ".o"
            run("clang", "--target=armv5te-none-eabi", "-mthumb", "-Oz", "-std=c90",
                "-pedantic-errors", "-Wall", "-Wextra", "-Werror", "-ffreestanding",
                "-fno-builtin", *flags, "-c", src, "-o", obj)
            objects.append(obj)
        run("ld.lld", f"-Ttext={CODE:#x}", f"--entry={entry}", *objects, "-o", "wl.elf")
        run("llvm-objcopy", "-O", "binary", "--only-section=.text", "wl.elf", "wl.bin")
        code = (Path(work) / "wl.bin").read_bytes()
        symbols = {}
        for line in run("llvm-nm", "--defined-only", "wl.elf").splitlines():
            fields = line.split()
            if len(fields) == 3 and fields[1] == "T":
                symbols[fields[2]] = int(fields[0], 16) | 1
        if entry not in symbols:
            raise RuntimeError(f"Missing {entry} symbol")
        return code, symbols


def cases():
    for number in ENTRIES:
        yield b"+" + number, INTERNATIONAL, True
        yield number, INTERNATIONAL, True
        yield number, ALPHANUMERIC, False
        yield number, UNAVAILABLE, False
        for index in range(len(number)):
            for value in b"0123456789*\0# ABC+":
                changed = number[:index] + bytes([value]) + number[index + 1:]
                yield changed, INTERNATIONAL, changed in ENTRIES
            yield number[index + 1:], INTERNATIONAL, False
    yield b"89000000001", RU_DOMESTIC, True
    yield b"+89000000001", INTERNATIONAL, False
    yield b"900", INTERNATIONAL, False
    yield b"BANK", ALPHANUMERIC, False
    yield b"", UNAVAILABLE, False


def run_checks(code, entry):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    cpu.mem_map(CODE, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(LIST, RAM_END - LIST, UC_PROT_READ | UC_PROT_WRITE)
    cpu.mem_write(CODE, code)
    cpu.mem_write(LIST, b"".join(number.ljust(16, b"\0") for number in ENTRIES))
    count = 0
    for number, source, expected in cases():
        for event in (CALL, SMS):
            # End at the unmapped page so any read past the input fails.
            address = RAM_END - len(number)
            if number:
                cpu.mem_write(address, number)
            # AAPCS passes arguments 5 and 6 on the stack.
            cpu.mem_write(STACK, struct.pack("<II", address, len(number)))
            cpu.reg_write(UC_ARM_REG_R0, LIST)
            cpu.reg_write(UC_ARM_REG_R1, len(ENTRIES))
            cpu.reg_write(UC_ARM_REG_R2, event)
            cpu.reg_write(UC_ARM_REG_R3, source)
            cpu.reg_write(UC_ARM_REG_SP, STACK)
            cpu.reg_write(UC_ARM_REG_LR, RETURN | 1)
            cpu.emu_start(entry, RETURN, count=4000)
            result = cpu.reg_read(UC_ARM_REG_R0)
            if cpu.reg_read(UC_ARM_REG_PC) != RETURN or result != expected:
                raise AssertionError(f"{number!r} event={event} source={source} expected={int(expected)} got={result}")
            count += 1
    print(f"ARMv5 Thumb model, {count} checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-dir", type=Path, default=DEFAULT_LLVM, help="LLVM bin directory")
    run_checks(*build(parser.parse_args().llvm_dir.resolve()))
