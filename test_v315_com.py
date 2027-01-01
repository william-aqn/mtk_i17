"""Проверки таблиц AT и клавиатуры V315. Только память Unicorn, без USB и набора."""

import struct

from unicorn import UC_HOOK_CODE

from check_sms import UI, require
from inspect_i17 import BACKUP, BASE, checked_rom
from menu_clean import ENTRY, descriptor
from menu_i17 import ROOT, label_reader
from test_v315_http import V315HTTP


def letters(word):
    name = ""
    while word:
        word, digit = divmod(word, 38)
        require(1 <= digit <= 26, "Unexpected AT command character")
        name = chr(64 + digit) + name
    return name


def check_table(rom, vm):
    """Проверить пары ключей штатным поиском, сверить имена с подсказками =?."""
    handlers = {}
    for index in range(55):
        if index < 49:
            words = struct.unpack_from("<II", rom, 0x10F4DC + 8 * index)
            name = "".join(map(letters, words))
            (command_id,) = struct.unpack_from("<H", rom, 0x10F664 + 2 * index)
            require(vm._run(0x92814, *words, 0x11000, 0x11002) == 1, name)
            require(vm._get(0x11000, "HH") == (command_id, index), f"AT lookup {name}")
            (ptr,) = struct.unpack_from("<I", rom, 0x10F6CC + 4 * index)
            require(BASE <= ptr < BASE + 0x12C44C, f"AT help {name}")
            msg = rom[ptr - BASE : ptr - BASE + 128].split(b"\0", 1)[0]
            require(not msg or msg.startswith(b"+" + name.encode() + b":"), name)
        else:
            name = chr(64 + rom[0x10F6C6 + index - 49])
        (ptr,) = struct.unpack_from("<I", rom, 0x10F790 + 4 * index)
        require(name and name not in handlers and ptr & 1 and ptr > UI, name)
        handlers[name] = ptr - UI - 1
    require(list(handlers)[49:] == list("ADEHSV"), "Short command table")
    require(handlers["D"] == 0x7CE30 and handlers["CKPD"] == 0x7DE28, "AT dispatch")
    absent = {"CDIS", "CLAC", "CGREG", "CGATT", "CGACT", "CGDCONT", "CGDATA", "CGPADDR"}
    require(absent.isdisjoint(handlers), "Unexpected V315 AT capabilities")
    return handlers


def check_packet_dial(vm, handler):
    """Синтетический вход именно обработчика D. Радиомодем в тесте отсутствует."""
    state, command = 0x11000, 0x11200
    vm._put(0xF01179C8, 0x11400)
    vm._put(0xF0116E3C, 0x11800)
    vm._put(0xF01179C4, 0x11A00)
    vm.cpu.mem_write(0x11A00, b"\x05")
    vm.stub[UI + 0x152D34] = lambda: 0
    vm.stub[UI + 0x147BA0] = lambda: 0
    trace = []
    handle = vm.cpu.hook_add(UC_HOOK_CODE, lambda cpu, pc, n, data: trace.append(pc - UI))
    try:
        for data in (b"D*99#", b"DT*99#", b"D*98#", b"Dt*98#"):
            vm.cpu.mem_write(state, struct.pack("<HHI4xB7x", 0, 0, command, 5))
            vm.cpu.mem_write(command, data + b"\r\0")
            trace.clear()
            result = vm._run(handler, state)
            require(result == 0 and 0x7CEB4 in trace, "V315 packet dial recognition")
            require(
                trace[-6:] == [0x7CEF2, 0x7CF62, 0x7D1FA, 0x7D1FC, 0x7D05A, 0x7D05C],
                "V315 packet dial early return",
            )
    finally:
        vm.cpu.hook_del(handle)


def check_browser(rom, vm):
    label = label_reader(rom)
    parent = ROOT
    for key, text in (
        (0xBCDD, "Службы"),
        (0x16F, "Услуга Интернет"),
        (0x9552, "Поиск или ввод URL-адреса"),
    ):
        _, count, _, _, _, ptr = ENTRY.unpack(descriptor(rom, parent))
        require(key in struct.unpack_from(f"<{count}H", rom, ptr - BASE), text)
        require(label(ENTRY.unpack(descriptor(rom, key))[3]) == text, text)
        parent = key
    vm.cpu.mem_write(0x11600, b"0123456789\0")
    require(vm._run(0x89AF6, 0x11600, 0x11800) == 1, "V315 CKPD parser")
    require(vm.cpu.mem_read(0x11800, 11) == bytes(range(10)) + b"\xff", "V315 key codes")


def selftest():
    rom = checked_rom(BACKUP.read_bytes())
    vm = V315HTTP()
    handlers = check_table(rom, vm)
    check_packet_dial(vm, handlers["D"])
    check_browser(rom, vm)
    print(
        "V315 offline: 49 extended + 6 short AT commands, 4 early returns, "
        "digit parser and browser menu OK. No serial I/O."
    )


if __name__ == "__main__":
    selftest()
