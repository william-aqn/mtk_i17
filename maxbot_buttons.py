"""V315 root menu selection, key binding and softkey dispatch in Unicorn.

The caller supplies an ARM926 with the test terminal, stack and return page.
Only the key logger is stubbed. STK can be shown or hidden.
No browser, device, user data or network is needed.
"""

import struct

from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_MODE_THUMB,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

from check_sms import call_target, require
from inspect_i17 import BACKUP, BASE, checked_rom
from menu_i17 import ROOT, menu, section
from menu_i17 import UI_BASE as UI
from test_arm import CODE, RETURN, STACK
from test_menu import HIDDEN_BITS, MAIN, MENU_TABLE, STK, load_code

ITEM, LITERAL = 0xBCEC, 0x18A3B0
BACK = MAIN + 0x48C85
SLOTS = (0xF01306CC, 0xF01306EC, 0xF01306DC)
MIRRORS = (0xF011F5D0, 0xF011F5E0, 0xF011F5D4)
RX, RW = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE


def word(cpu, addr):
    return struct.unpack("<I", cpu.mem_read(addr, 4))[0]


def load_main(cpu, *, mapped=False):
    """Resolve the menu-index and highlight handler calls in emulated RAM."""
    data = section("main.raw")
    if not mapped:
        cpu.mem_map(MAIN & ~4095, 0x9E000, RX)
    load_code(cpu)  # Original ID index and hidden-item check from test_menu.
    for start, end in (
        (0x4CDC4, 0x4CDCC),
        (0x86BBC, 0x86C18),
        (0x86FA4, 0x86FC4),
        (0x9CC48, 0x9CEF0),
    ):
        cpu.mem_write(MAIN + start, data[start:end])
    for pos, target in (
        (0x86BC6, 0x4E815),
        (0x86BDC, 0x4E815),
        (0x86BF0, 0x49AE1),
        (0x86FAC, 0x4CDC4),
    ):
        require(call_target(data, pos, absolute=True) == target, "V315 packed menu call")
        # The last call uses Thumb BLX to an ARM interworking stub.
        delta = (target & ~1) - pos - 4
        low = 0xF800 if target & 1 else 0xE800
        cpu.mem_write(
            MAIN + pos,
            struct.pack("<HH", 0xF000 | ((delta >> 12) & 0x7FF), low | ((delta >> 1) & 0x7FF)),
        )


def invoke(cpu, entry, arg0, arg1=0):
    cpu.reg_write(UC_ARM_REG_R0, arg0)
    cpu.reg_write(UC_ARM_REG_R1, arg1)
    cpu.reg_write(UC_ARM_REG_SP, STACK)
    cpu.reg_write(UC_ARM_REG_LR, RETURN | 1)
    cpu.emu_start((UI + entry) | 1, RETURN, count=30000)
    require(
        cpu.reg_read(UC_ARM_REG_PC) == RETURN and cpu.reg_read(UC_ARM_REG_SP) == STACK,
        f"V315 UI+{entry:#x} did not return cleanly",
    )
    return cpu.reg_read(UC_ARM_REG_R0)


def bind(cpu, ui, key, rom=None, *, hide_stk=False):
    """Select the specified root ID once. Return (left, centre, back) Thumb pointers."""
    stock = section("ui.raw")
    require(
        key == ITEM
        and ui[:LITERAL] == stock[:LITERAL]
        and ui[LITERAL + 4 :] == stock[LITERAL + 4 :],
        "Unexpected UI changes",
    )
    (callback,) = struct.unpack_from("<I", ui, LITERAL)
    require(
        callback == UI + 0x18CEFD or (CODE <= callback < RETURN and callback & 1),
        "Unexpected shortcut callback",
    )
    if rom is None:
        rom = checked_rom(BACKUP.read_bytes())
    rom = rom[:0x12C44C]
    ids = menu(rom, ROOT)[2]
    require(ids.count(key) == 1, "Shortcut must occur once in the root menu")
    cpu.mem_map(UI & ~4095, ((UI & 4095) + len(ui) + 4095) & ~4095, RX)
    cpu.mem_write(UI, bytes(ui))
    load_main(cpu)
    cpu.mem_map(BASE + 0x8F000, 0x5000, UC_PROT_READ)
    cpu.mem_write(BASE + 0x8F000, bytes(rom[0x8F000:0x94000]))
    cpu.mem_map(BASE + 0x42000, 4096, RX)
    cpu.mem_write(BASE + 0x4297A, b"\x70\x47")  # BX LR for diagnostic output.
    for page in (
        0xF0088000,
        0xF00C7000,
        0xF011F000,
        0xF0124000,
        0xF0127000,
        0xF012B000,
        0xF0130000,
        0xF0135000,
    ):
        cpu.mem_map(page, 4096, RW)
    return bind_loaded(cpu, rom, key, callback, hide_stk=hide_stk)


def bind_loaded(cpu, rom, key, callback, *, hide_stk=False):
    """Run the actual selection logic on an already mapped application."""
    ids = menu(rom, ROOT)[2]
    require(
        ids.count(key) == 1 and word(cpu, UI + LITERAL) == callback,
        "Mapped shortcut does not match the selected item",
    )
    # Restore the nine physical key wrappers from the initialized data segment.
    require(
        struct.unpack_from("<III", rom, 0x634C4) == (BASE + 0x123080, 0xF00854C0, 0x75F0),
        "V315 initialized data",
    )
    cpu.mem_write(0xF0088B64, bytes(rom[0x126724:0x126748]))
    (table,) = struct.unpack_from("<I", rom, 0x93250)
    (size,) = struct.unpack_from("<H", rom, 0x93100)
    cpu.mem_write(MENU_TABLE, struct.pack("<III", table, BASE + 0x93250, size))
    if hide_stk:
        from menu_clean import descriptor

        offset = rom.index(descriptor(rom, STK), table - BASE, table - BASE + size * 16)
        idx = (offset - (table - BASE)) // 16
        cpu.mem_write(HIDDEN_BITS + idx // 8, bytes([0x80 >> (idx % 8)]))
        ids = tuple(k for k in ids if k != STK)
    cpu.mem_write(0xF01246FA, struct.pack("<H", ROOT))
    # Model nonempty left/right softkey labels. No display rendering is needed.
    for button in (0, 1):
        cpu.mem_write(0xF013045C + button * 0xE0, struct.pack("<I", 1))

    route = [
        UI + 0x14C640,
        MAIN + 0x86BBC,
        UI + 0x1A0A64,
        MAIN + 0x86FA4,
        UI + 0x18A394,
        UI + 0x16B01E,
        UI + 0x16A108,
        UI + 0x16AE18,
    ]
    seen = []

    def observe(machine, pc, size, _):
        if pc in route:
            seen.append(pc)
        require(
            pc not in (UI + 0x18CEFC, UI + 0x15E820, callback & ~1),
            "Unexpected launch while highlighting",
        )

    hook = cpu.hook_add(UC_HOOK_CODE, observe)
    try:
        invoke(cpu, 0x14C640, ids.index(key))
    finally:
        cpu.hook_del(hook)
    require(seen == route, "Highlight registration path")
    slots = tuple(word(cpu, addr) for addr in SLOTS)
    require(
        slots == (callback, callback, BACK) == tuple(word(cpu, addr) for addr in MIRRORS),
        "Softkey actions",
    )
    for index in range(9):
        physical_key, event = divmod(index, 3)
        address = 0xF012BA94 + (10 + physical_key) * 16 + 4 * event
        require(word(cpu, address) == word(cpu, 0xF0088B64 + 4 * index), "Key registration")
    return slots


def press(cpu, button):
    """Dispatch one key release through the V315 event table to the test terminal."""
    require(button in (0, 2), "Only left or centre can launch the terminal")
    target = word(cpu, 0xF01306CC + button * 16)
    require(
        CODE <= target < RETURN and target & 1 and target == word(cpu, UI + LITERAL),
        "Only the local Thumb terminal may run",
    )
    visited = []

    def observe(machine, pc, size, _):
        require(pc not in (UI + 0x18CEFC, UI + 0x15E820), "Unexpected web shortcut")
        if pc in (UI + 0x15A5A4, target & ~1):
            visited.append(pc)

    hook = cpu.hook_add(UC_HOOK_CODE, observe)
    try:
        result = invoke(cpu, 0x15A548, 1, button)
    finally:
        cpu.hook_del(hook)
    require(visited == [UI + 0x15A5A4, target & ~1], "Softkey callback path")
    return result


if __name__ == "__main__":
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    cpu.mem_map(CODE, 4096, RX)
    cpu.mem_map(0x20000, 8192, RW)
    cpu.mem_write(CODE, b"\x2a\x20\x70\x47")  # MOVS r0,#42 / BX LR
    ui = bytearray(section("ui.raw"))
    struct.pack_into("<I", ui, LITERAL, CODE | 1)
    rom = bytearray(checked_rom(BACKUP.read_bytes()))
    struct.pack_into("<H", rom, 0x930E2, 9)
    bind(cpu, bytes(ui), ITEM, rom=bytes(rom))
    for button in (0, 2, 0):
        require(press(cpu, button) == 42, "Unexpected test callback result")
    print("V315 nine-item root, all nine key handlers, softkeys 0/2/0 passed")
