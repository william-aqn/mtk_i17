"""V315 keypad diagnostics. Run python -B input_i17.py with unicorn==2.1.4.

The original code and input-mode descriptors stay read-only. Test both a
masked and a shorter list in synthetic RAM. No device or output files.
The language of menus and the user's stored settings are outside this model.
"""

import hashlib
from itertools import takewhile
import struct
import sys

sys.dont_write_bytecode = True
from inspect_i17 import BASE, BACKUP, checked_rom
from unpack_i17 import EXPECTED_OUTPUTS

try:
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_EXEC,
                         UC_PROT_READ, UC_PROT_WRITE)
    from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R4,
                                   UC_ARM_REG_SP, UC_CPU_ARM_926)
except ModuleNotFoundError as error:
    if error.name != "unicorn":
        raise
    Uc = None  # The pure table functions also work without the emulator.


UI = 0x1023C800
DESCRIPTORS, END = 0xAAEC4, 0xAB144
ROW = struct.Struct("<II4H")
MODES = {3: "ABC", 4: "abc", 0x120: "АБВ", 0x121: "абв", 2: "123"}
SERVICE = {1: 1, 0x12: 8, 0x13: 16, 0x0C: 4, 0x10: 2,
           0x11: 0x8000, 0x14: 0x800, 0x0E: 0x400}
TEXT = 0x80
PREFERRED = 0xF011F650
ACTIVE = 0xF011F8D0
CHOICE = 0xF0087CD6
TABLE_PTR = 0xF00C786C
EXPLICIT, DISPLAY, STACK, RETURN = 0x11000, 0x14000, 0x1F000, 0x20000


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def tables(rom):
    """Keep the original order, masks, case flags, numeric fields and end marker."""
    require(u32(rom, 0x124738) == BASE + DESCRIPTORS, "Descriptor pointer")
    require(u32(rom, END) == 0x19F, "End marker")
    original = rom[DESCRIPTORS:END + ROW.size]
    descriptors = list(ROW.iter_unpack(original[:-ROW.size]))
    preferred = tuple(mode for mode, mask, *_ in descriptors if mask & 0x200)
    special = {mode: mask for mode, mask, *_ in descriptors if not mask & 0x200}
    require(len(descriptors) == 40 and len(set(preferred)) == 32, "V315 modes")
    require(special == SERVICE, "Numeric field masks")
    require(tuple(m for m in preferred if m in MODES) == tuple(MODES), "Mode order")
    filtered = b"".join(ROW.pack(*row) for row in descriptors
                        if row[0] in MODES or row[0] in SERVICE) + original[-ROW.size:]
    require(len(filtered) == 14 * ROW.size, "Filtered table")
    return preferred, filtered


def compact_table(rom):
    """Return only the 224 bytes from the first descriptor to the new end marker."""
    return tables(rom)[1]


def allowed_ids(ids):
    """Retain the order and field-specific IDs of a supplied 0x200 mode list."""
    return tuple(mode for mode in takewhile(bool, ids) if mode in MODES or mode in SERVICE)


def masked_table(rom):
    """Return 41 V315 rows including the sentinel, from checked_rom() data.

    Only the context masks change. Explicit ID lists (mask 0x200) can still
    select those modes. Indices of all descriptors remain identical.
    """
    preferred, _ = tables(rom)
    result = bytearray(rom[DESCRIPTORS:END + ROW.size])
    changed = 0
    for pos in range(0, END - DESCRIPTORS, ROW.size):
        mode = u32(result, pos)
        if mode in preferred and mode not in MODES:
            struct.pack_into("<I", result, pos + 4, 0)
            changed += 1
    require(changed == 27 and len(result) == 656, "Masked descriptors")
    return bytes(result)


class Editor:
    def __init__(self, rom, ui, filtered=None):
        require(Uc is not None, "Install unicorn==2.1.4 for emulation")
        cpu = self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
        # ROM relocation record for the ARM switch helper used by key dispatch.
        source, dest, length = struct.unpack_from("<III", rom, 0x63588)
        require((source, dest, length) == (BASE + 0x12B878, 0x70008000, 0xBC4),
                "Internal RAM code block")
        for address, code in ((BASE, rom), (UI, ui),
                              (dest, rom[source - BASE:source - BASE + length])):
            page = address & ~4095
            cpu.mem_map(page, (address - page + len(code) + 4095) & ~4095,
                        UC_PROT_READ | UC_PROT_EXEC)
            cpu.mem_write(address, code)
        cpu.mem_map(0xF0000000, 0x200000, UC_PROT_READ | UC_PROT_WRITE)
        cpu.mem_map(0x10000, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        cpu.mem_map(RETURN, 4096, UC_PROT_EXEC)
        cpu.mem_write(TABLE_PTR, rom[0x124738:0x12473C])
        if filtered is not None:
            # Load the model at the same virtual address in Unicorn only. Like
            # the other code pages, the mapping is read-only to the ARM CPU.
            cpu.mem_write(BASE + DESCRIPTORS, filtered)
            tail = DESCRIPTORS + len(filtered)
            require(cpu.mem_read(BASE + tail, len(rom) - tail) == rom[tail:],
                    "Original data after sentinel")
        # Synthetic idle text editor, mode switching enabled, no OS key registration.
        cpu.mem_write(0xF0087CD5, b"\x01")
        cpu.mem_write(0xF011F59C, b"\x01")
        cpu.mem_write(0xF011F000, b"\x01")
        cpu.mem_write(0xF011F618, struct.pack("<I", 0xF011F008))
        cpu.mem_write(0xF011EF81, b"\x01")
        cpu.mem_write(0xF01121E8, struct.pack("<I", DISPLAY))
        # Default symbols are part of the initialized data block at ROM+0x634C4.
        source, dest, length = struct.unpack_from("<III", rom, 0x634C4)
        offset = source - BASE + 0xF0087F40 - dest
        require(offset == 0x125B00 and offset + 144 <= source - BASE + length,
                "Symbol table relocation")
        cpu.mem_write(0xF0087F40, rom[offset:offset + 144])
        cpu.mem_write(0xF0087F3C, b"\xff" * 4)  # No custom symbol provider

    def run(self, start, r0=0, r1=0, r2=0, *, stop=None):
        """Thumb offsets are relative to ui.raw. A stop excludes the next instruction."""
        cpu = self.cpu
        end = RETURN if stop is None else UI + stop
        for reg, value in ((UC_ARM_REG_R0, r0), (UC_ARM_REG_R1, r1),
                           (UC_ARM_REG_R2, r2), (UC_ARM_REG_SP, STACK),
                           (UC_ARM_REG_LR, RETURN | 1)):
            cpu.reg_write(reg, value)
        cpu.emu_start(UI + start + 1, end, count=100000)
        require(cpu.reg_read(UC_ARM_REG_PC) == end, f"UI+{start:#x} did not finish")
        return cpu.reg_read(UC_ARM_REG_R0)

    def check_list(self, mask, expected, custom=None):
        pointer = 0
        if custom is not None:
            require(len(custom) < 80, "Explicit mode count")
            pointer = EXPLICIT
            self.cpu.mem_write(pointer, struct.pack(f"<{len(custom)+1}H", *custom, 0))
        for builder in (0x1B8748, 0x162F70):  # Popup and editor
            status = self.run(builder, mask, pointer)
            require(status == (0 if expected else 1), f"Mask {mask:#x}")
            require(self.run(0x160084) == len(expected), "Mode count")
            data = self.cpu.mem_read(ACTIVE, (len(expected) + 1) * 8)
            entries = tuple(struct.iter_unpack("<H2xI", data))
            require(tuple(mode for mode, _ in entries) == (*expected, 0), "Active modes")
            require(entries[-1][1] == 0xFFFFFFFF, "Active list terminator")
            for mode, index in entries[:-1]:
                require(index == self.run(0x131BBC, mode), f"Descriptor for {mode:#x}")
        if expected == tuple(MODES):
            require(self.run(0x1B8834, 0x15000) == 5, "Mode title count")
            labels = struct.unpack("<5H", self.cpu.mem_read(0x15000, 10))
            require(labels == (0x7A54, 0x7A55, 0x7A62, 0x7A63, 0x7A56), "Mode titles")

    def cycle(self, expected, check_symbols=False):
        count = self.run(0x14C1FC, PREFERRED)
        require(count == len(expected), "Preferred mode count")
        menu = struct.unpack(f"<{count+1}H", self.cpu.mem_read(PREFERRED, 2 * (count + 1)))
        require(menu == (*expected, 0), "Preferred input menu")
        self.check_list(TEXT, expected)
        require(self.run(0x1153B4, 0x15) == 12 and self.run(0x1153B4, 0x14) == 11,
                "Key translation")
        for mode, following in zip(expected, expected[1:] + expected[:1]):
            require(self.run(0x168C60) == mode, "Current mode")
            descriptor = self.run(0x13D070, mode)
            require(descriptor and self.run(0x1B3A64, descriptor) == 1, "Key callbacks")
            if check_symbols:
                # '*' to the symbol action. Test the default picker independently,
                # omitting the OS window manager between these two routines.
                self.run(0x1C30CC, 0x14, 1, stop=0x1C7B9C)
                self.check_symbols()
            # '#' to the selected ID. Stop before updating the display.
            result = self.run(0x1CD970, 0x15, 0, stop=0x10E98A)
            require(result == following == self.run(0x168C60), f"Cycle from {mode:#x}")

    def check_symbols(self):
        title = self.run(0x1BEEB8, stop=0x1BF066)
        require(title == 0x657F and self.cpu.reg_read(UC_ARM_REG_R4) == 36,
                "Symbol picker")
        items = struct.unpack("<37I", self.cpu.mem_read(0xF0124618, 37 * 4))
        pointers = struct.unpack("<36I", self.cpu.mem_read(0xF0087F40, 144))
        # In display data, space and line break become special glyphs.
        require(items == (*pointers[:34], BASE + 0x8A23C, BASE + 0x8A238, 0),
                "Displayed symbols")
        symbols = "".join(chr(u16(self.cpu.mem_read(p, 2), 0)) for p in pointers)
        require(symbols == ".,?!'\"()@\\/:_;+-*=%&<>£$¥§€¤[]{}~# \n", "Symbol order")
        return symbols

    def check_fields(self, preferred, explicit):
        for choice in preferred:
            self.cpu.mem_write(CHOICE, struct.pack("<H", choice))
            require(self.run(0x162F70, TEXT) == 0, "Preferred editor mode")
            require(self.run(0x168C60) == (choice if choice in MODES else 3),
                    f"Saved preference {choice:#x}")
            for mode, mask in SERVICE.items():
                require(self.run(0x162F70, mask) == 0 and self.run(0x168C60) == mode,
                        f"Numeric field {mask:#x} with preference {choice:#x}")
        self.cpu.mem_write(CHOICE, b"\0\0")
        self.check_list(0x200, explicit, preferred)
        self.check_list(0x200, tuple(MODES), allowed_ids(preferred))
        mixed = (0x15A, 0x121, 0x120, 0x39, 3, 0x10, 0x14, 2)
        retained = (0x121, 0x120, 3, 0x10, 0x14, 2)
        removed = (0x15A, 0x39)
        self.check_list(0x200, retained, allowed_ids(mixed))
        self.check_list(0x200, (), allowed_ids(removed))
        if explicit == tuple(MODES):
            # The compact table also applies to the *unmodified* lists.
            self.check_list(0x200, retained, mixed)
            self.check_list(0x200, (), removed)
        self.check_list(0x40, (4, 0x121, 2))
        self.check_list(0x100, (3, 4, 2))
        self.check_list(0x10000, (2,))
        for mode, mask in SERVICE.items():
            self.check_list(mask, (mode,))
            require(self.run(0x168C60) == mode, "Numeric field")
            self.check_list(0x200, (mode,), allowed_ids((mode,)))

    def key_rows(self, mode, start, stride):
        require(self.run(0x162F70, TEXT, 0, mode) == 0 and self.run(0x168C60) == mode,
                "Text mode")
        callback = self.run(0x150840, mode)
        require(UI < callback < UI + 0x2555D4 and callback & 1, "Key callback")
        result = []
        for key in range(12):
            address = self.run(callback - UI - 1, key)
            require(address == BASE + start + key * stride, "Key table address")
            row = self.cpu.mem_read(address, stride).decode("utf-16le")
            require("\0" in row, "Unterminated key row")
            letters = row.split("\0", 1)[0]
            # The editor checks each UTF-16 candidate at UI+0x1DAE70.
            require(all(self.run(0x142510, address + i * 2, 1)
                        for i in range(len(letters))), "Filtered candidate")
            result.append(letters)
        return result


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    rom = checked_rom(BACKUP.read_bytes())[:0x12C44C]
    ui = (BACKUP.parent / "ui.raw").read_bytes()
    require(hashlib.sha256(ui).hexdigest() == EXPECTED_OUTPUTS["ui.raw"], "ui.raw")
    preferred, filtered = tables(rom)
    original = Editor(rom, ui)
    original.cycle(preferred)
    compact = Editor(rom, ui, filtered)
    compact.cycle(tuple(MODES), check_symbols=True)
    compact.check_fields(preferred, tuple(MODES))
    masked = masked_table(rom)
    model = Editor(rom, ui, masked)
    for index, (mode, *_) in enumerate(ROW.iter_unpack(rom[DESCRIPTORS:END])):
        require(original.run(0x131BBC, mode) == model.run(0x131BBC, mode) == index,
                f"Index {index}")
    model.cycle(tuple(MODES), check_symbols=True)
    symbols = model.check_symbols()
    model.check_fields(preferred, preferred)
    print(f"V315. Исходный цикл # содержит {len(preferred)} режима.")
    print("В эмуляторе #", " -> ".join((*MODES.values(), MODES[3])))
    print(f"Таблица с масками ({len(masked)} байт) сохраняет все 40 индексов.")
    print("При маске поля 0x200 явный список из 32 режимов остаётся без изменений.")
    print(f"Сокращённая таблица ({len(filtered)} байта) оставляет 5 из этих 32 режимов.")
    print("Проверены 8 служебных режимов. Для пустого списка редактор возвращает ошибку.")
    for mode, start, step in ((3, 0xC5272, 28), (4, 0xC53C2, 28),
                              (0x120, 0xC72B2, 48), (0x121, 0xC74F2, 48)):
        keys = compact.key_rows(mode, start, step)
        require(keys == model.key_rows(mode, start, step), "Identical key candidates")
        require(keys[2].startswith(MODES[mode]) and keys[10:] == ["", ""], "Letters")
        print(f"{mode:#05x} {MODES[mode]} (0-9)", " | ".join(keys[:10]))
    print("Символы *", symbols[:-2], "пробел и перенос строки")
    print("Проверки пройдены в Unicorn. Изменений на телефоне и в образе нет.")


if __name__ == "__main__":
    main()
