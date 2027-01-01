"""V315. Опыт с сокращённым User-Agent штатного браузера, только в памяти.

python -B privacy_v315.py

Сравниваем штатное значение, запись 0x29 и альтернативный профиль.
Пересборка с пустой политикой и обратная проверка не создают файла прошивки
или архива. Сборщик использует временный каталог для компиляции кода.
Устройства, сеть и реальные настройки пользователя не используются.
"""

import struct
import sys

sys.dont_write_bytecode = True

from build_v315 import DICT, MAP, STREAM, assemble, pack_ui, policy_table
from check_sms import UI, call_target, require, section
from maxbot_resources import LIBRARY
from inspect_i17 import BACKUP, BASE, checked_rom
from test_v315_http import STACK, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP, V315HTTP
from unpack_i17 import decode_alice, decode_dcm, decode_main, translate_calls

HALF = 0x1C8480
SOURCE, EXIT = 0x1C848A, 0x1C8496
LITERAL, EPILOGUE = 0x1C8594, 0x1C8574
SHORT = b"WAP Browser/MAUI "  # В штатном литерале есть конечный пробел.
ALT = b"Alternate-Agent"
ORIGINAL = (
    b"ExamplePhone (MRE/3.1.00(8);MAUI/;BDATE/;LCD/160128;CHIP/MT6261;"
    b"KEY/Normal;TOUCH/0;CAMERA/1;SENSOR/0;DEV/ExamplePhone;WAP Browser/MAUI ())"
    b"  Release/ WAP Browser/MAUI Profile/  Q03C1-2.40 SampleProfile"
)


def _check_instructions(ui):
    # BL getter; MOVS r1,r0; LDR r0,[sp,#0x110]; BL strcat; LDR r0,[sp,#0x110].
    require(
        ui[SOURCE : EXIT + 2] == bytes.fromhex("0c f0 37 fb 01 00 44 98 5d f4 c8 ff 44 98"),
        "Unexpected V315 builder",
    )
    require(call_target(ui, SOURCE) == 0x1D4AFD, "Unexpected model getter")
    require(UI + call_target(ui, 0x1C8492) == BASE + 0x62C27, "Unexpected string append")
    require(ui[LITERAL : LITERAL + len(SHORT) + 1] == SHORT + b"\0", "Unexpected MAUI literal")
    require(ui[EPILOGUE : EPILOGUE + 4] == bytes.fromhex("45 b0 f0 bd"), "Unexpected return")
    for site, target in (
        (0x1BF624, 0x1C8471),
        (0x1C84A4, 0x1DBC69),
        (0x1C8568, 0x1D4B15),
        (0x1CA104, 0x14AA7F),
        (0x1CA118, 0x140DFD),
        (0x1CA126, 0x14AA7F),
        (0x1CA132, 0x1D7821),
        (0x1CA13C, 0x140DFD),
    ):
        require(call_target(ui, site) == target, f"Unexpected UI+{site:#x} call")


def _trial(ui):
    _check_instructions(ui)
    trial = bytearray(ui)
    # ADR r0, literal; MOVS r0,r0. Оставить штатное копирование и выйти.
    struct.pack_into("<HH", trial, SOURCE, 0xA042, 0x0000)
    struct.pack_into("<H", trial, EXIT, 0xE06D)
    adr = struct.unpack_from("<H", trial, SOURCE)[0]
    branch = struct.unpack_from("<H", trial, EXIT)[0]
    require(((SOURCE + 4) & ~3) + 4 * (adr & 0xFF) == LITERAL, "ADR destination")
    require(EXIT + 4 + 2 * (branch & 0x7FF) == EPILOGUE, "Branch destination")
    return bytes(trial)


def _bits(rom, data):
    widths = struct.unpack_from("<7H", rom, 0x1CC0B0 + 20)
    length = sum(1 << width for width in widths)
    table = iter(struct.unpack_from(f"<{length}H", rom, DICT))
    costs = {next(table): width + 3 for width in widths for _ in range(1 << width)}
    return sum(costs.get(word, 19) for word in struct.unpack_from("<32H", data, HALF))


def _text(v, ptr):
    require(0x10000 <= ptr < 0x1FE00, "Expected emulated string")
    value, zero, _ = bytes(v.cpu.mem_read(ptr, 513)).partition(b"\0")
    require(zero, "Unterminated User-Agent")
    return value


def check_browser(ui, expected, *, alternate=False, enabled=False):
    """Проверить значение при создании строки, настройке профиля и заполнении заголовка."""
    v = V315HTTP()
    v.cpu.mem_write(UI + HALF, bytes(ui[HALF : HALF + 64]))
    v.cpu.mem_write(0xF0086574, b"ExamplePhone\0")
    v.cpu.mem_write(0x13400, b"SampleProfile\0")
    v.stub[UI + 0x1D4B14] = lambda: 0x13400
    v.stub[UI + 0x113C1C] = lambda: 0
    v._run(0x1BF61C)
    default = v._word(0xF018F72C)
    require(_text(v, default) == expected, "Unexpected generated User-Agent")

    v._run(0x108CD8, 4, 0x13600, 0x13604)
    require(v._word(0x13600) == default, "Browser setting 4")
    profile = 0x13700
    v._put(0xF015719C, profile)
    v._put(profile + 4, 9)
    v._run(0x1164B8, 4, v._word(0x13604), default)
    active = v._run(0x14AA7E, 9, 8)
    require(
        active == v._word(profile + 0x6C) and _text(v, active) == expected,
        "Unexpected default profile",
    )
    if alternate:
        v.cpu.mem_write(0x13500, ALT + b"\0")
        v._run(0x1164B8, 29, 0, 0x13500)
        value = v._run(0x14AA7E, 9, 9)
        require(
            value == v._word(profile + 0x70) and _text(v, value) == ALT,
            "Unexpected alternate profile",
        )

    # Остановить выполнение непосредственно после выбора строки и создания поля 0x29.
    request, options = 0x13900, 0x13B00
    v._put(request + 8, 9)
    v._put(request + 0x18, options)
    v._put(options + 0x0C, 0x10 if enabled else 0)
    cpu = v.cpu
    cpu.reg_write(UC_ARM_REG_R0, request)
    cpu.reg_write(UC_ARM_REG_SP, STACK)
    cpu.emu_start(UI + 0x1CA0D5, UI + 0x1CA140, count=50000)
    require(cpu.reg_read(UC_ARM_REG_PC) == UI + 0x1CA140, "Browser header stop")
    headers = v._word(cpu.reg_read(UC_ARM_REG_SP) + 0x3C)
    require(v._word(headers + 4) == 1, "Expected one header at this stage")
    entry = v._word(headers + 12)
    require(v._word(entry) == 0x29, "Expected User-Agent")
    actual = _text(v, v._word(entry + 8))
    require(actual == (ALT if alternate and enabled else expected), "Incorrect User-Agent override")


def selftest():
    rom = checked_rom(BACKUP.read_bytes())
    original = section("ui.raw")
    _check_instructions(original)
    require(
        rom[0x11E539:0x11E544] == b"user-agent\0"
        and struct.unpack_from("<II", rom, 0x10CA98) == (BASE + 0x11E539, 0x29),
        "Header table",
    )
    build = assemble(policy=policy_table())
    trial = _trial(build.ui)
    require(build.ui[HALF : HALF + 64] == original[HALF : HALF + 64], "Original builder mismatch")
    image = bytearray(build.rom)
    free = pack_ui(rom, image, trial)
    image = bytes(image)
    require(image[MAP:DICT] == build.rom[MAP:DICT] == rom[MAP:DICT], "ALICE map")
    require(image[DICT:] == build.rom[DICT:] == rom[DICT:], "ALICE dictionary")
    tag = struct.unpack_from("<I", rom, MAP + 4 * (HALF // 128))[0]
    start, size = tag & 0xFFFFFF, 13 + (tag >> 26)
    require(
        HALF % 128 == 0 and STREAM <= start and size == 56 and start + size <= MAP,
        "Expected first ALICE half",
    )
    require(
        image[:start] == build.rom[:start] and image[start + size :] == build.rom[start + size :],
        "Unexpected change outside ALICE half",
    )
    changed = sum(
        a != b for a, b in zip(image[start : start + size], build.rom[start : start + size])
    )
    before, after = decode_alice(build.rom), decode_alice(image)
    require((_bits(rom, before), _bits(rom, after)) == (446, 444), "ALICE half lengths")
    require(translate_calls(before) == build.ui and translate_calls(after) == trial, "ALICE decode")
    require(decode_main(image, trial, LIBRARY) == build.main == section("main.raw"), "ZIMAGE")
    require(dict(decode_dcm(image)) == dict(decode_dcm(rom)), "DCM")
    print(
        f"ALICE 446 -> 444 bits, {size} bytes, changed {changed}, free {free}. Map, ZIMAGE, DCM: OK"
    )

    for ui, expected in ((original, ORIGINAL), (trial, SHORT)):
        for alternate in (False, True):
            for enabled in (False, True):
                check_browser(ui, expected, alternate=alternate, enabled=enabled)
    print(
        f"User-Agent {len(ORIGINAL)} -> {len(SHORT)} bytes. Alternate profile still overrides: OK"
    )

    restored = bytearray(translate_calls(after))
    restored[SOURCE : SOURCE + 4] = original[SOURCE : SOURCE + 4]
    restored[EXIT : EXIT + 2] = original[EXIT : EXIT + 2]
    require(restored == build.ui, "Restored UI")
    rebuilt = bytearray(image)
    pack_ui(rom, rebuilt, bytes(restored))
    require(rebuilt == build.rom, "Restored application")
    print("Byte-for-byte restoration in memory: OK")


if __name__ == "__main__":
    selftest()
