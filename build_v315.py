"""Rebuild the V315 application for offline validation, with no device interface."""

import argparse
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from zipfile import ZipFile, ZipInfo

from inspect_i17 import BACKUP, BASE, EXPECTED, checked_rom
from maxbot_build import ENTRY as TLS_ENTRY
from maxbot_build import LCD_ENTRY, RADIO_CA, RADIO_EXECUTE, RADIO_OPEN, install_worker
from maxbot_resources import (
    FILTER_END,
    FILTER_START,
    LIBRARY,
    check,
    install_access_menu,
    repack,
    unpack,
    verify_resources,
)
from maxbot_space import EXT_START, place_extra, verify_extra
from menu_i17 import ROOT, UI_BASE, bl_target, menu, section
from profile_i17 import BUTTON_WORD, JAVA, MAXBOT, PROFILE, plan, preview_resources
from screens_v315 import install_screens, verify_screens
from test_alice import encode_blocks, undo_translation
from test_arm import DEFAULT_LLVM
from unpack_i17 import decode_alice, decode_dcm, decode_main, translate_calls

HERE = Path(__file__).resolve().parent
FIRST, END = 0xA000, 0x3AE038
PAGE, APP, LIMIT = 0xCFC6C, 0xCFD00, 0xD07D4
STREAM, MAP, DICT = 0x1CC0D8, 0x3977E4, 0x3AA298
ACCESS_SITES = {
    0x19B464: ("v315_access_menu", 0, "02f0e4ff"),
    0x16629C: ("v315_out_call", 4, "c5f788ed"),
    0x2318D8: ("v315_out_sms", 0x40, "fdf714f9"),
    0x210C84: ("v315_sim_label", 0x48, "06f02cfa"),
    0xF3154: ("v315_sim_icon", 0x50, "f0f77afd"),
    0x203466: ("v315_quiet_tick", 0x74, "57f714f9"),
    0x1DA930: ("v315_quiet_tick", 0x74, "7ff7affe"),
    0xD7F72: ("v315_quiet_tick", 0x74, "82f08efb"),
}
SITES = {
    0x2519CC: "call_initial",
    0x252152: "call_update",
    0xE0598: "sms_delivery",
    0xE7B9C: "v315_next_profile",
    0xE7D20: "v315_check_profiles",
    **{k: row[0] for k, row in ACCESS_SITES.items()},
}
POLICY_BYTES = 328
OUT = BACKUP.parent / "V315-lab"


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def compile_app(llvm=DEFAULT_LLVM, *, link_report=None):
    with tempfile.TemporaryDirectory() as work:

        def run(tool, *args):
            return subprocess.check_output([llvm / tool, *args], cwd=work, text=True)

        inputs = ("native/events.S", "native/v315.c", "whitelist.c", "v315.c", "maxbot/terminal.c")
        objects = []
        objects_by_name = {"native/maxbot.c": "maxbot_ui.o", "native/accounts.c": "accounts.o"}
        objects_by_name["native/access_school.c"] = "school.o"
        for obj in (
            "access",
            "access_store",
            "access_ui",
            "access_out",
            "access_cell",
            "access_admin",
            "access_book",
            "access_sim",
            "access_quiet",
        ):
            objects_by_name["native/" + obj + ".c"] = obj + ".o"
        for i, name in enumerate((*inputs, *objects_by_name)):
            obj = objects_by_name.get(name, f"part{i}.o")
            args = (
                []
                if name.endswith(".S")
                else [
                    "-ffreestanding",
                    "-fno-builtin",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fno-unwind-tables",
                    "-fno-asynchronous-unwind-tables",
                    "-Oz",
                ]
            )
            run(
                "clang",
                "--target=armv5te-none-eabi",
                "-mthumb",
                *args,
                "-c",
                HERE / name,
                "-o",
                obj,
            )
            objects.append(obj)
        flags = ["-Map=app.map"] if link_report is not None else []
        run("ld.lld", "-T", HERE / "native/layout.ld", *flags, *objects, "-o", "app.elf")
        if link_report is not None:
            link_report((Path(work) / "app.map").read_text(encoding="utf-8"))
        run("llvm-objcopy", "-O", "binary", "--only-section=.app", "app.elf", "app.raw")
        code = (Path(work) / "app.raw").read_bytes()
        run("llvm-objcopy", "-O", "binary", "--only-section=.extra", "app.elf", "extra.raw")
        extra = (Path(work) / "extra.raw").read_bytes()
        run("llvm-objcopy", "-O", "binary", "--only-section=.access", "app.elf", "access.raw")
        access = (Path(work) / "access.raw").read_bytes()
        run("llvm-objcopy", "-O", "binary", "--only-section=.school", "app.elf", "school.raw")
        school = (Path(work) / "school.raw").read_bytes()
        hooks = {row[0] for row in ACCESS_SITES.values()}
        hooks.update(
            (
                "access_load",
                "access_save",
                "access_matches",
                "access_voice",
                "access_sms",
                "access_from_book",
                "admin_load",
                "admin_save",
                "admin_status",
                "admin_reply",
                "book_export",
                "book_read",
                "quiet_load",
                "quiet_commit",
                "v315_quiet",
                "maxbot_policy",
            )
        )
        handlers = {"maxbot_enter", "maxbot_exchange"}
        data = {"v315_permissions", "v315_ps_start", "v315_ps_end"}
        names = {*SITES.values(), "maxbot_open", "maxbot_step", *data, *handlers, *hooks}
        symbols = {}
        for row in run("llvm-nm", "--defined-only", "app.elf").splitlines():
            parts = row.split()
            if len(parts) == 3 and parts[2] in names:
                address = int(parts[0], 16)
                start, size = (
                    (FILTER_START, len(access))
                    if parts[2] in hooks
                    else (EXT_START, len(extra))
                    if parts[2] in handlers
                    else (APP, len(code))
                )
                if parts[2] == "v315_ps_end":
                    check(address == BASE + APP + len(code), "End of carrier table")
                else:
                    check(BASE + start <= address < BASE + start + size, "Symbol range")
                symbols[parts[2]] = address | int(parts[2] not in data)
        check(symbols.keys() == names and len(code) <= LIMIT - APP, "Application size or symbols")
        check(
            0 < len(access) <= FILTER_END - FILTER_START
            and symbols["v315_permissions"] == BASE + 0xD02B4,
            "Settings layout",
        )
        return code, symbols, extra, access, school


def ps_sim_codes(image, symbols):
    """Validate the compiled carrier table, never copy device SIM data."""
    first, end = (symbols["v315_ps_" + k] - BASE for k in ("start", "end"))
    check(APP < first < end <= LIMIT and (end - first) % 20 == 0, "PS catalog bounds")
    codes = []
    for code, name, apn, login in struct.iter_unpack("<6s2xIII", image[first:end]):
        check(re.fullmatch(rb"250[0-9]{2}\0", code), "Expected exact RU PLMN")
        for ptr in (name, apn, login or apn):
            check(BASE + APP <= ptr < BASE + first, "Invalid carrier string")
        codes.append(code[:5].decode("ascii"))
    check(codes == sorted(set(codes)), "Duplicate or unsorted carrier table")
    return codes


def policy_table(entries=(), domestic_ru=False):
    check(isinstance(entries, (tuple, list)) and len(entries) <= 20, "Expected 0..20 contacts")
    check(isinstance(domestic_ru, bool), "Invalid domestic_ru")
    records = bytearray(struct.pack("<II", len(entries), domestic_ru))
    for entry in entries:
        check(
            isinstance(entry, str) and re.fullmatch(r"[1-9][0-9]{7,14}", entry),
            "Use 8..15 international digits without +, with each entry in quotes",
        )
        records.extend(entry.encode("ascii").ljust(16, b"\0"))
    check(len(set(entries)) == len(entries), "Duplicate contact")
    return bytes(records).ljust(POLICY_BYTES, b"\0")


def read_policy():
    # Optional input is restricted to one file inside the local private folder.
    config = BACKUP.parent / "trusted.json"
    if not config.exists():
        return policy_table()
    obj = json.loads(config.read_text(encoding="utf-8-sig"))
    check(isinstance(obj, dict) and set(obj) == {"numbers", "domestic_ru"}, "Invalid trusted.json")
    return policy_table(obj["numbers"], obj["domestic_ru"])


def place_app(rom, image, code, symbols, policy):
    # Page 15 holds exactly one asset: the retired JAVA shortcut. Replace
    # it with V315's own generic image and keep its page ID and raw length.
    check(
        struct.unpack_from("<II", rom, 0x8B838) == (BASE + PAGE, BASE + LIMIT),
        "Unexpected icon pages",
    )
    check(struct.unpack_from("<I", rom, 0x8BB44) == (0xB00003C1,), "JAVA image reference")
    length, compressed = struct.unpack_from(">HH", rom, PAGE)
    original = rom[PAGE + 4 : PAGE + 4 + compressed]
    decoded = unpack(original)
    check(
        len(decoded) == length == 3040 and int.from_bytes(decoded[:4], "big") == length - 4,
        "Expected single image",
    )
    icon = rom[0xD8DDC:0xD8E30]
    check(icon[:5] == b"\x28\x01\x4c\0\0", "Placeholder asset")
    page = repack(original, decoded[:4] + icon.ljust(length - 4, b"\0"))
    check(PAGE + 4 + len(page) <= APP, "Icon overlaps application")
    area = bytearray((struct.pack(">HH", length, len(page)) + page).ljust(APP - PAGE, b"\0"))
    at = symbols["v315_permissions"] - BASE - APP
    check(
        code[at : at + POLICY_BYTES] == bytes(POLICY_BYTES) and len(policy) == POLICY_BYTES,
        "Expected reserved list",
    )
    area.extend(code[:at] + policy + code[at + POLICY_BYTES :])
    check(len(area) <= LIMIT - PAGE, "Application too large")
    image[PAGE:LIMIT] = area.ljust(LIMIT - PAGE, b"\0")


def thumb_bl(site, absolute):
    delta = (absolute & ~1) - (UI_BASE + site + 4)
    check(absolute & 1 and not delta & 1 and -(1 << 22) <= delta < (1 << 22), "Thumb range")
    return struct.pack("<HH", 0xF000 | ((delta >> 12) & 0x7FF), 0xF800 | ((delta >> 1) & 0x7FF))


def link_ui(symbols):
    ui = bytearray(section("ui.raw"))
    check(
        ui[0x166290:0x166298] == bytes.fromhex("f0b50c00012597b0")
        and ui[0x1664DA:0x1664DE] == bytes.fromhex("17b0f0bd"),
        "Dialer frame changed",
    )
    for site, name in SITES.items():
        if site in ACCESS_SITES:
            _, offset, original = ACCESS_SITES[site]
            check(
                ui[site : site + 4] == bytes.fromhex(original)
                and symbols[name] == BASE + FILTER_START + offset + 1,
                "Call settings linkage",
            )
        elif name == "sms_delivery":
            check(ui[site : site + 4] == bytes.fromhex("38 7e 40 28"), "SMS site")
        elif name == "v315_next_profile":
            check(
                bl_target(ui, site) == 0xEAFDC and symbols[name] == BASE + 0xD0401,
                "V315 account iterator or hook address",
            )
            check(
                ui[0xE7B38:0xE7B40] == bytes.fromhex("70 b5 ff b0 8f b0 02 20"),
                "V315 account scratch frame",
            )
        elif name == "v315_check_profiles":
            check(
                bl_target(ui, site) == 0xE7C04 and symbols[name] == BASE + 0xD0405,
                "V315 profile refresh or hook address",
            )
        else:
            check(bl_target(ui, site) == 0x252478, "Call site")
        ui[site : site + 4] = thumb_bl(site, symbols[name])
        check(UI_BASE + bl_target(ui, site) + 1 == symbols[name], "Linked destination")
    check(struct.unpack_from("<I", ui, BUTTON_WORD)[0] == UI_BASE + 0x18CEFD, "MAX Bot slot")
    struct.pack_into("<I", ui, BUTTON_WORD, symbols["maxbot_open"])
    check(struct.unpack_from("<I", ui, 0x189D5C)[0] == UI_BASE + 0x18CBD9, "Multimedia shortcut")
    struct.pack_into("<I", ui, 0x189D5C, symbols["radio_open"])
    # Retire only the Facebook URL occupying this shortcut's private literal.
    url = "http://m.facebook.com\0".encode("utf-16le")
    check(ui[0x18CF08 : 0x18CF08 + len(url)] == url, "Shortcut literal")
    # Empty string followed by padding. With this dictionary each tab
    # takes eight more bits than NUL, retaining the original 49-byte half.
    padding = ("\0" + "\t" * 16).encode("utf-16le").ljust(len(url), b"\0")
    ui[0x18CF08 : 0x18CF08 + len(url)] = padding
    return bytes(ui)


def pack_ui(rom, image, ui):
    original = section("alice.raw")
    data = undo_translation(ui, original[len(ui) :])
    check(translate_calls(data) == ui, "Translated calls")
    widths = struct.unpack_from("<7H", rom, 0x1CC0B0 + 20)
    count = sum(1 << n for n in widths)
    table = struct.unpack_from(f"<{count}H", rom, DICT)
    payload, mapping = encode_blocks(data, widths, table, STREAM)
    check(len(payload) <= MAP - STREAM and len(mapping) == DICT - MAP, "ALICE capacity")
    check(mapping == rom[MAP:DICT], "ALICE block offsets or half lengths changed")
    image[STREAM : STREAM + len(payload)] = payload
    return MAP - STREAM - len(payload)


@dataclass(frozen=True)
class Build:
    rom: bytes
    ui: bytes
    main: bytes
    symbols: dict
    manifest: dict


def assemble(llvm=DEFAULT_LLVM, policy=None):
    rom = checked_rom(BACKUP.read_bytes())
    profile = json.loads(PROFILE.read_text(encoding="utf-8")) if PROFILE.exists() else plan(rom)
    image = preview_resources(rom, profile)
    code, symbols, extra, access, school = compile_app(llvm)
    if policy is None:
        policy = read_policy()
    place_app(rom, image, code, symbols, policy)
    worker = install_worker(image, llvm)
    check(
        struct.unpack_from("<II", image, 0xC1908) == (BASE + 0x11DA33, UI_BASE + 0x714E1)
        and image[0x11DA33:0x11DA3D] == b"AT%CUSTOM\0",
        "Unexpected V315 AT%CUSTOM entry",
    )
    struct.pack_into("<I", image, 0xC190C, LCD_ENTRY)
    image[FILTER_START:FILTER_END] = access.ljust(FILTER_END - FILTER_START, b"\0")
    install_access_menu(image)
    check(0 < len(school) <= 0xE10 and not any(image[0x10A100:0x10AF60]), "School menu space")
    image[0x10A100 : 0x10A100 + len(school)] = school
    install_screens(rom, image)
    symbols["max_execute"] = TLS_ENTRY
    symbols["radio_open"] = RADIO_OPEN
    symbols["radio_execute"] = RADIO_EXECUTE
    linked = link_ui(symbols)
    free_extra = place_extra(rom, image, linked, extra)
    spare = pack_ui(rom, image, linked)
    image = bytes(image)
    check(len(image) == len(rom) == END and image[:FIRST] == rom[:FIRST], "Application region")
    verify_extra(rom, image, linked, extra)
    check(image[DICT:] == rom[DICT:], "Unexpected change outside application")
    ui = translate_calls(decode_alice(image))
    check(ui == linked, "ALICE round trip")
    main = decode_main(image, ui, LIBRARY)
    check(main == section("main.raw"), "Original ZIMAGE depends on a changed dictionary entry")
    check(dict(decode_dcm(image)) == dict(decode_dcm(rom)), "DCM content changed")
    verify_resources(rom, image, access=True)
    verify_screens(rom, image)
    ids = menu(image, ROOT)[2]
    check(len(ids) == 9 and ids[-1] == MAXBOT and JAVA not in ids, "Root menu")
    manifest = {
        "format": "i17-v315-offline-app-1",
        "target": "Unicorn / ARMv5TE",
        "flashable": False,
        "source_sha256": EXPECTED,
        "start": FIRST,
        "end": END,
        "app_sha256": digest(image[FIRST:]),
        "ui_sha256": digest(ui),
        "main_sha256": digest(main),
        "symbols": symbols,
        "native_bytes": len(code),
        "free_native_bytes": LIMIT - APP - len(code),
        "free_alice_bytes": spare,
        "ps_sim_codes": ps_sim_codes(image, symbols),
        "filter_configured": bool(struct.unpack_from("<I", policy)[0]),
        "screens": {"power_on": ["Привет!", "x-crm.in"], "power_off": ["Пока"]},
        "screenshot": {
            "command": "AT%CUSTOM=I17",
            "size": [160, 128],
            "format": "RGB565 LE",
            "start": "local menu only",
            "seconds": 120,
        },
        "single_sim": {"idle": "hide-empty-slot", "signal": "hide-empty-slot"},
        "quiet_hours": {
            "default": False,
            "profile": 2,
            "days": 31,
            "local_time": True,
            "menu_bytes": len(school),
        },
        "radio": {
            "entry": RADIO_OPEN,
            "transport": RADIO_EXECUTE,
            "capacity": 10,
            "presets": [
                "https://gpm.hostingradio.ru/detifm32.aacp",
                "https://nashe1.hostingradio.ru/rock-64.mp3",
            ],
            "nominal_kbps": [32, 64],
            "requires_pc": False,
            "storage": "internal",
            "default_utc_hours": 3,
            "ca_sha256": RADIO_CA,
            "downgrade": False,
            "formats": ["MP3", "AAC-ADTS"],
            "limit_bytes": 32 * 1024 * 1024,
            "hardware_verified": False,
        },
        "phonebook": {
            "format": "vCard 3.0",
            "source": "phone",
            "storage": "microSD",
            "import": "IMPORT.VCF",
            "export": "BOOK01.VCF-BOOK99.VCF",
            "confirm": "new-contact",
        },
        "administrators": {
            "default": False,
            "command": "координаты",
            "response": "SMS",
            "source": "GSM",
            "card": "I17GSM.BIN",
            "storage": "microSD",
        },
        "access": {
            "settings": "on-device",
            "modes": ["off", "list", "contacts"],
            "outgoing": ["voice", "sms"],
            "outgoing_default": False,
            "capacity": 20,
            "bytes": len(access),
            "free_bytes": FILTER_END - FILTER_START - len(access),
        },
        "extra_bytes": len(extra),
        "free_extra_bytes": free_extra,
        "application": "МАКС БОТ",
        "maxbot": worker,
        "browser_bookmarks": ["http://google.com"],
        "languages": ["ru", "en"],
        "language_fallback": "en",
    }
    return Build(image, ui, main, symbols, manifest)


def bundle(build, *, check_only=False):
    # Exclude both startup stages and everything after the application.
    # Never overwrite an earlier build or extract paths from a supplied ZIP.
    path = OUT / (build.manifest["app_sha256"][:16] + ".zip")
    content = {
        "application.region": build.rom[FIRST:],
        "manifest.json": json.dumps(build.manifest, sort_keys=True, indent=2).encode(),
    }
    if not check_only and not path.exists():
        OUT.mkdir(exist_ok=True)
        with ZipFile(path, "x") as archive:
            for name, blob in content.items():
                archive.writestr(ZipInfo(name), blob)
    with ZipFile(path) as archive:
        check(archive.namelist() == list(content), "Archive contents")
        for name, expected in content.items():
            check(
                archive.getinfo(name).file_size == len(expected) and archive.read(name) == expected,
                "Stored build differs",
            )
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Reproduce existing package in RAM")
    parser.add_argument("--llvm-dir", type=Path, default=DEFAULT_LLVM)
    options = parser.parse_args()
    build = assemble(options.llvm_dir.resolve())
    print(json.dumps(build.manifest, indent=2))
    print(bundle(build, check_only=options.check))
