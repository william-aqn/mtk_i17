"""Reversible resource edits for the offline V315 model. No flash image or device I/O."""

import argparse
import json
import struct
import sys

from inspect_i17 import BACKUP, EXPECTED, checked_rom
from maxbot_resources import TITLE, ICON, icon_change, languages, bookmarks, verify_resources
from input_i17 import DESCRIPTORS, MODES, ROW, SERVICE, Editor, tables
from menu_clean import ENTRY, ROOT, build, descriptor, icon_map, pack, read_ids
from menu_i17 import menu, section, UI_BASE


PROFILE = BACKUP.parent / "maxbot_menu_v315.json"
HEADER = 0x930E0
MAXBOT, JAVA = 0xBCEC, 0xBCEB
BUTTON_WORD = 0x18A3B0


def check(ok, label):
    if not ok:
        raise ValueError(label)


def maxbot_root(rom):
    original, _, _ = build()
    check(rom[HEADER:HEADER + ENTRY.size] == original[:ENTRY.size], "Root descriptor")
    keys = read_ids(original)
    check(keys[-2:] == (MAXBOT, JAVA), "Unexpected shortcut order")
    return pack(original[:ENTRY.size], keys[:-1])


def plan(rom):
    root = maxbot_root(rom)
    check(ENTRY.unpack(descriptor(rom, MAXBOT))[3:5] == (TITLE, ICON)
          and icon_map(rom)[MAXBOT] == ICON, "MAX BOT slot resources")
    _, compact = tables(rom)
    modes = [row[0] for row in ROW.iter_unpack(compact)]
    check(modes[:5] == list(MODES) and set(modes[5:-1]) == set(SERVICE)
          and modes[-1] == 0x19F and len(modes) == 14, "Mode table")
    changes = []
    for label, offset, updated in (
        ("main_menu_count", HEADER + 2, root[2:4]),
        ("input_mode_table", DESCRIPTORS, compact),
        *languages(rom),
        bookmarks(rom),
        icon_change(rom),
    ):
        changes.append(dict(name=label, offset=hex(offset),
                            original=rom[offset:offset + len(updated)].hex(),
                            preview=updated.hex()))
    ui = section("ui.raw")
    callback, = struct.unpack_from("<I", ui, BUTTON_WORD)
    check(callback == UI_BASE + 0x18CEFD, "Original shortcut action")
    return {"format": "i17-maxbot-preview-v1", "source_sha256": EXPECTED,
            "launch": {"item": MAXBOT, "ui_word": BUTTON_WORD, "before": callback,
                       "symbol": "maxbot_open", "source": "native/maxbot.c"},
            "changes": changes}


def preview_resources(rom, document):
    # Never accept arbitrary offsets or bytes from a file, even inside private/.
    check(document == plan(rom), "Profile differs from locally derived resources")
    preview = bytearray(rom)
    for change in document["changes"]:
        pos = int(change["offset"], 16)
        new = bytes.fromhex(change["preview"])
        preview[pos:pos + len(new)] = new
    check(menu(preview, ROOT)[2] == read_ids(maxbot_root(rom)), "Main menu")
    check(len(preview) == len(rom), "Resource length")
    verify_resources(rom, preview)
    return preview


def verify(rom, document):
    preview = preview_resources(rom, document)
    # The original pointer still references the ROM table. Test its early
    # sentinel with all the old trailing bytes left in place.
    ui = section("ui.raw")
    editor = Editor(bytes(preview[:0x12C44C]), ui)
    editor.cycle(tuple(MODES), check_symbols=True)
    editor.check_fields(tables(rom)[0], tuple(MODES))
    changed = sum(a != b for a, b in zip(preview, rom))
    for change in reversed(document["changes"]):
        pos = int(change["offset"], 16)
        old = bytes.fromhex(change["original"])
        preview[pos:pos + len(old)] = old
    check(preview == rom, "Undo")
    return changed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Validate the saved file only")
    args = parser.parse_args()
    rom = checked_rom(BACKUP.read_bytes())
    if not args.check and not PROFILE.exists():
        document = plan(rom)
        verify(rom, document)
        with PROFILE.open("x", encoding="utf-8") as file:
            json.dump(document, file, indent=2)
            file.write("\n")
    document = json.loads(PROFILE.read_text(encoding="utf-8"))
    changed = verify(rom, document)
    print(f"{PROFILE.name}: {len(document['changes'])} resources, {changed} differing bytes, undo verified.")
    print("9 main menu IDs. МАКС БОТ -> maxbot_open. # ABC -> abc -> АБВ -> абв -> 123. * 36 symbols.")
    print("The callback is resolved only in the ARM simulator. No device writes.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, struct.error) as error:
        sys.exit(f"Profile verification failed: {error}")
