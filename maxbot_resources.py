"""V315 common label and menu glyph for the MAX BOT application."""

import ctypes as ct
import lzma
import struct
import sys
from pathlib import Path

from inspect_i17 import BASE
from menu_i17 import label_reader

TITLE, ICON = 0xBCF9, 0xBD06
LIBRARY = Path(r"C:\Program Files\Git\mingw64\bin\liblzma-5.dll")
GLYPH = Path(__file__).resolve().parent / "maxbot/maxbot.gif"


def check(ok, label):
    if not ok:
        raise ValueError(label)


def unpack(stream):
    return lzma.decompress(stream, format=lzma.FORMAT_ALONE, memlimit=16 << 20)


def repack(original, data):
    """Keep the original known output length and omit the LZMA end marker."""
    check(
        sys.byteorder == "little" and ct.sizeof(ct.c_void_p) == 8,
        "V315 encoder needs 64-bit little-endian liblzma",
    )
    check(struct.unpack_from("<BIQ", original) == (0x5C, 1 << 22, len(data)), "LZMA header")
    lib = ct.CDLL(str(LIBRARY.resolve(strict=True)))
    lib.lzma_version_number.restype = ct.c_uint32
    check(lib.lzma_version_number() >= 50040002, "liblzma 5.4 or newer required")
    opts = ct.create_string_buffer(256)
    lib.lzma_lzma_preset.argtypes = [ct.c_void_p, ct.c_uint32]
    lib.lzma_lzma_preset.restype = ct.c_ubyte
    check(not lib.lzma_lzma_preset(opts, 9), "LZMA preset")
    struct.pack_into("<I", opts, 0, 1 << 22)
    struct.pack_into("<7I", opts, 20, 2, 0, 2, 2, 273, 20, 0)
    filters = struct.pack("<4Q", 0x4000000000000002, ct.addressof(opts), 0xFFFFFFFFFFFFFFFF, 0)
    encode = lib.lzma_raw_buffer_encode
    encode.argtypes = (
        ct.c_void_p,
        ct.c_void_p,
        ct.c_void_p,
        ct.c_size_t,
        ct.c_void_p,
        ct.POINTER(ct.c_size_t),
        ct.c_size_t,
    )
    out = ct.create_string_buffer(len(original) - 13)
    at = ct.c_size_t()
    result = encode(filters, None, data, len(data), out, ct.byref(at), len(out))
    check(result == 0, f"Could not fit resource into original slot ({result})")
    stream = original[:13] + out.raw[: at.value]
    check(unpack(stream) == data, "Resource round trip")
    return stream


# V315 has 17 language descriptors, two common dictionaries and separate
# offset tables. The last local string length determines shared string IDs.
DIR, STRIDE = 0x93738, 48
EN, RU, LAST = 0, 11, 16
TLS_START, TLS_END, LANG_END = 0xDAA20, 0x102A20, 0x10AF61
FILTER_START = 0xFC000
FILTER_END = TLS_END - 28
ACCESS_TEXT = {
    0x93960: ("Не принимать звонки от неизвестных абонентов", "Белый список"),
    0x93A80: ("Reject unknown callers", "Whitelist"),
}
# V315's unused download placeholder 0x12CF has exactly 14 UTF-16 units
# in both dictionaries. The offsets and the lengths of its neighbours survive.
ADMIN_TEXT = {
    0x93960: ("(Не загружено)", "Администраторы"),
    0x93A80: ("(Not download)", "Administrators"),
}
ADMIN_MENU = 0x97F7
ADMIN_TITLE = 0x12CF
BOOK_MENU, BOOK_TITLE = 0x657F, 0x6E01
ACCESS_MENU = 0x9582
RADIO_MENU, RADIO_TITLE = 0xBCEB, 0xBCF8
SCHOOL_MENU, SCHOOL_TITLE = 0x202D, 0x97DB
SCHOOL_TEXT = {
    0x93960: ("Входящий вызов SIM4", "Тишина в школе"),
    0x93A80: ("SIM 4 Ringtone", "Quiet hours"),
}
ADVANCED = (0x911D, ACCESS_MENU, ADMIN_MENU, BOOK_MENU, SCHOOL_MENU, 0x911A)
MEDIA = (0x8387, 0x85CF, 0xB472, 0xB27C, 0x898F, 0x8726, 0x8853, RADIO_MENU)
BOOK, COUNT, SIZE = 0x69609, 10, 0xAC
URL = b"http://google.com"
GOOGLE = struct.pack("<H41s129s", 0, b"Google", URL)
EMPTY = b"\1" + bytes(SIZE - 1)


def bookmarks(rom):
    check(
        struct.unpack_from("<II", rom, 0x12B278) == (SIZE * COUNT, BASE + BOOK)
        and struct.unpack_from("<I", rom, 0x69CF0)[0] == BASE + BOOK,
        "Browser bookmark descriptors",
    )
    rows = [rom[BOOK + SIZE * i : BOOK + SIZE * (i + 1)] for i in range(COUNT)]
    check(
        [row[:2] for row in rows[:7]] == [bytes(2)] * 7 and rows[7:] == [EMPTY] * 3,
        "Factory bookmark flags",
    )
    check(
        rows[0][2:8] == b"Yahoo\0" and rows[6][43:].startswith(b"http://www.google.com/"),
        "Unexpected bookmark order",
    )
    return "browser_bookmarks", BOOK, GOOGLE + EMPTY * (COUNT - 1)


def languages(rom):
    """Keep EN / RU. Use EN for pre-existing locale IDs and preserve shared-index bias."""
    packed = bytearray(LANG_END - TLS_END)
    directory = bytearray(rom[DIR:0x93AC8])
    cursor = 0

    def resource(at):
        origin, size, count = struct.unpack_from("<III", rom, at)
        start = origin - BASE
        check(0xD9D40 <= start < LANG_END and start + count <= LANG_END, "Language source")
        data = rom[start : start + count]
        check(len(unpack(data)) == size, "Language data")
        return data

    def store(data):
        nonlocal cursor
        size = len(unpack(data))
        count = len(data)
        check(cursor + count <= len(packed), "Translations exceed reserved space")
        desc = struct.pack("<III", BASE + TLS_END + cursor, size, count)
        packed[cursor : cursor + count] = data
        cursor = (cursor + count + 3) & ~3
        return desc

    def point(pos, desc):
        directory[pos - DIR : pos - DIR + 12] = desc

    en = resource(0x93750)
    en_descr = store(en)
    check(
        struct.unpack_from("<III", rom, 0x9375C) == (BASE + 0xD9D40, 3628, 3296),
        "English index is below the available ROM area",
    )
    ru_descr = store(resource(0x93960))
    ru_index = store(resource(0x9396C))
    # Keep the original highest unpacked size even in the final fallback
    # slot. Every offset still refers to English text or to the shared pool.
    longest = len(unpack(resource(0x93A50)))
    check(longest == 63468 and len(unpack(en)) == 2712, "Shared string boundary")
    padded = unpack(en).ljust(longest, b"\0")
    last_descr = store(repack(en[:5] + struct.pack("<Q", longest) + bytes(3072), padded))
    for slot in range(LAST + 1):
        pos = DIR + slot * STRIDE
        check(
            struct.unpack_from("<I", rom, pos)[0] == 0xF0135854
            and struct.unpack_from("<I", rom, pos + 16)[0] == BASE + 0x9325E,
            "Language header",
        )
        if slot == RU:
            point(pos + 24, ru_descr)
            point(pos + 36, ru_index)
        else:
            directory[pos - DIR : pos - DIR + STRIDE] = rom[DIR : DIR + STRIDE]
            point(pos + 24, last_descr if slot == LAST else en_descr)
            if slot == LAST:
                struct.pack_into("<I", directory, pos - DIR + 8, 0xF0135854 + longest)

    point(0x93A80, store(resource(0x93A80)))
    offsets = resource(0x93ABC)
    point(0x93ABC, store(offsets))
    original = resource(0x93AB0)
    old = "Facebook\0".encode("utf-16le")
    new = "МАКС БОТ\0".encode("utf-16le")
    labels = unpack(original)
    check(len(old) == len(new) and labels.endswith(old), "Menu title size")
    end = (len(labels) - len(old)) // 2
    check(
        [i for i, (v,) in enumerate(struct.iter_unpack("<H", unpack(offsets))) if v >= end]
        == [687],
        "Shared menu label references",
    )
    point(0x93AB0, store(repack(original + bytes(128), labels[: -len(old)] + new)))
    return (
        ("language_directory", DIR, bytes(directory)),
        ("language_blocks", TLS_END, bytes(packed)),
    )


def access_text(data, entry):
    """Keep block sizes. Only the two Russian pointers to Torch Light move."""
    flashlight = 18810 + len("Белый список") + 1
    if entry == 0x9396C:
        # 0x3536 and 0xBCDE share English text. Keep English intact.
        index = bytearray(data)
        for at in (1322, 3566):
            check(struct.unpack_from("<H", index, at)[0] == 31895, "Torch Light reference")
            struct.pack_into("<H", index, at, flashlight)
        return bytes(index)
    for pair in (ACCESS_TEXT[entry], ADMIN_TEXT[entry], SCHOOL_TEXT[entry]):
        original, title = (s.encode("utf-16le") for s in pair)
        check(
            len(title) <= len(original) and data.count(original + b"\0\0") == 1,
            "Expected unique V315 string",
        )
        data = data.replace(original + b"\0\0", title.ljust(len(original) + 2, b"\0"), 1)
    if entry == 0x93960:
        # Reuse the zero padding from the shortened whitelist label.
        start = 2 * flashlight
        torch = "Фонарик\0".encode("utf-16le")
        check(not any(data[start : start + len(torch)]), "Russian label space")
        data = data[:start] + torch + data[start + len(torch) :]
    return data


def radio_labels(pos, data):
    """Make room for the label in the common pool without resizing RAM.
    V315 already holds identical suffixes of PS config and Vodafone elsewhere.
    The three original labels must still decode byte for byte in all locales."""
    if pos == 0x93ABC:
        index = bytearray(data)
        for key, source, target in (
            (68, 471, 447),
            (69, 481, 1492),
            (168, 1492, 3464),
            (686, 5615, 471),
        ):
            check(struct.unpack_from("<H", index, key * 2)[0] == source, "Radio index")
            struct.pack_into("<H", index, key * 2, target)
        return bytes(index)
    check(pos == 0x93AB0, "Radio dictionary")
    text = data.decode("utf-16le")
    check(
        text[471:490] == "PS config\0USB port\0"
        and text[447:457] == "PS config\0"
        and text[1492:1501] == text[3464:3473] == "Vodafone\0"
        and text[5615:5620] == "JAVA\0",
        "Shared title space",
    )
    text = (
        text[:471]
        + "Интернет-радио".ljust(19, "\0")
        + text[490:1492]
        + text[481:490]
        + text[1501:5615]
        + "\0" * 5
        + text[5620:]
    )
    return text.encode("utf-16le")


def install_radio_menu(image):
    check(
        struct.unpack_from("<4H2I", image, 0x92FC0)
        == (0xBCED, 7, 0xC80, 0xBCD9, 0xBCED, BASE + 0x8FCE4)
        and struct.unpack_from("<7H", image, 0x8FCE4) == MEDIA[:-1],
        "V315 multimedia children",
    )
    struct.pack_into(
        "<4H2I", image, 0x92FC0, 0xBCED, 8, 0xC80, 0xBCD9, 0xBCED, BASE + FILTER_END + 12
    )
    struct.pack_into("<8H", image, FILTER_END + 12, *MEDIA)
    struct.pack_into("<4H2I", image, 0x930C0, 0xBCDB, 0, 0xB80, RADIO_TITLE, 0, 0)
    # These are the last two compressed blocks. Grow them only into the
    # existing padding, keep both uncompressed sizes and align the pointers.
    start = struct.unpack_from("<I", image, 0x93ABC)[0] - BASE
    check(start == 0x1090EC, "Expected common labels")
    sources = []
    for pos in (0x93ABC, 0x93AB0):
        addr, n, z = struct.unpack_from("<III", image, pos)
        block = bytes(image[addr - BASE : addr - BASE + z])
        packed = repack(block + bytes(256), radio_labels(pos, unpack(block)))
        sources.append((pos, n, packed))
    image[start:LANG_END] = bytes(LANG_END - start)
    for pos, n, packed in sources:
        check(start + len(packed) <= 0x10A100, "Radio label capacity")
        struct.pack_into("<III", image, pos, BASE + start, n, len(packed))
        image[start : start + len(packed)] = packed
        start = (start + len(packed) + 3) & ~3


def install_access_menu(image):
    """Extend Advanced settings without changing the blacklist or the root."""
    check(
        struct.unpack_from("<4H2I", image, 0x91400) == (0, 2, 0xD81, 0x910F, 0, BASE + 0x8F9B6),
        "Call settings entry",
    )
    check(struct.unpack_from("<2H", image, 0x8F9B6) == (0x911D, 0x911A), "Advanced settings")
    check(
        struct.unpack_from("<4H2I", image, 0x930C0) == (0xBCED, 0, 0xB80, 0xBCF8, 0xBD05, 0),
        "Expected retired shortcut",
    )
    check(
        struct.unpack_from("<4H2I", image, 0x91EE0) == (0, 0, 0xB80, 0, 0, 0),
        "Expected an unassigned leaf",
    )
    check(
        struct.unpack_from("<4H2I", image, 0x90A90) == (0, 0, 0xB80, 0, 0, 0),
        "Expected an unassigned contact transfer leaf",
    )
    struct.pack_into("<4H2I", image, 0x90A90, 0x9119, 0, 0xB80, BOOK_TITLE, 0, 0)
    struct.pack_into("<4H2I", image, 0x91400, 0, len(ADVANCED), 0xD81, 0x910F, 0, BASE + FILTER_END)
    struct.pack_into("<4H2I", image, 0x91EE0, 0x9119, 0, 0xB80, ADMIN_TITLE, 0, 0)
    check(struct.unpack_from("<4H2I", image, 0x91AA0) == (0, 0, 0xB80, 0x98, 0, 0), "Detached leaf")
    struct.pack_into("<4H2I", image, 0x91AA0, 0x9119, 0, 0xB80, 0x912B, 0, 0)
    check(
        struct.unpack_from("<4H2I", image, 0x90190) == (0, 0, 0xB80, 0x204F, 0, 0),
        "Detached search leaf",
    )
    struct.pack_into("<4H2I", image, 0x90190, 0x9119, 0, 0xB80, SCHOOL_TITLE, 0, 0)
    struct.pack_into("<6H", image, FILTER_END, *ADVANCED)
    install_radio_menu(image)
    for pos in (*ACCESS_TEXT, 0x9396C):
        addr, size, packed_size = struct.unpack_from("<III", image, pos)
        p = addr - BASE
        check(TLS_END <= p < p + packed_size <= LANG_END, "Language slot")
        stream = bytes(image[p : p + packed_size])
        packed = repack(stream, access_text(unpack(stream), pos))
        check(len(unpack(packed)) == size and len(packed) <= packed_size, "Language size")
        image[p : p + packed_size] = packed.ljust(packed_size, b"\0")
        struct.pack_into("<I", image, pos + 8, len(packed))


def verify_languages(rom, image, *, access=False):
    def blob(data, entry):
        ptr, n, size = struct.unpack_from("<III", data, entry)
        check(
            (ptr == BASE + 0xD9D40 and size == 3296)
            or (BASE + TLS_END <= ptr and ptr + size <= BASE + LANG_END)
            or data is rom,
            "Pointer inside native code",
        )
        decoded = unpack(data[ptr - BASE : ptr - BASE + size])
        check(len(decoded) == n, "Unpacked size")
        return decoded

    common = (0x93A80, 0x93AB0, 0x93ABC)
    for slot in range(LAST + 1):
        pos = DIR + STRIDE * slot
        src = DIR + STRIDE * (RU if slot == RU else EN)
        for delta in (24, 36):
            a, b = blob(rom, src + delta), blob(image, pos + delta)
            if access and slot == RU:
                a = access_text(a, src + delta)
            check(
                b == (a.ljust(63468, b"\0") if slot == LAST and delta == 24 else a),
                f"Language {slot}",
            )
        check(
            struct.unpack_from("<I", image, pos + 8)[0]
            == 0xF0135854 + struct.unpack_from("<I", image, pos + 28)[0],
            "Language RAM index",
        )
    for pos in common:
        a, b = blob(rom, pos), blob(image, pos)
        if access and pos == 0x93A80:
            a = access_text(a, pos)
        if pos == 0x93AB0:
            a = a[:-18] + "МАКС БОТ\0".encode("utf-16le")
        if access and pos in (0x93AB0, 0x93ABC):
            a = radio_labels(pos, a)
        check(b == a, "Common dictionary")
    check(image[BOOK : BOOK + SIZE * COUNT] == GOOGLE + EMPTY * (COUNT - 1), "Bookmark list")


def icon_page(rom):
    (idx,) = struct.unpack_from("<H", rom, 0x8BD30 + 2 * (0x169 + ICON - 0xBCCF))
    (pointer,) = struct.unpack_from("<I", rom, 0x8B890 + 4 * idx)
    check((idx, pointer) == (0xAE, 0xB0000401), "Unexpected menu image index")
    page, following = struct.unpack_from("<II", rom, 0x8B7FC + 16 * 4)
    start = page - BASE
    size, packed = struct.unpack_from(">HH", rom, start)
    check(start == 0xD07D4 and size == 2916 and page + 4 + packed <= following, "Icon page")
    stream = rom[start + 4 : start + 4 + packed]
    decoded = unpack(stream)
    check(len(decoded) == size and decoded[:4] == b"\0\0\x05\x48", "Icon record size")
    return start, stream, decoded


def icon_change(rom):
    start, stream, page = icon_page(rom)
    glyph = GLYPH.read_bytes()
    check(
        len(stream) == 2325 and page[4:12] == bytes.fromhex("34 01 40 05 00 50 00 05"),
        "Expected 80x80 menu glyph",
    )
    check(
        glyph[:10] == b"GIF89aP\0P\0" and glyph[-1:] == b";" and len(glyph) <= 1344,
        "Expected the local 80x80 static GIF",
    )
    # The first outer record retains its span, keeping all other icons at
    # their original offsets. The embedded GIF uses its exact payload size.
    check(
        rom[0xD8E30:0xD8E32] == b"\x03\x01" and rom[0xD8E38:0xD8E3E] == b"GIF89a", "V315 GIF type"
    )
    record = b"\x03\x01" + len(glyph).to_bytes(3, "little") + page[9:12] + glyph.ljust(1344, b"\0")
    packed = repack(stream, page[:4] + record + page[0x54C:])
    return (
        "maxbot_glyph",
        start + 2,
        struct.pack(">H", len(packed)) + packed.ljust(len(stream), b"\0"),
    )


def verify_resources(rom, preview, *, access=False):
    verify_languages(rom, preview, access=access)
    if access:
        from menu_clean import ENTRY, descriptor

        parent = ENTRY.unpack(descriptor(preview, 0x9119))
        actual = ENTRY.unpack(descriptor(preview, ACCESS_MENU))
        media = ENTRY.unpack(descriptor(preview, 0xBCDB))
        check(
            media[1] == 8
            and struct.unpack_from("<8H", preview, media[-1] - BASE) == MEDIA
            and ENTRY.unpack(descriptor(preview, RADIO_MENU))
            == (0xBCDB, 0, 0xB80, RADIO_TITLE, 0, 0)
            and label_reader(preview)(RADIO_TITLE) == "Интернет-радио",
            "Internet radio in Multimedia",
        )
        check(
            parent == (0, len(ADVANCED), 0xD81, 0x910F, 0, BASE + FILTER_END)
            and struct.unpack_from("<6H", preview, parent[-1] - BASE) == ADVANCED
            and ENTRY.unpack(descriptor(preview, SCHOOL_MENU))
            == (0x9119, 0, 0xB80, SCHOOL_TITLE, 0, 0)
            and ENTRY.unpack(descriptor(preview, BOOK_MENU)) == (0x9119, 0, 0xB80, BOOK_TITLE, 0, 0)
            and ENTRY.unpack(descriptor(preview, ADMIN_MENU))
            == (0x9119, 0, 0xB80, ADMIN_TITLE, 0, 0)
            and actual == (0x9119, 0, 0xB80, 0x912B, 0, 0),
            "Whitelist submenu",
        )
        check(
            all(
                label_reader(preview, lang)(0x912B) == label
                and label_reader(preview, lang)(BOOK_TITLE)
                == ("Контакты" if lang == "ru" else "Contacts")
                and label_reader(preview, lang)(ADMIN_TITLE)
                == ("Администраторы" if lang == "ru" else "Administrators")
                for lang, label in (("ru", "Белый список"), ("en", "Whitelist"))
            ),
            "Whitelist title",
        )
    check(
        all(label_reader(preview, lang)(TITLE) == "МАКС БОТ" for lang in ("ru", "en")), "Menu title"
    )
    _, _, original = icon_page(rom)
    _, _, updated = icon_page(preview)
    length = int.from_bytes(updated[6:9], "little")
    check(
        updated[4:6] == b"\x03\x01"
        and updated[12 : 12 + length] == GLYPH.read_bytes()
        and updated[0x54C:] == original[0x54C:],
        "Menu icon or neighboring record",
    )
