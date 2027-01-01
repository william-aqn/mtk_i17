"""Reproduce the size tables in MEMORY.md from a public V315 kit and the linker.

No user dump, device, outbound traffic, or extraction of ZIP members. The final
ELF sections are compared with the public application before reporting sizes.
"""

import argparse
import lzma
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path
from zipfile import ZipFile

import build_v315 as build
import maxbot_build as net
from firmware_i17 import images as i
from firmware_i17 import verify
from maxbot_resources import FILTER_END, FILTER_START, LANG_END, LIBRARY, TLS_END, check
from maxbot_space import EXT_END, EXT_START
from unpack_i17 import decode_alice, decode_dcm, decode_main, translate_calls

ROOT = Path(__file__).resolve().parent
REPORT = ROOT / "MEMORY.md"
DCM, ALICE = 0x19DF24, 0x1CC0B0
ZSTART, SCHOOL = 0x12C8B0, 0x10A100
INSTALL = i.FIRST + i.BOOTSTRAP
LANG_START = 0xD9D40
FONTS = 0x93AD0
ICONS = 0xCA304
MARKER = re.compile(r"(?ms)^<!-- memory:(\w+) -->\n.*?^<!-- /memory -->$")


def word(rom, pos):
    return struct.unpack_from("<I", rom, pos)[0]


def number(value):
    return f"{value:,}".replace(",", " ")


def format_row(values):
    return "| " + " | ".join(number(v) if type(v) is int else str(v) for v in values) + " |"


def table(header, rows, numeric=1):
    rule = ["---"] * (len(header) - numeric) + ["---:"] * numeric
    return "\n".join(map(format_row, (header, rule, *rows)))


def spans(records, lo, hi, *, exact=True):
    """Check disjoint half-open offsets, even for nested, partial inventories."""
    cursor = lo
    used = 0
    for start, end, _ in records:
        check(cursor <= start < end <= hi and (not exact or start == cursor), f"Span {start:#x}")
        cursor = end
        used += end - start
    check(not exact or cursor == hi, "Incomplete layout")
    return used


def sizes(rows, title, total):
    check(sum(n for _, n in rows) == total, title)
    return table((title, "Байт"), [*rows, ("**Итого**", total)])


def images():
    dist = ROOT / "dist"
    matches = list(dist.glob(f"i17-Air-V315-{i.CUSTOM_SHA[:12]}-*.zip"))
    check(len(matches) == 1, "Expected one current public ZIP")
    archive = matches[0]
    sha = i.sha(archive.read_bytes())
    check(
        archive.with_suffix(".zip.sha256").read_text("ascii").split() == [sha, archive.name],
        "Public ZIP checksum",
    )
    with ZipFile(archive) as z:
        check(z.namelist() == sorted((*verify.PAYLOAD, verify.CHECKS)), "ZIP entries")
        check(
            z.getinfo(verify.ORIGINAL).file_size == i.SIZE
            and z.getinfo(verify.APPLICATION).file_size == i.END - i.FIRST,
            "ZIP sizes",
        )
        stock = z.read(verify.ORIGINAL)
        app = i.release_application(z.read(verify.APPLICATION))
    check(
        i.sha(stock) == i.CLEAN_SHA and stock[i.END :] == b"\xff" * (i.SIZE - i.END),
        "Expected clean factory template",
    )
    # Include the known original boot stages only to address the application
    # by its original offsets. Do not construct or write a flashable image.
    return stock[: i.END], stock[: i.FIRST] + app.data


def flash(rom):
    last = word(rom, build.DICT - 4) & 0xFFFFFF
    zend = ZSTART + word(rom, ZSTART - 12)
    regions = [
        (0, i.FIRST, "Загрузочные блоки и разметка"),
        (i.FIRST, i.ROM_END, "ROM со штатным кодом, ресурсами и дополнениями"),
        (i.ROM_END, i.VIVA, "Заполнение FF между ROM и VIVA"),
        (i.VIVA, ZSTART, "Заголовки VIVA и ZIMAGE"),
        (ZSTART, zend, "ZIMAGE с основным модулем MAIN"),
        (zend, EXT_START, "Выравнивание перед окном MAX"),
        (EXT_START, EXT_END, "Окно MAX, включая остаток слота"),
        (EXT_END, DCM, "Выравнивание перед DCM"),
        (DCM, ALICE, "22 модуля DCM с каталогом и заголовками"),
        (ALICE, build.STREAM, "Заголовок ALICE_2"),
        (build.STREAM, last, "Поток ALICE_2, интерфейс и системный код"),
        (last, build.MAP, "Выравнивание ALICE_2"),
        (build.MAP, build.DICT, "Карта 19 116 блоков ALICE_2"),
        (build.DICT, i.END, "Словарь ALICE_2"),
        (i.END, i.DATA, "Заполнение FF после VIVA"),
        (i.DATA, i.SIZE, "Область данных телефона и NVRAM"),
    ]
    total = spans(regions, 0, i.SIZE)
    rows = [
        (label, f"{a:06X}–{b:06X}", b - a, f"{(b - a) * 100 / total:.3f}".replace(".", ","))
        for a, b, label in regions
    ]
    rows.append(("**Всего**", "", total, "100"))
    return table(("Область", "Смещения, hex", "Байт", "% флеш"), rows, 2)


def compressed(stock, rom, tables):
    ui = translate_calls(decode_alice(rom))
    main = decode_main(rom, ui, LIBRARY)
    check(
        main == decode_main(stock, translate_calls(decode_alice(stock)), LIBRARY),
        "Unpacked MAIN changed",
    )
    check(stock[DCM:ALICE] == rom[DCM:ALICE], "DCM changed")
    parts = list(decode_dcm(rom))
    result = []
    items = []
    for j, (name, data) in enumerate(parts):
        _, address, size, packed, offset = struct.unpack_from("<5I", rom, DCM + 0x8C + j * 20)
        check(size == len(data) and name == f"dcm/{j:02}.raw", "DCM size")
        result.append((f"{j:02}", f"{address:08X}", packed, size))
        items.append((DCM + offset, DCM + offset + 12 + packed, name))
    spans(items, DCM + 0x8C + 20 * len(result), ALICE, exact=False)
    packed_sum = sum(row[2] for row in result)
    raw_sum = sum(row[3] for row in result)
    result.append(("**Все потоки**", "", packed_sum, raw_sum))
    tables["dcm"] = table(("DCM", "Адрес в RAM, hex", "LZMA, байт", "Выход, байт"), result, 2)
    tables["compression"] = table(
        ("Модуль", "Завод, байт", "Сборка, байт", "После распаковки, байт"),
        [
            ("MAIN, поток ZIMAGE", word(stock, ZSTART - 12), word(rom, ZSTART - 12), len(main)),
            ("DCM, сумма 22 потоков", packed_sum, packed_sum, raw_sum),
            ("ALICE_2 с заголовком, картой и словарём", i.END - ALICE, i.END - ALICE, len(ui)),
        ],
        3,
    )
    return ui


def languages(stock, rom, tables):
    def measure(blob):
        streams = {}
        locales = []
        for j in range(19):
            pair = []
            for part in (0, 1):
                at = 0x93750 + 48 * j + 12 * part
                addr, size, packed = struct.unpack_from("<III", blob, at)
                if j == 17 and part:
                    check(addr == size == packed == 0, "Pool has no index")
                    continue
                pos = addr - i.BASE
                check(LANG_START <= pos < pos + packed <= LANG_END, "Language bounds")
                if pos not in streams:
                    raw = lzma.decompress(
                        blob[pos : pos + packed], format=lzma.FORMAT_ALONE, memlimit=16 << 20
                    )
                    check(len(raw) == size, "Language stream length")
                    streams[pos] = (size, packed)
                check(streams[pos] == (size, packed), "Shared text pointer")
                pair.append(packed)
            locales.append(pair)
        spans(
            sorted((p, p + n, "") for p, (_, n) in streams.items()),
            LANG_START,
            LANG_END,
            exact=False,
        )
        return locales, streams

    old, src = measure(stock)
    new, dst = measure(rom)
    check((len(src), len(dst)) == (37, 8), "Check the locale mapping")
    rows = []
    for j in range(17):
        at = 0xAA890 + j * 88
        code = stock[at + 76 : at + 88].split(b"\0")[0].decode("ascii")
        used = sum(new[j]) if j in (0, 11) else new[j][0] if j == 16 else 0
        rows.append((code, *old[j], sum(old[j]), used))
    rows.append(
        (
            "Общие словари и индексы",
            old[17][0] + old[18][0],
            old[18][1],
            sum(old[17] + old[18]),
            sum(new[17] + new[18]),
        )
    )
    old_bytes = sum(n for _, n in src.values())
    new_bytes = sum(n for _, n in dst.values())
    check(
        sum(r[3] for r in rows) == old_bytes and sum(r[4] for r in rows) == new_bytes,
        "Locale totals",
    )
    rows.append(("**Всего**", "", "", old_bytes, new_bytes))
    tables["languages"] = table(
        ("Код V315", "Текст завода", "Индекс завода", "Сумма завода", "В сборке однократно"),
        rows,
        4,
    )
    check(max(p + n for p, (_, n) in dst.items()) <= SCHOOL, "Strings overlap schedule")
    tables["language_area"] = sizes(
        [
            ("Восемь уникальных сжатых потоков", new_bytes),
            ("Слот общего сетевого модуля", FILTER_START - net.TLS_START),
            ("Слот настроек и фильтров", FILTER_END - FILTER_START),
            ("Два списка дочерних пунктов меню", TLS_END - FILTER_END),
            ("Слот экрана расписания", INSTALL - SCHOOL),
            ("Индивидуальные данные установки", i.BOOTSTRAP_SIZE),
            (
                "Выравнивание и интервалы между данными",
                net.TLS_START
                - LANG_START
                + SCHOOL
                - TLS_END
                + LANG_END
                - INSTALL
                - i.BOOTSTRAP_SIZE
                - new_bytes,
            ),
        ],
        "Что сейчас в бывшей области языков",
        LANG_END - LANG_START,
    )


def fonts(rom):
    # Width tables, offsets and bitmap data are contiguous. Some sets have
    # more than one width table, one fixed-width set has none.
    labels = (
        "Латиница и знаки",
        "Кириллица",
        "Арабское письмо",
        "Тайское письмо",
        "Базовая латиница и знаки",
        "Латиница и диакритика",
        "Латиница и диакритика",
        "Фиксированная ширина, знаки",
        "Кириллица",
        "Арабское письмо и формы",
        "Бирманское письмо и частные коды",
    )
    starts = []
    for j, label in enumerate(labels):
        ptr = 0x126778 + 56 * j
        row = struct.unpack_from("<14I", rom, ptr)
        first = min(p - i.BASE for p in row[2:7] if p)
        bitmap = row[5] - i.BASE
        ranges = row[13] - i.BASE
        count, location = struct.unpack_from("<II", rom, ranges)
        location -= i.BASE
        check(
            FONTS
            <= first
            < bitmap
            < 0xAA5DC
            <= location
            < location + count * 4
            <= ranges
            < 0xAA890,
            "Glyph data and Unicode ranges",
        )
        indices = sum(
            hi - lo + 1
            for lo, hi in struct.iter_unpack("<HH", rom[location : location + 4 * count])
        )
        check(bitmap - (row[6] - i.BASE) == count * 4, "Range lookup length")
        starts.append((first, bitmap, indices, ptr, label))
    starts.sort()
    result = []
    stop = 0xAA5DC
    for (a, bitmap, count, ptr, label), b in zip(
        starts, [s[0] for s in starts[1:]] + [stop], strict=True
    ):
        check(a < bitmap < b, "Font record")
        result.append((label, f"{ptr:06X}", f"{a:06X}", count, b - a))
    check(sum(r[-1] for r in result) == stop - FONTS, "Font sizes")
    result.append(("**Всего**", "", "", "", stop - FONTS))
    return table(
        ("Набор", "Дескриптор", "Начало", "Позиций", "Байт со служебными таблицами"), result, 2
    )


def icon_pages(blob):
    check(word(blob, 0x8B7F8) == 36 and word(blob, 0x8B88C) == 296, "Image page counts")
    packed = raw = count = 0
    pages = []
    for idx, addr in enumerate(struct.unpack_from("<36I", blob, 0x8B7FC)):
        start = addr - i.BASE
        size, n = struct.unpack_from(">HH", blob, start)
        pages.append((start, start + 4 + n, idx))
        stream = blob[start + 4 : start + 4 + n]
        page = lzma.decompress(stream, format=lzma.FORMAT_ALONE, memlimit=16 << 20)
        check(len(page) == size, "Icon page size")
        off = 0
        while off < size:
            length = struct.unpack_from(">I", page, off)[0]
            check(length >= 8, "Icon record")
            off += length + 4
            count += 1
        check(off == size, "Icon page end")
        packed += n
        raw += size
    spans(pages, ICONS, 0xD8DD4, exact=False)
    check(count == 224 and pages[15][1] <= build.LIMIT, "Icon inventory")
    for idx in (15, 16):
        start, end, _ = pages[idx]
        pages[idx] = (start, end, end - start - 4)
    return packed, raw, pages[15][2], pages[16][2]


def graphics(stock, rom):
    old = icon_pages(stock)
    new = icon_pages(rom)
    check(old[1] == new[1], "Different page size")
    rows = [
        ("36 страниц, 224 изображения, только сжатые потоки", old[0], new[0]),
        ("↳ Страница 15, бывший ярлык JAVA", old[2], new[2]),
        ("↳ Страница 16 с иконкой MAX", old[3], new[3]),
    ]
    for title, start in (
        ("JPEG 0x8C1C0", 0x8C1C0),
        ("Включение", 0x8D43C),
        ("Выключение", 0x8DFA4),
        ("Альтернативная заставка", 0x8EAD4),
        ("JPEG 0xAB5E8", 0xAB5E8),
        ("GIF 0xD8E30", 0xD8E30),
    ):
        sizes = []
        for data in (stock, rom):
            length = int.from_bytes(data[start + 2 : start + 5], "little")
            body = data[start + 8 : start + 8 + length]
            check(
                (body.startswith(b"GIF8") and body.endswith(b";"))
                or (body.startswith(b"\xff\xd8") and body.endswith(b"\xff\xd9")),
                "Image payload",
            )
            sizes.append(length)
        rows.append((title, *sizes))
    return table(("Ресурс", "Завод, байт", "Сборка, байт"), rows, 2)


def copy_ranges(rom):
    """Match literal loads for source, destination and size, then the ARM copy call."""

    def literal(pc, index, register):
        instruction = word(rom, pc + 4 * index)
        check(instruction >> 12 == 0xE59F0 + register, "ARM LDR literal")
        return word(rom, pc + 4 * index + 8 + (instruction & 4095))

    check(
        struct.unpack_from("<5I", rom, 0x633D4)
        == (0xE1510002, 0x34903004, 0x34813004, 0x3AFFFFFB, 0xE1A0F00E),
        "Startup copy loop",
    )
    rows = []
    calls = (0x63030, 0x6305C, 0x63088, 0x63174, 0x631CC, 0x632B4, 0x63338)
    for pc in calls:
        code = struct.unpack_from("<6I", rom, pc)
        check(
            code[2] == 0xE1A02001
            and code[4] == 0xE0822004
            and code[5] >> 24 == 0xEB
            and pc + 28 + (code[5] & 0xFFFFFF) * 4 == 0x633D4,
            "Startup copy arguments",
        )

        offset = literal(pc, 0, 0) - i.BASE
        dest, length = literal(pc, 1, 1), literal(pc, 3, 4)
        rows.append((offset, offset + length, (pc, dest)))
    rows.sort()
    size = spans(rows, 0x121EEC, 0x12C444, exact=False)
    check(size == 0x12C444 - 0x121EEC - 4, "Unexpected scatter load ranges")
    data = [(f"{pc:06X}", f"{a:06X}–{b:06X}", f"{dest:08X}", b - a) for a, b, (pc, dest) in rows]
    return table(
        ("Инструкция, hex", "Источник ROM", "Назначение", "Байт"),
        [*data, ("**Итого**", "", "", size)],
    )


def mime_strings(rom):
    # Some extensions point into the suffix of a longer NUL-terminated string.
    occupied = set()
    for pos, count in ((0x111644, 215), (0x111658, 111)):
        index, entries, kind, ptr, n = struct.unpack_from("<5I", rom, pos)
        check(
            kind == 3 and n == count and (index - i.BASE + entries + 3) & ~3 == ptr - i.BASE,
            "MIME index",
        )
        for record in range(ptr - i.BASE, ptr - i.BASE + n * 8, 8):
            start = word(rom, record) - i.BASE
            check(0x11C800 <= start < 0x121EEC, "MIME string pointer")
            end = rom.index(0, start, 0x121EEC) + 1
            occupied.update(range(start, end))
    return len(occupied)


def inventory(rom):
    # File headers and lengths only, no audio extraction.
    midi = 0xC38FA
    wave = 0x10B0E4
    check(
        rom[midi : midi + 4] == b"MThd"
        and rom[midi + 14 : midi + 18] == b"MTrk"
        and rom[wave : wave + 4] == b"RIFF"
        and rom[wave + 8 : wave + 12] == b"WAVE",
        "Audio headers",
    )
    check(
        word(rom, 0x93100) == 827
        and word(rom, 0x93258) == 55
        and struct.unpack_from("<H", rom, 0x9374C)[0] == 207,
        "Resource directory",
    )
    records = [
        (0x63030, 0x635AC, "Участок инициализации памяти с таблицами"),
        (0x69609, 0x69609 + 10 * 172, "10 мест закладок, включая пустые"),
        (0x6AF88, 0x6AF88 + 108 * 24, "108 дескрипторов системных задач"),
        (0x8B7F8, 0x8C1C0, "Индексы изображений, диапазоны и настройки заставок"),
        (0x8C1C0, 0x8F6F8, "Четыре слота экранов с каталогом"),
        (0x8F6F8, 0x8FD50, "Заводские массивы дочерних пунктов"),
        (0x8FD50, 0x93100, "827 записей меню по 16 байт с нулевой"),
        (0x93100, 0x9325E, "Счётчики, 55 диапазонов меню и указатели"),
        (0x9325E, 0x93738, "207 диапазонов строк интерфейса"),
        (0x93738, 0x93AC8, "19 описателей переводов и общих словарей"),
        (FONTS, 0xAA5DC, "11 наборов шрифтов"),
        (0xAA5DC, 0xAA890, "Диапазоны символов шрифтов"),
        (0xAA890, 0xAAEC0, "Названия языков и настройки локалей"),
        (0xAB5E8, 0xAB9D4, "Отдельный JPEG с заголовком"),
        (0xB77E8, 0xC1778, "74 заводских профиля WAP по 552 байта"),
        (midi, midi + 22 + struct.unpack_from(">I", rom, midi + 18)[0], "Один контейнер MIDI"),
        (ICONS, 0xD8DD4, "Страницы изображений, включая наш слот .app"),
        (0xD8DD4, LANG_START, "Общие несжатые записи и отдельный GIF"),
        (LANG_START, LANG_END, "Бывший блок переводов с новым кодом"),
        (wave, wave + 8 + word(rom, wave + 4), "Один контейнер RIFF/WAVE"),
        (0x10F4DC, 0x10F790 + 55 * 4, "Ключи команд AT, подсказки и таблица вызовов"),
        (0x111644, 0x112290, "Индексы и записи 215 MIME-типов и 111 расширений"),
        (0x121EEC, 0x12B574, "Исходные блоки копирования в RAM, группа 1"),
        (0x12B578, 0x12C444, "Исходные блоки копирования в RAM, группа 2"),
    ]
    used = spans(records, i.FIRST, i.ROM_END, exact=False)
    named = mime_strings(rom)
    total = i.ROM_END - i.FIRST
    rows = [(label, f"{start:06X}", end - start) for start, end, label in records]
    rows.append(("Строки MIME и расширения, без совпадающих байтов", "Разнесены", named))
    rows.extend(
        [
            ("Остальной ROM без разбивки по функциям", "", total - used - named),
            ("**Весь ROM**", "", total),
        ]
    )
    return table(("Непересекающиеся области ROM", "Начало, hex", "Байт"), rows)


def contributions(listing):
    """Only nonempty, direct LLD input sections. Nested symbol sizes overlap."""
    pattern = r"^([0-9a-f]+)\s+\S+\s+([0-9a-f]+)\s+\d+\s+(\S+):\(([^)]+)\)$"
    for line in listing.splitlines():
        if match := re.fullmatch(pattern, line.strip()):
            start, size, obj, name = match.groups()
            offset = int(start, 16) - i.BASE
            if 0 <= offset < i.END and int(size, 16):
                yield offset, offset + int(size, 16), (obj.removesuffix(".o"), name)


def worker_group(obj):
    if obj.startswith("radio_"):
        return "Радио, меню, каталог, приём, звук и состояние TLS"
    return {
        "bot_ui": "Окна и управление МАКС БОТ",
        "bot_vault": "Хранилище MAX и общие функции состояния",
        "logic": "Логика протокола MAX",
        "json": "Разбор JSON",
        "shot": "Снимок дисплея",
        "soc": "Сокеты, DNS и очереди SOC",
        "https": "Интеграция TLS",
        "http": "Обработка HTTP",
        "entry": "Входы, переключение исполнителя и библиотека времени выполнения",
        "cooperate": "Входы, переключение исполнителя и библиотека времени выполнения",
        "abi": "Входы, переключение исполнителя и библиотека времени выполнения",
        "runtime": "Входы, переключение исполнителя и библиотека времени выполнения",
    }.get(obj, "Mbed TLS и TF-PSA-Crypto")


def network(report, worker, tables):
    listing, nm = report
    origins = defaultdict(set)
    for line in nm.splitlines():
        fields = line.split()
        if len(fields) >= 3:
            origins[fields[1]].add(worker_group(fields[0].removesuffix(".o:")))
    rows = list(contributions(listing))
    counts = Counter()
    for a, b, (obj, section) in rows:
        key = section.split(".", 2)[-1]
        if key in ("radio_ca", "max_ca"):
            label = "Четыре корня радио" if key == "radio_ca" else "Корень MAX"
        elif obj == "<internal>":
            label = "Объединённые строки и константы"
        elif obj == "merged":
            sym = key.removeprefix(".Lswitch.table.")
            choices = origins.get(sym) or origins.get(re.sub(r"\.\d+$", "", sym), set())
            label = next(iter(choices)) if len(choices) == 1 else "Совпадения имён и остаток LTO"
        else:
            label = worker_group(obj)
        counts[label] += b - a
    used = spans(rows, net.TLS_START, net.TLS_START + len(worker), exact=False)
    counts["Выравнивание"] = len(worker) - used
    tables["worker"] = sizes(counts.most_common(), "Группа секций после оптимизации", len(worker))
    roots = []
    for path in [net.MAX_CA, *(net.MAX_CA.parent / (key + ".CER") for key in net.RADIO_CA)]:
        der = path.read_bytes()
        check(worker.count(der) == 1, "Unique root")
        roots.append((path.stem, f"{net.TLS_START + worker.index(der):06X}", len(der)))
    total = sum(n for _, _, n in roots)
    check(total == counts["Четыре корня радио"] + counts["Корень MAX"], "Certificate sizes")
    tables["roots"] = table(
        ("Сертификат", "Начало, hex", "Байт"), [*roots, ("**Всего**", "", total)]
    )


def linked(rom, tables):
    app_map, worker_map = [], []
    code, _, extra, access, school = build.compile_app(link_report=app_map.append)
    worker = net.link_worker(link_report=lambda *args: worker_map.append(args))
    slots = [
        (build.APP, build.LIMIT, code, ".app · события, входящие, APN"),
        (net.TLS_START, FILTER_START, worker, ".text · сеть, MAX, радио, снимок"),
        (FILTER_START, FILTER_END, access, ".access · меню, ограничения, контакты, SIM"),
        (SCHOOL, INSTALL, school, ".school · экран расписания"),
        (EXT_START, EXT_END, extra, ".extra · окно MAX в VIVA"),
    ]
    spans([(a, b, t) for a, b, _, t in slots], i.FIRST, i.END, exact=False)
    totals = []
    details = []
    sections = list(contributions(app_map[0]))
    names = {
        "part0": "Переходники ARM",
        "part1": "Обработчик входящих",
        "part2": "Политика списка",
        "part3": "Интерфейс V315",
        "part4": "Терминал MAX",
        "accounts": "Профили РФ и код выбора",
        "access": "Правила входящих и поиск в книге",
        "access_ui": "Экран белого списка и общие элементы",
        "access_store": "Хранение списков",
        "access_quiet": "Логика расписания",
        "access_out": "Исходящие вызовы и SMS",
        "access_cell": "Поиск соты и координаты",
        "access_admin": "Администраторы и SMS",
        "access_book": "Импорт и экспорт контактов",
        "access_sim": "Отображение SIM",
        "school": "Редактор расписания",
        "maxbot_ui": "Окно MAX",
        "<internal>": "Объединённые строки",
    }
    for lo, hi, blob, label in slots:
        n = len(blob)
        check(n <= hi - lo and rom[lo:hi] == blob.ljust(hi - lo, b"\0"), "Linked bytes: " + label)
        totals.append((label, f"{lo:06X}–{hi:06X}", hi - lo, n, hi - lo - n))
        if lo == net.TLS_START:
            continue
        selected = [r for r in sections if lo <= r[0] < hi]
        mapped = spans(selected, lo, lo + n, exact=False)
        groups = Counter()
        for start, end, (obj, section) in selected:
            item = "Пустые поля белого списка" if section == ".seed" else names[obj]
            groups[item] += end - start
        groups["Зазоры и выравнивание внутри ELF"] = n - mapped
        details.extend((label.split()[0], key, v) for key, v in groups.most_common() if v)
    total = tuple(sum(row[k] for row in totals) for k in (2, 3, 4))
    totals.append(("**Всего**", "", *total))
    tables["slots"] = table(
        ("Назначение", "Смещения, hex", "Отведено", "Занято", "Остаток"), totals, 3
    )
    check(sum(n for _, _, n in details) == total[1] - len(worker), "Native allocation")
    tables["native"] = table(("Секция", "Содержимое по карте компоновки", "Байт"), details)
    network(worker_map[0], worker, tables)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify all tables (default)")
    mode.add_argument(
        "--write", action="store_true", help="Refresh only the marked tables in MEMORY.md"
    )
    args = parser.parse_args()
    stock, rom = images()
    tables = {
        "flash": flash(rom),
        "rom": inventory(rom),
        "copies": copy_ranges(rom),
        "fonts": fonts(rom),
        "pictures": graphics(stock, rom),
        "version": i.CUSTOM_SHA,
    }
    compressed(stock, rom, tables)
    languages(stock, rom, tables)
    linked(rom, tables)
    before = REPORT.read_text("utf-8")
    keys = MARKER.findall(before)
    check(sorted(keys) == sorted(tables), "Missing or duplicate report section")

    def update(match):
        key = match[1]
        return f"<!-- memory:{key} -->\n\n{tables[key]}\n\n<!-- /memory -->"

    after = MARKER.sub(update, before)
    if args.write and after != before:
        REPORT.write_text(after, encoding="utf-8", newline="\n")
    else:
        check(after == before, "Refresh size tables with --write and review the surrounding notes.")
    print(
        f"V315 {i.CUSTOM_SHA[:12]} · {i.SIZE} bytes · {len(keys)} sections · ELF matches public ZIP"
    )


if __name__ == "__main__":
    main()
