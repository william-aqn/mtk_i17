"""Локальная статическая проверка адресов и сетевых вызовов i17 Air V315.

Читается только область приложения и две проверенные распаковки кода.
Адреса не открываются. Прошивка не исполняется. Данные не записываются.
"""

import argparse
import hashlib
import lzma
import re
import struct
import sys

from inspect_i17 import BACKUP, BASE
from menu_i17 import UI_BASE, bl_target, pc_relative, section, shortcut
from unpack_i17 import decode_dcm

END = 0x3AE038
SHA256 = "bb5d850ac561cdfe2b0c548e0c841978d5e1eab527a1dce4642892ef319f7e0f"
WAP = range(0xB77E8, 0xC1778, 0x228)
TEXT = ((1, re.compile(rb"[\x20-\x7e]{4,}")), (2, re.compile(rb"(?:[\x20-\x7e]\x00){4,}")))
URL = re.compile(
    rb"(?:https?|ftp|rtsp|wsp)://[a-z0-9][a-z0-9.-]*\.[a-z0-9]+"
    rb"(?::\d+)?(?:/[^\s,<>]*)?",
    re.IGNORECASE,
)
IP = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
DOMAIN = re.compile(rb"[a-z0-9-]{3,}(?:\.[a-z0-9-]+)*\.[a-z]{2,12}", re.IGNORECASE)


def check(ok, label):
    if not ok:
        raise ValueError(f"Не подтверждено в V315 — {label}")


def word(data, pos):
    return struct.unpack_from("<I", data, pos)[0]


def cstr(data, pos, size=128):
    return data[pos : data.index(b"\0", pos, pos + size)].decode("ascii")


def regions():
    # Не читать следующие за приложением разделы, даже для проверки хеша.
    with BACKUP.open("rb", buffering=0) as source:
        rom = source.read(END)
    check(len(rom) == END and hashlib.sha256(rom).hexdigest() == SHA256, "префикс ROM")
    data = {"ROM": rom[:0x12C8B0], "MAIN": section("main.raw"), "UI": section("ui.raw")}
    for path, block in decode_dcm(rom):
        data["DCM" + path[4:6]] = block
    for i in range(0x93750, 0x93AE0, 0x30):
        address, size, packed = struct.unpack_from("<III", rom, i)
        start = address - BASE
        block = lzma.decompress(
            rom[start : start + packed], format=lzma.FORMAT_ALONE, memlimit=16 << 20
        )
        check(len(block) == size, f"блок строк ROM+0x{i:X}")
        data[f"RES{i:X}"] = block
    return data


def candidates(data):
    """Адреса в открытом виде. Для UTF-16LE возвращать байтовые смещения."""
    for name, block in data.items():
        for width, pattern in TEXT:
            for match in pattern.finditer(block):
                text = match[0][::width]
                for url in URL.finditer(text):
                    yield name, match.start() + width * url.start(), "URL", url[0].decode()
                for ip in IP.finditer(text):
                    if all(int(octet) < 256 for octet in ip[0].split(b".")):
                        yield name, match.start() + width * ip.start(), "IPv4", ip[0].decode()
                # Для одиночного имени требуем конец C-строки. В сжатых данных
                # встречаются короткие последовательности печатных байтов с точкой.
                if DOMAIN.fullmatch(text) and block.startswith(bytes(width), match.end()):
                    yield name, match.start(), "имя", text.decode()


def profiles(rom, ui):
    # Количество и шаг взяты из цикла чтения таблицы. Поля авторизации не выводим.
    base = word(ui, pc_relative(ui, 0xEAFEE, 0x4B)) - BASE
    count, _, multiplier, shift = struct.unpack_from("<4H", ui, 0xEAFE4)
    check(
        (base, count, multiplier, shift) == (WAP.start, 0x294A, 0x2045, 0x00C0)
        and len(WAP) == 74
        and WAP.step == (0x45 << 3),
        "таблица WAP",
    )
    for row in WAP:
        network = cstr(rom, word(rom, row + 0x218) - BASE)
        apn = word(rom, row + 0x220) - BASE
        yield row, network, apn, cstr(rom, apn), cstr(rom, row + 8, 0x146), cstr(rom, row + 0x14E)


def classify(data, rows):
    rom, ui, main, avi = (data[key] for key in ("ROM", "UI", "MAIN", "DCM20"))
    labels = {}
    check(word(rom, 0x12B23C) == BASE + 0x686B6, "поиск по умолчанию")
    labels["ROM", 0x686B6] = "поиск по умолчанию"
    bookmarks = word(rom, 0x12B27C) - BASE
    check(bookmarks == 0x69609 and word(rom, 0x12B278) == 0x6B8, "заводские закладки")
    for index in range(7):
        pos = bookmarks + 2 + 0xAC * index
        labels["ROM", pos + 41] = "закладка " + cstr(rom, pos, 41)
    for row, _, apn, *_ in rows:
        labels["ROM", row + 8] = "домашняя страница WAP"
        labels["ROM", row + 0x14E] = "прокси WAP"
        labels["ROM", apn] = "APN"
    for offset in range(0x9CE00, 0x9CEF0, 8):
        key, callback = struct.unpack_from("<II", main, offset)
        if key in (0xBCEB, 0xBCEC) or 0xBCDE <= key <= 0xBCE3:
            _, _, pos, _, target = shortcut(ui, callback)
            check(target == 0x15E820, f"ярлык 0x{key:X}")
            labels["UI", pos] = f"ярлык меню 0x{key:X}"
    labels["UI", pc_relative(ui, 0x13964C, 0xA1)] = "резервная домашняя страница"
    labels["UI", pc_relative(ui, 0x219B8C, 0xA5)] = "префикс поискового запроса"
    for load in (0x1BF69C, 0x1BF6A4):
        pos = word(ui, pc_relative(ui, load, 0x48)) - BASE
        check(rom.startswith(b"application/xhtml+xml; profile=", pos), "профиль MIME")
        labels["ROM", rom.index(b"http://", pos, pos + 40)] = "профиль XHTML в MIME"
    # Код DCM хранит смещения целей BL внутри модуля, в отличие от ui.raw.
    pos = pc_relative(avi, 0x4522, 0xA2)
    other = pc_relative(ui, 0x22B0DA, 0xA1)
    tags = [
        word(avi, pc_relative(avi, pc, 0x4A)).to_bytes(4, "little")
        for pc in (0x4516, 0x4526, 0x4538)
    ]
    check(
        tags == [b"strf", b"IUAM", b"movi"]
        and cstr(avi, pos) == cstr(ui, other)
        and struct.unpack_from("<HH", ui, 0x22B0DE) == (0xF700, 0xEA14)
        and word(ui, 0x12B508) == 0xEAF37CCD
        and bl_target(avi, 0x452E) - 0x452E - 4 == 0x3AF0,
        "тег IUAM файла AVI",
    )
    labels["DCM20", pos] = "запись тега IUAM в AVI"
    labels["UI", other] = "сравнение тега AVI"
    labels["RES93AB0", 0x1668] = "текстовый ресурс оператора"
    game = data["RES93870"]
    keys = game.index("2.4.6.8".encode("utf-16le"))
    check("serpente" in game[keys : keys + 160].decode("utf-16le"), "подсказка игры")
    labels["RES93870", keys] = "клавиши змейки в итальянской подсказке"
    return labels


def device_fields(rom, ui):
    # По таблице инициализации .data сопоставить указатели на RAM с константами
    # заводской прошивки. Фактическое содержимое памяти телефона недоступно.
    initial, dest, length = struct.unpack_from("<3I", rom, 0x634C4)
    for name, call in (("MAUI", 0x1DBC9E), ("BDATE", 0x1DBCB6), ("DEV", 0x1DBD50)):
        getter = UI_BASE + bl_target(ui, call) - BASE
        ram = word(rom, pc_relative(rom, getter, 0x48))
        check(dest <= ram < dest + length, name)
        pos = initial - BASE + ram - dest
        yield f"  {name} по умолчанию из ROM+0x{pos:X} — {cstr(rom, pos)}"


def routes(rom, ui):
    # Проверить прямые переходы и аргументы в разобранных участках Thumb-1.
    for src, dst in (
        (0x210850, 0x219B7C),
        (0x219BEC, 0x152AC4),
        (0x2964, 0x32C8),
        (0x32F0, 0x1BED80),
        (0x3310, 0x16D394),
        (0x1C7C3E, 0x1D43E2),
        (0x1CFE46, 0x1D4498),
        (0x11ACBA, 0x11E628),
        (0x1C4D8E, 0x11E628),
        (0x1D204A, 0x1D45EC),
        (0x1D2050, 0x11E628),
        (0x1C84A4, 0x1DBC68),
        (0x1BF624, 0x1C8470),
        (0x1BB0C0, 0x108CD8),
        (0x1BB0CA, 0x1164B8),
        (0x1CA104, 0x14AA7E),
        (0x1CA118, 0x140DFC),
    ):
        check(bl_target(ui, src) == dst, f"UI+0x{src:X} → UI+0x{dst:X}")
    for src, dst in (
        (0xD8442, 0x4297A),
        (0x1311D2, 0x45074),
        (0x163928, 0x45074),
        (0x163968, 0x43058),
        (0x163972, 0x45D30),
        (0x1DBD50, 0x5DC9C),
        (0x1D0EB0, 0x45074),
    ):
        check(UI_BASE + bl_target(ui, src) == BASE + dst, f"UI+0x{src:X} → ROM+0x{dst:X}")
    check(
        word(ui, pc_relative(ui, 0x32F8, 0x48)) == 2948
        and struct.unpack_from("<2H", ui, 0x32FC) == (0x809E, 0x8458),
        "порт при bind",
    )
    check(
        ui.startswith(b"test_socket_create:mmi_nitz", pc_relative(ui, 0xD8440, 0xA1)),
        "текст диагностики NITZ",
    )
    profile = word(ui, pc_relative(ui, 0x1311C8, 0x49)) - BASE
    check(
        rom.startswith(b"[WAP_PROF]", profile)
        and b"PW= %s" in rom[profile : profile + 96]
        and struct.unpack_from("<2H", ui, 0x1311D6) == (0x0020, 0xE71A),
        "шаблон WAP_PROF",
    )
    check(
        ui.startswith(b"%s %s HTTP/1.1\r\nHost: %s", pc_relative(ui, 0x1D0E6E, 0xA1)),
        "формат HTTP/1.1",
    )
    check(
        ui.startswith(b"IMEI of SIM%d:%X", pc_relative(ui, 0x163918, 0xA1))
        and word(rom, pc_relative(rom, 0x43058, 0x49)) == 0xF01A69AB
        and struct.unpack_from("<2H", rom, 0x43060) == (0x2900, 0xD007)
        and bl_target(rom, 0x43070) == 0x44108,
        "условная диагностика IMEI",
    )
    for pos, index, name in ((0x10CA98, 0x29, "user-agent"), (0x10CBB0, 0x77, "x-wap-terminal-id")):
        check(word(rom, pos + 4) == index and cstr(rom, word(rom, pos) - BASE) == name, name)
    # Настройка 4 записывается по +0x6C. Чтение параметра 8 идёт через switch(8-4).
    check(
        0x1164D2 + 2 * ui[0x1164D2 + 1 + 4] == 0x116570
        and 0x14AA90 + 2 * ui[0x14AA90 + 1 + 4] == 0x14AAAA
        and struct.unpack_from("<H", ui, 0x116580)[0] == 0x66E0
        and struct.unpack_from("<H", ui, 0x14AAAA)[0] == 0x6EC0
        and struct.unpack_from("<H", ui, 0x1CA116)[0] == 0x2129,
        "настройка User-Agent",
    )
    fields = [
        cstr(ui, pc_relative(ui, src, 0xA1)).split("/")[0]
        for src in (
            0x1DBC96,
            0x1DBCB0,
            0x1DBCC6,
            0x1DBCD8,
            0x1DBCE8,
            0x1DBCEE,
            0x1DBD22,
            0x1DBD36,
            0x1DBD4A,
            0x1DBD60,
        )
    ]
    return [
        "Сетевые вызовы и диагностика",
        (
            "  UI+0x2964 → 0x32F0 → 0x3310. Привязка локального порта 2948. "
            "Удалённый адрес здесь не задан."
        ),
        "  UI+0x1C7C3E вызывает DNS. UI+0x1CFE46 передаёт connect адрес из структуры.",
        (
            "  UI+0x1D0E6E подставляет Host в HTTP. Вызовы send в UI+0x11ACBA, 0x1C4D8E, "
            "0x1D2050 и sendto в 0x1D204A получают буферы во время работы."
        ),
        "  UI+0x1DBC68 формирует данные браузера — " + ", ".join(fields) + ".",
        (
            "  UI+0x1BF632 → 0x116580 → 0x14AAAA → 0x1CA118. Поле User-Agent (0x29) "
            "зависит от настроек. Возможна передача характеристик при запросе."
        ),
        *device_fields(rom, ui),
        (
            "  ROM+0x10CBB0. Имя x-wap-terminal-id в словаре заголовков. "
            "Заполнение идентификатором не подтверждено."
        ),
        (
            "  UI+0x163918 → 0x163968 → ROM+0x43058. IMEI форматируется для диагностики "
            "с проверкой флага в RAM. Значение флага неизвестно."
        ),
        "  UI+0xD8440 → ROM+0x4297A. test_socket_create входит в текст диагностики NITZ.",
        (
            "  UI+0x1311D2. Формат WAP_PROF с полями имени и пароля записывается "
            "в локальный буфер. Прямая отправка этого буфера в конце функции не обнаружена."
        ),
        (
            "В проверенных ветках не установлена фоновая отправка идентификаторов. "
            "Статический анализ не показывает реальный трафик и не исключает другие пути, "
            "включая SMS, числовые адреса и данные, собранные во время работы."
        ),
    ]


def inspect(full=False):
    data = regions()
    rows = list(profiles(data["ROM"], data["UI"]))
    labels = classify(data, rows)
    lines = [
        "i17 Air V315. Статическая проверка области приложения [0, 0x3AE038)",
        "ROM, MAIN, UI, 22 DCM и 19 блоков строк. Поиск ASCII и UTF-16LE.",
        (
            f"Профилей WAP — {len(rows)}, непустых домашних страниц — "
            f"{sum(bool(r[4]) for r in rows)}, непустых полей прокси — {sum(bool(r[5]) for r in rows)}."
        ),
        "Встроенные строки и их назначение",
    ]
    hits = sorted(candidates(data))
    lines.append(
        f"  Найдено вхождений полных URL — {sum(hit[2] == 'URL' for hit in hits)}. "
        "Наличие адреса не подтверждает соединение."
    )
    for name, pos, kind, value in hits:
        label = labels.get((name, pos), f"нужна проверка ({kind})")
        if label not in ("APN", "прокси WAP", "домашняя страница WAP"):
            lines.append(f"  {name}+0x{pos:X}  {label}  {value}")
    if full:
        lines.append("Заводские профили WAP. Показаны код сети, APN, домашняя страница и прокси")
        for row, network, ptr, apn, home, proxy in rows:
            lines.append(
                f"  ROM+0x{row:X}  {network}  {apn} (0x{ptr:X})  {home or '—'}  {proxy or '—'}"
            )
    else:
        lines.append("Таблица операторов доступна с --full.")
    lines.extend(routes(data["ROM"], data["UI"]))
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true", help="показать все заводские профили WAP")
    try:
        print(inspect(parser.parse_args().full))
    except (OSError, ValueError, struct.error, lzma.LZMAError) as error:
        sys.exit(f"Проверка не пройдена. {error}")
