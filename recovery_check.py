"""Проверка модели возврата V315 на ПК. Нет доступа к устройству и записи образов."""

import argparse
import hashlib
import struct
import sys
from functools import partial
from zipfile import BadZipFile

sys.dont_write_bytecode = True

from build_v315 import DICT, MAP, STREAM, assemble, bundle, policy_table
from inspect_i17 import BACKUP, BASE, EXPECTED
from menu_i17 import section

FIRST, END = 0xA000, 0x3AE038
LENGTH = END - FIRST
ORIGINAL = "5b08e26d606f96e6e4ea332cdd1d1092118cc2ef865e37f5b40aa3c6b99e801f"
HALVES = (
    0xD7F40,
    0xE0580,
    0xE7B80,
    0xE7D00,
    0xF3140,
    0x166280,
    0x189D40,
    0x18A380,
    0x18CF00,
    0x19B440,
    0x1DA900,
    0x203440,
    0x210C80,
    0x2318C0,
    0x2519C0,
    0x252140,
)

# Absolute, half-open intervals. Native and compressed sizes vary with the
# reference build. The ALICE intervals are derived from the original map.
CHANGES = (
    (0x69609, 0x69CC1, "Заводские закладки"),
    (0x8D43C, 0x8DFA4, "Заставка включения"),
    (0x8DFA4, 0x8EAD4, "Заставка выключения"),
    (0x90190, 0x901A0, "Тишина в школе"),
    (0x90A90, 0x90AA0, "Контакты на microSD"),
    (0x91400, 0x91410, "Расширенные настройки вызовов"),
    (0x91AA0, 0x91AB0, "Пункт белого списка"),
    (0x91EE0, 0x91EF0, "Пункт администраторов"),
    (0x92FC0, 0x92FD0, "Пункты мультимедиа"),
    (0x930C0, 0x930D0, "Интернет-радио"),
    (0x930E2, 0x930E4, "Главное меню"),
    (0x93738, 0x93AC8, "Указатели языков"),
    (0xAAEC4, 0xAAFA4, "Режимы ввода"),
    (0xC190C, 0xC1910, "Команда снимка AT%CUSTOM"),
    (0xCFC6C, 0xD07D4, "Страница 15 и код приложения"),
    (0xD07D6, 0xD10ED, "Значок на странице 16"),
    (0xDAA20, 0xFC000, "Клиент MAX и TLS"),
    (0xFC000, 0x102A20, "Фильтр, меню и обработчики"),
    (0x102A20, 0x10AF61, "Тексты RU, EN и общий словарь"),
    (0x12C8A4, 0x12C8A8, "Длина ZIMAGE"),
    (0x12C8BD, 0x19CCA0, "Сжатый ZIMAGE и выравнивание"),
    (0x19CCA0, 0x19DF23, "Экран «МАКС БОТ» и остаток ZIMAGE"),
)


def check(ok, message):
    if not ok:
        raise ValueError(message)


def verify_bytes(blob, size, digest):
    check(len(blob) == size, "Неверная длина данных")
    check(hashlib.sha256(blob).hexdigest() == digest, "Не совпадает SHA-256")


def read_original():
    # The complete backup is streamed only for its reference hash. Keep
    # only the application and independently verify those exact bytes.
    with BACKUP.open("rb") as source:
        check(source.seek(0, 2) == 4 * 1024 * 1024, "Размер исходной копии")
        source.seek(0)
        check(
            hashlib.file_digest(source, "sha256").hexdigest() == EXPECTED,
            "Не совпадает исходная копия V315",
        )
        source.seek(FIRST)
        original = source.read(LENGTH)
    verify_bytes(original, LENGTH, ORIGINAL)
    return original


def check_manifest(data, digest):
    check(
        data["format"] == "i17-v315-offline-app-1"
        and data["flashable"] is False
        and data["filter_configured"] is False
        and data["source_sha256"] == EXPECTED
        and data["app_sha256"] == digest
        and (data["start"], data["end"]) == (FIRST, END),
        "Не та исходная копия, сборка или область приложения",
    )


def read_build():
    empty = policy_table()
    reference = assemble(policy=empty)
    build = reference.rom[FIRST:]
    digest = hashlib.sha256(build).hexdigest()
    check_manifest(reference.manifest, digest)
    at = reference.symbols["v315_permissions"] - BASE - FIRST
    check(
        len(build) == LENGTH
        and 0 <= at <= LENGTH - len(empty)
        and build[at : at + len(empty)] == empty,
        "Ожидается пустая таблица номеров",
    )
    # bundle compares both archive members byte for byte with this in-memory
    # rebuild. Never search the folder for a different or older package.
    archive = bundle(reference, check_only=True)
    check(archive.stem == digest[:16], "Имя архива не соответствует сборке")
    ui = section("ui.raw")
    check(
        len(ui) == len(reference.ui)
        and tuple(p for p in range(0, len(ui), 64) if ui[p : p + 64] != reference.ui[p : p + 64])
        == HALVES,
        "Изменились другие распакованные половины ALICE",
    )
    return build, reference.manifest


def alice_intervals(original):
    check((STREAM, MAP, DICT) == (0x1CC0D8, 0x3977E4, 0x3AA298), "Границы ALICE")
    result = []
    for pos in HALVES:
        # Each directory word has a 24-bit absolute start and the packed
        # length of the first 64-byte half encoded in its top six bits.
        index = MAP - FIRST + 4 * (pos // 128)
        first, following = struct.unpack_from("<II", original, index)
        start, end = first & 0xFFFFFF, following & 0xFFFFFF
        middle = start + 13 + (first >> 26)
        check(
            not (first & 0x3000000) and STREAM <= start < middle < end <= MAP,
            "Границы половины ALICE",
        )
        left, right = (middle, end) if pos & 64 else (start, middle)
        result.append((left, right, f"ALICE UI+0x{pos:X}"))
    return tuple(result)


def differences(original, build):
    check(len(original) == len(build) == LENGTH, "Неполная область")
    check(
        original[MAP - FIRST : DICT - FIRST] == build[MAP - FIRST : DICT - FIRST],
        "Изменилась карта ALICE",
    )
    check(original[DICT - FIRST :] == build[DICT - FIRST :], "Изменился словарь ALICE")
    diff = bytes(a != b for a, b in zip(original, build))
    previous, total = FIRST, 0
    for start, end, name in CHANGES + alice_intervals(original):
        check(previous <= start < end <= END, "Пересечение известных областей")
        changed = diff.count(1, start - FIRST, end - FIRST)
        check(changed, "Нет ожидаемого изменения в области " + name)
        previous, total = end, total + changed
    check(diff.count(1) == total, "Обнаружена правка вне известных областей")
    return diff


def changed_blocks(diff, size):
    # Block boundaries are relative to the dump origin, not to FIRST.
    check(size in (4096, 8192, 16384, 32768, 65536), "Неизвестный сценарий")
    return tuple(
        start
        for start in range(FIRST // size * size, END, size)
        if diff.find(b"\x01", max(0, start - FIRST), min(LENGTH, start + size - FIRST)) >= 0
    )


def runs(blocks, size):
    spans = []
    for start in blocks:
        if spans and spans[-1][1] == start:
            spans[-1] = (spans[-1][0], start + size)
        else:
            spans.append((start, start + size))
    return spans


def simulate(original, build, digest, current, blocks, size):
    """Hash the virtual result, accepting only known whole-block states.

    Unknown bytes, including torn blocks, are rejected even if a hypothetical
    full-block replacement would hide the mismatch. No output image is built.
    """
    check(len(original) == len(build) == len(current) == LENGTH, "Неполный снимок")
    check(
        size > 0 and all(FIRST <= p and p + size <= END and p % size == 0 for p in blocks),
        "Блок вне приложения или без выравнивания",
    )
    forward, reverse = hashlib.sha256(), hashlib.sha256()
    cursor, remaining = 0, 0
    for address in blocks:
        start = address - FIRST
        end = start + size
        check(start >= cursor, "Повтор или наложение блоков")
        gap = current[cursor:start]
        check(
            gap == original[cursor:start] == build[cursor:start],
            "Неизвестное изменение между блоками",
        )
        old, new, now = original[start:end], build[start:end], current[start:end]
        check(old != new and now in (old, new), "Лишний, посторонний или частично изменённый блок")
        forward.update(gap)
        forward.update(new)
        reverse.update(gap)
        reverse.update(old)
        remaining += now == new
        cursor = end
    tail = current[cursor:]
    check(tail == original[cursor:] == build[cursor:], "Неизвестное изменение в конце области")
    forward.update(tail)
    reverse.update(tail)
    check(
        forward.hexdigest() == digest and reverse.hexdigest() == ORIGINAL,
        "Не совпадает результат моделирования",
    )
    return remaining


def must_fail(func, *args):
    try:
        func(*args)
    except ValueError:
        return
    raise AssertionError("Проверка приняла некорректные данные")


def test_errors(original, build, manifest, blocks, rollback):
    size = 4096
    digest = manifest["app_sha256"]
    must_fail(verify_bytes, original[:-1], LENGTH, ORIGINAL)
    must_fail(verify_bytes, build, LENGTH, ORIGINAL)
    must_fail(verify_bytes, original, LENGTH, digest)
    for wrong in (
        {"source_sha256": digest},
        {"filter_configured": True},
        {"end": END + 1},
        {"app_sha256": ORIGINAL},
    ):
        must_fail(check_manifest, manifest | wrong, digest)
    must_fail(rollback, build, blocks[:-1], size)
    must_fail(rollback, build, blocks[:1] + blocks, size)
    must_fail(rollback, build, (blocks[0] + 1,) + blocks[1:], size)
    must_fail(rollback, build, blocks + (END & -size,), size)
    # A changed byte in an untouched block, then an unchanged neighbour
    # within the first changed block. Neither may be silently overwritten.
    bad = bytearray(build)
    for index in (0, blocks[0] - FIRST):
        bad[index] ^= 1
        must_fail(rollback, bad, blocks, size)
        bad[index] ^= 1
    # Alter the original map, dictionary, and the untouched sibling of a
    # changed half. Each must invalidate the permitted set of byte ranges.
    for address in (MAP, DICT, alice_intervals(original)[0][1]):
        bad[address - FIRST] ^= 1
        must_fail(differences, original, bad)
        bad[address - FIRST] ^= 1
    start = blocks[len(blocks) // 2] - FIRST
    bad[start : start + size // 2] = original[start : start + size // 2]
    check(
        bad[start : start + size]
        not in (original[start : start + size], build[start : start + size]),
        "Не удалось создать смешанный блок для теста",
    )
    must_fail(rollback, bad, blocks, size)


def report():
    """Проверка для владельца. Текущий список может быть пустым или заполненным."""
    original = read_original()
    selected = assemble()
    path = bundle(selected, check_only=True)
    data = selected.manifest
    check(
        data["flashable"] is False and data["source_sha256"] == EXPECTED,
        "Неподдерживаемый тип сборки",
    )
    check(
        data["application"] == "МАКС БОТ" and data["browser_bookmarks"] == ["http://google.com"],
        "Неверная версия приложения",
    )
    location = data["administrators"]
    check(
        location["default"] is False
        and location["source"] == "GSM"
        and location["card"] == "I17GSM.BIN"
        and location["storage"] == "microSD",
        "Не совпали параметры администраторов или расположение базы сот",
    )
    differences(original, selected.rom[FIRST:])
    print("Копия исходной V315 проверена. Сборка совпадает с исходниками и начальным шаблоном.")
    print("Файл", path)
    print("Начальный шаблон", "с номерами" if data["filter_configured"] else "пуст")
    print("Режим фильтра и ограничение исходящих выбираются в телефоне.")
    print("Автоответ SMS по соте по умолчанию выключен. Проверьте раздел «Администраторы».")
    print("Для поиска по соте скопируйте cells\\I17GSM.BIN в корень карты microSD.")
    print("Сохранённые на телефоне настройки имеют приоритет. ПК их не считывал.")
    print("Этот ZIP предназначен только для проверки на ПК. i17.cmd не записывает его в телефон.")
    print("Телефон и его настройки не изменялись.")


def main():
    original = read_original()
    build, manifest = read_build()
    digest = manifest["app_sha256"]
    rollback = partial(simulate, original, build, digest)
    diff = differences(original, build)
    total = diff.count(1)
    print(f"V315 {digest[:16]}. Область [0x{FIRST:X}, 0x{END:X}), различаются {total} байт.")
    print(f"Карта и словарь ALICE совпали с исходными. Изменено половин блоков: {len(HALVES)}.")
    for start, end, name in alice_intervals(original):
        print(
            f"  {name}  [0x{start:06X}, 0x{end:06X})  байт {diff.count(1, start - FIRST, end - FIRST)}"
        )
    print("Размеры блоков условные. Правая граница каждого интервала исключена.")
    for size in (4096, 8192, 16384, 32768, 65536):
        blocks = changed_blocks(diff, size)
        spans = runs(blocks, size)
        outside = sum(max(0, FIRST - a) + max(0, b - END) for a, b in spans)
        summary = f"{size // 1024:2} КиБ, блоков {len(blocks)}, диапазонов {len(spans)}."
        if outside:
            must_fail(rollback, build, blocks, size)
            print(
                f"{summary} Отказ. За границей приложения {outside} байт, конец 0x{spans[-1][1]:X}."
            )
            continue
        for state, expected in ((build, len(blocks)), (original, 0)):
            check(rollback(state, blocks, size) == expected, "Состояние блоков")
        # A simulated interruption after complete blocks, with no output file.
        split = len(blocks) // 2
        offset = blocks[split] - FIRST
        interrupted = original[:offset] + build[offset:]
        check(rollback(interrupted, blocks, size) == len(blocks) - split, "Прерванный возврат")
        print(
            f"{summary} Возврат совпал. Внутри блоков ещё {len(blocks) * size - total} неизменённых байт."
        )
        if size == 4096:
            for start, end in spans:
                print(f"  [0x{start:06X}, 0x{end:06X})")
            test_errors(original, build, manifest, blocks, rollback)
    print("Тесты ошибок прошли. Проверена модель на ПК. Архивы и образы не записывались.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="выполнить все проверки (по умолчанию)"
    )
    parser.add_argument("--report", action="store_true", help="проверить текущую сборку на ПК")
    options = parser.parse_args()
    try:
        if options.report:
            report()
        else:
            main()
    except (ValueError, BadZipFile, OSError, RuntimeError) as error:
        sys.exit(f"Проверка остановлена. {error}")
