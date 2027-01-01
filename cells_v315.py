"""Offline Russian GSM data for V315. No handset or account access.

Input is OpenCellID's country or world CSV. Only GSM rows for MCC 250
are kept. Cell tower data from https://opencellid.org, CC BY-SA 4.0
(https://creativecommons.org/licenses/by-sa/4.0/). See cells/README.md.
"""

import argparse
import datetime as dt
import gzip
import hashlib
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
CARD = HERE / "cells" / "I17GSM.BIN"
SOURCE_SHA = "6ce8d77f1b421aa76ff9aafb7887043e4bbebbc6bdab5edcdf8a3d6cabd48c89"
SNAPSHOT = 20261006
ROW = struct.Struct("<HHHHiiI")
HEAD = struct.Struct("<4s4I")
MAX_ROWS = 1000000


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checksum(data):
    value = 2166136261
    for b in data:
        value = (value ^ b) * 16777619 & 0xFFFFFFFF
    return value


def seal(data):
    return data + struct.pack("<I", checksum(data))


def valid_point(lat, lon):
    return -900000 <= lat <= 900000 and -1800000 <= lon <= 1800000 and (lat or lon)


def valid_key(mcc, net, lac, cell):
    return mcc == 250 and 0 <= net <= 99 and 0 < lac < 65534 and 0 < cell < 65535


def read_gsm(path, dates=None):
    rows = {}
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    with opener(path, "rb") as stream:
        for i, line in enumerate(iter(lambda: stream.readline(4097), b""), 1):
            require(len(line) <= 4096 and i <= 80000000, "Превышен размер таблицы CSV")
            if not line.startswith(b"GSM,250,"):
                continue
            fields = line.rstrip().split(b",")
            require(len(fields) >= 13, f"Неполная строка OpenCellID {i}")
            key = tuple(map(int, fields[1:5]))
            if not valid_key(*key) or int(fields[9]) <= 0:
                continue
            lon, lat = (round(float(x) * 10000) for x in fields[6:8])
            if not valid_point(lat, lon):
                continue
            # A daily diff is not a full export. Never arbitrarily resolve
            # conflicting positions for the same key.
            require(key not in rows, f"Повтор идентификатора GSM в строке {i}")
            if dates is not None:
                dates.append(int(fields[12]))
            rows[key] = lat, lon
            require(len(rows) <= MAX_ROWS, "Слишком много сот")
    require(rows, "В файле нет подходящих записей GSM для РФ")
    return dict(sorted(rows.items()))


def valid_date(value):
    dt.date.fromisoformat(str(value))
    require(20000101 <= value < 21000101, "Неверная дата выгрузки")


def card_bytes(rows, date):
    valid_date(date)
    require(0 < len(rows) <= MAX_ROWS, "Пустая или слишком большая база")
    result = bytearray(seal(struct.pack("<4s3I", b"I17G", 1, date, len(rows))))
    for key in sorted(rows):
        p = rows[key]
        require(valid_key(*key) and valid_point(*p), "Неверная запись")
        result.extend(seal(struct.pack("<4Hii", *key, *p)))
    return bytes(result)


def read_card(data):
    require(len(data) >= HEAD.size, "Нет заголовка базы")
    magic, version, date, n, check = HEAD.unpack_from(data)
    valid_date(date)
    require(
        magic == b"I17G" and version == 1 and checksum(data[:16]) == check, "Неверный заголовок"
    )
    require(0 < n <= MAX_ROWS and len(data) == HEAD.size + n * ROW.size, "Неверная длина базы")
    out = {}
    last = ()
    for i in range(HEAD.size, len(data), ROW.size):
        *key, lat, lon, check = ROW.unpack_from(data, i)
        k = tuple(key)
        require(
            k > last
            and valid_key(*k)
            and valid_point(lat, lon)
            and check == checksum(data[i : i + 16]),
            f"Некорректная запись по смещению {i}",
        )
        out[k] = (lat, lon)
        last = k
    return date, out


def describe(payload):
    stamp, rows = read_card(payload)
    print(
        f"Выгрузка от {stamp // 10000:04d}-{stamp // 100 % 100:02d}-{stamp % 100:02d}. "
        f"Сот GSM в РФ — {len(rows)}, в сети 250-02 — {sum(k[1] == 2 for k in rows)}."
    )
    print(f"{len(payload)} байт. SHA-256 {sha(payload)}")
    return stamp


def commit_card(payload, path):
    import os
    import tempfile

    stamp, _ = read_card(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    old = None
    if path.exists():
        old = path.read_bytes()
        if old == payload:
            return False
        try:
            prev, _ = read_card(old)
        except ValueError:
            prev = 0
        require(stamp >= prev, "Выгрузка старее установленной. Файл сохранён без изменений.")
    with tempfile.TemporaryDirectory(dir=path.parent) as temp:
        new = Path(temp) / "new.bin"
        new.write_bytes(payload)
        require(new.read_bytes() == payload, "Ошибка при проверке нового файла")
        if old is not None:
            require(path.read_bytes() == old, "Файл изменился во время проверки")
            previous = Path(temp) / "old.bin"
            previous.write_bytes(old)
            require(previous.read_bytes() == old, "Не удалось проверить предыдущую базу")
            os.replace(previous, path.with_suffix(".BAK" if prev else ".BAD"))
        os.replace(new, path)
    return True


def run(argv=None):
    parser = argparse.ArgumentParser(description="Собрать I17GSM.BIN для microSD i17")
    parser.add_argument("--check", action="store_true", help="Только проверить готовый файл")
    parser.add_argument("source", nargs="?", type=Path, help="Свой CSV или CSV.GZ OpenCellID")
    args = parser.parse_args(argv)
    if args.check:
        describe(CARD.read_bytes())
        return
    if args.source:
        require(args.source.name.lower().endswith((".csv", ".csv.gz")), "Нужен CSV или CSV.GZ")
        dates = []
        rows = read_gsm(args.source, dates)
        stamp = int(dt.datetime.fromtimestamp(max(dates), dt.UTC).strftime("%Y%m%d"))
        require(
            stamp <= int(dt.datetime.now(dt.UTC).date().strftime("%Y%m%d")), "Дата данных в будущем"
        )
        payload = card_bytes(rows, stamp)
    else:
        from update_cells import fetch_card

        payload = fetch_card(CARD)
    if payload is None:
        payload = CARD.read_bytes()
    if commit_card(payload, CARD):
        print("База на ПК обновлена.")
    else:
        print("Файл на ПК уже актуален для этой выгрузки.")
    describe(CARD.read_bytes())
    print(f"Скопируйте в корень карты памяти только файл {CARD}")
    print("Подготовка на ПК завершена. На телефон ничего не записывалось.")


if __name__ == "__main__":
    try:
        run()
    except (OSError, EOFError, ValueError, OverflowError, KeyError, TypeError) as exc:
        import sys

        print("Не удалось подготовить базу.", str(exc), file=sys.stderr)
        sys.exit(1)
