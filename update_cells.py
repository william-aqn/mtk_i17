"""Download public OpenCellID data only. No account, GPS or handset requests."""

import datetime as dt
import hashlib
import json
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener

from cells_v315 import (
    HERE,
    SNAPSHOT,
    SOURCE_SHA,
    card_bytes,
    read_card,
    read_gsm,
    require,
    valid_date,
)

REPO = "yuiseki/opencellid"
HUB = "https://huggingface.co"
CACHE = HERE / "private" / "cells"
MAX_SOURCE = 512 << 20


class HTTPS(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        dest = urlsplit(newurl)
        require(
            dest.scheme == "https"
            and dest.hostname
            and (
                dest.hostname == "huggingface.co"
                or dest.hostname.endswith((".huggingface.co", ".hf.co"))
            ),
            "Неожиданный адрес загрузки",
        )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def request(url):
    return build_opener(HTTPS()).open(url, timeout=60)


def metadata(url):
    with request(url) as r:
        raw = r.read(4_000_001)
    require(len(raw) <= 4_000_000, "Слишком большой манифест")
    return json.loads(raw)


def latest():
    info = metadata(f"{HUB}/api/datasets/{REPO}")
    commit = info["sha"]
    require(re.fullmatch(r"[a-f0-9]{40}", commit), "Неверная версия выгрузки")
    options = [
        m[1]
        for item in info["siblings"]
        if (m := re.fullmatch(r"raw/(\d{4}-\d\d-\d\d)/cell_towers\.csv\.gz", item["rfilename"]))
    ]
    require(options, "В публичном зеркале нет снимков OpenCellID")
    day = max(options)
    stamp = int(day.replace("-", ""))
    valid_date(stamp)
    require(
        SNAPSHOT <= stamp <= int(dt.datetime.now(dt.UTC).date().strftime("%Y%m%d")),
        "Неверная дата снимка",
    )
    base = f"{HUB}/datasets/{REPO}/resolve/{commit}/raw/{day}/"
    desc = metadata(base + "MANIFEST.json")["files"]["cell_towers.csv.gz"]
    size, digest = desc["bytes"], desc["sha256"]
    require(
        re.fullmatch("[a-f0-9]{64}", digest)
        and type(size) is int
        and 0 < size <= MAX_SOURCE
        and (stamp != SNAPSHOT or digest == SOURCE_SHA),
        "Неверная контрольная сумма или длина источника",
    )
    return stamp, base + "cell_towers.csv.gz", size, digest


def verified(path, size, digest):
    if not path.is_file() or path.stat().st_size != size:
        return False
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest() == digest


def fetch_card(card):
    print("Проверяю последнюю открытую выгрузку OpenCellID на Hugging Face…", flush=True)
    date, url, size, digest = latest()
    if card.exists():
        try:
            current, _ = read_card(card.read_bytes())
        except ValueError:
            current = 0
        if current > date:
            print("Локальная база новее публичной выгрузки.")
            return None
    CACHE.mkdir(parents=True, exist_ok=True)
    source = CACHE / f"opencellid-{date}.csv.gz"
    if not verified(source, size, digest):
        print(f"Загружаю {size:,} байт на ПК…", flush=True)
        with tempfile.TemporaryDirectory(dir=CACHE) as folder:
            temp = Path(folder) / "source.csv.gz"
            with request(url) as stream, temp.open("xb") as dst:
                while block := stream.read(1 << 20):
                    require(dst.tell() + len(block) <= size, "Превышен размер файла")
                    dst.write(block)
            require(verified(temp, size, digest), "Неполная загрузка или ошибка SHA-256")
            temp.replace(source)
    print("Проверка SHA-256 пройдена. Отбираю российские соты GSM…", flush=True)
    rows = read_gsm(source)
    require(any(k[1] == 2 for k in rows), "В выгрузке пропала сеть 250-02")
    return card_bytes(rows, date)
