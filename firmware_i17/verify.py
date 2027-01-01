"""Read-only public release verifier. No serial discovery or firmware compilation."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from . import images as i
from .storage import folder

APPLICATION = "images/" + i.RELEASE_NAME
ORIGINAL = "images/" + i.CLEAN_NAME
COMPANION = ORIGINAL.removesuffix(".bin") + ".sha256"
CATALOG = "cells/I17GSM.BIN"
CHECKS = "SHA256SUMS"
FILES = (
    "README.md",
    "docs/install.md",
    "docs/calls.md",
    "docs/quiet.md",
    "docs/contacts.md",
    "docs/location.md",
    "docs/radio.md",
    "docs/interface.md",
    "docs/max.md",
    "docs/notices.md",
    "i17.cmd",
    "cells/README.md",
    CATALOG,
    "cells_v315.py",
    "update_cells.py",
    "deps/mt6261_da.b64",
    "deps/LICENSE.MbedTLS",
    "deps/LICENSE.TF-PSA-Crypto",
    "firmware_i17/__init__.py",
    "firmware_i17/__main__.py",
    "firmware_i17/images.py",
    "firmware_i17/service.py",
    "firmware_i17/reader.py",
    "firmware_i17/programmer.py",
    "firmware_i17/storage.py",
    "firmware_i17/verify.py",
    "firmware_i17/phonebook.py",
    "firmware_i17/vcard.py",
    "firmware_i17/contacts.py",
    "firmware_i17/radio.py",
    "firmware_i17/screenshot.py",
    "docs/screenshot.md",
)
PAYLOAD = tuple(sorted((*FILES, "manifest.json", APPLICATION, ORIGINAL, COMPANION)))


def manifest():
    return {
        "format": "i17-v315-public-1",
        "board": i.BOARD.decode(),
        "firmware": i.VERSION.decode(),
        "application_sha256": i.CUSTOM_SHA,
        "factory_template_sha256": i.CLEAN_SHA,
        "factory_application_sha256": i.FACTORY_SHA,
        "application_range": [i.FIRST, i.END],
        "factory_erased_from": i.END,
        "embedded_contacts": 0,
        "seed_numbers": 0,
        "hardware_install_tested": False,
    }


def sums(data):
    i.require(
        set(data) == set(PAYLOAD) and len(PAYLOAD) == len(set(PAYLOAD)), "Неверный список файлов."
    )
    return "".join(f"{i.sha(data[k])}  {k}\n" for k in PAYLOAD).encode("utf-8")


def check_data(data, checks, *, updated_cells=False):
    from cells_v315 import read_card

    i.require(len(PAYLOAD) == len(set(PAYLOAD)) and set(data) == set(PAYLOAD), "Неполный комплект.")
    expected = checks.decode("utf-8").splitlines()
    i.require(len(expected) == len(PAYLOAD), "Проверьте SHA256SUMS.")
    changed = False
    for name, line in zip(PAYLOAD, expected, strict=True):
        sig, _, label = line.partition("  ")
        i.require(
            re.fullmatch("[0-9a-f]{64}", sig) and label == name,
            "Повреждён список контрольных сумм.",
        )
        if i.sha(data[name]) != sig:
            i.require(updated_cells and name == CATALOG, f"Изменён файл {name}.")
            changed = True
    i.require(json.loads(data["manifest.json"]) == manifest(), "Манифест не соответствует версии.")
    i.require(
        data[COMPANION] == f"{i.CLEAN_SHA}  {i.CLEAN_NAME}\n".encode("ascii"),
        "Проверьте сумму оригинала.",
    )
    i.require(
        i.clean_factory(data[ORIGINAL]) == data[ORIGINAL],
        "В заводской копии есть пользовательская область.",
    )
    target = i.release_application(data[APPLICATION])
    date, cells = read_card(data[CATALOG])
    return target, date, len(cells), changed


def check_folder(root: Path):
    folder(root)
    data = {}
    for name in PAYLOAD:
        p = root / name
        folder(p.parent)
        data[name] = i.local_file(p, 20_000_020 if name == CATALOG else i.SIZE)
    return check_data(data, i.local_file(root / CHECKS, 16384), updated_cells=True)


def main():
    try:
        i.require(i.PREBUILT, "Запустите проверку из распакованного архива.")
        app, date, rows, changed = check_folder(i.ROOT)
        from .programmer import agent_image

        agent_image()
        i.require(i.prepare().digest == app.digest, "Сборка не прошла проверку.")
        print("i17 Air · V315 · проверка без USB")
        print(f"Проверены файлы комплекта и агент. Сборка {app.digest[:16]}.")
        print("Заводская копия очищена. Начальный список номеров пуст.")
        print(
            f"База GSM — {rows} записей, {date}."
            + (" Локальная версия обновлена." if changed else "")
        )
        print("Установка на реальной плате не проверена.")
    except (OSError, i.Stop, ValueError, TypeError) as exc:
        print(
            str(exc)
            if isinstance(exc, i.Stop)
            else "Проверка комплекта не прошла. Распакуйте архив заново.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
