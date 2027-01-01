"""Local, append-only snapshots and per-attempt recovery notes."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .images import (
    BACKUP,
    BOOT_SHA,
    END,
    EXPECTED,
    FIRST,
    PARTS,
    PREBUILT,
    PRIVATE,
    SIZE,
    Application,
    Stop,
    check_device,
    from_snapshot,
    local_file,
    require,
    sha,
)

SNAPSHOT = re.compile(r"i17_[0-9]{8}_[0-9]{6}_[a-f0-9]{8}\.bin")


def save_new(path, data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def folder(path):
    require(
        path.is_dir() and not path.is_symlink() and not path.is_junction(),
        f"Нужна локальная папка {path.name} без перенаправления.",
    )


@dataclass(frozen=True)
class Choice:
    path: Path
    digest: str
    label: str


def companion(path, tag):
    return path.with_suffix("." + tag + ".json")


class Library:
    def __init__(self, base: Path = PRIVATE):
        self.base = base
        self.public = PREBUILT and base == PRIVATE
        self.original = BACKUP if self.public else base / BACKUP.name
        self.copies = base / "backups"
        if not self.public or base.exists() or base.is_symlink() or base.is_junction():
            folder(base)
        if self.copies.exists() or self.copies.is_symlink():
            folder(self.copies)

    def prepare(self):
        self.base.mkdir(exist_ok=True)
        folder(self.base)
        self.copies.mkdir(exist_ok=True)
        folder(self.copies)
        require(
            shutil.disk_usage(self.copies).free >= SIZE * 3,
            "Недостаточно места для копии. Освободите минимум 12 МиБ.",
        )

    def snapshots(self):
        if not self.copies.exists():
            return []
        folder(self.copies)
        return sorted(
            (p for p in self.copies.glob("i17_*.bin") if SNAPSHOT.fullmatch(p.name)),
            key=lambda x: x.name,
            reverse=True,
        )

    def save(self, data: bytes):
        check_device(data)
        self.prepare()
        stamp = datetime.now(UTC).astimezone().strftime("%Y%m%d_%H%M%S")
        dest = self.copies / f"i17_{stamp}_{secrets.token_hex(4)}.bin"
        part = dest.with_suffix(".bin.part")
        checksum = dest.with_suffix(".sha256")
        require(
            not dest.exists() and not checksum.exists() and not part.exists(),
            "Имя копии занято. Прежние файлы сохранены.",
        )
        digest = sha(data)
        # A partial or interrupted file can never appear in the restore menu.
        save_new(part, data)
        require(local_file(part, SIZE) == data, "Проверка записанного файла не прошла.")
        save_new(checksum, f"{digest}  {dest.name}\n".encode("ascii"))
        # Rename cannot replace an existing destination on Windows.
        require(not dest.exists(), "Копия с этим именем уже существует.")
        part.rename(dest)
        require(self.read(dest) == data, "Копия на диске не совпала с телефоном.")
        return dest

    def read(self, path: Path):
        if path != self.original:
            folder(self.copies)
            require(
                path.parent == self.copies and SNAPSHOT.fullmatch(path.name),
                "Разрешены только локальные копии этого проекта.",
            )
        data = local_file(path, SIZE)
        check_device(data)
        want = f"{sha(data)}  {path.name}".encode("ascii")
        raw = local_file(path.with_suffix(".sha256"), 256)
        require(
            raw in (want, want + b"\n", want + b"\r\n"),
            f"Не совпала контрольная сумма {path.name}.",
        )
        if path == self.original:
            require(sha(data) == EXPECTED, "Не совпадает эталонная резервная копия.")
        return data

    def choices(self, *, snapshots_only=False):
        choices = []
        errors = []
        paths = self.snapshots()
        if not (self.public and snapshots_only):
            paths.insert(0, self.original)
        for path in paths:
            try:
                data = self.read(path)
                target = from_snapshot(data)
                choices.append(Choice(path, sha(data), target.label))
            except (Stop, OSError):
                errors.append(path.name)
        return choices, errors

    def load(self, selected: Choice) -> Application:
        raw = self.read(selected.path)
        require(sha(raw) == selected.digest, "Копия изменилась после выбора.")
        return from_snapshot(raw)

    def start(self, path, old: bytes, target: Application, operation, part_id):
        """Durable record before the DA can begin erasing application sectors."""
        require(self.read(path) == old, "Пропала или изменилась копия перед записью.")
        row = {
            "format": "i17-transaction-v1",
            "operation": operation,
            "part": part_id,
            "source": sha(old),
            "boot": BOOT_SHA,
            "target": target.digest,
            "after_app": sha(old[END:]),
        }
        file = companion(path, "start")
        blob = (json.dumps(row, sort_keys=True) + "\n").encode("ascii")
        save_new(file, blob)
        require(local_file(file, 1024) == blob, "Журнал восстановления не проверен.")

    def finish(self, path, readback: bytes):
        start = json.loads(local_file(companion(path, "start"), 1024))
        actual = from_snapshot(readback)
        require(
            isinstance(start, dict)
            and start.get("target") == actual.digest
            and start.get("boot") == BOOT_SHA
            and start.get("source") == sha(self.read(path)),
            "Изменился журнал или исходная копия. Сверка не завершена.",
        )
        record = {
            "format": "i17-verified-v1",
            "boot": sha(readback[:FIRST]),
            "application": actual.digest,
            "data_match": start.get("after_app") == sha(readback[END:]),
        }
        save_new(companion(path, "verified"), (json.dumps(record) + "\n").encode("ascii"))

    def interrupted(self, current: bytes, target: Application) -> int | None:
        """Only the latest attempt can explain a missing application header.
        A completed restore must retire all earlier interrupted operations.
        Return the expected flash part for a second, independent check."""
        check_device(current)
        try:
            files = []
            for note in self.copies.glob("i17_*.start.json"):
                candidate = note.with_name(note.name.removesuffix(".start.json") + ".bin")
                if SNAPSHOT.fullmatch(candidate.name):
                    files.append((note.stat().st_mtime_ns, candidate))
            if not files:
                return None
            files.sort(reverse=True)
            stamp, path = files[0]
            if (len(files) > 1 and files[1][0] == stamp) or companion(path, "verified").exists():
                return None
            record = json.loads(local_file(companion(path, "start"), 1024))
            original = self.read(path)
            if (
                isinstance(record, dict)
                and record.get("format") == "i17-transaction-v1"
                and record.get("operation") in ("install", "restore")
                and type(record.get("part")) is int
                and record["part"] in PARTS.values()
                and isinstance(record.get("target"), str)
                and re.fullmatch(r"[a-f0-9]{64}", record["target"])
                and record.get("source") == sha(original)
                and record.get("boot") == BOOT_SHA
                and record.get("after_app") == sha(current[END:])
                and original[END:] == current[END:]
                and (
                    target.factory
                    or original[FIRST:END] == target.data
                    or (record["operation"] == "restore" and record["target"] == target.digest)
                )
            ):
                return record["part"]
        except (Stop, ValueError, OSError):
            return None
        return None
