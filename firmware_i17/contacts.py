"""Interactive, offline contact export and microSD preparation. Never opens a COM port."""

from __future__ import annotations

import ctypes
import os
import string
import sys
import tempfile
from pathlib import Path

from .images import PRIVATE, Cancelled, Stop, local_file, require
from .phonebook import extract
from .storage import Library, folder
from .vcard import MAX_FILE, checked, encode, prepare

IMPORT = "IMPORT.VCF"


def publish(dest, data):
    """No truncation. Verify in the destination folder before a no-replace rename."""
    folder(dest.parent)
    require(not dest.is_symlink() and not dest.is_junction(), "Недопустимая ссылка на файл.")
    if dest.exists():
        require(
            local_file(dest, MAX_FILE) == data,
            "На карте уже есть другой IMPORT.VCF. Сохраните его отдельно и освободите это имя.",
        )
        return
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=dest.parent, suffix=".part", delete=False) as f:
            temp = Path(f.name)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        require(local_file(temp, MAX_FILE) == data, "Ошибка сверки временного файла.")
        if os.name == "nt":
            temp.rename(dest)
            temp = None
        else:
            os.link(temp, dest)
        require(local_file(dest, MAX_FILE) == data, "Не удалось проверить сохранённый VCF.")
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def save_local(base, filename, data):
    if base == PRIVATE:
        base.mkdir(exist_ok=True)
    folder(base)
    out = base / "contacts"
    out.mkdir(exist_ok=True)
    folder(out)
    # Each changed import gets its own directory so the on-card name stays constant.
    for index in range(1000):
        dest = out if not index else out / f"set_{index:03}"
        dest.mkdir(exist_ok=True)
        folder(dest)
        file = dest / filename
        if file.exists() and local_file(file, MAX_FILE) != data:
            continue
        publish(file, data)
        return file
    raise Stop("Нет свободного имени для нового файла.")


def choose(library, path=None):
    rows, bad = library.choices(snapshots_only=True)
    if bad:
        print(f"Пропущено непроверенных копий — {len(bad)}.")
    require(
        rows, "Сначала сохраните полную копию телефона через пункт 3 «Резервная копия» в i17.cmd."
    )
    if path:
        for row in rows:
            if row.path == path.absolute():
                return row
        raise Stop(
            "Выберите исходную копию или проверенный .bin из private/backups вместе с его .sha256."
        )
    if len(rows) == 1:
        return rows[0]
    for index, row in enumerate(rows, 1):
        print(f"{index}. {row.path.name}")
    n = input("Номер копии, Enter для отмены > ").strip()
    if not n:
        raise Cancelled("Отмена.")
    require(
        n.isascii() and n.isdecimal() and len(n) <= 5 and 1 <= int(n) <= len(rows),
        "Нет такой копии.",
    )
    return rows[int(n) - 1]


def verify(data):
    blob = encode(data)
    require(checked(blob) == data, "Ошибка обратной проверки контактов.")
    return blob


def check(library):
    rows, bad = library.choices(snapshots_only=True)
    if not rows and not bad and library.public:
        from .phonebook import Contact

        verify([Contact("Тест", "123")])
        print("Преобразование VCF проверено. Полных копий телефона пока нет.")
        return
    require(rows and not bad, "Не все копии прошли проверку.")
    for row in rows:
        entries = extract(library, row)
        if entries:
            verify(entries)
        print(f"{row.path.name} — контактов в памяти телефона {len(entries)}.")
    print("Копии и преобразование VCF проверены. Файлы не записывались. USB не используется.")


def make_export(lib, path=None):
    choice = choose(lib, path)
    people = extract(lib, choice)
    data = verify(people)
    print(f"Копия {choice.path.name}. Контактов телефона — {len(people)}.")
    return save_local(lib.base, choice.path.stem + ".vcf", data), data


def make_import(lib, path):
    require(path.suffix.lower() == ".vcf", "Нужен файл .vcf.")
    result = prepare(local_file(path, MAX_FILE))
    print(
        f"Готово записей — {len(result.contacts)}. Повторов при преобразовании — {result.duplicates}."
    )
    if result.skipped or result.shortened:
        print(
            f"Неподдерживаемых записей — {result.skipped}. Имена длиннее 20 знаков — {result.shortened}."
        )
        if input(
            "Пропустить неподдерживаемые записи и укоротить длинные имена? Введите ДА > "
        ).strip().upper() not in ("ДА", "YES"):
            raise Cancelled("Преобразование отменено.")
    data = verify(result.contacts)
    return save_local(lib.base, IMPORT, data), data


def drive_root(answer):
    letter = answer.strip().upper().rstrip("\\").removesuffix(":")
    require(
        len(letter) == 1 and letter in string.ascii_uppercase, "Укажите одну букву диска карты."
    )
    require(os.name == "nt", "Автоматическое копирование доступно в Windows.")
    root = Path(letter + ":\\")
    require(
        root.drive.upper()
        not in {os.environ.get("SystemDrive", "C:").upper(), PRIVATE.drive.upper()},
        "Выбран диск Windows или проекта. Укажите букву карты памяти.",
    )
    require(
        ctypes.windll.kernel32.GetDriveTypeW(str(root)) in (2, 3) and root.is_dir(),
        "Указанный диск недоступен. Проверьте подключение карты.",
    )
    return root


def copy_prompt(data):
    print(
        "Для импорта в i17 нужен IMPORT.VCF в корне microSD. Файл содержит открытые имена и номера."
    )
    answer = input("Буква диска microSD или Enter, чтобы оставить файл на ПК > ").strip()
    if not answer:
        return
    dest = drive_root(answer) / IMPORT
    if input(f"Проверьте диск. Записать {dest}? Введите ДА > ").strip().upper() not in (
        "ДА",
        "YES",
    ):
        raise Cancelled("Копирование на карту отменено. Файл на ПК сохранён.")
    publish(dest, data)
    print(f"Проверен {dest}. Безопасно извлеките карту и вставьте её в выключенный i17.")
    print("В нашей сборке откройте «Расширенные настройки → Контакты → Импорт с карты».")


def run(args, lib):
    if args == ["--check"]:
        check(lib)
        return
    require(len(args) <= 1, "Перетащите на i17.cmd один файл .bin или .vcf.")
    print("Контакты i17 • Только локальная обработка. SIM не считывается.")
    source = None
    if args:
        source = Path(args[0])
        op = {".bin": "1", ".vcf": "2"}.get(source.suffix.lower())
        require(op, "Перетащите один .bin из проекта или файл .vcf.")
    else:
        print("1. Извлечь контакты из копии i17 в VCF")
        print("2. Подготовить VCF для импорта в i17")
        print("3. Проверить копии без записи")
        op = input("Выберите действие или нажмите Enter для выхода > ").strip()
        if op in ("", "0"):
            return
    if op == "3":
        check(lib)
        return
    if op == "1":
        output, data = make_export(lib, source)
    elif op == "2":
        if source is None:
            file = input("Перетащите .vcf в это окно и нажмите Enter > ").strip().strip('"')
            if not file:
                return
            source = Path(file)
        output, data = make_import(lib, source)
    else:
        raise Stop("Неизвестный пункт меню.")
    print(f"Файл на ПК проверен — {output}")
    if op == "1":
        print("Для ручного переноса в i17 скопируйте этот файл на карту под именем IMPORT.VCF.")
    copy_prompt(data)


def main():
    try:
        run(sys.argv[1:], Library())
        return 0
    except (Cancelled, EOFError, KeyboardInterrupt):
        print("Выход. Новые действия отменены.")
        return 0
    except Stop as exc:
        print(str(exc), file=sys.stderr)
    except OSError as exc:
        print(
            f"Ошибка файла или диска (код {exc.errno}). Проверьте имя, права и свободное место.",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
