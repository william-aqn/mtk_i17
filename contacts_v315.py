"""Необязательный шаблон первого запуска i17. Без соединения с телефоном."""

import argparse
import json
import os
import re
import tempfile
import tkinter as tk
from pathlib import Path
from tkinter import messagebox

from build_v315 import (
    BACKUP,
    BASE,
    POLICY_BYTES,
    assemble,
    bundle,
    check,
    policy_table,
    read_policy,
)

CONFIG = BACKUP.parent / "trusted.json"


def parse_numbers(text):
    numbers = []
    for row, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        compact = re.sub(r"[ ()\t\-]", "", raw)
        if not re.fullmatch(r"\+?[1-9][0-9]{7,14}", compact):
            raise ValueError(f"Строка {row}. Нужен международный номер из 8–15 цифр.")
        number = compact.removeprefix("+")
        if number in numbers:
            raise ValueError(f"Повтор номера в строке {row}.")
        numbers.append(number)
    if not numbers:
        raise ValueError("Добавьте хотя бы один доверенный номер.")
    if len(numbers) > 20:
        raise ValueError("В список помещается до 20 номеров.")
    return numbers


def save_verified(numbers, domestic, build, path=CONFIG):
    expected = policy_table(numbers, domestic)
    at = build.symbols["v315_permissions"] - BASE
    check(
        numbers
        and build.manifest["filter_configured"]
        and build.rom[at : at + POLICY_BYTES] == expected,
        "List verification failed",
    )
    data = {"numbers": numbers, "domestic_ru": domestic}
    # Keep the last working file until both the archive and new list have
    # been checked. The temporary file inherits the private directory's ACL.
    pending = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", dir=path.parent, delete=False, encoding="utf-8", suffix=".part"
        ) as stream:
            pending = Path(stream.name)
            json.dump(data, stream, indent=2)
            stream.write("\n")
        check(json.loads(pending.read_text(encoding="utf-8")) == data, "List readback failed")
        os.replace(pending, path)
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)


def prepare(numbers, domestic):
    from test_build_v315 import screens

    build = assemble(policy=policy_table(numbers, domestic))
    screens(build, True)
    target = bundle(build)
    save_verified(numbers, domestic, build)
    return target


class ContactWindow:
    def __init__(self, root):
        self.root = root
        root.title("i17 Air   /   Начальный список")
        root.resizable(False, False)
        root.configure(bg="#F1F6F7")
        bg = "#F1F6F7"
        area = tk.Frame(root, bg=bg, padx=24, pady=20)
        area.pack()

        def line(text, size=14, bold=False, color="#263F4B"):
            label = tk.Label(
                area,
                text=text,
                bg=bg,
                fg=color,
                justify="left",
                anchor="w",
                wraplength=452,
                font=("Segoe UI", -size, "bold" if bold else "normal"),
            )
            label.pack(fill="x", pady=(1, 5))
            return label

        line("Начальный белый список", 23, True)
        line(
            "Необязательно. После установки меняйте номера в телефоне. "
            "Сохранённые там настройки имеют приоритет.",
            15,
        )
        line(
            "По одному номеру в строке, до 20 номеров. Укажите код страны. "
            "Российские номера вводите с +7."
        )
        self.numbers = tk.Text(
            area,
            height=9,
            width=35,
            wrap="none",
            font=("Consolas", -18),
            relief="flat",
            padx=12,
            pady=9,
            highlightthickness=1,
            highlightbackground="#CDDDE2",
        )
        self.numbers.pack(fill="x", pady=(3, 10))
        self.domestic = tk.BooleanVar(master=root, value=False)
        tk.Checkbutton(
            area,
            variable=self.domestic,
            bg=bg,
            fg="#123E44",
            activebackground=bg,
            font=("Segoe UI", -14),
            anchor="w",
            text="Учитывать российский национальный формат с 8",
        ).pack(fill="x")
        line(
            "Только для адреса национального типа. Скрытые номера и отправители "
            "с неопределённым типом могут быть отклонены.",
            13,
            color="#536A76",
        )
        self.action = tk.Button(
            area,
            text="Проверить и собрать на ПК",
            command=self.submit,
            bg="#006C62",
            activebackground="#00564E",
            fg="white",
            activeforeground="white",
            bd=0,
            pady=9,
            font=("Segoe UI", -16, "bold"),
        )
        self.action.pack(fill="x", pady=(6, 10))
        self.status = line(
            "Телефон не изменится. Номера хранятся на этом ПК в папке private "
            "и в локальных сборках. Не публикуйте их.",
            14,
        )
        if CONFIG.exists():
            try:
                read_policy()
                old = json.loads(CONFIG.read_text(encoding="utf-8-sig"))
                self.domestic.set(old["domestic_ru"])
                self.numbers.insert("1.0", "\n".join("+" + n for n in old["numbers"]))
            except (ValueError, OSError):
                self.status.configure(
                    text="Не удалось проверить private/trusted.json. Файл сохранён без изменений.",
                    fg="#9B3131",
                )
                self.action.configure(state="disabled")
        self.numbers.focus_set()

    def submit(self):
        try:
            numbers = parse_numbers(self.numbers.get("1.0", "end-1c"))
        except ValueError as exc:
            self.status.configure(text=str(exc), fg="#9B3131")
            return
        if CONFIG.exists() and not messagebox.askokcancel(
            title="Сохранить начальный список?",
            message="После проверки шаблон на ПК будет заменён. Ранее собранные архивы сохранятся.",
            parent=self.root,
        ):
            return
        self.status.configure(text="Собираю и проверяю код телефона на ПК…", fg="#263F4B")
        self.action.configure(state="disabled")
        self.root.update_idletasks()
        try:
            target = prepare(numbers, self.domestic.get())
        # A GUI callback must restore its button even after an unexpected
        # build error. Never echo the user's numbers in the status label.
        except Exception as exc:  # noqa: BLE001
            self.status.configure(
                text=f"Сборка не завершена ({type(exc).__name__}). Предыдущий список сохранён.",
                fg="#9B3131",
            )
        else:
            self.status.configure(
                text=f"Проверено номеров — {len(numbers)}. "
                f"Архив для эмулятора — private/V315-lab/{target.name}. "
                "На телефон ничего не записано.",
                fg="#006C62",
            )
        finally:
            self.action.configure(state="normal")


def selftest():
    cases = (
        "",
        "900",
        "+7TEST",
        "1234567890123456",
        "12345678\n+12345678",
        "\n".join(str(10000000 + i) for i in range(21)),
    )
    for bad in cases:
        try:
            parse_numbers(bad)
        except ValueError:
            continue
        raise AssertionError("Invalid input accepted")
    numbers = parse_numbers(" +7 (900) 000-00-01\n\n442079460000 ")
    check(numbers == ["79000000001", "442079460000"], "Formatting")
    build = assemble(policy=policy_table(numbers, True))
    with tempfile.TemporaryDirectory() as work:
        dest = Path(work) / "trusted.json"
        save_verified(numbers, True, build, dest)
        before = dest.read_bytes()
        try:
            save_verified(numbers[:1], False, build, dest)
        except ValueError:
            pass
        else:
            raise AssertionError("Unexpected list replacement")
        check(before == dest.read_bytes(), "Previous file lost")
    root = tk.Tk()
    root.withdraw()
    try:
        window = ContactWindow(root)
        window.numbers.delete("1.0", "end")
        window.numbers.insert("1.0", "900")
        window.submit()
        check("8–15" in window.status.cget("text"), "Validation message")
    finally:
        root.destroy()
    print("Private list editor: formatting, limits, atomic save, readback and UI validation OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    if parser.parse_args().check:
        selftest()
    else:
        root = tk.Tk()
        ContactWindow(root)
        root.mainloop()
