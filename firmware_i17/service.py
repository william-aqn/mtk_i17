"""Common supervised workflow. There is deliberately no silent installation,
arbitrary target path, raw-flash command or switch to suppress verification."""

from __future__ import annotations

import os
import secrets
import signal
import sys
from contextlib import contextmanager

from .images import (
    PREBUILT,
    PRIVATE,
    Cancelled,
    Stop,
    from_snapshot,
    personalize,
    prepare,
    require,
    sha,
)
from .programmer import Plan, Programmer, agent_image
from .reader import Reader, wait_phone
from .storage import Library

TITLES = {
    "backup": "Резервная копия",
    "install": "Установка экспериментальной V315",
    "restore": "Восстановление прошивки из копии",
}


@contextmanager
def exclusive():
    """A crash releases the OS lock. No stale lock file to remove."""
    require(os.name == "nt", "Работа с телефоном доступна в Windows.")
    import ctypes
    from ctypes import wintypes

    system = ctypes.WinDLL("kernel32", use_last_error=True)
    mutex = system.CreateMutexW
    mutex.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    mutex.restype = wintypes.HANDLE
    close = system.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    ctypes.set_last_error(0)
    handle = mutex(None, False, r"Local\i17_MTK_V315_device")
    err = ctypes.get_last_error()
    require(bool(handle), "Не удалось занять сеанс USB.")
    try:
        require(err != 183, "С телефоном уже работает другое окно i17. Дождитесь завершения.")
        yield
    finally:
        close(handle)


@contextmanager
def during_write():
    """Avoid interrupting a sector halfway through with Ctrl+C or sleep."""
    saved = {}
    kernel = None
    try:
        for sig in (signal.SIGINT, getattr(signal, "SIGBREAK", None)):
            if sig is not None:
                saved[sig] = signal.signal(sig, signal.SIG_IGN)
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes

            kernel = ctypes.WinDLL("kernel32")
            kernel.SetThreadExecutionState.argtypes = [wintypes.DWORD]
            kernel.SetThreadExecutionState.restype = wintypes.DWORD
            require(
                kernel.SetThreadExecutionState(0x80000001), "Не удалось заблокировать спящий режим."
            )
        yield
    finally:
        if kernel is not None:
            kernel.SetThreadExecutionState(0x80000000)
        for sig, previous in saved.items():
            signal.signal(sig, previous)


class Receipt:
    """One exact transfer on this powered session, issued after operator input."""

    def __init__(self, plan, part):
        self.plan = plan
        self.part = part
        self.used = False

    def consume(self, plan, part):
        require(
            not self.used and self.plan is plan and self.part == part,
            "Нет действующего подтверждения.",
        )
        self.used = True


class Service:
    def __init__(
        self, library: Library, *, log=print, ask=input, open_port=wait_phone, challenge=None
    ):
        self.library = library
        self.log = log
        self.ask = ask
        self.open_port = open_port
        self.challenge = challenge or (lambda: f"{secrets.randbelow(900000) + 100000}")
        self.phase = "start"
        self.path = None

    def load_target(self, op, *, offline=False):
        if op == "backup":
            original = self.library.original
            if original.exists():
                try:
                    self.library.read(original)
                except (Stop, OSError):
                    if offline:
                        raise
                    self.log("Исходная копия на ПК не прошла проверку. Сохраню новую отдельно.")
                else:
                    self.log("Исходная копия V315 на ПК цела.")
            return None
        if op == "install":
            if PREBUILT:
                self.log("Проверяю заводской образ и готовую сборку ROM и VIVA.")
            else:
                self.log("Собираю ROM и VIVA на ПК. Это может занять несколько секунд.")
            return prepare()
        require(op == "restore", "Неизвестный режим.")
        choices, bad = self.library.choices()
        if bad:
            self.log(f"Недоступных или непроверенных копий пропущено — {len(bad)}.")
        require(choices, "Нет целой копии V315 с проверенной суммой SHA-256.")
        self.log("Проверенные копии на ПК")
        for idx, c in enumerate(choices, 1):
            self.log(f"  {idx}. {c.path.stem} — {c.label}")
        if offline:
            return self.library.load(choices[0])
        value = self.ask("Введите номер нужной копии. Enter отменяет восстановление. ").strip()
        if not value:
            raise Cancelled("Копия не выбрана.")
        require(
            value.isascii()
            and value.isdigit()
            and len(value) <= 6
            and 1 <= int(value) <= len(choices),
            "Такой копии нет.",
        )
        return self.library.load(choices[int(value) - 1])

    def check(self, op):
        """Offline checks use no COM APIs, writes, journal or prompts."""
        self.log(f"{TITLES[op]} · проверка на ПК")
        target = self.load_target(op, offline=True)
        if target is None:
            # There is no dependency on a second phone for the first backup.
            self.log("Модуль чтения загружен. Копия будет сверена двумя чтениями по 4 МиБ.")
        else:
            agent_image()
            sizes = [len(piece) for piece in target.sections()]
            self.log(f"Проверены файлы программы и агент. ROM {sizes[0]}, VIVA {sizes[1]} байт.")
            self.log(f"Образ — {target.label}.")
        self.log("Телефон не опрашивался. Работа записи на плате этим тестом не проверяется.")

    def authorize(self, plan):
        self.log("")
        self.log(f"Операция — {TITLES[plan.operation]}.")
        self.log(f"Будет записана {plan.application.label}.")
        self.log(f"Цель — ROM и VIVA, контрольная сумма приложения {plan.application.digest[:16]}.")
        self.log("Загрузочные разделы и пользовательские данные не входят в задание.")
        self.log("После подтверждения на телефоне будет запущен сторонний агент Waybyte.")
        self.log("Границы стирания на плате не проверены. Возможно повреждение загрузчика.")
        self.log("Телефон может перестать включаться. Восстановление по USB не гарантировано.")
        self.log("Если не готовы рисковать, нажмите Enter. Запись не начнётся.")
        code = self.challenge()
        command = "УСТАНОВИТЬ" if plan.operation == "install" else "ВОССТАНОВИТЬ"
        if self.ask(f"Для действия «{command}» наберите {code} и нажмите Enter. ").strip() != code:
            raise Cancelled("Подтверждения нет. Запись отменена.")

    def verify_after(self, before, target):
        from .images import check_result

        self.phase = "checking"
        self.log("Агент подтвердил передачу. Нужно повторно прочитать память.")
        self.log(
            "Отключите USB. Если телефон включился, выключите его и снова подключите по инструкции."
        )
        reader = Reader(self.open_port(self.log), self.log)
        try:
            reader.connect()
            result = reader.scan()
        finally:
            reader.close()
        same_tail = check_result(before, result, target)
        self.library.finish(self.path, result)
        self.phase = "verified"
        self.log("ROM и VIVA после записи совпали побайтно. Загрузочные блоки сохранены.")
        if same_tail:
            self.log("Область пользовательских данных совпала с копией до записи.")
        else:
            self.log(
                "Внимание! Область данных отличается от копии. Проверьте контакты и настройки."
            )
        self.log("Отключите USB. Проверьте запуск, клавиши, связь, входящие звонки и SMS.")

    def run(self, op):
        self.log(f"i17 Air · {TITLES[op]}")
        agent = agent_image() if op != "backup" else None
        target = self.load_target(op)
        if target:
            self.log(f"Выбрана {target.label}.")
            if not target.factory:
                self.log("Обмен MAX и работа COM на реальной плате ещё не проверены.")
                if not target.legacy:
                    self.log("Сохранённые в телефоне настройки белого списка имеют приоритет.")
                    self.log("После запуска проверьте режим и ограничение исходящих.")
                    if not target.before_admin:
                        self.log(
                            "Проверьте «Администраторы» и автоответ SMS. Сохранённые настройки остаются на телефоне."
                        )
            self.log("Запись экспериментальная. Телефон может перестать включаться.")
            self.log("Сначала будет сохранена полная копия телефона.")
            self.log("Агент записи загрузится только после подтверждения кодом.")
            self.log(
                "Для записи потребуется отдельное подтверждение и второе подключение для сверки."
            )
        self.log(
            "Зарядите телефон, подключите ПК к питанию и закройте программы, занявшие COM-порт."
        )
        self.log("Копия может содержать личные данные. Храните её только у себя.")
        self.library.prepare()
        self.phase = "backup"
        port = self.open_port(self.log)
        reader = Reader(port, self.log) if agent is None else Programmer(port, agent, self.log)
        try:
            reader.connect()
            before = reader.scan()
            self.path = self.library.save(before)
            self.log(f"Полная копия и SHA-256 сохранены. Файл {self.path}")
            if op == "backup":
                try:
                    current = from_snapshot(before)
                    self.log(f"В копии — {current.label}.")
                except Stop:
                    self.log(
                        "Копия сохранена для диагностики. Эта версия недоступна для восстановления."
                    )
                self.phase = "saved"
                return
            previous_part = None
            try:
                current = from_snapshot(before)
            except Stop:
                if op == "restore":
                    previous_part = self.library.interrupted(before, target)
                require(
                    previous_part is not None,
                    "Прошивка неизвестна и нет соответствующей незавершённой записи. Остановлено.",
                )
                self.log(
                    "Найдена незавершённая запись при совпадающем загрузчике и области данных."
                )
            else:
                self.log(f"На телефоне — {current.label}.")
                if op == "install":
                    target = personalize(target, current)
                    self.log("Проверен индивидуальный блок из 80 байт для защищённых подключений.")
                if current.data == target.data:
                    self.log("Эта прошивка уже стоит. Запись не требуется.")
                    self.phase = "same"
                    return
            plan = Plan(target, sha(before), op)
            self.phase = "confirm"
            self.authorize(plan)
            # Reopen after user input. Even the temporary agent needs consent.
            require(
                self.library.read(self.path) == before, "Не удалось проверить сохранённую копию."
            )
            self.phase = "identify"
            part = reader.start_agent(plan)
            require(
                previous_part is None or part == previous_part,
                "Тип памяти отличается от журнала прерванной записи.",
            )
            self.library.start(self.path, before, target, op, part)
            receipt = Receipt(plan, part)
            self.log("Начинаю запись. Не трогайте кабель и не закрывайте окно.")
            with during_write():
                self.phase = "writing"
                reader.program(plan, receipt)
                self.phase = "sent"
        finally:
            reader.close()
            if self.phase in ("saved", "same"):
                self.log("Готово. Отключите USB-кабель от телефона.")
        self.verify_after(before, target)

    def problem(self):
        if self.phase == "writing":
            self.log("Запись могла прерваться. Не повторяйте установку. Сохраните копию и журнал.")
            self.log("Для возврата прошивки используйте пункт 5 «Восстановить из копии» в i17.cmd.")
        elif self.phase in ("sent", "checking"):
            self.log(
                "Запись отправлена, но итоговое чтение не подтверждено. Не запускайте запись повторно вслепую."
            )
            self.log("Для повторного чтения выберите в i17.cmd пункт 3 «Резервная копия».")
        elif self.phase in ("confirm", "identify"):
            self.log("Команда записи прошивки не подавалась. Отключите USB-кабель.")
        if self.path:
            self.log(f"Копия до операции — {self.path}")


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Обслуживание только i17 Air V315")
    parser.add_argument("operation", choices=TITLES)
    parser.add_argument(
        "--check", action="store_true", help="Только проверка файлов на ПК без связи с телефоном"
    )
    args = parser.parse_args(argv)
    service = None
    try:
        service = Service(Library(PRIVATE))
        if args.check:
            service.check(args.operation)
        else:
            require(
                sys.stdin.isatty() and sys.stdout.isatty(),
                "Откройте i17.cmd в отдельном окне. Для автономного теста используйте --check.",
            )
            with exclusive():
                service.run(args.operation)
        return 0
    except Cancelled as exc:
        print(str(exc))
        if service and service.path:
            print("Копия сохранена. Отключите USB-кабель от телефона.")
        return 2
    except (KeyboardInterrupt, EOFError):
        print("Операция прервана.")
    except Stop as exc:
        print(f"Остановлено. {exc}")
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Ошибка {type(exc).__name__}. Проверьте файлы проекта, права записи и кабель.")
    if service:
        service.problem()
    return 1
