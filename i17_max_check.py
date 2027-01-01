"""Ввод фиксированных строк с клавиатуры V315 через USB. Сохранение и переход вручную."""

import argparse
import re
import sys
import time

NAME, APN = "inet", "internet"
PREFIX, ADDRESS = "https://", "platform-api2.max.ru/me"
URL = PREFIX + ADDRESS
ABC = (" 0", ".,-?!'@:#$/_1", "abc2", "def3", "ghi4", "jkl5", "mno6", "pqrs7", "tuv8", "wxyz9")
FIELDS = {
    "1": ("«Имя записи»", NAME),
    "2": ("«Имя точки доступа» (APN)", APN),
    "3": ("«Поиск или ввод URL-адреса»", URL),
    "4": ("строка URL, в которой уже стоит ровно https://", ADDRESS),
}
STATUS = {"AT", "AT+CGMR", "AT+CMEC?", "AT+CIND?", "AT+CKPD=?"}


class Stopped(Exception):
    """После ошибки продолжать ввод или повторять нажатия автоматически нельзя."""


def batches(value):
    """Только фрагменты четырёх заранее заданных строк. Пауза между одинаковыми клавишами."""
    if value not in (NAME, APN, PREFIX, ADDRESS):
        raise Stopped("Неизвестное поле.")
    out = []
    part = ""
    for char in value:
        key = next(str(i) * (row.index(char) + 1) for i, row in enumerate(ABC) if char in row)
        if part.endswith(key[0]) or len(part) + len(key) > 13:
            out.append(part)
            part = ""
        part += key
    return tuple(out + [part])


KEYS = {
    f'AT+CKPD="{part}",1,1' for field in (NAME, APN, PREFIX, ADDRESS) for part in batches(field)
}


def exchange(port, command):
    if command not in STATUS and command not in KEYS:
        raise Stopped("Команда не входит в перечень проверки.")
    raw = (command + "\r").encode("ascii")
    if port.write(raw) != len(raw):
        raise Stopped("Неполная запись в COM-порт.")
    deadline = time.monotonic() + 8
    lines = []
    while time.monotonic() < deadline:
        msg = port.readline(400).decode("ascii", "ignore").strip()
        if not msg or msg == command:
            continue
        if msg == "OK":
            return lines
        if msg == "ERROR" or msg.startswith(("+CME ERROR", "+CMS ERROR")):
            raise Stopped("Телефон отклонил команду.")
        lines.append(msg)
        if len(lines) > 4:
            raise Stopped("Поступили посторонние данные.")
    raise Stopped("Телефон не ответил вовремя.")


def ready(port):
    if exchange(port, "AT+CMEC?") != ["+CMEC: 2, 0, 0"]:
        raise Stopped("Нет подтверждения режима удалённой клавиатуры.")
    values = exchange(port, "AT+CIND?")
    if len(values) != 1 or not re.fullmatch(r"\+CIND: [1-5],[1-5],1,[01],0,0,[01]", values[0]):
        raise Stopped("Проверьте сигнал сети, заряд, отсутствие звонка и роуминга.")


def identify(port):
    if exchange(port, "AT"):
        raise Stopped("Неожиданный ответ COM-порта.")
    version = exchange(port, "AT+CGMR")
    if len(version) != 1 or not re.search(r"V315(?!\d)", version[0]):
        raise Stopped("Не подтверждена V315.")
    if exchange(port, "AT+CKPD=?"):
        raise Stopped("Не подтверждена поддержка клавиатуры.")
    ready(port)


def type_part(port, value):
    for digits in batches(value):
        if not re.fullmatch("[1-9]{1,13}", digits):
            raise Stopped("Отменён недопустимый набор.")
        ready(port)
        start = time.monotonic()
        if exchange(port, f'AT+CKPD="{digits}",1,1'):
            raise Stopped("Неожиданный ответ на ввод.")
        time.sleep(max(1.75, 0.20 * len(digits) + 1.6 - (time.monotonic() - start)))


def confirm(text):
    if input(text + " Введите 1 для ввода с ПК или Enter для отмены. ").strip() != "1":
        raise Stopped("Ввод остановлен.")


def select_device(ports):
    matches = [p.device for p in ports if (p.vid, p.pid) == (0x0E8D, 0x0003)]
    if len(matches) != 1:
        raise Stopped("Подключите один включённый i17 с выбранным режимом COM-порта.")
    return matches[0]


def guide(port):
    print("ПК не видит экран i17. Убедитесь, что редактируете нужное поле.")
    print("Ни сохранения, ни перехода на сайт с ПК нет. Ctrl+C останавливает следующие серии.")
    print("Если экран сменился, не продолжайте. Никогда не вводите токен в браузер.")
    print("1. Имя профиля inet для новой записи МегаФона")
    print("2. Имя точки доступа internet для новой записи МегаФона")
    print("3. Полный адрес проверки MAX в пустом поле")
    print("4. Продолжение адреса после уже введённого https://")
    key = input("Выберите пункт или нажмите Enter для выхода. ").strip()
    if key not in FIELDS:
        return
    field, value = FIELDS[key]
    print(f"Поле {field}. Текст для ввода с ПК — {value}")
    condition = (
        "Проверьте префикс https:// и курсор после второй /."
        if key == "4"
        else "Проверьте, что поле пустое."
    )
    confirm(condition + " Экран активен, курсор мигает, выбран режим abc.")
    if value == URL:
        type_part(port, PREFIX)
        confirm("На экране должно быть ровно https://, режим abc и курсор в конце.")
        value = ADDRESS
    type_part(port, value)
    print("Сверьте на экране каждый символ. Подтверждение на телефоне вручную.")
    print(URL if value == ADDRESS else value)
    if value == ADDRESS:
        print("При ошибке не переходите по ссылке. Возможен расход трафика по тарифу.")
        print("Не принимайте исключения для сертификата. Токен не нужен.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guide", action="store_true", help="пошаговый ввод при открытом поле")
    args = parser.parse_args()
    if args.guide and not sys.stdin.isatty():
        raise Stopped("Для ввода нужна интерактивная консоль.")
    import serial
    from serial.tools.list_ports import comports

    device = select_device(comports())
    with serial.Serial(device, 115200, timeout=0.25, write_timeout=1) as port:
        identify(port)
        print(f"{device} отвечает. V315, сеть есть, режим клавиатуры доступен.")
        print("Регистрацию GPRS и ответ MAX по этим командам определить нельзя.")
        if args.guide:
            guide(port)


if __name__ == "__main__":
    try:
        main()
    except (Stopped, OSError, EOFError, KeyboardInterrupt) as error:
        print(str(error) if isinstance(error, Stopped) else "Проверка прервана.")
        print("Перед повтором сверьте содержимое поля. Автоматического повтора нет.")
        sys.exit(1)
