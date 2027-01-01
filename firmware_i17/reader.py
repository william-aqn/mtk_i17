"""V315 BootROM readback. The non-writing path uses the MTreader sequence
already used on this phone (Luxferre, Unlicense, bringupmre/mtreader).
Every transfer, chip check and read status is checked even under python -O.
"""

import struct
import time
from collections.abc import Callable

import serial
from serial.tools.list_ports import comports

from .images import BOOT_SHA, FIRST, SIZE, Stop, check_device, require, sha

PAGE = 1024
USB_IDS = (0x0E8D, 0x0003)


def ports():
    return [p.device for p in comports() if (p.vid, p.pid) == USB_IDS]


def wait_phone(log: Callable = print, *, timeout=240, scan=ports, opener=serial.Serial):
    """Use only a newly attached MediaTek port. Never try all COM ports."""
    deadline = time.monotonic() + timeout
    seen = scan()
    require(len(seen) < 2, "Видно несколько портов MediaTek. Оставьте только один телефон.")
    if seen:
        log("Отключите USB-кабель от телефона. Ожидаю отключения.")
    while seen and time.monotonic() < deadline:
        time.sleep(0.1)
        seen = scan()
    require(not seen, "Порт остался подключён. Кабель нужно отсоединить до нового запуска.")
    log("Выключите i17. Зажмите левую клавишу вызова и подключите USB-кабель.")
    log("Держите клавишу до сообщения о подключении. Жду до 4 минут.")
    while time.monotonic() < deadline:
        found = scan()
        require(len(found) < 2, "Несколько устройств MediaTek. Операция остановлена.")
        if found:
            try:
                link = opener(found[0], 115200, timeout=0.15, write_timeout=5)
            except serial.SerialException:
                time.sleep(0.09)
                continue
            return link
        time.sleep(0.075)
    raise Stop("Не появился порт MediaTek. Проверьте драйвер, кабель данных и выключение телефона.")


class Reader:
    def __init__(self, port, log=print):
        self.port = port
        self.log = log
        self.mode = "idle"

    def send(self, data):
        require(self.port.write(data) == len(data), "Передана неполная команда USB.")

    def receive(self, n):
        data = self.port.read(n)
        require(len(data) == n, "Телефон не ответил полностью. Проверьте USB-подключение.")
        return data

    def command(self, data):
        self.send(data)
        require(self.receive(len(data)) == data, "Неверный ответ загрузчика. Операция остановлена.")

    def _parameter(self, addr, value, width=2):
        """Temporary controller parameters only. No array writes."""
        require(width in (2, 4) and addr >= 0xA0000000, "Недопустимый регистр.")
        self.command((b"\xd2" if width == 2 else b"\xd4") + struct.pack(">II", addr, 1))
        require(self.receive(2) == b"\0\1", "Контроллер не подтвердил команду.")
        self.command(value.to_bytes(width, "big"))
        require(self.receive(2) == b"\0\1", "Контроллер не принял настройку.")

    def connect(self):
        require(self.mode == "idle", "Загрузчик уже запущен.")
        self.port.timeout = 0.15
        deadline = time.monotonic() + 4
        while True:
            require(
                time.monotonic() < deadline,
                "Нет ответа загрузчика. Выключите телефон перед подключением.",
            )
            self.send(b"\xa0")
            if self.port.read(1) == b"\x5f":
                break
        self.send(b"\x0a\x50\x05")
        require(self.receive(3) == b"\xf5\xaf\xfa", "Неизвестный ответ USB.")
        self.command(b"\xa2" + struct.pack(">II", 0x80000008, 1))
        require(self.receive(2) == b"\x62\x61", "Подключён другой чип. Нужен MT6261.")
        self.mode = "reader"
        self.port.timeout = 3
        self.log("Подключён MT6261. Клавишу вызова можно отпустить.")
        self._parameter(0xA0030000, 0x2200)
        self._parameter(0xA0700A28, 0x8000)
        self._parameter(0xA0700A24, 2)
        self._parameter(0xA0510000, 2, 4)

    def _block(self, offset):
        require(
            self.mode == "reader" and 0 <= offset <= SIZE - PAGE and offset % PAGE == 0,
            "Запрошен блок за пределами 4 МиБ.",
        )
        self.command(b"\xd1" + struct.pack(">II", offset, PAGE // 4))
        start, *words, end = struct.unpack(">H256IH", self.receive(PAGE + 4))
        require(start in (0, 1) and end in (0, 1), f"Ошибка чтения блока 0x{offset:06X}.")
        return struct.pack("<256I", *words)

    def scan(self):
        """Whole-chip backup in two independent passes, entirely local."""
        raw = bytearray(SIZE)
        for label in ("Чтение", "Сверка"):
            for offset in range(0, SIZE, PAGE):
                b = self._block(offset)
                if label == "Чтение":
                    raw[offset : offset + PAGE] = b
                    if offset + PAGE == FIRST:
                        require(
                            sha(raw[:FIRST]) == BOOT_SHA,
                            "Загрузочные блоки не соответствуют этому i17 V315.",
                        )
                else:
                    require(
                        raw[offset : offset + PAGE] == b,
                        f"Два чтения разошлись в блоке 0x{offset:06X}. Копия отклонена.",
                    )
                if (offset + PAGE) % (512 * 1024) == 0:
                    self.log(f"{label}  {(offset + PAGE) // 1024:4d} / 4096 КиБ")
        check_device(raw)
        return bytes(raw)

    def reset(self):
        if self.mode == "reader":
            self.mode = "reset"
            self._parameter(0xA003001C, 0x1209)

    def close(self):
        try:
            self.reset()
        except (OSError, Stop):
            self.log("Нет подтверждения перезапуска. Отключите кабель после завершения операции.")
        finally:
            self.port.close()
