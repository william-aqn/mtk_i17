"""Read the single image explicitly requested in the i17's local menu."""

from __future__ import annotations

import re
import secrets
import struct
import sys
import time
import zlib
from datetime import UTC, datetime

from .images import PRIVATE, Stop, require
from .storage import folder, save_new

WIDTH, HEIGHT, BLOCK = 160, 128, 80
SIZE = WIDTH * HEIGHT * 2
QUERY = b"AT%CUSTOM=I17"
PACKET = re.compile(rb"\+I17:([A-F0-9]{3}):([A-F0-9]{8}):([A-F0-9]{160})")
VALID = re.compile(rb"AT(?:\+CGMR|%CUSTOM=I17(?:Q|S[01][A-F0-9]{2}|D[A-F0-9]{8}))?")


def select_device(ports):
    matches = [p.device for p in ports if (p.vid, p.pid) == (0x0E8D, 0x0003)]
    require(len(matches) == 1, "Подключите один включённый i17 и выберите «COM-порт».")
    return matches[0]


def exchange(port, command):
    require(VALID.fullmatch(command), "Неподдерживаемая команда.")
    raw = command + b"\r"
    require(port.write(raw) == len(raw), "Неполная запись в COM-порт.")
    deadline = time.monotonic() + 4.0
    lines = []
    while time.monotonic() < deadline:
        msg = port.readline(384).strip()
        if not msg or msg == command:
            continue
        if msg == b"OK":
            return lines
        require(
            not msg.startswith((b"ERROR", b"+CME ERROR", b"+CMS ERROR")),
            "Телефон отклонил запрос. Нужна сборка с функцией снимка.",
        )
        # Do not log unsolicited SMS or cellular events to the terminal.
        require(len(lines) < 3 and len(msg) < 380, "Посторонние данные в COM-порту.")
        lines.append(msg)
    raise Stop("Телефон не ответил вовремя.")


def identify(port):
    require(not exchange(port, b"AT"), "Неожиданный ответ на AT.")
    version = exchange(port, b"AT+CGMR")
    require(len(version) == 1 and re.search(rb"V315(?!\d)", version[0]), "Не подтверждена V315.")
    require(
        exchange(port, QUERY + b"Q") == [b"+I17:LCD1"],
        "На i17 нужна прошивка с пунктом «Снимок на ПК».",
    )


def checksum(data):
    h = 2166136261
    for c in data:
        h = ((h ^ c) * 16777619) & 0xFFFFFFFF
    return f"{h:08X}".encode("ascii")


def receive(port, progress=None, *, wait=120):
    data = bytearray()
    check = None
    stop = time.monotonic() + wait
    for index in range(SIZE // BLOCK):
        cmd = QUERY + f"S{index:03X}".encode("ascii")
        while True:
            result = exchange(port, cmd)
            if result != [b"+I17:WAIT"]:
                break
            require(not index, "Истекло время передачи. Запросите новый снимок на i17.")
            require(time.monotonic() < stop, "Время вышло. Запустите «Снимок на ПК» на i17.")
            time.sleep(0.7)
        packet = PACKET.fullmatch(result[0]) if len(result) == 1 else None
        require(packet and int(packet[1], 16) == index, "Испорчен ответ COM-порта.")
        check = check or packet[2]
        require(check == packet[2], "Снимок сменился во время передачи.")
        data += bytes.fromhex(packet[3].decode("ascii"))
        if progress and not (index + 1) % 64:
            progress(len(data) * 100 // SIZE)
    require(len(data) == SIZE and checksum(data) == check, "Проверка снимка не пройдена.")
    return bytes(data), check


def _chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))


def png(frame):
    require(len(frame) == SIZE, "Ожидался один кадр RGB565.")
    raw = bytearray()
    for i, (pixel,) in enumerate(struct.iter_unpack("<H", frame)):
        if i % WIDTH == 0:
            raw.append(0)
        red, green, blue = pixel >> 11, (pixel >> 5) & 63, pixel & 31
        raw.extend(
            ((red << 3) | (red >> 2), (green << 2) | (green >> 4), (blue << 3) | (blue >> 2))
        )
    header = struct.pack(">IIBBBBB", WIDTH, HEIGHT, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", header)
        + _chunk(b"IDAT", zlib.compress(raw, 9))
        + _chunk(b"IEND", b"")
    )


def save_image(frame, base=PRIVATE):
    base.mkdir(exist_ok=True)
    folder(base)
    output = base / "screens"
    output.mkdir(exist_ok=True)
    folder(output)
    path = output / f"i17_{datetime.now(UTC).astimezone():%Y%m%d_%H%M%S}_{secrets.token_hex(4)}.png"
    save_new(path, png(frame))
    return path


def main(args):
    import serial
    from serial.tools.list_ports import comports

    if args == ["--check"]:
        data = b"\0\xf8" * WIDTH * HEIGHT
        require(len(png(data)) > 50 and len(checksum(data)) == 8, "Ошибка проверки PNG.")
        print("OK - i17 LCD 160x128, RGB565 to PNG, offline")
        return
    require(not args, "Запустите i17.cmd без параметров.")
    name = select_device(comports())
    with serial.Serial(name, 115200, timeout=0.25, write_timeout=1) as port:
        identify(port)
        print("На i17 откройте «Администраторы → Снимок на ПК».")
        print("За 12 секунд откройте нужный экран. Жду снимок до двух минут.")
        raw, check = receive(port, lambda n: print(f"Получено {n}%", flush=True))
        path = save_image(raw)
        print("Сохранено", path)
        try:
            if exchange(port, QUERY + b"D" + check) == [b"+I17:CLEARED"]:
                return
        except (OSError, Stop):
            pass
        print("Удаление временной копии на i17 не подтверждено. Дождитесь очистки по таймеру.")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Stop as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
    except (OSError, ImportError):
        print(
            "Проверьте COM-порт, свободное место и пункт 1 «Подготовить ПК» в i17.cmd.",
            file=sys.stderr,
        )
        sys.exit(1)
    except KeyboardInterrupt:
        print("Приём отменён.", file=sys.stderr)
        sys.exit(1)
