"""Provision the owner's microSD for the V315 radio. No audio or HTTP requests."""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
import socket
import ssl
import struct
import sys
import tempfile
from pathlib import Path

from .contacts import drive_root
from .images import Stop, local_file, require
from .storage import folder

PRESETS = ("gpm.hostingradio.ru", "nashe1.hostingradio.ru")
NAME = "I17TLS.DAT"
MAGIC = b"I17TLS01"
MAX_ITEMS = 10
SEED = 4096
BLOCK = SEED + 8
MARK = 0x31534752
SESSIONS = 64
HEADER = struct.Struct("<8siIII")
ITEM = struct.Struct("<64sII4096s")
MAX_SIZE = HEADER.size + ITEM.size * MAX_ITEMS + BLOCK * 128


def checksum(data):
    h = 2166136261
    for b in data:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def hostname(raw):
    name = raw.strip().lower()
    parts = name.split(".")
    require(
        len(name) <= 63
        and len(parts) > 1
        and len(parts[-1]) >= 2
        and parts[-1][-1] in "abcdefghijklmnopqrstuvwxyz"
        and name != "platform-api2.max.ru"
        and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", part) for part in parts),
        "Укажите только доменное имя станции без протокола, пути и порта.",
    )
    return name


def verified_root(domain):
    name = hostname(domain)
    ctx = ssl.create_default_context()
    # Windows may trust intermediates too. Build to a system root instead.
    ctx.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    for family, kind, proto, _, addr in socket.getaddrinfo(
        name, 443, socket.AF_INET, socket.SOCK_STREAM
    ):
        if not ipaddress.ip_address(addr[0]).is_global:
            continue
        with socket.socket(family, kind, proto) as raw:
            raw.settimeout(12)
            raw.connect(addr)
            with ctx.wrap_socket(raw, server_hostname=name) as connection:
                chain = connection.get_verified_chain()
                require(len(chain) >= 2, "Сервер не предоставил цепочку с доверенным центром.")
                root = chain[-1]
                require(128 <= len(root) <= 4096, "Сертификат не помещается на i17.")
                return root
    raise Stop("Нет публичного IPv4 для радиостанции.")


def encode(roots, zone, sessions=SESSIONS):
    """Call only for a new card file. Never regenerate from previously used data."""
    require(-720 <= zone <= 840 and 0 < sessions <= 128, "Проверьте часовой пояс.")
    require(1 <= len(roots) <= MAX_ITEMS, "Допускается от одного до десяти серверов.")
    out = bytearray(struct.pack("<8siII", MAGIC, zone, len(roots), sessions))
    out += struct.pack("<I", checksum(out))
    for raw, root in roots.items():
        name = hostname(raw)
        require(len(root) in range(128, 4097) and root[:1] == b"\x30", "Ожидался сертификат DER.")
        out += ITEM.pack(name.encode("ascii"), len(root), checksum(root), root)
    for i in range(sessions):
        block = secrets.token_bytes(SEED)
        out += struct.pack("<II", MARK ^ i, checksum(block)) + block
    return bytes(out)


def validate(data):
    require(len(data) >= HEADER.size, "Файл настроек слишком короткий.")
    magic, zone, count, sessions, check = HEADER.unpack_from(data)
    require(
        magic == MAGIC
        and -720 <= zone <= 840
        and 1 <= count <= MAX_ITEMS
        and 0 < sessions <= 128
        and check == checksum(data[: HEADER.size - 4])
        and len(data) == HEADER.size + count * ITEM.size + sessions * BLOCK,
        "Неизвестный формат настроек радио.",
    )
    pos = HEADER.size
    for _ in range(count):
        raw, n, h, der = ITEM.unpack_from(data, pos)
        require(
            raw[-1] == 0 and 128 <= n <= 4096 and checksum(der[:n]) == h,
            "Повреждён список сертификатов.",
        )
        hostname(raw.rstrip(b"\0").decode("ascii"))
        pos += ITEM.size
    left = 0
    for i in range(sessions):
        mark, h = struct.unpack_from("<II", data, pos)
        payload = data[pos + 8 : pos + BLOCK]
        pos += BLOCK
        if not mark and not h and not any(payload):
            continue
        require(
            mark == (MARK ^ i) and checksum(payload) == h and len(set(payload)) > 1,
            "Повреждён блок настроек радио.",
        )
        left += 1
    return left


def publish(root: Path, data: bytes, old: bytes | None):
    folder(root)
    dst = root / NAME
    require(validate(data) > 0, "Нет нового запаса подключений.")
    if old is not None:
        validate(old)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=root, prefix="I17", suffix=".TMP", delete=False
        ) as out:
            temp = Path(out.name)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        require(local_file(temp, MAX_SIZE) == data, "Проверка записи не прошла.")
        if old is None:
            require(not dst.exists() and not dst.is_symlink(), "На карте появился другой файл.")
            temp.rename(dst)  # On Windows, an existing destination cannot be replaced.
        else:
            require(local_file(dst, MAX_SIZE) == old, "Файл на карте изменился.")
            temp.replace(dst)
        temp = None
        require(local_file(dst, MAX_SIZE) == data, "Проверьте запись на карте.")
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def run():
    print("Подготовка HTTPS для интернет-радио i17 на 64 подключения.")
    print(
        "Остановите радио. Используйте только свою microSD. Не копируйте и не восстанавливайте I17TLS.DAT."
    )
    root = drive_root(input("Буква диска microSD > "))
    p = root / NAME
    old = None
    if p.exists() or p.is_symlink():
        old = local_file(p, MAX_SIZE)
        print(f"Осталось подключений на карте — {validate(old)}.")
    zone = int(
        input("Сдвиг часов телефона от UTC в минутах (Москва +180) [180] > ").strip() or "180"
    )
    require(-720 <= zone <= 840, "Сдвиг должен быть от −720 до +840 минут.")
    names = list(PRESETS)
    print("Предустановки — " + ", ".join(names))
    while len(names) < MAX_ITEMS:
        line = input("Дополнительный домен HTTPS-станции или Enter для продолжения > ").strip()
        if not line:
            break
        item = hostname(line)
        if item not in names:
            names.append(item)
    print("ПК проверит сертификаты серверов без загрузки эфира.")
    print(f"Будет {'заменён' if old is not None else 'создан'} {p}.")
    if input("Введите ДА для подключения и записи > ").strip().upper() not in ("ДА", "YES"):
        print("Отменено.")
        return
    roots = {}
    for name in names:
        try:
            roots[name] = verified_root(name)
            print(f"{name} — проверен")
        except (OSError, Stop) as e:
            print(f"{name} — недоступен ({type(e).__name__})")
    require(bool(roots), "Нет проверенных сертификатов. Запись отменена.")
    if len(roots) < len(names) and input(
        "Сохранить только доступные станции? Введите ДА > "
    ).strip().upper() not in ("ДА", "YES"):
        print("Отменено.")
        return
    publish(root, encode(roots, zone), old)
    print("Готово. Безопасно извлеките карту. Проверьте дату и время телефона.")


def main(args):
    try:
        if args == ["--check"]:
            data = encode({PRESETS[0]: b"\x30" + bytes(255)}, 180, 2)
            require(validate(data) == 2, "Не прошла проверка формата.")
            print("Радио. Формат карты проверен в памяти. Сеть и карта не использовались.")
        elif not args:
            run()
        else:
            raise Stop("Допустим только параметр --check.")
    except (OSError, Stop, EOFError, KeyboardInterrupt, ValueError) as e:
        print("Остановлено.", e if isinstance(e, Stop) else "Проверьте ввод и доступ к карте.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
