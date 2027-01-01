"""V315 interchange. Ordinary vCard 3.0 with an optional checked X-I17 field."""

from __future__ import annotations

import quopri
import re
from dataclasses import dataclass

from .images import Stop, require
from .phonebook import SLOTS, Contact

MAX_FILE = 16 * 1024 * 1024
NUMBER = re.compile(r"\+?[0-9*#pwPW]{1,40}")
V3 = "BEGIN:VCARD\r\nVERSION:3.0\r\n"
END = b"END:VCARD\r\n"
CHECK = b"X-I17:"


def checksum(value):
    h = 2166136261
    for byte in value:
        h = (h ^ byte) * 16777619 & 0xFFFFFFFF
    return h


def escape(text):
    return text.replace("\\", "\\\\").replace(",", "\\,").replace(";", r"\;")


def unescape(text):
    return re.sub(r"\\([\\,;:nN])", lambda m: " " if m[1] in "nN" else m[1], text)


def supported(text):
    return (
        len(text) <= 20
        and all(32 <= ord(c) < 0xD800 or 0xE000 <= ord(c) < 0xFFFE for c in text)
        and not re.search(r"[\x7f-\x9f\u2028-\u202e\u2066-\u2069]", text)
    )


def card(contact, index, total):
    name, number = contact.name, contact.number
    require(
        1 <= index <= total <= SLOTS
        and (name or number)
        and supported(name)
        and (not number or NUMBER.fullmatch(number)),
        f"Запись {index} не помещается в телефонную книгу i17.",
    )
    label = escape(name)
    body = V3 + f"N:{label};;;;\r\nFN:{label or number}\r\n"
    if number:
        body += f"TEL;TYPE=CELL:{number}\r\n"
    data = body.encode("utf-8") + CHECK + f"{total:04X}{index:04X}".encode("ascii")
    return data + f"{checksum(data):08X}\r\n".encode("ascii") + END


def encode(contacts):
    require(contacts, "Нет контактов для сохранения.")
    require(len(contacts) <= SLOTS, "В один файл для i17 помещается до 500 контактов.")
    return b"".join(card(c, i, len(contacts)) for i, c in enumerate(contacts, 1))


def checked(data):
    """Reject missing cards, reordering, extra fields or a partial last line."""
    result = []
    pos = 0
    while pos < len(data):
        end = data.find(b"\r\n" + END, pos, pos + 256)
        require(end >= 0 and len(result) < SLOTS, "Обрыв или ошибка файла i17.")
        end += 2
        row = data[pos:end]
        try:
            pieces = row.decode("utf-8").split("\r\n")
            name = unescape(pieces[2][2:-4])
            phone = pieces[4][14:] if pieces[4].startswith("TEL;TYPE=CELL:") else ""
        except (UnicodeError, IndexError):
            raise Stop("Ошибка кодировки или формата файла i17.") from None
        result.append(Contact(name, phone))
        pos = end + len(END)
    require(encode(result) == data, "Файл i17 изменён или скопирован не полностью.")
    return result


def unfold(data):
    """Join vCard folds and v2.1 quoted-printable soft breaks before decoding."""
    buf = bytearray()
    for part in (
        data.removeprefix(b"\xef\xbb\xbf")
        .replace(b"\r\n", b"\n")
        .replace(b"\r", b"\n")
        .split(b"\n")
    ):
        if buf.endswith(b"=") and b"QUOTED-PRINTABLE" in buf[:512].split(b":", 1)[0].upper():
            buf.pop()
            buf.extend(part)
        elif part.startswith((b"\t", b" ")) and buf:
            buf.extend(part[1:])
        else:
            if buf:
                yield bytes(buf)
            buf = bytearray(part)
    if buf:
        yield bytes(buf)


def decode_value(header, value):
    params = header.decode("ascii", errors="ignore").upper()
    if "ENCODING=QUOTED-PRINTABLE" in params:
        value = quopri.decodestring(value)
    require(
        "ENCODING=BASE64" not in params and not re.search(r";ENCODING=B(?:;|$)", params),
        "Неподдерживаемая кодировка имени или номера.",
    )
    match = re.search(r'(?:^|;)CHARSET="?([^;"]+)', params)
    encoding = match[1].strip() if match else "UTF-8"
    require(
        encoding in ("UTF-8", "UTF8", "US-ASCII", "WINDOWS-1251", "CP1251", "ISO-8859-1"),
        "Нужна кодировка UTF-8 или Windows-1251.",
    )
    try:
        return value.decode(encoding).strip()
    except UnicodeError:
        raise Stop("Не удалось прочитать имя или номер. Экспортируйте VCF в UTF-8.") from None


def formatted_name(text):
    # Structured name order is family, given, additional, prefix, suffix.
    fields = re.split(r"(?<!\\);", text)
    return " ".join(unescape(part).strip() for part in fields if part.strip())


def generic(data):
    active = False
    version = None
    for line in unfold(data):
        if line.upper() == b"BEGIN:VCARD":
            require(not active, "Незавершённая визитка в файле.")
            active = True
            version = label = structured = ""
            phones = []
            continue
        if line.upper() == b"END:VCARD":
            require(
                active and version in ("2.1", "3.0", "4.0"), "Нужен файл vCard 2.1, 3.0 или 4.0."
            )
            active = False
            yield label or structured, phones
            continue
        require(active, "Проверьте начало и конец файла vCard.")
        head, sep, value = line.partition(b":")
        field = head.split(b";", 1)[0].split(b".")[-1].upper()
        if field not in (b"VERSION", b"FN", b"N", b"TEL"):
            continue
        require(sep and len(line) < 4096, "Неверное поле контакта в файле.")
        text = decode_value(head, value)
        if field == b"VERSION":
            version = text
        elif field == b"FN":
            label = unescape(text)
        elif field == b"N":
            structured = formatted_name(text)
        elif field == b"TEL":
            phones.append(re.sub(r"^tel:", "", text, flags=re.IGNORECASE))
    require(not active, "Файл обрывается до конца визитки.")


@dataclass
class Conversion:
    contacts: list[Contact]
    duplicates: int = 0
    shortened: int = 0
    skipped: int = 0
    without_number: int = 0


def key(number):
    value = number.removeprefix("+")
    if len(value) == 11 and number.startswith("8") and value.isdigit():
        return "7" + value[1:]
    return value


def prepare(data: bytes):
    require(0 < len(data) <= MAX_FILE, "Нужен непустой VCF размером до 16 МиБ.")
    if re.search(rb"(?im)^X-I17:", data):
        # A file produced by either end is already canonical. Never reinterpret
        # a damaged or truncated checked file as a generic address book.
        return Conversion(checked(data))
    result = Conversion([])
    seen = set()
    for name, phones in generic(data):
        name = " ".join(name.split())
        if not supported(name[:20]):
            result.skipped += max(1, len(phones))
            continue
        for raw in phones or [""]:
            phone = re.sub(r"[ .\-\(\)\u00a0]", "", raw)
            if (phones and not NUMBER.fullmatch(phone)) or not (name or phone):
                result.skipped += 1
                continue
            group = ("n", key(phone)) if phone else ("a", name[:20])
            if group in seen:
                result.duplicates += 1
                continue
            seen.add(group)
            if len(name) > 20:
                result.shortened += 1
            if not phone:
                result.without_number += 1
            result.contacts.append(Contact(name[:20], phone))
            require(
                len(result.contacts) <= SLOTS,
                "Более 500 записей. Разделите адресную книгу на части.",
            )
    require(result.contacts, "Не найдено подходящих контактов.")
    return result
