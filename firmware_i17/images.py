"""Only the two original MMM application files of this i17 Air V315.

No serial commands here. All addresses, sizes and file types are fixed by the
headers of the known readback, not by a ZIP, an arbitrary file or a user path.
"""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from secrets import token_bytes

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = ROOT / "private"
IMAGES = ROOT / "images"
CLEAN_SHA = "ea2fdc6c4c307af40f121baced69a2b6926b4bc07ec72accee0c6af847d03b97"
CLEAN_NAME = "V315-factory-clean.bin"
RELEASE_NAME = "V315-application.region"
# In the distribution the only original is the pinned blank-tail template.
# A missing or corrupt package cannot fall back to another image or a ZIP.
PREBUILT = IMAGES.exists() or not (ROOT / "inspect_i17.py").is_file()
if PREBUILT:
    BACKUP, EXPECTED = IMAGES / CLEAN_NAME, CLEAN_SHA
else:
    from inspect_i17 import BACKUP, EXPECTED

SIZE = 0x400000
FIRST, ROM_END, VIVA, END, DATA = 0xA000, 0x12C44C, 0x12C84C, 0x3AE038, 0x3B0000
BASE = 0x10000000
LAYOUT = ((FIRST, ROM_END, 0x100), (VIVA, END, 0x108))
BOARD = b"BET_61D_WIFI_11C_HW"
VERSION = b"T39_JHD_X27_HCL_i16Pro_V315_20260608"
BOOT_SHA = "109c412ab9370d02701dd1160c7da51104be1a9a4e63e0b81067365313b66f83"
FACTORY_SHA = "5b08e26d606f96e6e4ea332cdd1d1092118cc2ef865e37f5b40aa3c6b99e801f"
# Normalized hash of the reviewed V315 code and resources. Current installation
# may also contain a fresh, checksummed randomness record. No bot secrets here.
LEGACY_SHA = "017d232ad305ff276d804d6a4e20c6329f6463b87f2d9edc07f23f63223f5f7d"
FILTER_SHA = "f30ee80a728d09db39d73b8ceeeae8511057a4e555af504c1a0829cf9a29b671"
ADMIN_SHA = "7851dde67fe4af8914a320b200aa7db1859414188bf41e05aef309562a82d12b"
SD_SHA = "58fbcebf57f64d3c92c693e0fff3468a90363076f11cbe2102967f2281e6e959"
SCHOOL_SHA = "5f29e380266dd5dfcbd6f1ba17d5e416a33832bbc06a389120744627ac082943"
CUSTOM_SHA = "501abb923a7423ec1eb1d9e6fc4243d1da582e43f79c9640a3b71ab3d6f8e0cd"
BOOTSTRAP = 0x10AF10 - FIRST
BOOTSTRAP_SIZE = 80
POLICY = 0xD02B4 - FIRST
POLICY_SIZE = 328
AGENT_PATH = Path(__file__).resolve().parents[1] / "deps" / "mt6261_da.b64"
AGENT_SHA = "502106c09850c0e203e8f30f0c3c366262efb6410ace53156626a2827ae86aa2"
# Flash table indexes, three RDID words, same 32-Mbit geometry reference.
# The additional 0xC22538 row is NOT a 4-MiB match.
PARTS = {10: 0xC22536, 16: 0xC22016, 24: 0xEF4016, 25: 0xEF7016, 46: 0xC86016}


class Stop(RuntimeError):
    """Expected, actionable failure without private data."""


class Cancelled(Stop):
    pass


def require(condition, reason):
    if not condition:
        raise Stop(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def validate_policy(data):
    require(len(data) == POLICY_SIZE, "Повреждена таблица белого списка.")
    count, local = struct.unpack_from("<II", data)
    require(count <= 20 and local <= 1, "Некорректный режим белого списка.")
    seen = set()
    for i in range(20):
        row = data[8 + 16 * i : 24 + 16 * i]
        if i < count:
            require(
                re.fullmatch(rb"[1-9][0-9]{7,14}\0+", row) and row not in seen,
                "Повреждён номер или есть повтор в белом списке.",
            )
            seen.add(row)
        else:
            require(not any(row), "Непустая резервная запись в белом списке.")
    return count


@dataclass(frozen=True, repr=False)
class Application:
    data: bytes
    code_sha: str
    numbers: int

    @property
    def factory(self):
        return self.code_sha == FACTORY_SHA

    @property
    def legacy(self):
        return self.code_sha == LEGACY_SHA

    @property
    def before_admin(self):
        return self.code_sha == FILTER_SHA

    @property
    def digest(self):
        return sha(self.data)

    @property
    def label(self):
        if self.factory:
            return "заводская V315"
        if self.before_admin:
            return f"прежняя V315 с фильтром на телефоне без администраторов, номеров в шаблоне {self.numbers}"
        if self.code_sha == ADMIN_SHA:
            return f"прежняя V315 с администраторами и встроенной базой сот, номеров в шаблоне {self.numbers}"
        if self.code_sha == SCHOOL_SHA:
            return "прежняя V315 с расписанием и радио без прямого подключения MAX"
        if self.code_sha == SD_SHA:
            return f"прежняя V315 с базой на microSD без переноса контактов, номеров в шаблоне {self.numbers}"
        if not self.legacy:
            return f"экспериментальная V315 с администраторами, настройка на телефоне, база сот на microSD, номеров в шаблоне {self.numbers}"
        return "прежняя V315 с фиксированным списком, " + (
            f"номеров в списке {self.numbers}" if self.numbers else "белый список выключен"
        )

    def sections(self):
        return tuple(self.data[start - FIRST : end - FIRST] for start, end, _ in LAYOUT)


def identify(app: bytes) -> Application:
    """Keep the original and known earlier revisions available for restoration."""
    require(isinstance(app, bytes) and len(app) == END - FIRST, "Неверная длина приложения V315.")
    for start, end, kind in LAYOUT:
        pos = start - FIRST
        require(
            app[pos : pos + 17] == b"MMM\x01\x38\0\0\0FILE_INFO"
            and struct.unpack_from("<H", app, pos + 24)[0] == kind
            and struct.unpack_from("<II", app, pos + 28) == (BASE + start, end - start),
            "Повреждены заголовки ROM или VIVA. Запись запрещена.",
        )
    require(
        app[ROM_END - FIRST : VIVA - FIRST] == b"\xff" * (VIVA - ROM_END),
        "Нестандартные данные между ROM и VIVA.",
    )
    require(
        app[0xC0:0x100].split(b"\0", 1)[0] == VERSION
        and app[0x19DF6C - FIRST : 0x19DF8C - FIRST].split(b" ", 1)[0] == BOARD,
        "Нужны плата BET_61D_WIFI_11C_HW и версия V315 от 08.06.2026.",
    )
    if sha(app) == FACTORY_SHA:
        return Application(app, FACTORY_SHA, 0)
    count = validate_policy(app[POLICY : POLICY + POLICY_SIZE])
    normalized = app[:POLICY] + bytes(POLICY_SIZE) + app[POLICY + POLICY_SIZE :]
    version = sha(normalized)
    old = (SCHOOL_SHA, SD_SHA, ADMIN_SHA, FILTER_SHA, LEGACY_SHA)
    if version != CUSTOM_SHA and version not in old:
        record = normalized[BOOTSTRAP : BOOTSTRAP + BOOTSTRAP_SIZE]
        require(record == seed_record(record[:48]), "Повреждён блок начальных случайных данных.")
        version = sha(without_seed(normalized))
        require(version == CUSTOM_SHA, "Неизвестный или изменённый код V315.")
    require(
        version in (CUSTOM_SHA, *old),
        "Неизвестный или изменённый код V315.",
    )
    return Application(app, version, count)


def seed_record(seed: bytes) -> bytes:
    require(len(seed) == 48 and len(set(seed)) > 1, "Не получены случайные данные для установки.")
    return seed + hashlib.sha256(seed).digest()


def without_seed(app: bytes) -> bytes:
    return app[:BOOTSTRAP] + bytes(BOOTSTRAP_SIZE) + app[BOOTSTRAP + BOOTSTRAP_SIZE :]


def personalize(template: Application, current: Application) -> Application:
    """Only for an install. Restore always uses the exact backed-up ROM and VIVA."""
    require(
        template.code_sha == CUSTOM_SHA and template.data == without_seed(template.data),
        "Нужен проверенный чистый образ для установки.",
    )
    saved = current.data[BOOTSTRAP : BOOTSTRAP + BOOTSTRAP_SIZE]
    if current.code_sha == CUSTOM_SHA and any(saved):
        require(saved == seed_record(saved[:48]), "Повреждены индивидуальные данные подключения.")
        if without_seed(current.data) == template.data:
            return current
        # Policy changes must not invalidate an existing microSD pairing.
        seed = saved
    else:
        seed = seed_record(token_bytes(48))
    out = identify(template.data[:BOOTSTRAP] + seed + template.data[BOOTSTRAP + BOOTSTRAP_SIZE :])
    require(
        out.code_sha == template.code_sha and without_seed(out.data) == template.data,
        "Изменение за границами блока начальных данных.",
    )
    return out


def check_device(raw: bytes):
    """Independently preserve both boot stages and everything after VIVA."""
    require(
        len(raw) == SIZE and sha(raw[:FIRST]) == BOOT_SHA,
        "Размер или загрузочные блоки отличаются от исходного i17. Запись запрещена.",
    )
    require(
        raw[END:DATA] == b"\xff" * (DATA - END),
        "После VIVA нет ожидаемой пустой области. Запись запрещена.",
    )


def from_snapshot(raw):
    check_device(raw)
    return identify(raw[FIRST:END])


def local_file(path: Path, maximum: int):
    require(
        path.is_file() and not path.is_symlink() and not path.is_junction(),
        f"Нет обычного файла {path.name}.",
    )
    with path.open("rb") as f:
        data = f.read(maximum + 1)
    require(0 < len(data) <= maximum, f"Неверный размер файла {path.name}.")
    return data


def factory_image():
    image = local_file(BACKUP, SIZE)
    require(sha(image) == EXPECTED, "Исходная копия телефона отличается от эталона.")
    require(from_snapshot(image).factory, "Ожидалась исходная V315.")
    return image


def clean_factory(data):
    """Keep known boot + factory application. Discard *all* data after VIVA."""
    check_device(data)
    require(from_snapshot(data).factory, "Для очистки нужна заводская V315.")
    clean = data[:END] + b"\xff" * (SIZE - END)
    require(sha(clean) == CLEAN_SHA, "Не совпала контрольная сумма очищенной V315.")
    return clean


def release_application(data):
    """The public artifact accepts no seed, even a well-formed personal one."""
    app = identify(data)
    require(
        app.digest == CUSTOM_SHA
        and data[POLICY : POLICY + POLICY_SIZE] == bytes(POLICY_SIZE)
        and without_seed(data) == data,
        "Требуется текущая сборка V315 без сохранённых номеров.",
    )
    return app


def prepare():
    """Rebuild, validate the code pin and produce exactly two vendor-format
    application sections in memory. A lab ZIP is never accepted as input."""
    if PREBUILT:
        require(not IMAGES.is_symlink() and not IMAGES.is_junction(), "Неверная папка images.")
        clean_factory(factory_image())
        return release_application(local_file(IMAGES / RELEASE_NAME, END - FIRST))

    from build_v315 import assemble, policy_table, read_policy
    from recovery_check import differences

    factory = factory_image()
    try:
        table = read_policy()
        build = assemble(policy=table)
    except (ValueError, KeyError, TypeError) as exc:
        raise Stop(
            "Не удалось собрать V315. Проверьте исходные файлы и локальный список номеров."
        ) from exc
    check_device(factory)
    require(
        len(build.rom) == END
        and build.rom[:FIRST] == factory[:FIRST]
        and build.symbols["v315_permissions"] == BASE + FIRST + POLICY,
        "Неверная область сборки или адрес списка.",
    )
    target = identify(build.rom[FIRST:])
    require(
        target.code_sha == CUSTOM_SHA
        and build.manifest["access"]["settings"] == "on-device"
        and build.manifest["access"]["outgoing_default"] is False
        and build.manifest["administrators"]["default"] is False
        and build.manifest["administrators"]["source"] == "GSM"
        and build.manifest["administrators"]["storage"] == "microSD"
        and build.manifest["administrators"]["card"] == "I17GSM.BIN"
        and build.manifest["quiet_hours"]["default"] is False
        and build.manifest["quiet_hours"]["profile"] == 2
        and build.manifest["quiet_hours"]["days"] == 31
        and build.manifest["radio"]["capacity"] == 10
        and build.manifest["radio"]["downgrade"] is False
        and build.manifest["phonebook"]["import"] == "IMPORT.VCF"
        and build.manifest["phonebook"]["storage"] == "microSD"
        and build.manifest["single_sim"] == {"idle": "hide-empty-slot", "signal": "hide-empty-slot"}
        and target.data[POLICY : POLICY + POLICY_SIZE] == table
        and build.manifest["source_sha256"] == EXPECTED
        and build.manifest["app_sha256"] == target.digest
        and build.manifest["maxbot"]["credentials_in_image"] is False
        and build.manifest["screenshot"]["start"] == "local menu only"
        and target.data == without_seed(target.data),
        "Сборка не прошла проверку.",
    )
    require(len(policy_table()) == POLICY_SIZE, "Изменился формат белого списка.")
    differences(factory[FIRST:END], target.data)
    return target


def check_result(before: bytes, after: bytes, target: Application):
    check_device(before)
    actual = from_snapshot(after)
    require(
        actual.data == target.data
        and after[:FIRST] == before[:FIRST]
        and after[END:DATA] == before[END:DATA],
        "Повторное чтение с телефона не совпало с ожидаемыми разделами.",
    )
    # The OS can update nonvolatile settings when it boots after reset. Do
    # not try to undo such changes, or write any part of the private region.
    return before[DATA:] == after[DATA:]
