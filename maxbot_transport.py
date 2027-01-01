"""V315 lab OS bindings. TCP carries only TLS records from the ARM worker.

No token, CA file path or phone identifiers are written to the image. Only
explicit opt-in via live_endpoint can create a non-loopback connection.
"""

import os
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path

from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_MODE_THUMB,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R9,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

from maxbot_build import ENTRY
from maxbot_resources import BASE, TLS_START, check
from maxbot_space import EXT_END

HOST = "platform-api2.max.ru"
PORT_ABI = 0x4D580102
CALLBACK, RETURN = 0x200000, 0x200004
WORK, PORT, INFO, ROOT, SECRET = 0x210000, 0x210400, 0x210800, 0x211000, 0x212000
DATA = 0x17000
STACK, STACK_SIZE, HEAP, HEAP_SIZE = 0x220000, 0x6000, 0x221000, 0x18000
REGS = UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3
RX, RW = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
TASK_SIZE = 2400
NEW_PIN, PAIR, POLL, POST = range(1, 5)
(
    OK,
    BAD_PORT,
    BAD_TIME,
    BAD_ROOT,
    RNG,
    MEMORY,
    CONFIG,
    CONNECT,
    TLS,
    PEER,
    SEND,
    RECEIVE,
    HTTP,
    LIMIT,
    AUTH,
    API,
    INVALID,
    ADDRESS,
    WEBHOOK,
    PAIRING,
    UNCERTAIN,
) = range(21)
MESSAGES = (
    "Готово",
    "Нет системных служб",
    "Проверьте дату и время",
    "Нужен доверенный корневой сертификат",
    "Нет безопасных случайных данных",
    "Не хватает памяти",
    "Ошибка настройки",
    "Нет связи с MAX",
    "Ошибка TLS",
    "Сертификат MAX не прошёл проверку",
    "Ошибка отправки",
    "Ответ не получен",
    "Ошибка HTTP",
    "Слишком большой ответ",
    "Проверьте токен бота",
    "MAX отклонил запрос",
    "Некорректные данные",
    "Проверьте адрес бота",
    "Нужен бот без вебхука",
    "Нужен новый код в личном чате",
    "Отправка не подтверждена. Сверьте чат перед следующей отправкой.",
)


def ca_der(path):
    """Read one owner-selected trust anchor. The ARM X.509 code checks its role."""
    with Path(path).open("rb") as f:
        data = f.read(8193)
    if len(data) > 8192:
        raise ValueError("Ожидался один корневой сертификат")
    if data.lstrip().startswith(b"-----BEGIN"):
        text = data.decode("ascii").strip()
        if text.count("-----BEGIN") != 1 or text.count("-----END") != 1:
            raise ValueError("Выберите один корневой сертификат без закрытого ключа")
        data = ssl.PEM_cert_to_DER_cert(text)
    if not data.startswith(b"\x30") or not 128 <= len(data) <= 4096:
        raise ValueError("Нужен сертификат PEM или DER")
    return data


def live_endpoint():
    return socket.create_connection((HOST, 443), timeout=12)


@dataclass(frozen=True)
class Result:
    code: int
    payload: bytes = field(repr=False)
    version: int
    verify: int
    status: int
    received: int
    sent: int
    detail: int
    heap_peak: int
    stack_peak: int

    @property
    def message(self):
        return MESSAGES[self.code]

    @property
    def protocol(self):
        return {0x303: "TLS 1.2", 0x304: "TLS 1.3"}.get(self.version, "")


class Worker:
    """Unicorn ARM926. Emulate only the OS contract, no JSON or TLS in Python."""

    def __init__(
        self,
        *,
        build=None,
        worker=None,
        connect=None,
        random=os.urandom,
        clock=time.time,
        heap_size=HEAP_SIZE,
    ):
        check((build is None) != (worker is None), "Select one ARM image")
        check(0 <= heap_size <= HEAP_SIZE, "Heap size")
        self.connect, self.random, self.clock = connect, random, clock
        self.heap_size = heap_size
        self.build = build
        self.worker = worker
        self.running = False
        self.channel = None

    def _allocate(self, size):
        if not 0 < size <= self.heap_size:
            return 0
        addr = HEAP
        for other, n in sorted(self.allocated.items()):
            if addr + size <= other:
                break
            addr = other + ((n + 7) & ~7)
        if addr + size > HEAP + self.heap_size:
            return 0
        self.allocated[addr] = size
        self.heap_peak = max(self.heap_peak, sum(self.allocated.values()))
        return addr

    def _close(self):
        if self.channel is not None:
            current, self.channel = self.channel, None
            current.close()

    def _os(self, cpu, pc, size, _):
        op, ptr, n = (cpu.reg_read(reg) for reg in REGS[:3])
        result = -1
        try:
            if op == 1:
                check(0 < n <= 65536, "Random buffer")
                data = self.random(n)
                if len(data) == n:
                    cpu.mem_write(ptr, data)
                    result = n
            elif op == 2:
                result = self._allocate(n)
            elif op == 3:
                check(
                    self.allocated.pop(ptr, None) == n and not any(cpu.mem_read(ptr, n)),
                    "Uncleared or invalid TLS allocation",
                )
                result = 0
            elif op == 4:
                check(
                    self.channel is None
                    and n == 443
                    and cpu.mem_read(ptr, len(HOST) + 1) == HOST.encode() + b"\0",
                    "Only the MAX Bot API",
                )
                if self.connect is not None:
                    self.channel = self.connect()
                    self.channel.settimeout(12)
                    result = 0
            elif op == 5:
                check(self.channel is not None and 0 < n <= 65536, "TLS write")
                result = self.channel.send(bytes(cpu.mem_read(ptr, n)))
            elif op == 6:
                check(self.channel is not None and 0 < n <= 65536, "TLS read")
                data = self.channel.recv(n)
                if data:
                    cpu.mem_write(ptr, data)
                result = len(data)
            elif op == 7:
                self._close()
                result = 0
            else:
                raise RuntimeError("Unknown i17 worker callback")
        except OSError:
            result = -1
        cpu.reg_write(UC_ARM_REG_R0, result & 0xFFFFFFFF)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def _create(self):
        cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
        if self.build is not None:
            cpu.mem_map(BASE, (EXT_END + 4095) & ~4095, RX)
            cpu.mem_write(BASE, self.build.rom[:EXT_END])
        else:
            start = (BASE + TLS_START) & ~4095
            cpu.mem_map(start, ((ENTRY - 1 - start + len(self.worker)) + 4095) & ~4095, RX)
            cpu.mem_write(ENTRY - 1, self.worker)
        return cpu

    def _profile(self):
        return 0, 0

    def _run(self, cpu, entry):
        cpu.emu_start(entry, RETURN, timeout=90_000_000)

    def execute(self, payload, *, root=b"", token=b"", native=False):
        check(not self.running, "Выполняется другой запрос")
        check(
            len(payload) == TASK_SIZE
            if not native
            else self.build is not None and TASK_SIZE < len(payload) <= 4096,
            "MAX state size",
        )
        check(len(root) <= 4096 and len(token) <= 4096, "Размер данных подключения")
        cpu = self._create()
        entry = self.build.symbols["maxbot_exchange"] if native else ENTRY
        cpu.mem_map(CALLBACK, 4096, RX)
        cpu.mem_map(DATA, 4096, RW)
        cpu.mem_map(WORK, 0x3000, RW)
        cpu.mem_map(STACK - STACK_SIZE, STACK_SIZE, RW)
        cpu.mem_map(HEAP, HEAP_SIZE, RW)
        self.running = True
        self.allocated = {}
        self.heap_peak = 0
        try:
            cpu.mem_write(DATA, bytes(payload))
            cpu.mem_write(
                PORT,
                struct.pack(
                    "<9I",
                    PORT_ABI,
                    CALLBACK + 1,
                    int(self.clock()),
                    ROOT,
                    len(root),
                    SECRET,
                    len(token),
                    *self._profile(),
                ),
            )
            if root:
                cpu.mem_write(ROOT, bytes(root))
            if token:
                cpu.mem_write(SECRET, bytes(token))
            cpu.mem_protect(ROOT, 8192, UC_PROT_READ)
            cpu.mem_write(WORK, b"\x77" * 1024)
            cpu.mem_write(STACK - STACK_SIZE, b"\x5a" * STACK_SIZE)
            cpu.hook_add(UC_HOOK_CODE, self._os, begin=CALLBACK, end=CALLBACK)
            for reg, val in zip(
                (*REGS, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_R9),
                (WORK, PORT, DATA, INFO, STACK, RETURN + 1, 0xABC00000),
            ):
                cpu.reg_write(reg, val)
            self._run(cpu, entry)
            check(
                cpu.reg_read(UC_ARM_REG_PC) == RETURN
                and cpu.reg_read(UC_ARM_REG_SP) == STACK
                and cpu.reg_read(UC_ARM_REG_R9) == 0xABC00000,
                "MAX worker timeout or ARM ABI",
            )
            check(not self.allocated and self.channel is None, "Unreleased TLS resource")
            code = cpu.reg_read(UC_ARM_REG_R0)
            check(code < len(MESSAGES), "MAX result code")
            check(not any(cpu.mem_read(WORK, 1024)), "TLS workspace was not wiped")
            stats = struct.unpack("<5Ii", cpu.mem_read(INFO, 24))
            stack_peak = len(bytes(cpu.mem_read(STACK - STACK_SIZE, STACK_SIZE)).lstrip(b"\x5a"))
            return Result(
                code, bytes(cpu.mem_read(DATA, len(payload))), *stats, self.heap_peak, stack_peak
            )
        finally:
            self.running = False
            try:
                self._close()
            finally:
                # The input buffers are deliberately read-only to ARM code.
                # Wipe guest pages even after a trap or an interrupted write.
                for addr, n in (
                    (WORK, 0x3000),
                    (DATA, 4096),
                    (STACK - STACK_SIZE, STACK_SIZE),
                    (HEAP, HEAP_SIZE),
                ):
                    cpu.mem_write(addr, bytes(n))
