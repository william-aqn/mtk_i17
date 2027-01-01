"""V315. Автономная проверка состава POST /sample на границе сокета в Unicorn.

python -B test_http_privacy.py

Вместо профиля и сведений браузера используются маркеры в памяти эмулятора.
Дескриптор, адрес 192.0.2.1 и все пакеты синтетические. Работа модема,
сетевые данные оператора, TLS и другие приложения не входят в проверку.
"""

import sys

sys.dont_write_bytecode = True

from unicorn import UC_HOOK_MEM_READ

from check_sms import MAIN, UI, require
from inspect_i17 import BASE
from test_v315_http import FD, IP, V315HTTP

BROWSER = 0xF018F71C
PROFILE = BROWSER + 0x38
MARKER = 0x11E00
HOST, PORT = "127.0.0.1:23341", 23341


class Probe(V315HTTP):
    """Наблюдать аргументы всех попыток отправки, включая задержанную запись."""

    def __init__(self):
        self.opened = self.closed_count = self.dns_count = 0
        self.targets = []
        self.attempted = []
        self.visited = set()
        self.browser_reads = []
        self.profile_argument = []
        super().__init__()
        self.cpu.mem_write(MARKER, b"https://profile.invalid/marker\0")
        self.cpu.mem_write(MARKER + 0x40, b"synthetic-agent\0")
        self._put(PROFILE, MARKER)
        self._put(BROWSER + 0x10, MARKER + 0x40)
        self.cpu.hook_add(UC_HOOK_MEM_READ, self._watch, begin=BROWSER, end=BROWSER + 0x77)

    def _watch(self, cpu, access, address, size, value, data):
        self.browser_reads.append(address)

    def _step(self, cpu, pc, size, data):
        offset = pc - UI
        if offset in (
            0x1C4426,
            0x1C444E,
            0x1CFDB6,
            0x1D4A44,
            0x1D4BFE,
            0xF26DC,
            0x1C8470,
            0x1DBC68,
            0x1D0D58,
            0x1D0F2C,
        ):
            self.visited.add(offset)
        if offset == 0x1D4A44:
            self.profile_argument.append(self._args(1)[0])
        if pc == MAIN + 0x87D8C:
            self.opened += 1
        elif pc == MAIN + 0x88334:
            self.closed_count += 1
        elif pc == MAIN + 0x88C84:
            self.dns_count += 1
        elif pc == MAIN + 0x889C0:
            fd, endpoint = self._args(2)
            self.targets.append((fd, *self._get(endpoint + 2, "HH4s")))
        elif pc == MAIN + 0x898D4:
            fd, address, count, flags, endpoint = self._args(5)
            require((fd, flags, endpoint) == (FD, 0, 0) and 0 < count <= 1024, "Send arguments")
            self.attempted.append(bytes(cpu.mem_read(address, count)))
        super()._step(cpu, pc, size, data)


def check_profile():
    probe = Probe()
    # Реестр заголовков ROM+0x10C8A4. Поддержка имени не означает его отправку.
    for ident, expected in (
        (0x29, b"user-agent"),
        (0x77, b"x-wap-terminal-id"),
        (0x7E, b"x-wap-profile"),
        (0x7F, b"x-wap-profile-diff"),
    ):
        ptr = probe._run(0x12D654, ident, BASE + 0x10C8A4)
        require(probe.cpu.mem_read(ptr, len(expected) + 1) == expected + b"\0", "Header table")
    # Положительный контроль: непустой профиль доступен, его чтение видно.
    require(probe._run(0x1D4A44, 1) == MARKER, "Synthetic browser profile")
    require(probe.browser_reads == [PROFILE], "Expected profile read")
    probe.browser_reads.clear()
    require(probe._run(0x1D4A44, 0) == 0 and not probe.browser_reads, "Empty default profile")


def check_frame(size):
    probe = Probe()
    body = bytes(range(size))
    expected = (
        b"POST /sample HTTP/1.1\r\nHost: "
        + HOST.encode("ascii")
        + b"\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nContent-Length: "
        + str(size).encode("ascii")
        + b"\r\n\r\n"
    )
    require(probe.request(HOST, body) == expected + body, "Unexpected bytes in V315 POST")
    reply = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 12\r\n\r\n"
    )
    require(probe.response(reply + bytes(12)) == bytes(12), "Unexpected V315 response")

    # Сначала сокет принимает 10 байт, затем возвращает -2. Остаток повторяется
    # после сигнала записи. Отдельно передаётся только исходное бинарное тело.
    require(
        probe.attempted == [expected, expected[10:], expected[10:], body],
        "Unexpected V315 send attempt",
    )
    require((probe.opened, probe.closed_count, probe.dns_count) == (1, 1, 0), "Socket count")
    require(probe.targets == [(FD, 4, PORT, IP)], "Unexpected socket recipient")
    require(probe.profile_argument == [0] and not probe.browser_reads, "Profile read")
    require(
        probe.visited == {0x1C4426, 0x1D4A44, 0x1D4BFE, 0xF26DC, 0x1D0D58, 0x1D0F2C},
        "Unexpected profile, browser or request path",
    )


def test_http_privacy():
    check_profile()
    for size in (12, 20, 248):
        check_frame(size)


if __name__ == "__main__":
    test_http_privacy()
    print("V315 POST /sample. Четыре заголовка, один адрес в эмуляторе и ни одного запроса DNS.")
