"""V315. Проверка версии ClientHello в сети Unicorn до передачи записи.

Только память эмулятора. Нет обращения к USB, реального сокета, DNS, HTTP,
токена или верификации сертификата. Имя в варианте с SNI задаёт сам тест.
"""

import struct

from unicorn import UC_HOOK_CODE

from check_sms import UI, require
from test_v315_http import ACCOUNT, CONNECTION, ENDPOINT, IP, QUEUE, ROUTES, V315HTTP

PATH = (0x1BDD58, 0x1C4E5C, 0x1D11F4, 0x1EF5D8, 0x1EF664, 0x1F9104, 0x124ED4)
SNI = 0x12600


class HelloReady(Exception):
    """Точка остановки перед передачей ClientHello в слой записей."""


def open_tls(vm):
    vm.port = 443
    # Время, начальное заполнение и источник случайных байтов моделируются.
    # Одна тестовая запись в таблице RAM. Реальные параметры SIM не нужны.
    for offset in (0x1BEA4C, 0x114D3E, 0x1DFBD4):
        vm.stub[UI + offset] = lambda: 0
    vm._put(0xF008C5D4, 0x002F, 0)
    vm._run(0x1B9930)
    require(vm._word(ROUTES + 4 * 13) == UI + 0x1BDD59, "V315 TLS route")
    vm._put(ENDPOINT, CONNECTION, ACCOUNT, 1, 1)
    vm.cpu.mem_write(ENDPOINT + 16, struct.pack("<H28sHB", 4, IP, vm.port, 0))
    vm._post(0x10, ENDPOINT)
    vm._dispatch((0x10, 0x10))
    vm._socket_event(8, 13, 0)
    vm._run(0x1B4F40)
    require(vm._get(vm._word(QUEUE) + 4, "II") == (0xD0, 0x21), "V315 TLS open")


def build_hello(name):
    vm = V315HTTP()
    open_tls(vm)
    trace = []

    def capture(cpu, pc, size, data):
        offset = pc - UI
        if offset not in PATH:
            return
        trace.append(offset)
        state = vm._args(1)[0]
        if offset == 0x1F9104:
            require(vm._word(state + 0x2C4) == 0xF008C5D4, "TLS parameters")
            require(vm._word(state + 0x87C) == 0, "Unexpected default host")
            if name:
                cpu.mem_write(SNI, name + b"\0")
                vm._put(state + 0x87C, SNI, len(name))
        elif offset == 0x124ED4:
            ptr, kind, length = vm._get(state + 0x80, "III")
            require(kind == 22 and 43 <= length <= 512, "Handshake bounds")
            raise HelloReady(bytes(cpu.mem_read(ptr, length)))

    vm.cpu.hook_add(UC_HOOK_CODE, capture)
    try:
        vm._run(0x1B4F40)
    except HelloReady as captured:
        require(tuple(trace) == PATH, "V315 TLS dispatch")
        require(vm.attempts == 0 and not vm.tx, "Unexpected socket write")
        return captured.args[0]
    raise ValueError("No V315 ClientHello")


def selftest():
    for name in (b"", b"platform-api2.max.ru"):
        msg = build_hello(name)
        # Поле версии внутри ClientHello, не внешняя версия записи.
        # Длину в байтах 1..3 заполнит следующий слой, который тест не запускает.
        require(msg[0] == 1 and msg[4:6] == b"\x03\x01", "Expected TLS 1.0 ClientHello")
        require(msg[38:45] == b"\0\0\2\0\x2f\1\0", "Unexpected test parameters")
        length = len(name)
        expected = b""
        if name:
            expected = struct.pack(">HHHHBH", length + 9, 0, length + 5, length + 3, 0, length)
            expected += name
        require(msg[45:] == expected, "Unexpected extensions, check supported_versions")
    print(
        "V315 offline: ClientHello 03 01 (TLS 1.0), no supported_versions "
        "with or without test SNI. No network I/O."
    )


if __name__ == "__main__":
    selftest()
