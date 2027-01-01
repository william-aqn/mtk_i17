"""V315. Автономная проверка штатных очередей, HTTP/1.x и интерфейса сокетов.

Запуск: python -B test_v315_http.py (unicorn==2.1.4).
Выполняется исходный ARM-код из проверенной копии. В Unicorn имитируются
выделение памяти, синхронизация задач, конечный обработчик клиента 0xA0,
DNS и операции сокета. Все очереди и данные находятся в памяти эмулятора.
Сам тест не проверяет доступность GPRS, TLS или регистрацию в реальной ОС.
"""

import re
import struct
import sys

sys.dont_write_bytecode = True

from unicorn import (
    UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ,
    UC_PROT_WRITE, Uc, UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_CPU_ARM_926,
)

from check_sms import MAIN, UI, call_target, require, section
from inspect_i17 import BACKUP, BASE, checked_rom

ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
STACK, END = 0x1F000, 0x20000
ENDPOINT, ILM, NOTICE, URL, REQ = 0x11000, 0x11100, 0x11200, 0x11300, 0x11400
CTYPE, CLOSE, BODY, PAYLOAD, RESULT = 0x11500, 0x11600, 0x11700, 0x12000, 0x13000
FD, ACCOUNT, CONNECTION, REQUEST = 7, 0x1234, 33, 0x3456
OWNER = 0xFFFFFFFF  # Внутренний клиент с ответами в очередь 0xA0.
IP = bytes((192, 0, 2, 1))  # Синтетический адрес в памяти эмулятора.
QUEUE, ROUTES = 0xF019F080, 0xF019F090
MAIN_TARGETS = {0x88E3A: 0x898D5, 0x89892: 0x88DB9}


class V315HTTP:
    """Один цикл request(host, body) → response(wire), без ввода-вывода."""

    def __init__(self):
        cpu = self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
        rom = checked_rom(BACKUP.read_bytes())[:0x12C44C]
        ui = section("ui.raw")
        self.main = section("main.raw")
        src, dst, size = struct.unpack_from("<III", rom, 0x63588)
        require((src, dst, size) == (BASE + 0x12B878, 0x70008000, 0xBC4), "V315 switch")
        for address, data in (
            (BASE, rom), (UI, ui), (MAIN, self.main), (dst, rom[src - BASE:src - BASE + size])
        ):
            page = address & ~4095
            cpu.mem_map(page, (address - page + len(data) + 4095) & ~4095,
                        UC_PROT_READ | UC_PROT_EXEC)
            cpu.mem_write(address, data)
        cpu.mem_map(0xF0000000, 0x200000, UC_PROT_READ | UC_PROT_WRITE)
        cpu.mem_map(0x10000, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        self.heap = 0x14000
        self.client = []
        self.closed = False
        self.mask = 0
        self.tx = bytearray()
        self.rx = b""
        self.attempts = 0
        self.started = self.finished = False
        self.stub = {
            UI + 0x16EAA8: self._alloc, UI + 0x16EC44: lambda: 0,
            BASE + 0x45650: lambda: 0, BASE + 0x45682: lambda: 0,  # mutex
            UI + 0x16CB44: lambda: 0,  # инициализация файлов клиента
            UI + 0x1BDDB0: self._client,
            MAIN + 0x87D8C: self._socket, MAIN + 0x889C0: self._connect,
            MAIN + 0x88D2C: self._getopt, MAIN + 0x885FC: self._setopt,
            MAIN + 0x898D4: self._send, MAIN + 0x88DB8: self._recv,
            MAIN + 0x88334: self._close, MAIN + 0x88C84: self._dns,
        }
        cpu.hook_add(UC_HOOK_CODE, self._step)

        # Минимальное окружение libc: errno и признак пробельного символа.
        self._put(0xF0086524, 0x11C00)
        self._put(0xF01A45E4, 0x11D00)
        cpu.mem_write(0x11D20, b"\x01")
        cpu.mem_write(0xF00E1E04, b"\x01")
        cpu.mem_write(0xF008A2CC, b"\xff")
        for i in range(20):
            self._put(0xF019EE00 + 32 * i + 8, 0xFFFFFFFF)
        self._put(0xF0156C9C, 1)  # Активна очередь задачи 1.
        for offset in (0x1B9884, 0x1B9834, 0x1B960C, 0x1B9978):
            self._run(offset)
        require(self._word(ROUTES + 4) == UI + 0x1BD86D, "V315 connection handler")
        require(self._word(ROUTES + 40) == UI + 0x1BDDB1, "V315 internal client")
        require(self._word(ROUTES + 48) == UI + 0x1BDBBD, "V315 HTTP handler")

    def _put(self, address, *values):
        self.cpu.mem_write(address, struct.pack(f"<{len(values)}I", *values))

    def _get(self, address, fmt):
        return struct.unpack("<" + fmt, self.cpu.mem_read(address, struct.calcsize("<" + fmt)))

    def _word(self, address):
        return self._get(address, "I")[0]

    def _args(self, count=4):
        regs = tuple(self.cpu.reg_read(reg) for reg in ARGS)
        if count <= 4:
            return regs[:count]
        return regs + self._get(self.cpu.reg_read(UC_ARM_REG_SP), f"{count - 4}I")

    def _step(self, cpu, pc, size, data):
        if pc - MAIN in MAIN_TARGETS:
            target = call_target(self.main, pc - MAIN, absolute=True)
            require(target == MAIN_TARGETS[pc - MAIN], "V315 main transfer")
            cpu.reg_write(UC_ARM_REG_LR, pc + 5)
            cpu.reg_write(UC_ARM_REG_PC, MAIN + target)
        elif pc in self.stub:
            cpu.reg_write(UC_ARM_REG_R0, self.stub[pc]() & 0xFFFFFFFF)
            cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))
        elif MAIN <= pc < MAIN + len(self.main):
            # В main.raw допускаются только два коротких переходника send и recv.
            require(0x88E30 <= pc - MAIN <= 0x88E3E or 0x89888 <= pc - MAIN <= 0x89896,
                    f"Unexpected MAIN call at {pc - MAIN:#x}")

    def _run(self, start, *values):
        cpu = self.cpu
        for reg, value in zip(ARGS, values):
            cpu.reg_write(reg, value)
        cpu.reg_write(UC_ARM_REG_LR, END | 1)
        cpu.reg_write(UC_ARM_REG_SP, STACK)
        if len(values) > 4:
            self._put(STACK, *values[4:])
        try:
            cpu.emu_start(UI + start + 1, END, count=150000)
        except UcError as ex:
            raise ValueError(f"{ex} at {cpu.reg_read(UC_ARM_REG_PC):#x}") from ex
        require(cpu.reg_read(UC_ARM_REG_PC) == END, f"V315 UI+{start:#x} did not return")
        return cpu.reg_read(UC_ARM_REG_R0)

    def _alloc(self):
        ptr = self.heap
        self.heap += (self._args(2)[1] + 7) & ~7
        require(self.heap < 0x1D000, "V315 fixture heap")
        return ptr

    def _socket(self):
        require(self._args(5) == (0, 0, 0, 0x95, ACCOUNT), "V315 socket arguments")
        return FD

    def _setopt(self):
        fd, option, ptr, size = self._args()
        value = self._get(ptr, "B")[0]
        require((fd, size) == (FD, 1), "V315 setsockopt")
        if option == 8:
            self.mask = value
        else:
            require((option, value) == (4, 1), "V315 socket option")
        return 0

    def _getopt(self):
        fd, option, ptr, size = self._args()
        require((fd, option, size) == (FD, 8, 1), "V315 getsockopt")
        self.cpu.mem_write(ptr, bytes([self.mask]))
        return 0

    def _connect(self):
        fd, address = self._args(2)
        require(fd == FD and self.mask == 0x1C, "V315 connect")
        require(self._get(address + 2, "HH4s") == (4, self.port, IP), "V315 socket address")
        return -2

    def _close(self):
        require(self._args(1) == (FD,), "V315 close")
        self.closed = True
        return 0

    def _dns(self):
        task, module, ident, host, dest, length, owner, account = self._args(8)
        require((task, module, ident, host, owner, account) == (0, 0x95, 31, URL, 1, ACCOUNT),
                "V315 DNS arguments")
        self.cpu.mem_write(dest, IP)
        self._put(length, len(IP))
        return 0

    def _send(self):
        fd, ptr, length, flags, endpoint = self._args(5)
        require((fd, flags, endpoint) == (FD, 0, 0) and 0 < length <= 1024, "V315 send")
        self.attempts += 1
        if self.attempts == 2:
            return -2  # Продолжение только после события готовности к записи.
        size = min(10, length) if self.attempts == 1 else length
        self.tx.extend(self.cpu.mem_read(ptr, size))
        return size

    def _recv(self):
        fd, ptr, capacity, flags, endpoint = self._args(5)
        require((fd, flags, endpoint) == (FD, 0, 0) and 0 < capacity <= 1024, "V315 recv")
        if not self.rx:
            return -2
        data = self.rx[:capacity]
        self.rx = self.rx[len(data):]
        self.cpu.mem_write(ptr, data)
        return len(data)

    def _client(self):
        item = self._args(1)[0]
        self.client.append(self._get(item + 4, "8I"))
        return 0

    def _signal(self):
        require(self._word(0xF0156C98) == 1, "Expected one V315 signal")
        node = self._word(0xF0156CA0)
        return self._get(self._word(node), "BBHI")

    def _socket_event(self, bit, signal, value):
        # Входящее сообщение ОС, затем имитация доставки в задачу 1.
        self._put(ILM + 4, 0x3C3D0000, NOTICE)
        self.cpu.mem_write(NOTICE + 4, bytes([FD, bit, 1, 0]))
        require(self._run(0x9EB4, ILM) == 1, "V315 socket event")
        source, owner, event, data = self._signal()
        require((source, owner, event) == (0, 1, signal), "V315 signal")
        require(self._get(data, "IH") == (FD, value), "V315 notification")
        require(self._run(0x105F04, 1, UI + 0x1B4BF5) == 1, "V315 signal delivery")

    def _post(self, event, payload, arg=0):
        self._run(0x135FBC, 0x10, event, OWNER, arg, 0, 0, payload, 0)

    def _dispatch(self, *expected):
        """Проверить и обработать события, включая передачу ответа клиенту 0xA0."""
        for dest, event in expected:
            item = self._word(QUEUE)
            require(item and self._get(item + 4, "2I") == (dest, event),
                    f"Expected V315 queue {dest:#x}/{event:#x}")
            record = self._get(item + 4, "8I")
            self._run(0x1B4F40)
            if dest == 0xA0:
                require(self.client and self.client.pop() == record, "V315 client dispatch")
        require(not self._word(QUEUE), "Unexpected V315 queue item")
        return record

    def _open(self):
        self._put(ENDPOINT, CONNECTION, ACCOUNT, 1, 0)
        self.cpu.mem_write(ENDPOINT + 16, struct.pack("<H28sHB", 4, IP, self.port, 0))
        self._post(0x10, ENDPOINT)
        self._dispatch((0x10, 0x10))
        self._socket_event(8, 13, 0)
        record = self._dispatch((0x10, 1), (0xC0, 0x21), (0x10, 0x25), (0xA0, 0x19))
        require(record[2] == CONNECTION and self.mask == 0x1D, "V315 connection ready")

    def request(self, host: str, body: bytes) -> bytes:
        """Собрать исходящие байты POST для локального стенда в памяти."""
        require(not self.started, "Only one request per V315HTTP")
        match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", host)
        require(match and int(match.group(1)) <= 65535, "Expected 127.0.0.1:port")
        require(isinstance(body, bytes) and 1 <= len(body) <= 1024, "Expected 1..1024 bytes")
        self.started = True
        self.port = int(match.group(1))
        self._open()
        headers = self._run(0x132448)
        self.cpu.mem_write(CTYPE, b"application/octet-stream\0")
        self.cpu.mem_write(CLOSE, b"close\0")
        self._run(0x127EEA, headers, 0x11, CTYPE)
        self._run(0x127EEA, headers, 9, CLOSE)
        self.cpu.mem_write(URL, b"http://" + host.encode("ascii") + b"/sample\0")
        self.cpu.mem_write(PAYLOAD, body)
        self._put(BODY + 0x10, len(body), PAYLOAD)
        self._put(REQ, REQUEST, 0, 0x60, URL, headers, 1, BODY, 0)
        self._post(0x15, REQ, CONNECTION)
        self._dispatch((0x10, 0x15), (0xC0, 0xC0))
        require(self.mask == 0x1F and len(self.tx) == 10, "V315 partial send")
        self._socket_event(2, 14, 5)
        self._dispatch((0x10, 2), (0xC0, 0x29))
        require(self.mask == 0x1D and self.tx.endswith(body), "V315 resume")
        return bytes(self.tx)

    def response(self, wire: bytes) -> bytes:
        """Принять один HTTP/1.x с фиксированной длиной тела из буфера стенда."""
        require(self.started and not self.finished, "Expected a pending V315 request")
        require(isinstance(wire, bytes) and len(wire) <= 1024, "Expected up to 1024 bytes")
        head, sep, body = wire.partition(b"\r\n\r\n")
        fields = head.lower().split(b"\r\n")[1:]
        lengths = [x[15:].strip() for x in fields if x.startswith(b"content-length:")]
        require(sep and lengths == [str(len(body)).encode()] and 1 <= len(body) <= 1024
                and not any(x.startswith(b"transfer-encoding:") for x in fields),
                "Expected a fixed-length response")
        self.finished = True
        self.rx = wire
        self._socket_event(1, 14, 4)
        event = self._dispatch((0x10, 2), (0xC0, 0x28), (0x10, 0xC3), (0xA0, 0x1C))
        reply = event[6]
        require(event[2] == CONNECTION and self._word(reply) == REQUEST, "V315 response ID")
        version, status = self._get(reply + 0x10, "2I")
        require(version in (10, 11) and status == 200, f"V315 HTTP status {status}")
        result = self._run(0x1DC826, CONNECTION, REQUEST, RESULT, 1024)
        require(result == len(body) and not self.rx, "V315 response body size")
        decoded = bytes(self.cpu.mem_read(RESULT, result))
        require(decoded == body, "V315 binary response")
        self._post(0x14, 0, CONNECTION)
        record = self._dispatch((0xC0, 0xC6), (0x10, 0x14), (0xC0, 0x24),
                                (0x10, 0x26), (0xA0, 0x1B))
        require(record[2] == CONNECTION and self.closed, "V315 close notification")
        return decoded


def v315_request(host: str, body: bytes) -> bytes:
    return V315HTTP().request(host, body)


def v315_response(wire: bytes) -> bytes:
    """Для автономного вызова заново создать состояние ожидания ответа."""
    session = V315HTTP()
    session.request("127.0.0.1:8080", b"fixture")
    return session.response(wire)


def check_task_api():
    """Внешний клиент: сигналы для задачи 1 и возврат тела через именованный канал."""
    session = V315HTTP()
    session.port = 80
    # В эмуляторе слот 2 играет роль синтетического зарегистрированного клиента.
    # На самом телефоне доступность этого слота не проверялась.
    task = 2
    session._put(0xF008A028 + 0x34 * task + 0x2C, 1)
    session._put(0xF0156C80 + 0x14 * task + 8, 1)
    # Две зависимости генератора временного имени /stk/pipe/P%07lx.
    session.stub[BASE + 0x38D98] = lambda: 1
    session.stub[UI + 0x166D5C] = lambda: 1

    def send_signal(event, payload):
        session._run(0x16E088, task, 1, event, payload)
        require(session._signal() == (task, 1, event, payload), "V315 task signal")
        require(session._run(0x105F04, 1, UI + 0x1B4BF5) == 1, "V315 delivery")

    def get_signal(expected):
        message = session._run(0x1AA840, task)
        require(message, f"Missing V315 signal {expected:#x}")
        source, target, event, ptr = session._get(message, "BBHI")
        require((source, target, event) == (1, task, expected), "V315 client signal")
        return ptr

    session.cpu.mem_write(
        ENDPOINT, struct.pack("<H28sHBxhh2xI", 4, IP, session.port, 0, CONNECTION, 1, ACCOUNT)
    )
    send_signal(0x10C, ENDPOINT)
    session._dispatch((0x10, 0x10))
    session._socket_event(8, 13, 0)
    session._dispatch((0x10, 1), (0xC0, 0x21), (0x10, 0x25))
    require(session._get(get_signal(0x114), "H") == (CONNECTION,), "V315 task open")

    session.cpu.mem_write(URL, b"http://example.invalid/local\0")
    session.cpu.mem_write(CLOSE, b"Connection: close\r\n\0")
    session.cpu.mem_write(REQ, struct.pack("<4h3I", CONNECTION, REQUEST, 0x40, 0, URL, CLOSE, 0))
    send_signal(0x110, REQ)
    session._dispatch((0x10, 0x15), (0xC0, 0xC0))
    session._socket_event(2, 14, 5)
    session._dispatch((0x10, 2), (0xC0, 0x29))
    require(session.tx == b"GET /local HTTP/1.1\r\nHost: example.invalid\r\nConnection: close\r\n\r\n",
            "V315 GET")

    session.rx = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    session._socket_event(1, 14, 4)
    session._dispatch((0x10, 2), (0xC0, 0x28), (0x10, 0xC3), (0xC0, 0xC6))
    reply = session._get(get_signal(0x118), "4H2I")
    require(reply[:4] == (CONNECTION, REQUEST, 200, 1), "V315 task reply")
    descriptor = reply[5]
    require(session._get(descriptor + 14, "H") == (2,), "V315 pipe descriptor")
    handle = session._run(0x12D15C, task, session._word(descriptor + 20))
    size = session._run(0x12CDF8, handle, RESULT, 1024)
    require(size == 5 and session.cpu.mem_read(RESULT, size) == b"hello", "V315 pipe body")
    session._run(0x12E2AC, handle)
    session._put(REQ, CONNECTION)
    send_signal(0x10F, REQ)
    session._dispatch((0x10, 0x14), (0xC0, 0x24), (0x10, 0x26))
    require(session._get(get_signal(0x116), "HH") == (CONNECTION, 0) and session.closed,
            "V315 task close")


def selftest():
    check_task_api()
    print("V315 task signals, GET and pipe: OK")
    host = "127.0.0.1:23341"
    for size, version in ((12, b"1.0"), (204, b"1.1")):
        data = bytes(range(size))
        body = data[::-1]
        session = V315HTTP()
        request = session.request(host, data)
        expected = (
            b"POST /sample HTTP/1.1\r\nHost: 127.0.0.1:23341\r\n"
            b"Content-Type: application/octet-stream\r\nConnection: close\r\n"
            b"Content-Length: " + str(size).encode() + b"\r\n\r\n" + data
        )
        require(request == expected, "Unexpected V315 request")
        response = (
            b"HTTP/" + version + b" 200 OK\r\n"
            b"Server: local\r\nContent-Type: application/octet-stream\r\n"
            b"Connection: close\r\nContent-Length: " + str(size).encode() + b"\r\n\r\n" + body
        )
        require(session.response(response) == body, "Unexpected V315 response")
        print(f"V315 POST, HTTP/{version.decode()}, {size} bytes: OK")
    for deferred in (False, True):
        session = V315HTTP()
        session.cpu.mem_write(URL, b"example.invalid\0")
        if deferred:
            session.stub[MAIN + 0x88C84] = lambda: -2
        session._run(0x1D43E2, 1, 31, URL, ACCOUNT)
        if deferred:
            require(session._word(0xF0156C98) == 0, "V315 DNS pending")
            session._put(ILM + 4, 0x3C3E0000, NOTICE)
            session._put(NOTICE + 4, 31)
            session.cpu.mem_write(NOTICE + 0x24, bytes([1, 1, len(IP)]) + IP)
            require(session._run(0x9EB4, ILM) == 1, "V315 DNS event")
        source, owner, event, ptr = session._signal()
        require((source, owner, event) == (0, 1, 15), "V315 DNS signal")
        require(session._get(ptr, "IHH4s") == (31, 0, 4, IP), "V315 DNS response")
    print("V315 DNS immediate and deferred: OK (simulated)")


if __name__ == "__main__":
    selftest()
