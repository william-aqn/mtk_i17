"""V315 ARM test with original SOC, its MMI queue and a loopback TCP/IP task.

In this fixture the client uses the stock ROM veneers, not host open/write/read
callbacks. Emulate only the bearer, discrete OS tasks and their wakeups.
"""

import struct
import time
from collections import Counter

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0

import maxbot_transport as mx
import test_v315_soc as v
from maxbot_fixture import NAME, TOKEN, event, mock_max
from maxbot_resources import check
from maxbot_space import EXT_END


class Network(v.Lab):
    def __init__(self, worker):
        self.worker = worker
        self.tally = Counter()
        self.connected = -1
        self.wire = []
        self.received = []
        self.sequences = []
        super().__init__(v.MMI)
        self.account = v.profile(self)
        # Empty synthetic MMI dispatch table only. The real system must
        # route its matching events without changing other clients' bindings.
        for kind in (0x3C3E, 0x3C3D):
            self.call(v.UI + 0x16F1D6, kind, v.CALLBACK + 5)

    def bind_services(self):
        for start, end in (
            (v.ROM + 0x40000, v.ROM + 0x47FFF),
            (v.UI, v.UI + 0x255610),
            (v.MAIN, v.MAIN + 0xCF000),
        ):
            self.cpu.hook_add(UC_HOOK_CODE, self.services, begin=start, end=end)

    def services(self, cpu, pc, size, user):
        if pc in (v.MAIN + 0x8CA7C, v.MAIN + 0x8B3AC):
            key = "send" if pc == v.MAIN + 0x8CA7C else "recv"
            self.tally[key] += 1
            ptr, n = struct.unpack("<II", cpu.mem_read(cpu.reg_read(v.REGS[1]), 8))
            check(0 < n <= 1460 and self.connected >= 0, "V315 transfer")
            if self.worker.block and self.tally[key] == 1:
                result = -2
            elif key == "send":
                data = bytes(cpu.mem_read(ptr, min(113, n)))
                result = self.worker.channel.send(data)
                self.wire.append(data[:result])
            else:
                data = self.worker.channel.recv(min(117, n))
                result = len(data)
                if data:
                    cpu.mem_write(ptr, data)
                    self.received.append(data)
            cpu.reg_write(UC_ARM_REG_R0, result & 0xFFFFFFFF)
            cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))
            return
        if pc == v.MAIN + 0x88334:
            fd = cpu.reg_read(UC_ARM_REG_R0)
            if fd == self.connected:
                self.tally["close"] += 1
                self.connected = -1
                self.worker._close()
        super().services(cpu, pc, size, user)

    def notify(self, operation, query):
        cpu = self.cpu
        if operation == 8:
            self.tally["dns"] += 1
            seq, account = struct.unpack_from("<II", query, 4)
            check(seq and seq not in self.sequences and account == self.account, "Request identity")
            self.sequences.append(seq)
            request = v.word(cpu, 0xF015CF1C)
            packet = v.word(cpu, request + 0x4C)
            q = b"\rplatform-api2\x03max\x02ru\0\0\1\0\1"
            check(cpu.mem_read(packet + 12, len(q)) == q, "DNS only for MAX")
            ok = self.worker.fault != "dns"
            self.call(v.MAIN + 0x8C35C, int(ok), v.IP, 4 if ok else 0, v.CTX + 0x300, request, 0, 0)
            buf = self.mmi_dispatch(0x3C3E)
            reply = cpu.mem_read(buf, 43)
            if self.worker.fault == "wrong_request":
                reply[4] ^= 1
            return bytes(reply)

        fd, bit = query[4:6]
        check(fd < 14 and bit in (1, 2, 8), "MMI expected event")
        handle = v.SOC + fd * 0x48
        if bit == 8:
            self.tally["connect"] += 1
            check(
                cpu.mem_read(v.word(cpu, handle + 0x34) + 2, 8)
                == struct.pack("<HH4s", 4, 443, v.ADDRESS),
                "V315 IPv4 endpoint and port",
            )
            check(
                v.word(cpu, handle + 0x18) & 12 == 12 and cpu.mem_read(handle + 9, 1) == b"\x1c",
                "Nonblocking V315 account",
            )
        else:
            self.tally["wait"] += 1
            check(
                self.connected == fd and cpu.mem_read(handle + 9, 1)[0] & bit,
                "One-shot event not armed",
            )
        error = 0xFFFFFFF2 if self.worker.fault == "connect" else 0
        self.call(v.MAIN + 0x60894, handle, bit, error, 123 if error else 0)
        buf = self.mmi_dispatch(0x3C3D)
        reply = cpu.mem_read(buf, 8)
        if self.worker.fault == "other_fd":
            reply[4] ^= 1
        elif bit == 8 and not error:
            check(self.connected < 0 and self.worker.channel is None, "Socket ownership")
            self.connected = fd
            self.worker.channel = self.worker.connect()
            check(self.worker.channel.getpeername()[0] == "127.0.0.1", "Loopback only")
            self.worker.channel.settimeout(8)
        return bytes(reply)


class Radio(mx.Worker):
    def __init__(self, *, fault=None, block=False, **kw):
        super().__init__(**kw)
        self.fault, self.block = fault, block
        self.sequence = 0x31500000

    def _create(self):
        self.lab = Network(self)
        cpu = self.lab.cpu
        if self.build:
            cpu.mem_write(v.ROM, self.build.rom[:EXT_END])
            cpu.mem_write(v.UI, self.build.ui)
        else:
            cpu.mem_write(mx.ENTRY - 1, self.worker)
        return cpu

    def _profile(self):
        self.sequence += 4
        return self.lab.account, self.sequence

    def _os(self, cpu, pc, n, user):
        op, addr, size = (cpu.reg_read(r) for r in mx.REGS[:3])
        if op in (1, 2, 3):
            return super()._os(cpu, pc, n, user)
        check((op, size) in ((8, 43), (9, 8)), "ARM must use the V315 socket path")
        self.waiting = (op, addr, bytes(cpu.mem_read(addr, size)))
        cpu.emu_stop()

    def _run(self, cpu, entry):
        deadline = time.monotonic() + 80
        for _ in range(256):
            self.waiting = None
            check(time.monotonic() < deadline, "Worker timeout")
            cpu.emu_start(entry, mx.RETURN, timeout=25_000_000)
            if self.waiting is None:
                return
            # Switch emulated tasks on a separate stack, then deliver only
            # the matching MMI payload to the suspended worker.
            op, addr, query = self.waiting
            saved = cpu.context_save()
            raw = self.lab.notify(op, query)
            cpu.context_restore(saved)
            cpu.mem_write(addr, raw)
            cpu.reg_write(UC_ARM_REG_R0, len(raw))
            entry = cpu.reg_read(UC_ARM_REG_LR)
        raise AssertionError("Too many notifications")


def denied(worker, mock):
    t = bytearray(mx.TASK_SIZE)
    t[0] = mx.NEW_PIN
    t[82 : 82 + len(NAME)] = NAME.encode()
    t[:] = worker.execute(t).payload
    mock.bot.events = [event(t[8:20].decode("ascii"))]
    t[0] = mx.PAIR
    result = worker.execute(t, token=TOKEN, root=mock.root)
    mock.verify()
    return result


def checked_wire(lab, count):
    tx, rx = b"".join(lab.wire), b"".join(lab.received)
    check(
        lab.tally["dns"] == lab.tally["connect"] == lab.tally["close"] == count,
        "V315 link lifecycle",
    )
    check(
        lab.tally["wait"] == 2 and lab.tally["send"] > count and lab.tally["recv"] > count,
        "V315 one-shot readiness and fragmented records",
    )
    check(
        tx.startswith(b"\x16\x03") and rx.startswith(b"\x16\x03"), "Client and server TLS records"
    )
    for item in (TOKEN, b"Authorization:", b"GET /", b"POST /", "Всё хорошо".encode()):
        check(item not in tx + rx, "Cleartext in stock SOC")


def main(build):
    from maxbot_handset import READ, Handset
    from test_maxbot_screen import setup

    with mock_max() as server:
        for fault in ("dns", "wrong_request", "connect", "other_fd"):
            radio = Radio(build=build, connect=server.connect, fault=fault)
            result = denied(radio, server)
            check(
                result.code == mx.CONNECT
                and not result.sent
                and not server.sni
                and not server.bot.calls,
                "Reject mismatched events and network errors before TLS",
            )
        radio = Radio(build=build, connect=server.connect, block=True)
        app = Handset(build, worker=radio)
        setup(app, server, build.manifest["filter_configured"])
        checked_wire(radio.lab, 3)
        check(app.protocol == "TLS 1.3", "Original SOC carries authenticated new TLS")
        server.bot.events = [event("Как ты?", mid="mid.incoming")]
        app.choose(4)
        check(app.exchange().code == 0, "Poll")
        checked_wire(radio.lab, 1)
        app.choose(0)
        check(app.screen == READ and app.body == "Как ты?", "Read")
        app.back()
        app.choose(2)
        app.choose(1)
        app.choose(3)
        app.choose()
        check(app.exchange().code == 0 and server.bot.received == ["Всё хорошо"], "Send")
        checked_wire(radio.lab, 1)
        app.close()
        check(len(server.bot.calls) == 5 and len(server.sni) == 5, "Exactly five API requests")
        print(
            "ARM926 V315 SOC. 5 TLS 1.3 requests, DNS/MMI, partial I/O, waits, close, 4 errors OK"
        )


if __name__ == "__main__":
    from build_v315 import assemble, policy_table

    main(assemble(policy=policy_table()))
