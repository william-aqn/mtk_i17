"""V315 compatibility with a local TLS 1.2+ server. No network or device.

A fresh in-memory OpenSSL server receives the stock V315 ClientHello. It
rejects the version before any certificate is sent. The emulator supplies
a pending request, service queues and an active browser window. All status
codes come from the peer or V315. This cannot identify a live carrier error.
"""

import ssl

from check_sms import UI, require
from inspect_i17 import BACKUP, BASE, checked_rom
from menu_i17 import label_reader
from tls_fixture import local_contexts
from test_v315_http import CONNECTION, FD, QUEUE, REQUEST, V315HTTP
from test_v315_tls import open_tls


class BrowserPopup(Exception):
    """Stop at the first UI call, before drawing on a simulated display."""


class Browser(V315HTTP):
    def __init__(self, server):
        super().__init__()
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.peer = server.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.rejection = None
        self.posted = []
        # Use the actual internal client instead of the HTTP harness stub.
        del self.stub[UI + 0x1BDDB0]
        self.pending()
        self.display()

    def _send(self):
        fd, ptr, length, flags, endpoint = self._args(5)
        require((fd, flags, endpoint) == (FD, 0, 0) and 0 < length <= 1024, "TLS send")
        data = bytes(self.cpu.mem_read(ptr, length))
        self.tx.extend(data)
        self.incoming.write(data)
        try:
            self.peer.do_handshake()
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError as exc:
            self.rejection = exc.reason
        self.rx += self.outgoing.read()
        return length

    def pending(self):
        # Socket client in task 1. Request owned by task 10, browser in 12.
        owner, req = 0x11800, 0x11900
        self._put(0xF01A0E20, owner, 1, 1)
        self._put(owner, 0, req, req, 0)
        self.cpu.mem_write(owner + 0x50, b"\x0a")
        self._put(req, owner + 4, owner + 4, 0, CONNECTION)
        self._put(req + 0x18, REQUEST)
        for task in (10, 12):
            self.cpu.mem_write(0xF00E1E04 + task - 1, b"\1")
            self._put(0xF008A028 + 0x34 * task + 0x2C, 1)
            self._put(0xF0156C80 + 0x14 * task + 8, 1)

        session, ctx, link, handler, client = 0x11A00, 0x11B00, 0x11E00, 0x11E80, 0x11F00
        self._run(0x1B6888)
        self._put(0xF018FBC8, session)
        self._put(session + 8, 7)
        self._put(session + 0x18, ctx)
        self._put(ctx + 0x18, REQUEST)
        self._put(0xF01571B0, link, link)
        self._put(link, 0, REQUEST)
        self._put(0xF0157198, handler, client)
        self._put(handler, 0, 7, 0x10, REQUEST)
        self._put(client, 0, 7, 12)
        self._run(0x1B6118, 0, UI + 0x1B5D1D)
        self.stub[UI + 0x13E420] = lambda: 0
        self.stub[UI + 0x108E24] = lambda: 0
        self.stub[UI + 0x11AD5C] = lambda: 11

    def display(self):
        # Model OS allocations, keyboard/display services and timer cleanup.
        self.stub[UI - 0x1F9DFA] = lambda: 0x12000
        self.stub[UI - 0x1F9DBA] = lambda: 0x12100
        self.stub[UI - 0x1F9A04] = lambda: self.posted.append(self._args(1)[0]) or 0
        self.stub[UI + 0xDAB4A] = lambda: 0
        self.stub[UI + 0x12C220] = lambda: 0x955C
        self.stub[UI + 0x12C228] = lambda: 0
        self.stub[UI + 0x157482] = self.popup
        self._put(0xF016EEBC, 0x11400)
        self.cpu.mem_write(0xF016EED6, b"\1\0")
        # Populate only the stock entry for event 0x7563 (callback 0xDD740).
        self.cpu.mem_write(0xF0088F08, bytes(self.cpu.mem_read(BASE + 0x1271A0, 12)))
        require(self._word(BASE + 0xADA00) == UI + 0xDD741, "MMI listener")
        self.handlers = {}
        self.stub[UI + 0xDAA00] = self.register
        self._run(0x175BE0)
        require(self.handlers.get(0x48D4) == UI + 0x17B9B5, "MMI message handler")

    def register(self):
        msg, callback = self._args(2)
        self.handlers[msg] = callback
        return 0

    def popup(self):
        raise BrowserPopup(self._args(1)[0])

    def deliver(self, sender, task, msg, payload):
        slot = 0xF0156C80 + 0x14 * task
        require(self._word(slot + 4) == 1, "Pending task signal")
        src, dst, kind, ptr = self._get(self._word(self._word(slot + 12)), "BBHI")
        require((src, dst, kind) == (sender, task, msg), "V315 signal route")
        require(self._get(ptr, "HH") == payload, "V315 status value")
        target = {10: 0x1B002D, 12: 0x1AFD09}[task]
        require(self._run(0x105F04, task, UI + target) == 1, "V315 signal delivered")

    def exercise(self):
        open_tls(self)
        for dest, event in ((0xD0, 0x21), (0x10, 0x26), (0xA0, 0x1B)):
            item = self._word(QUEUE)
            require(item and self._get(item + 4, "II") == (dest, event), "Socket event")
            self._run(0x1B4F40)
        require(not self._word(QUEUE) and not self.rx, "Pending socket data")
        require(self.tx[5] == 1 and self.tx[9:11] == b"\x03\x01", "ClientHello version")
        require(self.rejection == "UNSUPPORTED_PROTOCOL", "Server protocol rejection")
        self.deliver(1, 10, 0x10A, (REQUEST, 0))
        self.deliver(10, 10, 0xA16, (REQUEST, 0))
        self._run(0x1B0250)
        self.deliver(10, 12, 0xA0F, (7, 50))
        self._run(0x1AFF30)
        require(len(self.posted) == 1, "Expected one MMI notification")
        sender, dst, sap, msg, buf = self._get(self.posted[0], "4HI")
        require((sender, dst, sap, msg) == (0x95, 0x91, 0x5B, 0x48D4), "OS message")
        require(self._get(buf + 4, "IH") == (7, 50), "MMI error code")
        try:
            self._run(self.handlers[msg] - UI - 1, buf)
        except BrowserPopup as popup:
            return popup.args[0]
        raise AssertionError("Missing popup")


if __name__ == "__main__":
    with local_contexts() as (server, _):
        server.minimum_version = ssl.TLSVersion.TLSv1_2
        label = Browser(server).exercise()
    russian = label_reader(checked_rom(BACKUP.read_bytes()))
    require(label == 0x9566 and russian(label) == "Ошибка связи", "Communication error")
    print("V315 offline: TLS 1.2+ peer rejected protocol, tasks 1/10/12 -> error 50 -> 0x9566")
