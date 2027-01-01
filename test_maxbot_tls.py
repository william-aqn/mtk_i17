"""Verify the ARM TLS and direct Bot API on loopback. No external API or user secrets."""

import json
import ssl
import struct
import time

import maxbot_transport as mx
from maxbot_build import compile_worker
from maxbot_fixture import (
    BOT,
    MARKER,
    NAME,
    PARENT,
    TOKEN,
    encode,
    event,
    mock_max,
    note,
)
from maxbot_resources import check

NAME_AT, TEXT_AT = 82, 2204


class Session:
    def __init__(self, image, mock):
        self.mock = mock
        self.cpu = mx.Worker(worker=image, connect=mock.connect)
        self.heap = self.stack = self.calls = 0
        self.reset()

    def reset(self):
        self.state = bytearray(mx.TASK_SIZE)
        self.state[NAME_AT : NAME_AT + len(NAME)] = NAME.upper().encode()

    def command(self, cmd, expected=mx.OK, **kwargs):
        self.state[0] = cmd
        result = self.cpu.execute(self.state, **({"token": TOKEN, "root": self.mock.root} | kwargs))
        self.state[:] = result.payload
        self.mock.verify()
        self.calls += 1
        self.heap = max(self.heap, result.heap_peak)
        self.stack = max(self.stack, result.stack_peak)
        check(
            result.code == expected and self.state[0] == 0,
            f"{cmd}: expected {expected}, got {result}",
        )
        if cmd != mx.NEW_PIN:
            check(not any(self.state[4:21]), "One-time challenge retained")
        if expected == mx.OK and cmd != mx.NEW_PIN:
            check(
                result.status == 200 and result.version in (771, 772) and result.verify == 0,
                "Verified TLS",
            )
        return result

    def pin(self):
        self.command(mx.NEW_PIN, root=b"", token=b"")
        pin = bytes(self.state[8:20]).decode("ascii")
        check(
            pin.isdigit()
            and self.state[20] == 0
            and 298 <= struct.unpack_from("<I", self.state, 4)[0] - int(time.time()) <= 300,
            "Challenge lifetime",
        )
        return pin

    def pair(self):
        pin = self.pin()
        self.mock.bot.events = [event("old"), event(pin, mid="pair")]
        self.command(mx.PAIR)
        check(
            self.field(21) == str(BOT)
            and self.field(41) == str(PARENT)
            and self.field(61) == str(self.mock.bot.marker)
            and self.field(NAME_AT) == NAME,
            "Bound IDs",
        )

    def field(self, offset):
        return bytes(self.state[offset:]).split(b"\0", 1)[0].decode("ascii")

    def read(self):
        return self.state[TEXT_AT : TEXT_AT + 194].decode("utf-16le").split("\0", 1)[0]

    def draft(self, text):
        self.state[TEXT_AT : TEXT_AT + 194] = text.encode("utf-16le").ljust(194, b"\0")

    def report(self, label):
        print(
            f"{label}  {self.calls} commands / {len(self.mock.bot.calls)} requests, "
            f"max heap {self.heap}, stack {self.stack}",
            flush=True,
        )
        check(self.heap <= 60 * 1024 and self.stack < 16 * 1024, "Memory budget on fixture")


def transport(image):
    with mock_max() as f, mock_max() as other:
        s = Session(image, f)
        b = f.bot
        s.cpu.random = lambda size: b""
        s.command(mx.NEW_PIN, mx.RNG)
        s.cpu.random = mx.os.urandom
        s.cpu.clock = lambda: 0
        s.command(mx.NEW_PIN, mx.BAD_TIME)
        s.cpu.clock = time.time
        s.command(mx.POLL, mx.PAIRING)
        s.command(mx.POST, mx.PAIRING)
        s.pin()
        s.cpu.clock = lambda: time.time() + 301
        s.command(mx.PAIR, mx.PAIRING)
        s.cpu.clock = time.time
        for expected, fields in (
            (mx.BAD_ROOT, {"root": b""}),
            (mx.BAD_ROOT, {"root": f.leaf}),
            (mx.BAD_ROOT, {"root": b"\x30" * 256}),
            (mx.AUTH, {"token": b""}),
            (mx.AUTH, {"token": TOKEN + b"\r\nX: injected"}),
        ):
            s.pin()
            s.command(mx.PAIR, expected, **fields)
        s.pin()
        s.cpu.heap_size = 4096
        s.command(mx.PAIR, mx.MEMORY)
        s.cpu.heap_size = mx.HEAP_SIZE
        s.pin()
        s.cpu.random = lambda n: b""
        failure = s.command(mx.PAIR, mx.RNG)
        s.cpu.random = mx.os.urandom
        check(not f.sni and not failure.sent, "No network on invalid credentials, RNG or clock")
        s.pin()
        s.cpu.connect = None
        s.command(mx.PAIR, mx.CONNECT)
        s.cpu.connect = f.connect
        s.pin()
        result = s.command(mx.PAIR, mx.PEER, root=other.root)
        check(result.verify and not result.sent, "Wrong authority")
        s.pin()
        s.cpu.clock = lambda: time.time() + 2 * 86400
        struct.pack_into("<I", s.state, 4, int(s.cpu.clock()) + 290)
        result = s.command(mx.PAIR, mx.PEER)
        s.cpu.clock = time.time
        check(result.verify and not result.sent, "Expired leaf")
        s.pin()
        f.context, _ = f.issue(3, "DNS:wrong.invalid")
        result = s.command(mx.PAIR, mx.PEER)
        check(result.verify and not result.sent and not b.calls, "Wrong DNS name leaked a request")
        check(mx.ca_der(f.root_path) == f.root, "PEM trust anchor")
        f.context, fresh = f.issue(4)
        f.context.minimum_version = f.context.maximum_version = ssl.TLSVersion.TLSv1_3
        check(fresh != f.leaf, "Rotate leaf at the same authority")
        s.pair()
        check(f.versions[-3:] == ["TLSv1.3"] * 3, "Require TLS 1.3")
        f.context, _ = f.issue(5)
        f.context.minimum_version = f.context.maximum_version = ssl.TLSVersion.TLSv1_2
        s.command(mx.POLL)
        check(f.versions[-1] == "TLSv1.2", "Renewed certificate or TLS 1.2")
        s.report("TLS, trust, rotation and failures")


def dialogs(image):
    with mock_max() as f:
        s = Session(image, f)
        b = f.bot
        s.pin()
        b.username = "wrong_bot"
        s.command(mx.PAIR, mx.ADDRESS)
        b.username = NAME
        s.pin()
        b.subscriptions = [{"url": "https://unrelated.invalid"}]
        s.command(mx.PAIR, mx.WEBHOOK)
        b.subscriptions = []
        for issue in ("wrong", "forward", "group", "file", "other", "bot", "old"):
            p = s.pin()
            item = event(p)
            m = item["message"]
            if issue == "wrong":
                m["body"]["text"] = "mismatch"
            if issue == "forward":
                m["link"] = {"type": "forward"}
            if issue == "group":
                m["recipient"]["chat_type"] = "chat"
            if issue == "file":
                m["body"]["attachments"] = [{}]
            if issue == "other":
                m["recipient"]["user_id"] = BOT + 1
            if issue == "bot":
                m["sender"]["is_bot"] = True
            b.events = [item, event("late text")] if issue == "old" else [item]
            s.command(mx.PAIR, mx.PAIRING)
            check(not s.field(21) and not s.field(41), "Rejected pairing retained IDs")
        b.events = []
        s.pair()
        cases = [
            (event("new", sender=PARENT + 1), ""),
            (event("Привет", mid="mid.1"), "Привет"),
            (event("duplicate", mid="mid.1"), ""),
            (event(" /start", mid="mid.2"), ""),
            (event(" 001122334455\n", mid="mid.3"), ""),
            (event("🚕", mid="mid.4"), ""),
            (event("Я" * 97, mid="mid.5"), ""),
            (event("Ёжик\nДа!", mid="mid.6"), "Ёжик\nДа!"),
        ]
        for item, expected in cases:
            b.events = [item]
            s.command(mx.POLL)
            check(s.read() == expected and s.field(61) == str(b.marker), "Incoming text or marker")
        raw = json.dumps(
            {"updates": [event('Я "дома"!', mid="mid.7")], "marker": b.marker}, ensure_ascii=True
        )
        b.next_reply = (
            encode({}).split(b"Content-Length")[0]
            + f"Content-Length: {len(raw)}\r\n\r\n".encode()
            + raw.encode()
        )
        s.command(mx.POLL)
        check(s.read() == 'Я "дома"!', "Escaped Russian text")
        text = 'Я дома!\\\n"Ё"' + "а" * 84
        check(len(text) == 96, "Message size")
        s.draft(text)
        s.command(mx.POST)
        check(b.received == [text] and not s.read(), "POST to bound parent")
        s.draft("\x01")
        s.command(mx.POST, mx.INVALID)
        for response, expected in (
            (encode({}, status=429), mx.API),
            (encode({}, status=401), mx.AUTH),
            (encode({}, status=503), mx.UNCERTAIN),
            (b"", mx.UNCERTAIN),
            (
                encode({"message": note("other", sender=BOT, recipient=PARENT, outgoing=True)}),
                mx.UNCERTAIN,
            ),
            (
                encode({"message": note("Здесь", sender=BOT, recipient=PARENT + 1, outgoing=True)}),
                mx.UNCERTAIN,
            ),
        ):
            n = len(b.calls)
            s.draft("Здесь")
            b.next_reply = response
            s.command(mx.POST, expected)
            check(len(b.calls) == n + 1 and not s.read(), "Never resend an ambiguous POST")
        s.report("Private dialog, filtering, text and send certainty")


def framing(image):
    with mock_max(rsa=True) as f:
        s = Session(image, f)
        b = f.bot
        f.context.minimum_version = f.context.maximum_version = ssl.TLSVersion.TLSv1_2
        s.pair()
        check(s.field(61) == str(MARKER), "Signed 64-bit marker")
        head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        framed = b"Transfer-Encoding: chunked\r\n\r\n"
        inputs = [
            (head + b"Content-Length: 50000\r\n\r\n", mx.LIMIT),
            (head + b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}", mx.HTTP),
            (head + b"Content-Length: 2\r\n" + framed + b"0\r\n\r\n", mx.HTTP),
            (head + framed + b"X\r\n", mx.HTTP),
            (head + framed + b"2\r\n{}\r\n0\r\nUnexpected: trailer\r\n\r\n", mx.HTTP),
            (head + b"Content-Length: 2\r\n\r\n{", mx.RECEIVE),
            (b"HTTP/1.1 302 Found\r\nLocation: https://unrelated.invalid\r\n\r\n", mx.API),
            (encode({"marker": 2**63, "updates": []}), mx.INVALID),
            (encode({"marker": 1.2, "updates": []}), mx.INVALID),
            (encode({"marker": True, "updates": []}), mx.INVALID),
        ]
        for body in [
            rb'{"m\u0061rker":1,"marker":2,"updates":[]}',
            rb'{"updates":[],"x":"\ud800"}',
            b'{"updates":[]}{}',
            b'{"updates":[],"x":"\xc0\x81"}',
            b'{"updates":[],"x":' + b"[" * 20 + b"]" * 20 + b"}",
        ]:
            inputs.append(
                (head + f"Content-Length: {len(body)}\r\n\r\n".encode() + body, mx.INVALID)
            )
        for response, code in inputs:
            b.next_reply = response
            s.command(mx.POLL, code)
            check(s.field(61) == str(MARKER), "Marker must not change on failure")
        f.context, _ = f.issue(3)
        f.context.minimum_version = f.context.maximum_version = ssl.TLSVersion.TLSv1_3
        s.command(mx.POLL)
        s.report("RSA, HTTP framing, JSON and cursor validation")


if __name__ == "__main__":
    arm = compile_worker()
    transport(arm)
    dialogs(arm)
    framing(arm)
    print("MAX ARM tests passed. Loopback only.")
