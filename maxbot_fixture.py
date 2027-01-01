"""Loopback-only HTTPS server. Knows just a disposable test token."""

import json
import socket
import ssl
import threading
from contextlib import contextmanager
from urllib.parse import parse_qs, urlsplit

from maxbot_transport import HOST
from tls_fixture import authority

TOKEN = b"i17-test-value:never-a-real-credential"
BOT = 80808080808080808
PARENT = 9007199254740993
MARKER = -9223372036854775808
NAME = "i17_test_bot"


def note(text, *, sender=PARENT, recipient=BOT, mid="mid.1", outgoing=False):
    return {
        "sender": {"is_bot": outgoing, "user_id": sender},
        "recipient": {"chat_type": "dialog", "chat_id": 1, "user_id": recipient},
        "body": {"text": text, "mid": mid, "seq": 1, "attachments": []},
        "timestamp": 1798819112000,
    }


def event(*args, **kwargs):
    return {"update_type": "message_created", "message": note(*args, **kwargs)}


def encode(data, *, chunked=False, status=200):
    body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
    heading = (
        f"HTTP/1.1 {status} test\r\nContent-Type: application/json; charset=utf-8\r\n"
        "Connection: close\r\n"
    ).encode()
    if not chunked:
        return heading + f"Content-Length: {len(body)}\r\n\r\n".encode() + body
    chunks = [body[i : i + 17] for i in range(0, len(body), 17)]
    return (
        heading
        + b"Transfer-Encoding: chunked\r\n\r\n"
        + b"".join(f"{len(c):x}\r\n".encode() + c + b"\r\n" for c in chunks)
        + b"0\r\n\r\n"
    )


class Bot:
    def __init__(self):
        self.events = []
        self.received = []
        self.calls = []
        self.subscriptions = []
        self.username = NAME
        self.next_reply = None
        self.marker = MARKER

    def reply(self, method, path, body):
        self.calls.append((method, path))
        if self.next_reply is not None:
            data, self.next_reply = self.next_reply, None
            return data
        if method == "GET" and not body:
            if path == "/me":
                return encode({"user_id": BOT, "is_bot": True, "username": self.username})
            if path == "/subscriptions":
                return encode({"subscriptions": self.subscriptions}, chunked=True)
            query = parse_qs(urlsplit(path).query)
            if (
                path.startswith("/updates?")
                and query.get("timeout") == ["0"]
                and query.get("types") == ["message_created"]
            ):
                if "marker" in query:
                    assert query["marker"] == [str(self.marker)] and query["limit"] == ["1"]
                    self.marker += 1
                else:
                    assert query["limit"] in (["25"], ["1"])
                items, self.events = self.events, []
                return encode({"updates": items, "marker": self.marker}, chunked=True)
        if method == "POST" and path == f"/messages?user_id={PARENT}&disable_link_preview=true":
            payload = json.loads(body)
            assert set(payload) == {"text"}
            self.received.append(payload["text"])
            return encode(
                {"message": note(payload["text"], sender=BOT, recipient=PARENT, outgoing=True)}
            )
        raise AssertionError("Unexpected MAX request")


class Loopback:
    def __init__(self, context):
        self.context = context
        self.bot = Bot()
        self.sni = []
        self.errors = []
        self.versions = []
        self.jobs = []
        self.root = b""

    def connect(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(8)
        client = socket.create_connection(srv.getsockname(), timeout=8)
        raw, _ = srv.accept()
        srv.close()
        raw.settimeout(10)
        self.context.set_servername_callback(lambda sock, host, ctx: self.sni.append(host))
        job = threading.Thread(target=self._serve, args=(raw, self.context), daemon=True)
        job.start()
        self.jobs.append(job)
        return client

    def _serve(self, raw, ctx):
        try:
            with raw, ctx.wrap_socket(raw, server_side=True) as conn:
                self.versions.append(conn.version())
                data = b""
                while b"\r\n\r\n" not in data:
                    part = conn.recv(4096)
                    if not part:
                        return
                    data += part
                    assert len(data) <= 8192
                head, body = data.split(b"\r\n\r\n", 1)
                lines = head.split(b"\r\n")
                method, path, version = lines[0].decode("ascii").split()
                assert version == "HTTP/1.1"
                headers = dict(line.split(b": ", 1) for line in lines[1:])
                assert (
                    headers[b"Host"] == HOST.encode("ascii") and headers[b"Authorization"] == TOKEN
                )
                assert TOKEN not in lines[0] and headers[b"Connection"] == b"close"
                length = int(headers.get(b"Content-Length", 0))
                assert 0 <= length <= 640
                while len(body) < length:
                    part = conn.recv(640)
                    if not part:
                        raise AssertionError("truncated request")
                    body += part
                assert len(body) == length
                if body:
                    assert headers[b"Content-Type"] == b"application/json"
                answer = self.bot.reply(method, path, body)
                if answer:
                    conn.sendall(answer)
        except (ssl.SSLError, ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            # A failed client certificate check can terminate before an HTTP request.
            pass
        except Exception as exc:  # noqa: BLE001 -- re-raised on the main test thread
            self.errors.append(exc)

    def verify(self):
        for job in self.jobs:
            job.join(12)
            assert not job.is_alive()
        self.jobs.clear()
        if self.errors:
            raise self.errors.pop()
        assert all(name == HOST for name in self.sni)


@contextmanager
def mock_max(*, rsa=False):
    with authority(san="DNS:" + HOST, rsa=rsa) as (issue, client, path):
        ctx, leaf = issue(2)
        fixture = Loopback(ctx)
        fixture.issue = issue
        fixture.leaf = leaf
        fixture.root = client.get_ca_certs(binary_form=True)[0]
        fixture.root_path = path
        try:
            yield fixture
        finally:
            fixture.verify()
