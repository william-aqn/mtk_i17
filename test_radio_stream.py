"""Radio transport tests. Synthetic frame-shaped bytes and loopback TLS only."""

import dataclasses
import ssl
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0

import maxbot_transport as mx
from firmware_i17 import radio
from firmware_i17.images import Stop
from maxbot_build import RADIO_EXECUTE, compile_worker
from maxbot_fixture import Loopback
from tls_fixture import authority

HOST = "station.invalid"
HTTP = "http://" + HOST + "/stream"
HTTPS = "https://" + HOST + "/stream"
STOP, AUDIO, FORMAT = 30, 31, 32
# No recordings, codecs or tunes. These fixtures only exercise frame boundaries.
MP3 = b"\xff\xfb\x50\x00" + bytes(204)
AAC = b"\xff\xf1\x50\x80\x10\x1f\xfc" + bytes(121)


def response(body, mime=b"audio/mpeg", extra=b""):
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: "
        + mime
        + b"\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n"
        + extra
        + b"\r\n"
        + body
    )


def chunks(body, size=47):
    out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    for i in range(0, len(body), size):
        seg = body[i : i + size]
        out += f"{len(seg):X};ext=ok\r\n".encode() + seg + b"\r\n"
    return out + b"0\r\n\r\n"


class Station(Loopback):
    def __init__(self, ctx, answer):
        super().__init__(ctx)
        self.answer = answer
        self.requests = []

    def _serve(self, raw, ctx):
        try:
            with raw, ctx.wrap_socket(raw, server_side=True) as conn:
                self.versions.append(conn.version())
                req = b""
                while b"\r\n\r\n" not in req:
                    part = conn.recv(1024)
                    if not part:
                        return
                    req += part
                    assert len(req) < 1024
                self.requests.append(req)
                conn.sendall(self.answer)
        except (ssl.SSLError, ConnectionError):
            pass
        except Exception as exc:  # noqa: BLE001 - re-raise on the calling thread
            self.errors.append(exc)

    def verify(self):
        for job in self.jobs:
            job.join(12)
            assert not job.is_alive()
        self.jobs.clear()
        if self.errors:
            raise self.errors.pop()


class Port(mx.Worker):
    def __init__(self, worker, **kwargs):
        super().__init__(worker=worker, **kwargs)
        self.ready = []
        self.pump = 0
        self.drains = 0
        self.request = b""
        self.opens = []
        self.closed = 0
        self.cancel = False
        self.refuse = False
        self.limit = 23

    def _run(self, cpu, entry):
        if not self.token:
            cpu.mem_write(mx.PORT + 20, bytes(4))
        super()._run(cpu, RADIO_EXECUTE)
        self.result_code = cpu.reg_read(UC_ARM_REG_R0)
        if self.result_code in (STOP, AUDIO, FORMAT):
            # The parent validates the MAX return range. Restore the exact
            # radio code on the result after the shared ARM ABI checks.
            cpu.reg_write(UC_ARM_REG_R0, mx.HTTP)

    def _os(self, cpu, pc, size, user):
        op, ptr, n = (cpu.reg_read(reg) for reg in mx.REGS[:3])
        if op == 4:
            name = bytes(cpu.mem_read(ptr, 64)).split(b"\0")[0]
            self.opens.append((name, n))
            assert name == self.host.encode() and n in (80, 443)
            if n == 443:
                self.channel = self.connect()
                assert self.channel.getpeername()[0] == "127.0.0.1"
                self.channel.settimeout(8)
            rc = 0
        elif op == 5 and not self.channel:
            rc = min(n, 7)
            self.request += bytes(cpu.mem_read(ptr, rc))
        elif op == 6 and not self.channel:
            part = self.body[: min(n, self.limit)]
            self.body = self.body[len(part) :]
            if part:
                cpu.mem_write(ptr, part)
            rc = len(part)
        elif op == 7:
            self.closed += 1
            self._close()
            rc = 0
        elif op == 10:
            self.pump += 1
            rc = -1 if self.cancel else 0
        elif op == 11:
            assert 7 < n <= 2048
            self.ready.append(bytes(cpu.mem_read(ptr, n)))
            rc = 0 if self.refuse else n
        elif op == 12:
            self.drains += 1
            rc = 0
        else:
            return super()._os(cpu, pc, size, user)
        cpu.reg_write(UC_ARM_REG_R0, rc & 0xFFFFFFFF)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def play(self, body=b"", url=HTTP, allow=1, token=b"", root=b"", host=HOST):
        self.body = body
        self.host = host
        self.token = token
        payload = bytearray(mx.TASK_SIZE)
        payload[: len(url)] = url.encode()
        payload[97] = allow
        resp = self.execute(payload, root=root, token=token)
        assert resp.stack_peak < 16384 - 1024, resp.stack_peak
        assert resp.payload[108:] == bytes(len(payload) - 108)
        return dataclasses.replace(resp, code=self.result_code)


class Streams(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.worker = compile_worker()

    def setUp(self):
        self.p = Port(self.worker)

    def test_mp3(self):
        out = self.p.play(response(MP3 * 60))
        self.assertEqual(out.code, mx.OK)
        self.assertEqual(self.p.opens, [(HOST.encode(), 80)])
        self.assertEqual((self.p.closed, self.p.drains), (1, 1))
        self.assertEqual(self.p.ready, [MP3] * 60)
        self.assertEqual(struct.unpack_from("<BBII", out.payload, 98), (5, 0, 12480, 60))
        self.assertIn(b"GET /stream HTTP/1.1\r\nHost: station.invalid\r\n", self.p.request)
        self.assertNotIn(b"Authorization", self.p.request)
        self.assertNotIn(mx.HOST.encode(), self.p.request)

    def test_metadata(self):
        data = AAC * 5
        raw = b"".join(
            data[j : j + 41] + (b"\1" + b"\x55" * 16 if j + 41 < len(data) else b"")
            for j in range(0, len(data), 41)
        )
        self.p.limit = 1
        out = self.p.play(
            b"ICY 200 OK\r\nContent-Type: audio/aacp\r\nICY-METAINT: 41\r\nContent-length: "
            + str(len(raw)).encode()
            + b"\r\n\r\n"
            + raw
        )
        self.assertEqual(out.code, mx.OK)
        self.assertEqual(self.p.ready, [AAC] * 5)
        self.assertEqual(struct.unpack_from("<BBII", out.payload, 98), (6, 0, len(data), 5))

    def test_start_mid_frame(self):
        for prefix in (bytes(17), MP3[:50], b"ID3" + bytes(6) + b"\x08" + bytes(8)):
            p = Port(self.worker)
            self.assertEqual(p.play(chunks(prefix + MP3 * 4)).code, 0)
            self.assertEqual(p.ready, [MP3] * 4)

    def test_partial(self):
        for body in (
            chunks(MP3 + b"xyz"),
            chunks(MP3 * 2 + b"xyz"),
            chunks(MP3 * 2)[:-1],
            response(AAC * 2, b"audio/aac")[:-1],
            response(MP3[:10]),
            chunks(AAC * 2 + b"X" * 2048),
        ):
            p = Port(self.worker)
            self.assertNotEqual(p.play(body).code, 0)
            self.assertEqual((p.closed, p.drains), (1, 0))
            self.assertTrue(all(f in (MP3, AAC) for f in p.ready))

    def test_framing(self):
        for body in (
            b"HTTP/1.1 301 Moved\r\nLocation: http://example.org/\r\n\r\n",
            response(MP3, b"text/html"),
            response(MP3, b"audio/aac"),
            response(MP3, extra=b"Transfer-Encoding: chunked\r\n"),
            response(MP3, extra=b"Content-Length: 208\r\n"),
            response(MP3, extra=b"Content-Encoding: gzip\r\n"),
            response(b"ID3" + bytes(3) + b"\xff" * 4),
            response(bytes(2080)),
            b"ICY 200 OK\r\n" + b"X" * 515 + b"\r\n\r\n" + MP3,
        ):
            p = Port(self.worker)
            self.assertNotEqual(p.play(body).code, 0)
            self.assertEqual((p.closed, p.drains, p.ready), (1, 0, []))
            self.assertEqual(len(p.opens), 1)

    def test_invalid_urls(self):
        for url in (
            HTTP.replace("http://", ""),
            "ftp://example.org/a",
            "http://u@x.ru/p",
            "http://bad.local:80/a",
            "http://127.0.0.1/x",
            HTTP + "#anchor",
            HTTP + "%0",
            HTTP + "\r\nx:y",
            HTTP + "%ax",
            "http://test..net/a",
            "https://" + mx.HOST.upper() + "/me",
            "http://a." + ("a" * 65) + "/a",
            "http://x.org/" + ("a" * 84),
        ):
            self.assertEqual(self.p.play(url=url).code, mx.ADDRESS, url)
        self.assertFalse(self.p.opens)

    def test_isolation(self):
        self.assertEqual(self.p.play(url=HTTP, allow=0).code, mx.CONFIG)
        self.assertEqual(self.p.play(url=HTTPS, allow=1).code, mx.BAD_ROOT)
        for url in (HTTP, HTTPS):
            self.assertEqual(self.p.play(url=url, token=b"synthetic-token").code, mx.BAD_PORT)
        self.assertFalse(self.p.opens)

    def test_abort(self):
        self.p.cancel = True
        self.assertEqual(self.p.play(response(AAC, b"audio/aac")).code, STOP)
        self.assertEqual(self.p.closed, 1)
        self.p.cancel = False
        self.p.refuse = True
        self.assertEqual(self.p.play(chunks(AAC * 3)).code, AUDIO)
        self.assertEqual(self.p.closed, 2)

    def test_https(self):
        with authority(san="DNS:" + HOST) as (issue, client, _):
            ctx, _ = issue(2)
            server = Station(ctx, response(AAC * 3, b"audio/aac"))
            root = client.get_ca_certs(binary_form=True)[0]
            for ver, num in ((ssl.TLSVersion.TLSv1_3, 0x304), (ssl.TLSVersion.TLSv1_2, 0x303)):
                ctx.maximum_version = ver
                p = Port(self.worker, connect=server.connect)
                out = p.play(url=HTTPS, allow=0, root=root)
                server.verify()
                self.assertEqual((out.code, out.version, out.verify), (0, num, 0))
                self.assertEqual(server.sni[-1], HOST)
                self.assertEqual(p.ready, [AAC] * 3)
                self.assertNotIn(b"Authorization", server.requests[-1])
                self.assertEqual((p.closed, p.drains), (1, 1))
            p = Port(self.worker, connect=server.connect)
            self.assertEqual(
                p.play(url="https://other.invalid/a", root=root, host="other.invalid").code, mx.PEER
            )
            server.verify()
            self.assertEqual(len(server.requests), 2)
            self.assertEqual(p.opens, [(b"other.invalid", 443)])
            self.assertEqual(p.ready, [])


class Card(unittest.TestCase):
    def test_encoding(self):
        roots = {k: b"\x30" + bytes(500) for k in radio.PRESETS}
        data = radio.encode(roots, 180, 4)
        other = radio.encode(roots, 180, 4)
        self.assertNotEqual(data, other)
        self.assertEqual(radio.validate(data), 4)
        self.assertEqual(radio.validate(data[: -radio.BLOCK] + bytes(radio.BLOCK)), 3)
        for i in (0, 10, 52, 140, len(data) - 2):
            bad = bytearray(data)
            bad[i] ^= 1
            with self.assertRaises((ValueError, Stop)):
                radio.validate(bad)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            radio.publish(root, data, None)
            radio.publish(root, other, data)
            with self.assertRaises(Stop):
                radio.publish(root, data, data)
            self.assertEqual((root / radio.NAME).read_bytes(), other)

    def test_no_remote_or_credential(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError):
            for bad in (
                "user:token@host.org",
                "localhost",
                "192.168.10.1",
                "x.ru/a",
                "x.ru:3",
                mx.HOST,
            ):
                with self.assertRaises(Stop):
                    radio.verified_root(bad)
        with (
            patch("socket.getaddrinfo", return_value=[(0, 0, 0, "", ("127.0.0.1", 443))]),
            self.assertRaises(Stop),
        ):
            radio.verified_root("host.invalid")


if __name__ == "__main__":
    unittest.main()
