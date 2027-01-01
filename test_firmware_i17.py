"""Independent, in-memory transcript for V315 service tests.
No real port is opened. Do not copy private user data into the fixtures.
"""

from __future__ import annotations

import functools
import json
import operator
import os
import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch
from zipfile import ZipFile

from firmware_i17 import images as im
from firmware_i17.images import Cancelled, Stop, from_snapshot, sha
from firmware_i17.programmer import Plan, Programmer, agent_image, check_agent
from firmware_i17.reader import ports, wait_phone
from firmware_i17.service import Receipt, Service, exclusive
from firmware_i17.storage import Library, companion


class FakePort:
    """One power cycle of a synthetic 4 MiB device. Reject unexpected
    transfer sizes or destinations, even when called by a failing test."""

    def __init__(self, memory, *, fault="", model=10):
        self.memory = memory
        self.fault = fault
        self.model = model
        self.state = "start"
        self.out = bytearray()
        self.closed = False
        self.read_count = 0
        self.volatile = []
        self.index = 0
        self.ranges = []
        self.erases = 0
        self.sent = 0
        self.letters = 0
        self.packets = 0
        self.last_packet = b""
        self.table = []

    def close(self):
        self.closed = True

    def read(self, n):
        if self.closed:
            raise OSError("closed")
        result = self.out[:n]
        del self.out[: len(result)]
        return bytes(result)

    def write(self, data):
        if self.closed:
            raise OSError("closed")
        if self.fault == "short":
            return len(data) - 1
        self.consume(bytes(data))
        return len(data)

    def emit(self, data, next_state=None):
        self.out.extend(data)
        if next_state:
            self.state = next_state

    def consume(self, p):
        s = self.state
        if s == "start":
            assert p == b"\xa0"
            self.emit(b"\x5f", "boot")
        elif s == "boot":
            assert p == b"\x0a\x50\x05"
            self.emit(b"\xf5\xaf\xfa", "cmd")
        elif s == "cmd":
            self.emit(p if self.fault != "echo" else bytes(len(p)))
            if p == b"\xa2\x80\0\0\x08\0\0\0\x01":
                self.emit(b"\x62\x61" if self.fault != "chip" else b"\x62\x60")
            elif p[0] in (0xD2, 0xD4):
                reg, n = struct.unpack(">II", p[1:])
                assert n == 1 and reg in (
                    0xA0030000,
                    0xA0700A28,
                    0xA0700A24,
                    0xA0510000,
                    0xA003001C,
                    0xA0700A00,
                    0xA071004C,
                    0xA0710068,
                    0xA0710074,
                    0xA0710000,
                )
                self.reg = reg
                self.emit(b"\0\1", "parameter")
            elif p[0] == 0xD1:
                a, n = struct.unpack(">II", p[1:])
                assert a == 1024 * (self.read_count % 4096) and n == 256 and a + 1024 <= 0x400000
                self.read_count += 1
                block = self.memory[a : a + 1024]
                if self.fault == "different" and self.read_count == 4097:
                    block[3] ^= 8
                if self.fault == "lost" and self.read_count == 41:
                    raise OSError("unplugged")
                status = 2 if self.fault == "status" else 0
                self.emit(struct.pack(">H256IH", status, *struct.unpack("<256I", block), 1))
            elif p[0] == 0xD7:
                assert self.read_count == 8192
                addr, size, chunk = struct.unpack(">III", p[1:])
                assert (addr, size, chunk) == (
                    (0x70007000, 1816, 1024),
                    (0x10020000, 124360, 2048),
                )[self.index]
                self.remaining = size
                self.chunk = chunk
                self.buf = bytearray()
                self.emit(b"\0\0", "load")
            elif p == b"\xd5\x70\0\x70\0":
                assert self.index == 2
                self.emit(
                    b"\0\0\xc0\x03\x02" + (b"\x00" if self.fault == "version" else b"\x8e"), "info"
                )
            else:
                raise AssertionError("Unexpected boot command")
        elif s == "parameter":
            self.volatile.append((self.reg, int.from_bytes(p, "big")))
            self.emit(p + b"\0\1", "cmd")
        elif s == "load":
            assert len(p) == min(self.remaining, self.chunk)
            self.buf.extend(p)
            self.remaining -= len(p)
            if not self.remaining:
                checksum = functools.reduce(
                    operator.xor, (x for (x,) in struct.iter_unpack("<H", self.buf))
                )
                status = 1 if self.fault == "loader" else 0
                self.emit(struct.pack(">HH", checksum, status), "cmd")
                self.index += 1
        elif s == "info":
            assert p == bytes.fromhex("a5 05 fe 00 08 00 70 07 ff ff 02 00 00 01 08")
            self.emit(b"\xa5" if self.fault == "configuration" else b"\x5a", "identify")
        elif s == "identify":
            assert len(p) == 36
            self.table.append(p)
            if len(self.table) - 1 == self.model:
                self.emit(b"\x5a\xa5\x69", "emi")
            else:
                self.emit(b"\x69")
        elif p == b"\xb9" and s in ("emi", "ready", "sent"):
            self.emit(b"\x5a", "reset")
        elif s == "reset":
            assert p == b"\xc9\x00"
            self.emit(b"\x5a", "off")
        elif s == "off":
            assert p == b"\xdb\x01\x40\0\0\0\0"
            self.emit(b"\x5a", "done")
        elif s == "emi":
            assert p == bytes(4)
            self.emit(b"diagnostic", "speed")
        elif s == "speed":
            assert p == b"\xd2\x02\x01"
            self.emit(b"\x5a", "ack")
        elif s == "ack":
            assert p == b"\x5a"
            self.state = "sync"
        elif s == "sync":
            assert p == b"\xc0" and self.baudrate == 460800
            self.emit(p, "speedok")
        elif s == "speedok":
            assert p == b"\x5a"
            self.emit(p, "loop")
        elif s == "loop":
            assert p == bytes([self.letters])
            self.letters += 1
            self.emit(
                p if self.fault != "sync" else b"\xff", "ready" if self.letters == 256 else None
            )
        elif s == "ready":
            assert p == b"\xd3\xa5\x02"
            self.erases += 1
            self.state = "sections"
        elif s == "sections":
            a, z, kind = struct.unpack(">III", p)
            idx = len(self.ranges)
            assert (a, z, kind) == ((0xA000, 0x12C44B, 0x100), (0x12C84C, 0x3AE037, 0x108))[idx]
            self.ranges.append((a, z + 1))
            self.emit(b"\x5a")
            if len(self.ranges) == 2:
                # Erase complete sectors before file transmission. Both files
                # touch the same sector around the 1 KiB gap. A 64 KiB erase
                # would reach into the boot area. This must fail verification.
                unit = 65536 if self.fault == "large_sector" else 4096
                counts = bytearray()
                for a, z in self.ranges:
                    lo = a // unit * unit
                    hi = (z + unit - 1) // unit * unit
                    self.memory[lo:hi] = b"\xff" * (hi - lo)
                    n = (hi - lo) // unit
                    counts.extend(n.to_bytes(4, "big") + b"\x5a" * n)
                self.emit(
                    (b"\x01" if self.fault == "count" else b"\x02") + b"\x5a" + counts + b"\x5a",
                    "begin",
                )
                self.index = 0
                self.pos = self.ranges[0][0]
                self.totals = [0, 0]
        elif s == "begin":
            assert p == b"\xd5"
            self.emit(b"\x5a", "size")
        elif s == "size":
            assert p == b"\0\0\0\x10\0"
            self.emit(b"\x5a\x5a", "start_packet")
        elif s == "start_packet":
            assert p == b"\x5a"
            self.state = "packet"
        elif s == "packet":
            assert len(p) == min(4096, self.ranges[self.index][1] - self.pos)
            if self.fault == "interrupt" and self.packets == 5:
                raise OSError("interrupted")
            self.packet = p
            self.state = "check"
        elif s == "check":
            assert int.from_bytes(p, "big") == sum(self.packet) % 65536
            if self.fault == "repeat" or (
                self.fault == "retry" and self.packets == 1 and not self.last_packet
            ):
                self.last_packet = self.packet
                self.emit(b"\xa5\x5a", "retry")
                return
            if self.fault == "retry" and self.packets == 1:
                assert self.last_packet == self.packet
            if self.fault == "nack":
                self.emit(b"\x00", "failed")
                return
            self.totals[self.index] += sum(self.packet)
            self.memory[self.pos : self.pos + len(self.packet)] = self.packet
            self.pos += len(self.packet)
            self.sent += len(self.packet)
            self.packets += 1
            self.emit(b"\x69", "start_packet")
            if self.pos == self.ranges[self.index][1]:
                self.index += 1
                if self.index == 2:
                    self.emit(b"\x5a" * 3, "value")
                    self.index = 0
                else:
                    self.pos = self.ranges[self.index][0]
        elif s == "retry":
            assert p == b"\x69"
            self.state = "start_packet"
        elif s == "value":
            assert int.from_bytes(p, "big") == self.totals[self.index] % 65536
            self.index += 1
            self.emit(b"\xa5" if self.fault == "checksum" else b"\x5a")
            if self.index == 2:
                if self.fault == "corrupt":
                    self.memory[0x1F0010] ^= 1
                if self.fault == "settings":
                    self.memory[-1] ^= 1
                self.state = "sent"
        else:
            raise AssertionError(f"Unexpected transfer in {s}")


def flipped(data, index):
    corrupt = bytearray(data)
    corrupt[index] ^= 1
    return bytes(corrupt)


class Flows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from build_v315 import policy_table

        # No phone contents beyond the two known ROMs in any test file.
        cls.factory = im.factory_image()[: im.DATA] + b"\xa7" * (im.SIZE - im.DATA)
        with patch("build_v315.read_policy", return_value=policy_table()):
            cls.app = im.prepare()
        cls.installed = im.personalize(cls.app, from_snapshot(cls.factory))
        cls.custom = cls.factory[: im.FIRST] + cls.installed.data + cls.factory[im.END :]
        cls.agent = agent_image()

    def setUp(self):
        tmp = TemporaryDirectory(dir=im.PRIVATE)
        self.addCleanup(tmp.cleanup)
        self.library = Library(Path(tmp.name))
        self.start_clients()
        self.enterContext(patch("firmware_i17.service.prepare", return_value=self.app))
        self.enterContext(patch("firmware_i17.programmer.time.sleep", return_value=None))

    def start_clients(self, *, memory=None, answers=(), fault="", model=10, after=""):
        self.mem = bytearray(self.factory if memory is None else memory)
        self.ports = []
        self.logs = []
        replies = iter(answers)

        def open_port(log):
            if self.ports and after == "timeout":
                raise Stop("timeout")
            p = FakePort(self.mem, fault=after if self.ports else fault, model=model)
            self.ports.append(p)
            return p

        def ask(prompt):
            self.logs.append(prompt)
            return next(replies)

        self.svc = Service(
            self.library,
            log=self.logs.append,
            ask=ask,
            open_port=open_port,
            challenge=lambda: "483017",
        )

    def test_backup_twice(self):
        for _ in range(2):
            self.start_clients()
            self.svc.run("backup")
            self.assertEqual(self.svc.phase, "saved")
            (p,) = self.ports
            self.assertTrue(p.closed)
            self.assertEqual((p.read_count, p.erases, p.index), (8192, 0, 0))
            self.assertEqual(
                p.volatile,
                [
                    (0xA0030000, 0x2200),
                    (0xA0700A28, 0x8000),
                    (0xA0700A24, 2),
                    (0xA0510000, 2),
                    (0xA003001C, 0x1209),
                ],
            )
        self.assertEqual(len(self.library.snapshots()), 2)
        for dest in self.library.snapshots():
            self.assertTrue(self.library.read(dest) == self.factory)
            self.assertFalse(companion(dest, "start").exists())

    def test_backup_does_not_depend_on_original(self):
        self.library.original.write_bytes(b"damaged")
        with self.assertRaises(Stop):
            self.svc.check("backup")
        self.svc.run("backup")
        self.assertEqual(self.library.original.read_bytes(), b"damaged")
        self.assertEqual(len(self.library.choices()[0]), 1)

    def test_checks_never_open_usb_or_save(self):
        self.library.save(self.factory)
        before = list(self.library.copies.iterdir())
        for op in ("backup", "install", "restore"):
            self.svc.check(op)
        self.assertFalse(self.ports)
        self.assertEqual(before, list(self.library.copies.iterdir()))

    def test_reject_snapshot_changes(self):
        dest = self.library.save(self.factory)
        (choice,) = self.library.choices()[0]
        dest.write_bytes(self.custom)
        self.assertFalse(self.library.choices()[0])
        dest.with_suffix(".sha256").write_text(
            f"{sha(self.custom)}  {dest.name}\n", encoding="ascii"
        )
        with self.assertRaises(Stop):
            self.library.load(choice)
        self.assertEqual(self.library.choices()[0][0].digest, sha(self.custom))
        dest.with_suffix(".sha256").write_text(f"{sha(self.custom)}  other.bin\n", encoding="ascii")
        self.assertFalse(self.library.choices()[0])

    def test_no_partial_or_unknown_images(self):
        broken = flipped(self.factory, 0x1F0010)
        self.library.save(broken)
        self.library.copies.joinpath("i17_20990101_113535_a0000000.bin.part").write_bytes(
            b"partial"
        )
        self.library.copies.joinpath("old.bin").write_bytes(b"foreign")
        self.assertFalse(self.library.choices()[0])
        self.assertEqual(len(self.library.snapshots()), 1)
        with self.assertRaises(Stop):
            self.svc.run("restore")
        self.assertFalse(self.ports)

    def test_low_disk_space_blocks_before_connect(self):
        with (
            patch("firmware_i17.storage.shutil.disk_usage", return_value=SimpleNamespace(free=0)),
            self.assertRaises(Stop),
        ):
            self.svc.run("backup")
        self.assertFalse(self.ports)

    def test_reject_wrong_size_boot_header_body_padding(self):
        for offset in (
            0x7000,
            im.FIRST,
            im.FIRST + 28,
            im.ROM_END,
            im.VIVA + 24,
            im.END - 1,
            im.END,
            im.DATA - 1,
        ):
            with self.subTest(offset=hex(offset)), self.assertRaises(Stop):
                from_snapshot(flipped(self.factory, offset))
        for bad in (self.factory[1:], self.factory + b"\0"):
            with self.assertRaises(Stop):
                from_snapshot(bad)

    def test_whitelist_variants(self):
        from build_v315 import policy_table

        table = policy_table(["12345678", "123456789012345"], True)
        a = im.POLICY
        b = a + im.POLICY_SIZE
        content = self.app.data[:a] + table + self.app.data[b:]
        self.assertEqual(im.identify(content).numbers, 2)
        changed = im.personalize(im.identify(content), self.installed)
        self.assertEqual(changed.data[a:b], table)
        self.assertEqual(
            changed.data[im.BOOTSTRAP : im.BOOTSTRAP + 80],
            self.installed.data[im.BOOTSTRAP : im.BOOTSTRAP + 80],
        )
        for offset in (a - 1, a, a + 4, a + 8, a + 20, b - 1, b):
            sample = bytearray(content)
            sample[offset] = 255
            with self.subTest(offset=offset), self.assertRaises(Stop):
                im.identify(bytes(sample))
        with self.assertRaises(Stop):
            im.identify(content[: a + 24] + content[a + 8 : a + 24] + content[a + 40 :])

    def test_wrong_chip_short_io_bad_status_drop_and_double_read_disagreement(self):
        for fault in ("short", "chip", "echo", "status", "lost", "different"):
            self.start_clients(fault=fault)
            with self.subTest(fault=fault), self.assertRaises((Stop, OSError)):
                self.svc.run("install")
            self.assertTrue(self.ports[0].closed)
            self.assertEqual(self.ports[0].erases, 0)
            self.assertFalse(self.library.snapshots())

    def test_unknown_app_cannot_be_overwritten(self):
        self.library.save(self.factory)
        for op in ("install", "restore"):
            self.start_clients(memory=flipped(self.factory, 0x15000), answers=("1",))
            with self.subTest(op=op), self.assertRaises(Stop):
                self.svc.run(op)
            self.assertEqual(self.ports[0].index, 0)

    def test_same_install_and_restore_are_read_only(self):
        self.library.save(self.factory)
        for op, image in (("restore", self.factory), ("install", self.custom)):
            self.start_clients(memory=image, answers=("1",) if op == "restore" else ())
            self.svc.run(op)
            self.assertEqual(self.svc.phase, "same")
            self.assertEqual(self.ports[0].index, 0)
            self.assertFalse(companion(self.svc.path, "start").exists())

    def test_choose_or_cancel_before_connecting(self):
        self.library.save(self.factory)
        for choice in ("", "0", "7", "-1", "file", "1.0", "1" * 50):
            self.start_clients(answers=(choice,))
            with self.assertRaises(Stop if choice else Cancelled):
                self.svc.run("restore")
            self.assertFalse(self.ports)

    def test_cancel_before_erase(self):
        for code in ("", "bad", "483016"):
            self.start_clients(answers=(code,))
            with self.assertRaises(Cancelled):
                self.svc.run("install")
            (p,) = self.ports
            self.assertEqual((p.erases, p.index, p.state), (0, 0, "cmd"))
            self.assertEqual(p.volatile[-1], (0xA003001C, 0x1209))
            self.assertTrue(p.closed)
            self.assertTrue(self.mem == self.factory)
            self.assertFalse(companion(self.svc.path, "start").exists())

    def test_missing_backup_at_confirmation(self):
        def remove_test_copy(prompt):
            self.svc.path.with_suffix(".sha256").unlink()
            return "483017"

        self.svc.ask = remove_test_copy
        with self.assertRaises(Stop):
            self.svc.run("install")
        self.assertEqual(self.ports[0].erases, 0)
        self.assertEqual(self.ports[0].index, 0)

    def test_loader_version_part_and_sync_rejections(self):
        for fault, model in [
            ("loader", 10),
            ("version", 10),
            ("configuration", 10),
            ("", 12),
            ("sync", 10),
            ("", 47),
        ]:
            self.start_clients(fault=fault, model=model, answers=("483017",))
            with self.subTest(fault=fault, model=model), self.assertRaises(Stop):
                self.svc.run("install")
            self.assertEqual(self.ports[0].erases, 0)
            self.assertFalse(companion(self.svc.path, "start").exists())
            self.assertTrue(self.mem == self.factory)

    def test_agent_pin_and_receipt(self):
        with self.assertRaises(Stop):
            check_agent(flipped(self.agent, 0))
        port = FakePort(bytearray(self.factory))
        prog = Programmer(port, self.agent)
        plan = Plan(self.app, sha(self.factory), "install")
        receipt = Receipt(plan, 0xC22536)
        with self.assertRaises(Stop):
            prog.start_agent(plan)
        with self.assertRaises(Stop):
            prog.program(plan, receipt)
        self.assertFalse(receipt.used)
        with self.assertRaises(Stop):
            receipt.consume(plan, 0xEF4016)
        with self.assertRaises(Stop):
            receipt.consume(Plan(self.app, sha(self.factory), "install"), 0xC22536)
        receipt.consume(plan, 0xC22536)
        with self.assertRaises(Stop):
            receipt.consume(plan, 0xC22536)
        self.assertEqual(port.state, "start")

    def check_success(self, before, after):
        self.assertEqual(self.svc.phase, "verified")
        writer, reader = self.ports
        self.assertTrue(writer.closed and reader.closed)
        self.assertEqual((writer.read_count, reader.read_count), (8192, 8192))
        self.assertEqual((writer.erases, reader.erases), (1, 0))
        self.assertEqual(writer.state, "done")
        self.assertEqual(writer.ranges, [(0xA000, 0x12C44C), (0x12C84C, 0x3AE038)])
        self.assertEqual(
            writer.volatile[4:],
            [
                (0xA0700A28, 0x4010),
                (0xA0700A00, 0xF210),
                (0xA0030000, 0x2200),
                (0xA071004C, 0x1A57),
                (0xA071004C, 0x2B68),
                (0xA071004C, 0x042E),
                (0xA0710068, 0x586A),
                (0xA0710074, 1),
                (0xA0710068, 0x9136),
                (0xA0710074, 1),
                (0xA0710000, 0x430E),
                (0xA0710074, 1),
                (0xA0510000, 2),
            ],
        )
        self.assertEqual(writer.sent, 1188940 + 2627564)
        self.assertTrue(self.mem == after)
        self.assertTrue(self.library.read(self.svc.path) == before)
        self.assertTrue(companion(self.svc.path, "start").is_file())
        self.assertTrue(companion(self.svc.path, "verified").is_file())

    def test_round_trip_and_requested_retry(self):
        self.start_clients(answers=("483017",), fault="retry")
        with patch(
            "firmware_i17.images.token_bytes",
            return_value=self.installed.data[im.BOOTSTRAP : im.BOOTSTRAP + 48],
        ):
            self.svc.run("install")
        self.check_success(self.factory, self.custom)
        self.assertTrue(self.ports[0].last_packet)
        self.start_clients(memory=self.mem, answers=("1", "483017"), model=46)
        self.svc.run("restore")
        self.check_success(self.custom, self.factory)

    def test_restore_custom_preserves_current_data(self):
        self.library.save(flipped(self.custom, im.DATA))
        self.start_clients(answers=("1", "483017"), model=24)
        self.svc.run("restore")
        self.check_success(self.factory, self.custom)

    def test_previous_revision_restores_but_is_not_an_install_candidate(self):
        self.previous_revision(im.LEGACY_SHA)

    def test_on_device_filter_revision_before_administrators_restores_only(self):
        self.previous_revision(im.FILTER_SHA)

    def test_previous_admin_revision_restores_only(self):
        self.previous_revision(im.ADMIN_SHA)

    def test_previous_sd_revision_restores_only(self):
        self.previous_revision(im.SD_SHA)

    def test_previous_school_revision_restores_only(self):
        self.previous_revision(im.SCHOOL_SHA)

    def test_entropy_is_local_and_checked(self):
        current = from_snapshot(self.factory)
        a, b = [im.personalize(self.app, current) for _ in range(2)]
        self.assertNotEqual(a.digest, b.digest)
        self.assertEqual(im.without_seed(a.data), self.app.data)
        self.assertEqual(im.without_seed(b.data), self.app.data)
        self.assertIs(im.personalize(self.app, a), a)
        for i in (0, 47, 48, 79, 80):
            with self.assertRaises(Stop):
                im.identify(flipped(a.data, im.BOOTSTRAP + i))
        with self.assertRaises(Stop):
            im.release_application(a.data)
        with (
            patch("firmware_i17.images.token_bytes", return_value=bytes(48)),
            self.assertRaises(Stop),
        ):
            im.personalize(self.app, current)

    def previous_revision(self, revision):
        from build_v315 import OUT, policy_table

        # Use the known previous application as a fixture in synthetic flash.
        # The actual service never accepts an archive as a flash input.
        archive = OUT / (revision[:16] + ".zip")
        if not archive.is_file():
            self.skipTest("Previous offline fixture unavailable")
        with ZipFile(archive) as source:
            region = source.read("application.region")
        self.assertEqual(sha(region), revision)
        old = self.factory[: im.FIRST] + region + self.factory[im.END :]
        previous = from_snapshot(old)
        self.assertEqual(previous.code_sha, revision)
        self.assertEqual(previous.legacy, revision == im.LEGACY_SHA)
        self.assertEqual(previous.before_admin, revision == im.FILTER_SHA)
        self.assertEqual(from_snapshot(self.custom).code_sha, im.CUSTOM_SHA)
        self.assertIn("microSD", self.app.label)
        self.assertIn("на телефоне", self.app.label)
        self.library.save(flipped(old, im.DATA))
        self.start_clients(memory=self.custom, answers=("1", "483017"))
        self.svc.run("restore")
        self.check_success(self.custom, old)
        build = SimpleNamespace(
            rom=old[: im.END],
            symbols={"v315_permissions": im.BASE + im.FIRST + im.POLICY},
            manifest={},
        )
        with (
            patch("build_v315.read_policy", return_value=policy_table()),
            patch("build_v315.assemble", return_value=build),
            self.assertRaises(Stop),
        ):
            im.prepare()

    def test_write_failures_or_missing_verification_never_report_success(self):
        for fault, after in [
            ("count", ""),
            ("nack", ""),
            ("repeat", ""),
            ("checksum", ""),
            ("corrupt", ""),
            ("", "timeout"),
            ("", "different"),
        ]:
            self.start_clients(answers=("483017",), fault=fault, after=after)
            with self.subTest(fault=fault, after=after), self.assertRaises(Stop):
                self.svc.run("install")
            self.svc.problem()
            self.assertIn(self.svc.phase, ("writing", "checking"))
            self.assertTrue(companion(self.svc.path, "start").is_file())
            self.assertFalse(companion(self.svc.path, "verified").exists())
            self.assertTrue(all(p.closed for p in self.ports))
            self.assertEqual(sum(p.erases for p in self.ports), 1)
            self.assertTrue(self.mem[: im.FIRST] == self.factory[: im.FIRST])
            self.assertTrue(self.mem[im.END :] == self.factory[im.END :])

    def test_unexpected_erase_geometry_does_not_pass_verification(self):
        self.start_clients(answers=("483017",), fault="large_sector")
        with self.assertRaisesRegex(Stop, "Загрузочные блоки"):
            self.svc.run("install")
        self.assertEqual(self.svc.phase, "checking")
        self.assertFalse(companion(self.svc.path, "verified").exists())
        self.assertTrue(self.library.read(self.svc.path) == self.factory)
        self.assertEqual(sum(p.erases for p in self.ports), 1)

    def test_restore_after_interruption(self):
        self.start_clients(answers=("483017",), fault="interrupt")
        with self.assertRaises(OSError):
            self.svc.run("install")
        self.assertEqual(self.svc.phase, "writing")
        before = self.svc.path
        self.assertTrue(companion(before, "start").is_file())
        self.assertFalse(companion(before, "verified").exists())
        self.assertEqual(self.ports[0].packets, 5)
        broken = bytes(self.mem)
        self.assertFalse(
            self.library.interrupted(flipped(broken, im.DATA), from_snapshot(self.factory))
        )
        self.assertFalse(self.library.interrupted(broken, self.app))
        self.assertTrue(self.library.interrupted(broken, from_snapshot(self.factory)))
        self.start_clients(memory=broken, answers=("1", "483017"))
        self.svc.run("restore")
        self.check_success(broken, self.factory)
        self.assertIsNone(self.library.interrupted(broken, from_snapshot(self.factory)))

    def test_interrupted_recovery_requires_same_flash_and_intact_journal(self):
        self.start_clients(answers=("483017",), fault="interrupt")
        with self.assertRaises(OSError):
            self.svc.run("install")
        note = companion(self.svc.path, "start")
        broken = bytes(self.mem)
        self.start_clients(memory=broken, answers=("1", "483017"), model=24)
        with self.assertRaisesRegex(Stop, "Тип памяти"):
            self.svc.run("restore")
        self.assertEqual(self.ports[0].erases, 0)
        self.assertTrue(self.mem == broken)
        note.write_bytes(b"{")
        self.assertIsNone(self.library.interrupted(broken, from_snapshot(self.factory)))

    def test_second_interruption_allows_return_to_custom_backup(self):
        old = self.library.save(self.custom)
        broken = flipped(self.factory, 0x11000)
        self.library.start(old, self.custom, from_snapshot(self.factory), "restore", 0xC22536)
        self.start_clients(memory=broken, answers=("1", "483017"), fault="interrupt")
        with self.assertRaises(OSError):
            self.svc.run("restore")
        self.assertIsNone(self.library.interrupted(bytes(self.mem), self.app))
        self.assertEqual(self.library.interrupted(bytes(self.mem), self.installed), 0xC22536)

    def test_no_write_when_journal_cannot_be_saved(self):
        self.start_clients(answers=("483017",))
        with (
            patch.object(self.library, "start", side_effect=OSError("disk")),
            self.assertRaises(OSError),
        ):
            self.svc.run("install")
        self.assertTrue(self.mem == self.factory)
        self.assertEqual(self.ports[0].erases, 0)
        self.assertTrue(self.ports[0].closed)

    def test_reboot_settings_change_is_reported(self):
        self.start_clients(answers=("483017",), fault="settings")
        with patch(
            "firmware_i17.images.token_bytes",
            return_value=self.installed.data[im.BOOTSTRAP : im.BOOTSTRAP + 48],
        ):
            self.svc.run("install")
        self.check_success(self.factory, flipped(self.custom, -1))
        self.assertTrue(any("Область данных отличается" in s for s in self.logs))
        record = json.loads(companion(self.svc.path, "verified").read_bytes())
        self.assertIs(record["data_match"], False)


class WindowsAndUsb(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_single_process_lock(self):
        with exclusive(), self.assertRaises(Stop), exclusive():
            self.fail("Lock admitted a second session")
        with exclusive():
            pass

    def test_media_tek_only(self):
        entries = [
            SimpleNamespace(vid=v, pid=p, device=d)
            for v, p, d in [
                (0x0E8D, 2, "COM2"),
                (0x0E8D, 3, "COM8"),
                (0x1234, 3, "COM4"),
                (None, None, "COM1"),
            ]
        ]
        with patch("firmware_i17.reader.comports", return_value=entries):
            self.assertEqual(ports(), ["COM8"])

    def test_fresh_single_port(self):
        log = Mock()
        open_port = Mock()
        with patch("firmware_i17.reader.time.sleep"):
            for options in [(["COM1", "COM2"],), ([], ["COM1", "COM2"])]:
                with self.assertRaises(Stop):
                    wait_phone(log, scan=Mock(side_effect=options), opener=open_port)
            with self.assertRaises(Stop):
                wait_phone(log, timeout=0, scan=list, opener=open_port)
            open_port.assert_not_called()
            scan = Mock(side_effect=[["COM1"], [], ["COM4"]])
            self.assertIs(wait_phone(log, scan=scan, opener=open_port), open_port.return_value)
            open_port.assert_called_once_with("COM4", 115200, timeout=0.15, write_timeout=5)


if __name__ == "__main__":
    unittest.main()
