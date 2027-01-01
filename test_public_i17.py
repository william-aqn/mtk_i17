"""Public package boundary, identity and redaction. No device or network access."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from build_v315 import assemble, policy_table
from firmware_i17 import images as i
from firmware_i17 import service, storage
from firmware_i17 import verify as v
from firmware_i17.phonebook import Contact
from release_i17 import archive, package_files, scan_private, unpack
from test_firmware_i17 import FakePort


class Release(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = i.factory_image()
        cls.build = assemble(policy=policy_table())
        cls.package = package_files(cls.build, cls.source)
        cls.app = cls.package[v.APPLICATION]
        cls.clean = cls.package[v.ORIGINAL]

    def test_only_one_windows_menu(self):
        names = [name for name in self.package if name.lower().endswith((".cmd", ".bat"))]
        self.assertEqual(names, ["i17.cmd"])
        menu = self.package["i17.cmd"].decode("utf8")
        self.assertNotIn("unicorn", menu)
        self.assertNotIn("build_v315.py", menu)
        self.assertNotIn("recovery_check.py", menu)
        self.assertIn("-m firmware_i17.verify", menu)
        self.assertIn("-m firmware_i17.screenshot", menu)
        self.assertNotIn("Интернет-радио", menu)
        self.assertNotIn("firmware_i17.radio", menu)
        self.assertNotIn("firmware_i17/radio.py", self.package)

    def test_public_fresh_install_and_restore_keep_device_data(self):
        # The public template has FF instead of individualized storage.
        # It must never be copied over the owner's data by either operation.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in (v.ORIGINAL, v.APPLICATION, v.COMPANION):
                path = root / name
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(self.package[name])
            private = root / "private"
            factory = root / v.ORIGINAL
            common = {
                "PREBUILT": True,
                "PRIVATE": private,
                "BACKUP": factory,
                "EXPECTED": i.CLEAN_SHA,
            }
            with (
                patch.multiple(i, **common, IMAGES=factory.parent),
                patch.multiple(storage, **common),
                patch.object(service, "PREBUILT", True),
                patch("firmware_i17.programmer.time.sleep", return_value=None),
            ):
                lib = storage.Library(private)
                self.assertTrue(lib.public)
                self.assertFalse(private.exists())
                self.assertFalse(lib.choices(snapshots_only=True)[0])
                self.assertEqual(len(lib.choices()[0]), 1)
                mem = bytearray(self.clean)
                mem[i.DATA :] = b"\x93" * (i.SIZE - i.DATA)
                before = bytes(mem)
                self.assertEqual(i.without_seed(self.app), self.app)
                seed = i.seed_record(bytes(range(48)))
                active = self.app[: i.BOOTSTRAP] + seed + self.app[i.BOOTSTRAP + i.BOOTSTRAP_SIZE :]
                planned = before[: i.FIRST] + active + before[i.END :]
                for operation, expected, answers in (
                    ("install", planned, ("483017",)),
                    ("restore", before, ("1", "483017")),
                ):
                    reply = iter(answers)

                    def simulated_port(log):
                        return FakePort(mem)

                    client = service.Service(
                        lib,
                        log=lambda _line: None,
                        ask=lambda _prompt, reply=reply: next(reply),
                        open_port=simulated_port,
                        challenge=lambda: "483017",
                    )
                    with patch("firmware_i17.images.token_bytes", return_value=seed[:48]):
                        client.run(operation)
                    self.assertTrue(bytes(mem) == expected)
                    self.assertEqual(mem[i.DATA], 0x93)
                    self.assertTrue(factory.read_bytes() == self.clean)
                self.assertEqual(len(lib.choices(snapshots_only=True)[0]), 2)
                self.assertEqual(len(lib.choices()[0]), 3)

    def test_strips_entire_tail(self):
        for byte in (0x23, 0, 0xFE):
            changed = self.source[: i.DATA] + bytes([byte]) * (i.SIZE - i.DATA)
            self.assertTrue(i.clean_factory(changed) == self.clean)
        self.assertTrue(self.clean[: i.END] == self.source[: i.END])
        self.assertTrue(self.clean[i.END :] == b"\xff" * (i.SIZE - i.END))
        self.assertTrue(i.from_snapshot(self.clean).factory)
        self.assertEqual(i.sha(self.clean), i.CLEAN_SHA)
        self.assertEqual(i.release_application(self.app).numbers, 0)
        self.assertTrue(i.factory_image() == self.source)

    def test_private_table_or_modified_code_rejected(self):
        for values in (policy_table(["79000000011"]), policy_table((), True)):
            seeded = self.app[: i.POLICY] + values + self.app[i.POLICY + i.POLICY_SIZE :]
            self.assertEqual(i.identify(seeded).code_sha, i.CUSTOM_SHA)
            with self.assertRaises(i.Stop):
                i.release_application(seeded)
        other = self.app[:-1] + bytes([self.app[-1] ^ 1])
        with self.assertRaises(i.Stop):
            i.release_application(other)
        with self.assertRaises(i.Stop):
            i.clean_factory(self.source[: i.FIRST] + self.app + self.source[i.END :])

    def test_independent_pins(self):
        payload = self.package.copy()
        del payload[v.CHECKS]
        for name, value in (
            (v.ORIGINAL, self.source),
            (v.APPLICATION, self.clean[i.FIRST : i.END]),
            ("manifest.json", b"{}"),
            (v.COMPANION, b"0" * 64),
        ):
            data = payload | {name: value}
            with self.assertRaises(i.Stop):
                v.check_data(data, v.sums(data))
        with self.assertRaises(i.Stop):
            v.check_data(payload | {"README.md": b"updated"}, v.sums(payload))

    def test_positive_file_list(self):
        data = self.package
        self.assertEqual(set(data), set(v.PAYLOAD) | {v.CHECKS})
        for name in data:
            self.assertFalse(name.startswith("private") or name.lower().endswith((".vcf", ".dat")))
        packed = archive(data)
        self.assertTrue(archive(data) == packed)
        self.assertTrue(unpack(packed, self.source) == data)
        with self.assertRaises(i.Stop):
            unpack(archive(data | {"private/contacts/IMPORT.VCF": b"x"}), self.source)
        with self.assertRaises(i.Stop):
            unpack(archive(data | {"../files": b"x"}), self.source)

    def test_names_and_numbers_stay_private(self):
        artificial = [Contact("Только тест", "+79000000012")]
        with patch("release_i17.records", return_value=artificial):
            for needle in (
                artificial[0].name.encode("utf-16le"),
                artificial[0].name.encode(),
                b"9000000012",
                b"79000000012",
                b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Sample\r\nEND:VCARD\r\n",
            ):
                with self.assertRaises(i.Stop):
                    scan_private({"sample": b"xx" + needle + b"\0"}, self.source)
            self.assertEqual(
                scan_private({"sample": b"BEGIN:VCARD\r\nVERSION:3.0\r\nN:\0"}, self.source), 1
            )


if __name__ == "__main__":
    unittest.main()
