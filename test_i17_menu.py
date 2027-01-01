"""Exercise the actual Windows menu, replacing all uv actions with inert echoes."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import release_i17


@unittest.skipUnless(os.name == "nt", "Windows cmd.exe")
class MenuTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="i17 тест ")
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.cmd = self.directory / "i17.cmd"
        source = release_i17.source_file("i17.cmd").decode("utf8")
        self.assertEqual(source.count("uv run "), 3)
        source = source.replace("where uv ", "where cmd.exe ")
        source = source.replace("uv run ", "ver >nul & echo SIMULATED ")
        self.assertNotIn("uv run", source)
        self.cmd.write_bytes(source.encode("utf8"))

    def invoke(self, keys, *args, expected=0):
        proc = subprocess.run(
            ["cmd.exe", "/d", "/c", "call", str(self.cmd), *args],
            cwd=self.directory,
            timeout=8,
            check=False,
            input=keys,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        output = proc.stdout.decode("utf8", errors="replace")
        self.assertEqual(proc.returncode, expected, output)
        return [
            s.split(" -X utf8 ", 1)[1] for s in output.splitlines() if s.startswith("SIMULATED ")
        ]

    def test_interactive_menu(self):
        actions = {
            1: "-c ",
            3: "-m firmware_i17 backup",
            4: "-m firmware_i17 install",
            5: "-m firmware_i17 restore",
            6: "-m firmware_i17.contacts",
            7: "cells_v315.py",
            8: "-m firmware_i17.radio",
            9: "-m firmware_i17.screenshot",
        }
        for number, action in actions.items():
            with self.subTest(number=number):
                calls = self.invoke(f"{number}x0".encode())
                self.assertEqual(len(calls), 1)
                if number == 1:
                    self.assertTrue(calls[0].startswith(action))
                else:
                    self.assertEqual(calls, [action])
        self.assertEqual(self.invoke(b"0"), [])

    def test_check_is_always_offline(self):
        checks = [
            "-m firmware_i17.verify",
            "-m firmware_i17 backup --check",
            "-m firmware_i17 install --check",
            "-m firmware_i17 restore --check",
            "-m firmware_i17.contacts --check",
            "cells_v315.py --check",
            "-m firmware_i17.radio --check",
            "-m firmware_i17.screenshot --check",
        ]
        self.assertEqual(self.invoke(b"2x0"), checks)
        self.assertEqual(self.invoke(b"", "--check"), checks)
        self.assertEqual(self.invoke(b"", "--check", "--extra", expected=2), [])

    def test_drop(self):
        for suffix in (".bin", ".VCF", ".csv", ".csv.gz"):
            with self.subTest(suffix=suffix):
                filename = self.directory / ("данные & копия!" + suffix)
                target = "cells_v315.py" if ".csv" in suffix else "-m firmware_i17.contacts"
                self.assertEqual(self.invoke(b"x", str(filename)), [f'{target} "{filename}"'])


if __name__ == "__main__":
    unittest.main()
