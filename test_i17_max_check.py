"""Проверка ввода через виртуальный COM. Без pyserial, интернета и устройства."""

import io
import re
import unittest
from contextlib import redirect_stdout
from itertools import groupby
from types import SimpleNamespace
from unittest.mock import patch

import i17_max_check as app
from inspect_i17 import BACKUP, checked_rom


class VirtualPort:
    def __init__(self):
        self.sent = []
        self.pending = []
        self.answers = {
            "AT": [],
            "AT+CGMR": ["build_V315_lab"],
            "AT+CMEC?": ["+CMEC: 2, 0, 0"],
            "AT+CIND?": ["+CIND: 5,5,1,0,0,0,0"],
            "AT+CKPD=?": [],
        }

    def write(self, data):
        command = data.decode("ascii").removesuffix("\r")
        self.sent.append(command)
        self.pending = [command, *self.answers.get(command, []), "OK"]
        return len(data)

    def readline(self, size):
        return (self.pending.pop(0) + "\r\n").encode("ascii")[:size]

    def text(self):
        value = ""
        for cmd in self.sent:
            if cmd in self.answers:
                continue
            keys = re.fullmatch(r'AT\+CKPD="([1-9]{1,13})",1,1', cmd)
            if not keys:
                raise ValueError(f"Unexpected command {cmd}")
            for digit, seq in groupby(keys[1]):
                value += app.ABC[int(digit)][len(list(seq)) - 1]
        return value


class Checks(unittest.TestCase):
    def setUp(self):
        self.port = VirtualPort()

    def guide(self, *answers):
        with (
            patch("builtins.input", side_effect=answers),
            patch("time.sleep"),
            redirect_stdout(io.StringIO()),
        ):
            app.guide(self.port)

    def test_layout(self):
        rom = checked_rom(BACKUP.read_bytes())
        for i, row in enumerate(app.ABC):
            pos = 0xC53C2 + 28 * i
            self.assertEqual(rom[pos : pos + 28].decode("utf-16le").split("\0")[0], row)

    def test_device(self):
        device = SimpleNamespace(vid=0x0E8D, pid=3, device="COM6")
        self.assertEqual(app.select_device([device]), "COM6")
        for devices in ([], [device, device], [SimpleNamespace(vid=0x0E8D, pid=2)]):
            self.assertRaises(app.Stopped, app.select_device, devices)
        app.identify(self.port)
        self.assertEqual(self.port.text(), "")

    def test_fields(self):
        for choice, expected in (
            ("1", "inet"),
            ("2", "internet"),
            ("3", "https://platform-api2.max.ru/me"),
            ("4", "platform-api2.max.ru/me"),
        ):
            self.port = VirtualPort()
            self.guide(choice, "1", "1")
            self.assertEqual(self.port.text(), expected)

    def test_cancel(self):
        self.guide("")
        self.assertRaises(app.Stopped, self.guide, "3", "")
        self.assertEqual(self.port.sent, [])
        self.assertRaises(app.Stopped, self.guide, "3", "1", "")
        self.assertEqual(self.port.text(), "https://")

    def test_wrong_state(self):
        for state in ("5,5,1,0,1,0,0", "5,5,0,0,0,0,0", "5,5,1,0,0,1,0"):
            self.port.answers["AT+CIND?"] = ["+CIND: " + state]
            self.assertRaises(app.Stopped, self.guide, "3", "1")
        self.port.answers["AT+CGMR"] = ["V3150"]
        self.assertRaises(app.Stopped, app.identify, self.port)
        self.assertEqual(self.port.text(), "")

    def test_unexpected_and_failed_input(self):
        for text in ("https://example.invalid", "0", "123", "OK"):
            self.assertRaises(app.Stopped, app.type_part, self.port, text)
        self.assertRaises(app.Stopped, app.exchange, self.port, 'AT+CKPD="#",1,1')
        self.assertEqual(self.port.sent, [])
        first = 'AT+CKPD="448",1,1'
        self.port.answers[first] = ["ERROR"]
        self.assertRaises(app.Stopped, self.guide, "3", "1")
        self.assertEqual(self.port.sent[-1], first)
        self.assertEqual(self.port.sent.count(first), 1)


if __name__ == "__main__":
    unittest.main()
