"""Phone volume and VCF conversion, with no writes to the original backup."""

import contextlib
import io
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from firmware_i17 import contacts as app
from firmware_i17 import images as i
from firmware_i17 import vcard
from firmware_i17.phonebook import Contact, PhoneVolume, extract, records
from firmware_i17.storage import Library

ONE = Contact("Тест, №1; текст\\", "+79000000011")
TWO = Contact("Второй", "89000000012")


class TestBookPC(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)

    def test_real_snapshot_in_memory_only(self):
        lib = Library()
        rows, _ = lib.choices()
        original = next(row for row in rows if row.path == lib.original)
        book = extract(lib, original)
        self.assertTrue(len(book) == 6 and all(c.name and c.number for c in book))
        self.assertTrue(vcard.checked(vcard.encode(book)) == book)
        self.assertTrue(i.sha(lib.read(original.path)) == i.EXPECTED)

    def test_active_mapping_only(self):
        raw = bytearray(i.factory_image())
        volume = PhoneVolume(raw)
        first = volume.offset[140]
        self.assertEqual(first, 0x3C4200)
        # Obsolete another sector then remap a synthetic copy of this one.
        other = volume.offset[56]
        self.assertNotEqual(first, other)

        def entry(off):
            return (off // 4096) * 4096 + ((off % 4096) // 512) * 4

        struct.pack_into("<HH", raw, entry(other), 140, 0xC000)
        with self.assertRaises(i.Stop):
            PhoneVolume(raw)
        struct.pack_into("<H", raw, entry(first) + 2, 0)
        raw[other : other + 512] = bytes(512)
        files = PhoneVolume(raw).book_files()
        self.assertEqual(files[1][:512], bytes(512))
        with self.assertRaises(i.Stop):
            records(*files)

    def test_broken_directory_and_cycle(self):
        raw = bytearray(i.factory_image())
        v = PhoneVolume(raw)
        data = v.offset[2] + 130 * 3 // 2
        old = struct.unpack_from("<H", raw, data)[0]
        struct.pack_into("<H", raw, data, old & 0xF000 | 130)
        with self.assertRaises(i.Stop):
            PhoneVolume(raw).book_files()
        raw[v.offset[1] + 54] = 0
        with self.assertRaises(i.Stop):
            PhoneVolume(raw)

    def test_fields_and_deleted_rows(self):
        names = bytearray(22000)
        phones = bytearray(24000)
        mask = bytearray(2002)
        for k in (0, 499):
            a = ONE.name.encode("utf-16le")
            b = ONE.number.encode()
            names[k * 44 : k * 44 + len(a)] = a
            phones[k * 48 + 4 : k * 48 + 4 + len(b)] = b
        struct.pack_into("<I", mask, 499 * 4, 11)
        phones[499 * 48 + 5 + len(b) : 499 * 48 + 8 + len(b)] = b"123"
        self.assertEqual(records(names, phones, mask), [ONE])
        phones[499 * 48 + 4 : 499 * 48 + 46] = b"9" * 42
        with self.assertRaises(i.Stop):
            records(names, phones, mask)

    def test_generic_and_duplicates(self):
        data = (
            r"""BEGIN:VCARD
VERSION:4.0
FN:Имя\, тест
item1.TEL;VALUE=uri:tel:+7-900-000-00-11
TEL:8 (900) 0000011
TEL;TYPE=home:8-900-000-00-12
END:VCARD
BEGIN:VCARD
VERSION:3.0
N:Фамилия;И
 мя;;;
TEL:123
END:VCARD
"""
        ).encode()
        q = vcard.prepare(data)
        self.assertEqual(q.duplicates, 1)
        self.assertEqual(
            q.contacts,
            [
                Contact("Имя, тест", ONE.number),
                Contact("Имя, тест", TWO.number),
                Contact("Фамилия Имя", "123"),
            ],
        )
        self.assertEqual(vcard.checked(vcard.encode(q.contacts)), q.contacts)

    def test_qp_and_legacy_charset(self):
        data = b"BEGIN:VCARD\r\nVERSION:2.1\r\nFN;CHARSET=WINDOWS-1251;ENCODING=QUOTED-PRINTABLE:=D2=E5=\r\n=F1=F2\r\nTEL;CELL:1234\r\nEND:VCARD\r\n"
        self.assertEqual(vcard.prepare(data).contacts, [Contact("Тест", "1234")])

    def test_vcard_boundaries(self):
        contacts = [
            ONE,
            TWO,
            Contact("END:VCARD", ""),
            Contact("", "7"),
            Contact("文" * 20, "+" + "9" * 40),
        ]
        data = vcard.encode(contacts)
        self.assertEqual(vcard.prepare(data).contacts, contacts)
        self.assertLessEqual(max(map(len, data.split(b"\r\n"))), 75)
        for broken in (
            data[:-1],
            data.replace(b"123", b"x") if b"123" in data else data[1:],
            data[: data.index(vcard.END) + len(vcard.END)],
            data + data,
            data.replace(b"+79", b"+89"),
        ):
            with self.assertRaises(i.Stop):
                vcard.prepare(broken)
        for bad in (
            [ONE] * 501,
            [Contact("X" * 21, "123")],
            [Contact("X\r\ny", "123")],
            [Contact("A", "++41")],
            [],
        ):
            with self.assertRaises(i.Stop):
                vcard.encode(bad)
        self.assertEqual(len(vcard.checked(vcard.encode([ONE] * 500))), 500)

    def test_file_collision_and_confirmation(self):
        pack1, pack2 = vcard.encode([ONE]), vcard.encode([TWO])
        p = app.save_local(self.root, app.IMPORT, pack1)
        self.assertEqual(app.save_local(self.root, app.IMPORT, pack1), p)
        self.assertNotEqual(p, app.save_local(self.root, app.IMPORT, pack2))
        with self.assertRaises(i.Stop):
            app.publish(p, pack2)
        self.assertEqual(p.read_bytes(), pack1)
        self.assertFalse(list(self.root.rglob("*.part")))
        source = self.root / "Тест контактов.vcf"
        source.write_bytes(b"BEGIN:VCARD\nVERSION:3.0\nFN:" + b"A" * 21 + b"\nTEL:123\nEND:VCARD")
        with (
            patch("builtins.input", return_value=""),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaises(i.Cancelled),
        ):
            app.make_import(Library(self.root), source)

    def test_stdout_no_personal_data(self):
        data = vcard.encode([ONE, TWO])
        source = self.root / "input.vcf"
        source.write_bytes(data)
        dest = self.root / "card"
        dest.mkdir()
        output = io.StringIO()
        with (
            patch("builtins.input", side_effect=["F", "ДА"]),
            patch.object(app, "drive_root", return_value=dest),
            contextlib.redirect_stdout(output),
        ):
            app.run([str(source)], Library(self.root))
        self.assertEqual((dest / app.IMPORT).read_bytes(), data)
        for record in (ONE, TWO):
            self.assertNotIn(record.name, output.getvalue())
            self.assertNotIn(record.number, output.getvalue())


if __name__ == "__main__":
    unittest.main()
