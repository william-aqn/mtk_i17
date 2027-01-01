"""Offline checks for card construction and update. Never query a real cell."""

import gzip
import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cells_v315 as db
import update_cells as updater

SAMPLE = (
    b"radio,mcc,net,area,cell,unit,lon,lat,range,samples,changeable,created,updated,averageSignal\n"
    b"GSM,250,2,9020,63000,-1,37.6173,55.7558,500,3,1,1600000000,1700000000,0\n"
    b"GSM,250,99,9030,509,-1,30.3354,59.9449,500,3,1,1600000000,1700000000,0\n"
    b"LTE,250,2,9020,63000,-1,3.102,5.025,500,3,1,1600000000,1700000000,0\n"
    b"GSM,250,2,9020,65535,-1,37.6173,55.7558,500,3,1,1600000000,1700000000,0\n"
    b"GSM,250,2,9020,70000,-1,37.6173,55.7558,500,3,1,1600000000,1700000000,0\n"
    b"GSM,251,2,9020,63000,-1,37.6173,55.7558,500,3,1,1600000000,1700000000,0\n"
)
EXPECTED = {(250, 2, 9020, 63000): (557558, 376173), (250, 99, 9030, 509): (599449, 303354)}


class DataTests(unittest.TestCase):
    def setUp(self):
        ctx = tempfile.TemporaryDirectory()
        self.addCleanup(ctx.cleanup)
        self.temp = Path(ctx.name)
        self.path = self.temp / "I17GSM.BIN"
        self.original = db.card_bytes(EXPECTED, db.SNAPSHOT)
        self.path.write_bytes(self.original)

    def test_country_gsm_only(self):
        for suffix, data in ((".csv", SAMPLE), (".csv.gz", gzip.compress(SAMPLE))):
            source = self.temp / ("файл с пробелами" + suffix)
            source.write_bytes(data)
            self.assertEqual(db.read_gsm(source), EXPECTED)
        self.assertEqual(db.read_card(self.original), (db.SNAPSHOT, EXPECTED))
        self.assertEqual(len(self.original), 60)
        duplicate = self.temp / "duplicate.csv"
        duplicate.write_bytes(SAMPLE * 2)
        with self.assertRaisesRegex(ValueError, "Повтор"):
            db.read_gsm(duplicate)

    def test_manual_file_mode(self):
        source = self.temp / "соты.csv.gz"
        source.write_bytes(gzip.compress(SAMPLE))
        target = self.temp / "second" / "I17GSM.BIN"
        with (
            patch.object(db, "CARD", target),
            patch("builtins.print"),
            patch.object(updater, "request", side_effect=AssertionError("network")),
        ):
            db.run([str(source)])
            db.run(["--check"])
            self.assertEqual(db.read_card(target.read_bytes()), (20231114, EXPECTED))

    def test_previous_copy_and_rejected_downgrade(self):
        self.assertFalse(db.commit_card(self.original, self.path))
        newer = db.card_bytes(EXPECTED, 20261231)
        self.assertTrue(db.commit_card(newer, self.path))
        self.assertEqual(self.path.with_suffix(".BAK").read_bytes(), self.original)
        for data in (self.original, bytes(20), newer[:-1], newer + bytes(1)):
            with self.assertRaises(ValueError):
                db.commit_card(data, self.path)
            self.assertEqual(self.path.read_bytes(), newer)
        self.path.write_bytes(b"partial")
        db.commit_card(newer, self.path)
        self.assertEqual(self.path.with_suffix(".BAD").read_bytes(), b"partial")
        self.assertEqual(self.path.with_suffix(".BAK").read_bytes(), self.original)

    def test_detect_single_byte_errors(self):
        for i in range(len(self.original)):
            modified = bytearray(self.original)
            modified[i] ^= 1
            with self.assertRaises(ValueError):
                db.read_card(modified)

    def test_cached_online_flow_without_network(self):
        raw = gzip.compress(SAMPLE)
        base = "https://huggingface.co/"
        with (
            patch.object(updater, "CACHE", self.temp / "cache"),
            patch.object(
                updater,
                "latest",
                return_value=(db.SNAPSHOT, base, len(raw), hashlib.sha256(raw).hexdigest()),
            ),
            patch.object(updater, "request", return_value=io.BytesIO(raw)) as get,
            patch("builtins.print"),
        ):
            self.assertEqual(updater.fetch_card(self.path), self.original)
            self.assertEqual(updater.fetch_card(self.path), self.original)
            get.assert_called_once_with(base)
            self.path.write_bytes(db.card_bytes(EXPECTED, 20261231))
            self.assertIsNone(updater.fetch_card(self.path))
        with (
            patch.object(updater, "CACHE", self.temp / "empty"),
            patch.object(
                updater,
                "latest",
                return_value=(20261231, base, len(raw), hashlib.sha256(raw).hexdigest()),
            ),
            patch.object(updater, "request", return_value=io.BytesIO(raw[:-1])),
            patch("builtins.print"),
        ):
            old = self.path.read_bytes()
            with self.assertRaises(ValueError):
                updater.fetch_card(self.path)
            self.assertEqual(self.path.read_bytes(), old)
            self.assertFalse(list((self.temp / "empty").iterdir()))

    def test_snapshot_selection_and_sha(self):
        info = {
            "sha": "a" * 40,
            "siblings": [
                {"rfilename": f"raw/{d}/cell_towers.csv.gz"} for d in ("2024-01-01", "2026-10-06")
            ],
        }
        desc = {"bytes": 119529026, "sha256": db.SOURCE_SHA}
        manifest = {"files": {"cell_towers.csv.gz": desc}}
        with patch.object(updater, "metadata", side_effect=[info, manifest]):
            date, url, size, digest = updater.latest()
            self.assertEqual((date, size, digest), (db.SNAPSHOT, 119529026, db.SOURCE_SHA))
            self.assertTrue(url.endswith("a" * 40 + "/raw/2026-10-06/cell_towers.csv.gz"))
        desc["sha256"] = "0" * 64
        with (
            patch.object(updater, "metadata", side_effect=[info, manifest]),
            self.assertRaises(ValueError),
        ):
            updater.latest()

    def test_card_roundtrip(self):
        data = db.CARD.read_bytes()
        stamp, rows = db.read_card(data)
        self.assertEqual(db.card_bytes(rows, stamp), data)
        if db.sha(data) == "40bd4c800fd20796fdafd1c55a362d841026ad93a9762589b557b46c719ede00":
            self.assertEqual(stamp, db.SNAPSHOT)
            self.assertEqual(len(rows), 16276)
            self.assertEqual(sum(k[1] == 2 for k in rows), 5554)


if __name__ == "__main__":
    unittest.main()
