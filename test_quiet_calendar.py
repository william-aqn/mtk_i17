"""Long-running calendar checks against the release's actual ARM code. No device I/O."""

import datetime as dt
import unittest

from build_v315 import assemble, policy_table
from firmware_i17 import images
from test_quiet_v315 import MONDAY, Hours


class SchoolCalendar(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = assemble(policy=policy_table())
        # Keep these checks tied to the exact application issued in dist/.
        images.release_application(cls.build.rom[images.FIRST :])

    def test_two_years_of_weekdays(self):
        phone = Hours(self.build, profile=4)
        self.assertEqual(phone.configure(), 1)
        date = dt.date(2027, 1, 1)
        weekdays = 0
        while date < dt.date(2029, 1, 1):
            weekday = date.weekday() < 5
            weekdays += int(weekday)
            for hour, minute in ((7, 59), (8, 0), (14, 59), (15, 0)):
                phone.tick(hour, minute, (date - MONDAY).days)
                silent = weekday and 8 <= hour < 15
                self.assertEqual(phone.profile, 2 if silent else 4, (date, hour, minute))
            date += dt.timedelta(days=1)
        self.assertEqual(weekdays, 521)
        self.assertEqual(phone.changes, [2, 4] * weekdays)
        self.assertEqual(len(phone.files.writes), 1 + 2 * weekdays)

    def test_overnight_for_all_weekday_combinations(self):
        phone = Hours(self.build, profile=3)
        for mask in range(1, 128):
            phone.at(14, 32)
            self.assertEqual(phone.configure(days=mask, begin=(23, 59), end=(0, 1)), 1)
            for day in range(7):
                for h, m, offset, inside in (
                    (23, 58, 0, False),
                    (23, 59, 0, True),
                    (0, 0, 1, True),
                    (0, 1, 1, False),
                ):
                    phone.tick(h, m, day + offset)
                    silent = inside and mask & (1 << day)
                    self.assertEqual(phone.profile, 2 if silent else 3, (mask, day, h, m))


if __name__ == "__main__":
    unittest.main()
