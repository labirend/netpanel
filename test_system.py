"""NetPanel — sistem toplayıcı testleri."""
import unittest

import netpanel as np

MEMINFO_FIXTURE = """MemTotal:       16333948 kB
MemFree:         1234567 kB
MemAvailable:    9876543 kB
Buffers:          123456 kB
"""

UPGRADABLE_FIXTURE = """Listing...
gnome-shell/noble-updates,now 46.2-0ubuntu1 amd64 [upgradable from: 46.1-0ubuntu1]
brave-browser/stable,now 1.101.63 amd64 [upgradable from: 1.100.62]
"""


class TestMeminfo(unittest.TestCase):
    def test_meminfo_bytes(self):
        mem = np.parse_meminfo(MEMINFO_FIXTURE)
        self.assertEqual(mem["total"], 16333948 * 1024)
        self.assertEqual(mem["available"], 9876543 * 1024)

    def test_meminfo_uses(self):
        mem = np.parse_meminfo(MEMINFO_FIXTURE)
        self.assertEqual(mem["used"], mem["total"] - mem["available"])


class TestUptime(unittest.TestCase):
    def test_uptime_seconds(self):
        self.assertEqual(np.parse_uptime("51091.20 123456.78\n"), 51091.2)

    def test_uptime_garbage(self):
        self.assertEqual(np.parse_uptime("bozuk"), 0)


class TestUpgradable(unittest.TestCase):
    def test_counts_packages(self):
        self.assertEqual(np.parse_upgradable(UPGRADABLE_FIXTURE), 2)

    def test_empty(self):
        self.assertEqual(np.parse_upgradable(""), 0)


class TestRate(unittest.TestCase):
    def test_rate_bps(self):
        rx, tx = np.rate_between((1000, 500), 0.0, (3000, 1500), 2.0)
        self.assertEqual(rx, 1000)   # 2000 bayt / 2 sn
        self.assertEqual(tx, 500)    # 1000 bayt / 2 sn

    def test_rate_zero_dt(self):
        self.assertEqual(np.rate_between((1, 1), 5.0, (2, 2), 5.0), (0, 0))

    def test_rate_counter_reset(self):
        rx, _ = np.rate_between((3000, 0), 0.0, (100, 0), 2.0)
        self.assertEqual(rx, 0)  # sayaç sıfırsa negatif olmaz

    def test_clamav_age(self):
        import time
        now = 1000000.0
        age = np.sig_age_days(now - 3 * 86400, now)
        self.assertEqual(age, 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
