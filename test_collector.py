"""NetPanel — günlük uygulama toplayıcısı testleri."""
import os
import sqlite3
import tempfile
import unittest

import netpanel as np


class TestNethogsLine(unittest.TestCase):
    def test_parse_line(self):
        s = np.parse_nethogs_line("app-client/14135/1000\t12800\t1048576")
        self.assertEqual(s["pid"], 14135)
        self.assertEqual(s["uid"], 1000)
        self.assertEqual(s["program"], "app-client")
        self.assertEqual(s["sent"], 12800)
        self.assertEqual(s["received"], 1048576)

    def test_parse_full_path_program(self):
        s = np.parse_nethogs_line("/usr/bin/curl/4242/1000\t100\t200")
        self.assertEqual(s["program"], "/usr/bin/curl")
        self.assertEqual(s["pid"], 4242)

    def test_parse_garbage(self):
        self.assertIsNone(np.parse_nethogs_line("Refreshing:"))
        self.assertIsNone(np.parse_nethogs_line(""))
        self.assertIsNone(np.parse_nethogs_line("Unknown connection: 1.2.3.4"))
        self.assertIsNone(np.parse_nethogs_line("x\ty\tz"))


class TestAccumulate(unittest.TestCase):
    def test_first_sample_is_none(self):
        prev = {}
        s = np.parse_nethogs_line("app/1/1000\t1024\t2048")
        self.assertIsNone(np.accumulate_sample(prev, s))

    def test_delta(self):
        prev = {}
        a = np.parse_nethogs_line("app/1/1000\t1024\t2048")
        b = np.parse_nethogs_line("app/1/1000\t3072\t6144")
        np.accumulate_sample(prev, a)
        d = np.accumulate_sample(prev, b)
        self.assertEqual(d["program"], "app")
        self.assertEqual(d["sent_bytes"], 2048)
        self.assertEqual(d["received_bytes"], 4096)

    def test_pid_reuse_resets(self):
        prev = {}
        a = np.parse_nethogs_line("app/1/1000\t10240\t20480")
        b = np.parse_nethogs_line("other/1/1000\t1024\t1024")
        np.accumulate_sample(prev, a)
        self.assertIsNone(np.accumulate_sample(prev, b))

    def test_counter_reset_no_negative(self):
        prev = {}
        np.accumulate_sample(prev, np.parse_nethogs_line("app/1/1000\t10\t10"))
        d = np.accumulate_sample(prev, np.parse_nethogs_line("app/1/1000\t1\t1"))
        self.assertEqual(d["sent_bytes"], 0)
        self.assertEqual(d["received_bytes"], 0)


class TestDb(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(self.path)
        self.conn = sqlite3.connect(self.path)
        np.init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        if os.path.exists(self.path):
            os.unlink(self.path)

    def test_flush_then_read(self):
        np.flush_usage(self.conn, "2026-12-11",
                       {"brave": {"sent": 100, "received": 900}})
        np.flush_usage(self.conn, "2026-12-11",
                       {"brave": {"sent": 50, "received": 50}})
        res = np.read_app_daily(self.path, "2026-12-11")
        self.assertEqual(res["rows"][0]["program"], "brave")
        self.assertEqual(res["rows"][0]["received"], 950)
        self.assertEqual(res["rows"][0]["sent"], 150)
        self.assertEqual(res["rows"][0]["total"], 1100)
        self.assertEqual(res["captured"], 1100)

    def test_read_missing_db(self):
        self.assertIsNone(np.read_app_daily("/nonexistent/x.db", "2026-12-11"))

    def test_read_other_day_empty(self):
        res = np.read_app_daily(self.path, "2026-12-10")
        self.assertEqual(res["rows"], [])
        self.assertEqual(res["captured"], 0)

    def test_sorted_by_total(self):
        np.flush_usage(self.conn, "2026-12-11",
                       {"a": {"sent": 1, "received": 1},
                        "b": {"sent": 9, "received": 9}})
        res = np.read_app_daily(self.path, "2026-12-11")
        self.assertEqual([r["program"] for r in res["rows"]], ["b", "a"])

    def test_short_program(self):
        self.assertEqual(np.short_program("/usr/bin/brave --type=utility x"),
                         "brave")
        self.assertEqual(
            np.short_program("/home/u/.config/app/cli/opencode-cli"),
            "opencode-cli")
        self.assertEqual(np.short_program("unknown TCP"), "unknown")
        self.assertEqual(np.short_program(""), "")

    def test_read_aggregates_by_short_name(self):
        np.flush_usage(self.conn, "2026-12-11", {
            "/opt/brave.com/brave/brave --type=utility": {"sent": 10,
                                                          "received": 20},
            "/usr/bin/brave": {"sent": 5, "received": 5},
        })
        res = np.read_app_daily(self.path, "2026-12-11")
        self.assertEqual(len(res["rows"]), 1)
        self.assertEqual(res["rows"][0]["program"], "brave")
        self.assertEqual(res["rows"][0]["total"], 40)


class TestCollectorModule(unittest.TestCase):
    def test_open_db_creates_schema_and_flush(self):
        import netpanel_collector as nc
        import tempfile
        import shutil
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "sub", "usage.db")
            conn = nc.open_db(path)
            nc.flush(conn, "2026-12-11",
                     {"brave": {"sent": 10, "received": 20}})
            nc.flush(conn, "2026-12-11", {})
            conn.close()
            res = np.read_app_daily(path, "2026-12-11")
            self.assertEqual(res["rows"][0]["program"], "brave")
            self.assertEqual(res["captured"], 30)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_non_root_refuses(self):
        import netpanel_collector as nc
        # test ortamı root değilse rc=2 döner, root ise atlanır
        if os.geteuid() != 0:
            rc = nc.main(["--db", "/nonexistent-dir/np_should_not_exist.db"])
            self.assertEqual(rc, 2)


class TestCollectorCommand(unittest.TestCase):
    def test_build_cmd_line_buffered(self):
        import shutil
        import netpanel_collector as nc
        cmd = nc.build_nethogs_cmd("/usr/sbin/nethogs", 5)
        self.assertIn("/usr/sbin/nethogs", cmd)
        self.assertIn("-t", cmd)
        self.assertEqual(cmd[cmd.index("-d") + 1], "5")
        if shutil.which("stdbuf"):
            self.assertIn("-oL", cmd)

    def test_build_cmd_nethogs_last(self):
        import netpanel_collector as nc
        cmd = nc.build_nethogs_cmd("/usr/sbin/nethogs", 5)
        self.assertEqual(cmd[-6:], ["/usr/sbin/nethogs", "-t", "-d", "5",
                                    "-v", "2"])


class TestCollectIntegration(unittest.TestCase):
    """Sahte nethogs çıktısı → collect() → SQLite: gerçek boru hattı."""

    def test_stream_to_db(self):
        import datetime
        import shutil
        import netpanel_collector as nc
        d = tempfile.mkdtemp()
        try:
            script = os.path.join(d, "fake-nethogs")
            with open(script, "w") as f:
                f.write(
                    "#!/bin/sh\n"
                    "printf 'Refreshing:\\n'\n"
                    "printf 'app/1/1000\\t1000\\t2000\\n'\n"
                    "sleep 0.2\n"
                    "printf 'app/1/1000\\t3000\\t6000\\n'\n"
                    "sleep 0.2\n"
                    "printf 'app/1/1000\\t7000\\t14000\\n'\n")
            os.chmod(script, 0o755)
            db = os.path.join(d, "u.db")
            conn = nc.open_db(db)
            try:
                nc.collect(script, 0.1, 0.5, conn, [False])
            finally:
                conn.close()
            day = datetime.date.today().isoformat()
            res = np.read_app_daily(db, day)
            self.assertIsNotNone(res)
            self.assertEqual(res["rows"][0]["program"], "app")
            # (3000-1000)+(7000-3000) = 6000 sent; (6000-2000)+(14000-6000)=12000
            self.assertEqual(res["rows"][0]["sent"], 6000)
            self.assertEqual(res["rows"][0]["received"], 12000)
            self.assertEqual(res["captured"], 18000)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
