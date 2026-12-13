"""NetPanel — Panel ve HTTP sunucu testleri."""
import json
import threading
import unittest
import urllib.error
import urllib.request

import netpanel as np

VNSTAT_JSON = json.dumps({
    "interfaces": [{
        "name": "wlo1",
        "traffic": {
            "day": [
                {"date": {"year": 2026, "month": 12, "day": 10}, "rx": 1847126922, "tx": 179576234},
                {"date": {"year": 2026, "month": 12, "day": 11}, "rx": 907123634, "tx": 9579905},
            ],
            "hour": [
                {"date": {"year": 2026, "month": 12, "day": 11},
                 "time": {"hour": 10, "minute": 0}, "rx": 694089111, "tx": 6592300},
            ],
        },
    }],
})

SS_LISTEN = """Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess
tcp   LISTEN 0      4096       127.0.0.1:5037       0.0.0.0:*    users:(("adb",pid=14608,fd=10))
"""

SS_INFO_A = """ESTAB     0      0               198.51.100.10:42954       104.26.9.177:443   users:(("brave",pid=2222,fd=30))
	 cubic cwnd:10 bytes_sent:1000000 bytes_acked:1 bytes_received:2000000 segs_out:1
"""
SS_INFO_B = SS_INFO_A.replace("bytes_sent:1000000", "bytes_sent:1010000").replace(
    "bytes_received:2000000", "bytes_received:2030000")

NETHOGS_OUT = ("brave/2222/1000\t5120\t51200\n"
               "brave/2222/1000\t7168\t81920\n")

MEMINFO = "MemTotal:       16333948 kB\nMemAvailable:    9876543 kB\n"
UPTIME = "51091.20 123456.78\n"
APT_LIST = "Listing...\nfoo/noble,now 1.0 amd64 [upgradable from: 0.9]\n"


class FakePanel(np.Panel):
    """Sahte run/read/mtime/sleep ile Panel — gerçek komut çalışmaz."""

    def __init__(self, responses, files=None, mtimes=None, times=None):
        self.calls = []
        self._responses = responses
        self._files = files or {}
        self._mtimes = mtimes or {}
        self._times = list(times or [986400.0, 986500.0, 986600.0])
        super().__init__(run=self._fake_run, read=self._fake_read,
                         mtime=self._fake_mtime, now=self._fake_now,
                         sleep=lambda s: None)

    def _fake_run(self, argv, timeout=None):
        self.calls.append(list(argv))
        # en uzun anahtar önce: "nethogs", "sudo" ile aynı argv'de "sudo"dan
        # önce eşleşsin (daha spesifik komut kazanır)
        for key in sorted(self._responses, key=len, reverse=True):
            if any(key in a for a in argv):
                val = self._responses[key]
                if isinstance(val, list):
                    return val.pop(0) if len(val) > 1 else (val[-1] if val else (1, ""))
                return val
        return (1, "")

    def _fake_read(self, path):
        return self._files.get(path, "")

    def _fake_mtime(self, path):
        return self._mtimes.get(path, 0.0)

    def _fake_now(self):
        return self._times.pop(0) if len(self._times) > 1 else self._times[-1]


class TestPanelCollectors(unittest.TestCase):
    def test_live_rate_from_proc_net_dev(self):
        p = FakePanel({}, times=[1000.0, 1001.0, 1002.0],
                      files={"/proc/net/dev":
                             "h\nh\n wlo1: 1000 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n"})
        # ilk örnek: rate 0; ikinci okuma farklı değerlerle
        p._files["/proc/net/dev"] = (
            "h\nh\n wlo1: 1000 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n")
        first = p.live_rate()
        self.assertEqual(first["rx_bps"], 0)
        p._files["/proc/net/dev"] = (
            "h\nh\n wlo1: 5000 0 0 0 0 0 0 0 1500 0 0 0 0 0 0 0\n")
        second = p.live_rate()  # 1 sn sonra: +4000 rx, +1000 tx
        self.assertEqual(second["rx_bps"], 4000)
        self.assertEqual(second["tx_bps"], 1000)

    def test_daily_uses_today(self):
        p = FakePanel({"vnstat": (0, VNSTAT_JSON)})
        today = p.daily("2026-12-11")
        self.assertEqual(today["rx"], 907123634)
        self.assertEqual(today["tx"], 9579905)
        self.assertTrue(any("vnstat" in c for c in p.calls))

    def test_ports_uses_sudo_when_available(self):
        p = FakePanel({"ss": (0, SS_LISTEN)})
        rows = p.ports()
        self.assertEqual(rows[0]["process"], "adb")
        self.assertIn("sudo", p.calls[0])  # sudo -n ile denenir

    def test_ports_falls_back_without_sudo(self):
        p = FakePanel({"ss": (0, SS_LISTEN)})
        p.sudo_available = False
        rows = p.ports()
        self.assertEqual(rows[0]["process"], "adb")
        self.assertNotIn("sudo", p.calls[0])

    def test_apps_via_nethogs(self):
        p = FakePanel({"sudo": (0, ""), "nethogs": (0, NETHOGS_OUT)})
        res = p.apps()
        self.assertEqual(res["method"], "nethogs")
        self.assertEqual(res["rows"][0]["name"], "brave")
        # 2 örneklem farkı: sent 2.00, received 30.00 (KB -> bayt)
        self.assertEqual(res["rows"][0]["sent_bytes"], 2.00 * 1024)
        self.assertEqual(res["rows"][0]["received_bytes"], 30.00 * 1024)

    def test_apps_falls_back_to_ss(self):
        p = FakePanel({"nethogs": (1, ""),
                       "ss": [(0, SS_INFO_A), (0, SS_INFO_B)]})
        res = p.apps()
        self.assertEqual(res["method"], "ss")
        self.assertEqual(res["rows"][0]["name"], "brave")
        self.assertEqual(res["rows"][0]["received_bytes"], 30000)

    def test_system_summary(self):
        p = FakePanel({"apt": (0, APT_LIST)},
                      files={"/proc/meminfo": MEMINFO, "/proc/uptime": UPTIME},
                      mtimes={"/var/lib/clamav/daily.cld": 900000.0})
        p.disk_usage = lambda path: (1000, 400, 600)  # (total, used, free)
        s = p.system()
        self.assertEqual(s["mem"]["available"], 9876543 * 1024)
        self.assertEqual(s["uptime"], 51091.2)
        self.assertEqual(s["upgradable"], 1)
        self.assertEqual(s["clamav_age_days"], 1)  # (986400-900000)/86400
        self.assertEqual(s["disk"]["total"], 1000)
        self.assertEqual(s["connections"], 0)

    def test_system_apt_cached(self):
        p = FakePanel({"apt": (0, APT_LIST)},
                      files={"/proc/meminfo": MEMINFO, "/proc/uptime": UPTIME})
        p.disk_usage = lambda path: (1, 1, 0)
        p.system()
        p.system()
        apt_calls = [c for c in p.calls if c and c[0] == "apt"]
        self.assertEqual(len(apt_calls), 1)  # ikinci çağrı önbellekten


class TestHttpServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.panel = FakePanel({"vnstat": (0, VNSTAT_JSON), "ss": (0, SS_LISTEN),
                               "apt": (0, APT_LIST)},
                              files={"/proc/net/dev": "h\nh\n wlo1: 100 0 0 0 0 0 0 0 50 0 0 0 0 0 0 0\n",
                                    "/proc/meminfo": MEMINFO, "/proc/uptime": UPTIME},
                              mtimes={"/var/lib/clamav/daily.cld": 0.0})
        cls.panel.disk_usage = lambda path: (1, 1, 0)
        cls.server = np.make_server(cls.panel, port=0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _get(self, path, token=True, host=None):
        url = "http://127.0.0.1:%d%s" % (self.port, path)
        headers = {}
        if token:
            headers["X-NetPanel-Token"] = self.server.api_token
        if host:
            headers["Host"] = host
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read().decode()

    def test_index_served(self):
        status, ctype, body = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        self.assertIn("NetPanel", body)

    def test_index_has_security_headers(self):
        req = urllib.request.Request("http://127.0.0.1:%d/" % self.port)
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual(r.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(r.headers.get("Referrer-Policy"), "no-referrer")
            self.assertIn("script-src 'nonce-",
                          r.headers.get("Content-Security-Policy", ""))

    def test_api_requires_token(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get("/api/summary", token=False)
        self.assertEqual(ctx.exception.code, 403)

    def test_rejects_foreign_host(self):
        # DNS rebinding savunması: Host başlığı 127.0.0.1 olmalı
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._get("/", host="evil.example")
        self.assertEqual(ctx.exception.code, 403)

    def test_summary_endpoint(self):
        status, ctype, body = self._get("/api/summary")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertIn("live", data)
        self.assertIn("daily", data)
        self.assertIsInstance(data["daily"]["rx"], int)
        self.assertIsInstance(data["live"]["rx_bps"], (int, float))

    def test_ports_endpoint(self):
        status, _, body = self._get("/api/ports")
        data = json.loads(body)
        self.assertEqual(data["rows"][0]["process"], "adb")

    def test_hours_endpoint(self):
        status, _, body = self._get("/api/hours")
        data = json.loads(body)
        self.assertEqual(data["rows"][0]["key"], "2026-12-11 10")

    def test_days_endpoint(self):
        status, _, body = self._get("/api/days")
        data = json.loads(body)
        self.assertEqual(data["rows"][-1]["key"], "2026-12-11")
        self.assertEqual(data["rows"][-1]["rx"], 907123634)

    def test_system_endpoint(self):
        status, _, body = self._get("/api/system")
        data = json.loads(body)
        self.assertIn("mem", data)

    def test_apps_endpoint(self):
        p2 = FakePanel({"sudo": (0, ""), "nethogs": (0, NETHOGS_OUT)})
        server = np.make_server(p2, port=0)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:%d/api/apps" % port,
                headers={"X-NetPanel-Token": server.api_token})
            with urllib.request.urlopen(req, timeout=5) as r:
                data = json.loads(r.read().decode())
            self.assertEqual(data["method"], "nethogs")
        finally:
            server.shutdown()
            server.server_close()

    def test_shutdown_endpoint(self):
        server = np.make_server(FakePanel({}), port=0)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/shutdown" % port, data=b"{}",
            method="POST",
            headers={"X-NetPanel-Token": server.api_token})
        with urllib.request.urlopen(req, timeout=5) as r:
            self.assertEqual(r.status, 200)
        server.server_close()
        # sunucu kapanır: yeni istek bağlantı kuramaz
        with self.assertRaises(Exception):
            urllib.request.urlopen(
                "http://127.0.0.1:%d/" % port, timeout=2)

    def test_shutdown_without_token_is_rejected(self):
        server = np.make_server(FakePanel({}), port=0)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:%d/api/shutdown" % port, data=b"{}",
                method="POST")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
            # sunucu hâlâ ayakta
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/" % port, timeout=2) as r:
                self.assertEqual(r.status, 200)
        finally:
            server.shutdown()
            server.server_close()

    def test_shutdown_rejects_foreign_origin(self):
        server = np.make_server(FakePanel({}), port=0)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:%d/api/shutdown" % port, data=b"{}",
                method="POST",
                headers={"X-NetPanel-Token": server.api_token,
                         "Origin": "https://evil.example"})
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
        finally:
            server.shutdown()
            server.server_close()

    def test_no_external_urls_in_index(self):
        _, _, body = self._get("/")
        for bad in ("http://", "https://", "://"):
            if bad in body:
                # yalnızca localhost izinli
                import re
                urls = re.findall(r"https?://[^\"'\s]+", body)
                for u in urls:
                    self.assertTrue(u.startswith(("http://127.0.0.1",
                                                  "http://localhost")),
                                    "dış URL bulundu: %s" % u)


class TestCreateServer(unittest.TestCase):
    def test_falls_back_to_random_port_when_busy(self):
        import socket
        from test_server import FakePanel
        busy = np.make_server(FakePanel({}), port=0)
        busy_port = busy.server_address[1]
        try:
            server = np.create_server(FakePanel({}), port=busy_port)
            try:
                self.assertNotEqual(server.server_address[1], busy_port)
                self.assertEqual(server.server_address[0], "127.0.0.1")
            finally:
                server.server_close()
        finally:
            # serve_forever hiç başlamadı → shutdown() çağrılmaz (deadlock olur)
            busy.server_close()


class TestSudoSession(unittest.TestCase):
    def test_ensure_sudo_success(self):
        p = FakePanel({"sudo": (0, "")})
        self.assertTrue(p.ensure_sudo())
        self.assertTrue(p.sudo_available)
        # sudo -v çağrıldı
        self.assertTrue(any("sudo" in c and "-v" in c for c in p.calls))

    def test_ensure_sudo_rejected(self):
        p = FakePanel({"sudo": (1, "denied")})
        self.assertFalse(p.ensure_sudo())
        self.assertFalse(p.sudo_available)

    def test_refresh_sudo_expires(self):
        p = FakePanel({"sudo": [(0, ""), (1, "")]})
        p.sudo_available = True
        p.refresh_sudo()   # hâlâ geçerli
        self.assertTrue(p.sudo_available)
        p.refresh_sudo()   # süre doldu
        self.assertFalse(p.sudo_available)

    def test_refresh_skipped_when_unavailable(self):
        p = FakePanel({})
        p.sudo_available = False
        p.refresh_sudo()
        self.assertEqual(p.calls, [])  # hiç çağrılmaz


class TestPanelAppDaily(unittest.TestCase):
    def test_unavailable_when_no_db(self):
        p = FakePanel({})
        p.db_paths = []
        res = p.app_daily()
        self.assertFalse(res["available"])
        self.assertEqual(res["rows"], [])

    def test_reads_db(self):
        import os
        import sqlite3
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(path)
        conn = sqlite3.connect(path)
        np.init_db(conn)
        np.flush_usage(conn, "2026-12-11",
                       {"brave": {"sent": 100, "received": 900}})
        conn.close()
        try:
            p = FakePanel({})
            p.db_paths = [path]
            res = p.app_daily("2026-12-11")
            self.assertTrue(res["available"])
            self.assertEqual(res["rows"][0]["program"], "brave")
            self.assertEqual(res["captured"], 1000)
            self.assertEqual(res["day"], "2026-12-11")
        finally:
            os.unlink(path)

    def test_db_paths_default_never_crash(self):
        p = FakePanel({})
        res = p.app_daily()   # gerçek sistemde db yoksa da çalışmalı
        self.assertIn("available", res)


class TestAppDailyEndpoint(unittest.TestCase):
    def test_endpoint(self):
        p = FakePanel({})
        p.db_paths = []
        server = np.make_server(p, port=0)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:%d/api/app_daily" % port,
                headers={"X-NetPanel-Token": server.api_token})
            with urllib.request.urlopen(req, timeout=5) as r:
                data = json.loads(r.read().decode())
            self.assertFalse(data["available"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
