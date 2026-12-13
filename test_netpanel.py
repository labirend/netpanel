"""NetPanel — veri ayrıştırıcı testleri."""
import unittest

import netpanel as np

VNSTAT_D_FIXTURE = """{"vnstatversion":"2.12","jsonversion":"2","interfaces":[
 {"name":"eno1","traffic":{"total":{"rx":0,"tx":0},"day":[
   {"id":2,"date":{"year":2026,"month":12,"day":10},"timestamp":1,"rx":0,"tx":0},
   {"id":4,"date":{"year":2026,"month":12,"day":11},"timestamp":2,"rx":0,"tx":0}]}},
 {"name":"wlo1","traffic":{"total":{"rx":100,"tx":50},"day":[
   {"id":1,"date":{"year":2026,"month":12,"day":10},"timestamp":1,"rx":1847126922,"tx":179576234},
   {"id":3,"date":{"year":2026,"month":12,"day":11},"timestamp":2,"rx":907123634,"tx":9579905}]}}]}"""

VNSTAT_H_FIXTURE = """{"vnstatversion":"2.12","jsonversion":"2","interfaces":[
 {"name":"wlo1","traffic":{"total":{"rx":100,"tx":50},"hour":[
   {"id":1,"date":{"year":2026,"month":12,"day":11},"time":{"hour":9,"minute":0},"timestamp":1,"rx":213034523,"tx":2987605},
   {"id":3,"date":{"year":2026,"month":12,"day":11},"time":{"hour":10,"minute":0},"timestamp":2,"rx":694089111,"tx":6592300}]}}]}"""

PROC_NET_DEV_FIXTURE = """Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 241462563  125493    0    0    0     0          0          0 241462563  125493    0    0    0     0       0          0
  eno1:       0       0    0    0    0     0          0          0        0       0    0    0    0     0       0          0
  wlo1: 776301880  586713    0    0    0     0          0          0 27920048  107718    0    0    0     0       0          0
"""

SS_LISTEN_FIXTURE = """Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess
udp   UNCONN 0      0         127.0.0.54:53         0.0.0.0:*
tcp   LISTEN 0      4096       127.0.0.1:5037       0.0.0.0:*    users:(("adb",pid=14608,fd=10))
tcp   LISTEN 0      512        127.0.0.1:49374      0.0.0.0:*    users:(("app-client",pid=14135,fd=21))
tcp   LISTEN 0      4096     0.0.0.0:22              0.0.0.0:*    users:(("sshd",pid=900,fd=3))
"""

SS_TCP_INFO_FIXTURE = """ESTAB     0      0               198.51.100.10:42954       104.26.9.177:443   users:(("app-client",pid=12770,fd=30))
	 cubic cwnd:10 bytes_sent:10531654 bytes_acked:10527564 bytes_received:1128643 segs_out:15105 segs_in:12955
ESTAB     0      0               198.51.100.10:54692       104.18.11.66:443   users:(("brave",pid=2222,fd=26))
	 cubic cwnd:10 bytes_sent:2323 bytes_acked:2324 bytes_received:2098 segs_out:8 segs_in:6
TIME-WAIT 0      0             198.51.100.10:52930            1.1.1.2:853
"""

NETHOGS_FIXTURE = """app-client/14135/1000	12800	1048576
brave/2222/1000	1024	101888
"""

NETHOGS_FIXTURE2 = """app-client/14135/1000	14336	2097152
brave/2222/1000	1126.4	154112
"""


class TestVnstatParser(unittest.TestCase):
    def test_daily_sums_across_interfaces(self):
        days = np.parse_vnstat(VNSTAT_D_FIXTURE, "d")
        # 2026-12-10: wlo1 rx + eno1(0)
        self.assertEqual(days["2026-12-10"]["rx"], 1847126922)
        self.assertEqual(days["2026-12-10"]["tx"], 179576234)
        self.assertEqual(days["2026-12-11"]["rx"], 907123634)

    def test_hourly_includes_hour_in_key(self):
        hours = np.parse_vnstat(VNSTAT_H_FIXTURE, "h")
        self.assertIn("2026-12-11 09", hours)
        self.assertEqual(hours["2026-12-11 10"]["rx"], 694089111)

    def test_empty_text_returns_empty(self):
        self.assertEqual(np.parse_vnstat("", "d"), {})
        self.assertEqual(np.parse_vnstat("not json", "h"), {})


class TestProcNetDev(unittest.TestCase):
    def test_parses_rx_tx_per_interface(self):
        ifaces = np.parse_proc_net_dev(PROC_NET_DEV_FIXTURE)
        self.assertEqual(ifaces["wlo1"]["rx"], 776301880)
        self.assertEqual(ifaces["wlo1"]["tx"], 27920048)
        self.assertEqual(ifaces["lo"]["rx"], 241462563)
        self.assertEqual(ifaces["eno1"]["rx"], 0)

    def test_totals_excludes_loopback(self):
        ifaces = np.parse_proc_net_dev(PROC_NET_DEV_FIXTURE)
        rx, tx = np.total_rx_tx(ifaces)
        self.assertEqual(rx, 776301880)  # lo hariç
        self.assertEqual(tx, 27920048)


class TestSsParsers(unittest.TestCase):
    def test_listening_ports(self):
        rows = np.parse_ss_listening(SS_LISTEN_FIXTURE)
        ports = {(r["port"], r["process"]) for r in rows}
        self.assertIn((5037, "adb"), ports)
        self.assertIn((22, "sshd"), ports)
        self.assertIn((53, None), ports)  # süreçsiz (root, sudo yok)
        self.assertEqual(len(rows), 4)

    def test_tcp_info_bytes(self):
        socks = np.parse_ss_tcp_info(SS_TCP_INFO_FIXTURE)
        self.assertEqual(len(socks), 2)  # TIME-WAIT satırı atlanır
        by_proc = {s["process"]: s for s in socks}
        self.assertEqual(by_proc["app-client"]["sent"], 10531654)
        self.assertEqual(by_proc["app-client"]["received"], 1128643)
        self.assertEqual(by_proc["brave"]["received"], 2098)

    def test_socket_delta(self):
        a = np.parse_ss_tcp_info(SS_TCP_INFO_FIXTURE)
        b = np.parse_ss_tcp_info(SS_TCP_INFO_FIXTURE.replace(
            "bytes_sent:10531654", "bytes_sent:10631654"
        ).replace("bytes_received:1128643", "bytes_received:1228643"))
        delta = np.delta_by_process(a, b)
        self.assertEqual(delta["app-client"]["sent"], 100000)
        self.assertEqual(delta["app-client"]["received"], 100000)
        self.assertEqual(delta["brave"]["sent"], 0)


class TestNethogsParser(unittest.TestCase):
    def test_parses_rows(self):
        rows = np.parse_nethogs_terse(NETHOGS_FIXTURE)
        self.assertEqual(rows[14135]["program"], "app-client")
        self.assertEqual(rows[14135]["sent"], 12800)
        self.assertEqual(rows[2222]["received"], 101888)

    def test_delta_between_samples(self):
        a = np.parse_nethogs_terse(NETHOGS_FIXTURE)
        b = np.parse_nethogs_terse(NETHOGS_FIXTURE2)
        delta = np.delta_nethogs(a, b)
        self.assertEqual(delta[14135]["sent"], 14336 - 12800)
        self.assertEqual(delta[14135]["received"], 2097152 - 1048576)
        self.assertEqual(delta[2222]["received"], 154112 - 101888)


class TestFormat(unittest.TestCase):
    def test_format_bytes_tr(self):
        self.assertEqual(np.format_bytes(0), "0 B")
        self.assertEqual(np.format_bytes(1024), "1.0 KB")
        self.assertEqual(np.format_bytes(1847126922), "1.8 GB")


if __name__ == "__main__":
    unittest.main(verbosity=2)
