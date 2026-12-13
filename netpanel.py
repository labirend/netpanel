#!/usr/bin/env python3
"""NetPanel — yerel (localhost) ağ izleme paneli.

Dışarı veri göndermez; yalnızca 127.0.0.1'de dinler.
Yalnızca Python standart kütüphanesi kullanır.
"""
import datetime
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --------------------------------------------------------------------------
# Parser'lar (saf fonksiyonlar — test edilebilir)
# --------------------------------------------------------------------------

def parse_vnstat(text, mode):
    """vnstat --json çıktısını {anahtar: {rx, tx}} sözlüğüne çevirir.

    mode 'd' -> "2026-12-11", mode 'h' -> "2026-12-11 09".
    Arayüz başına toplamlar toplanır (ör. eno1 + wlo1).
    """
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return {}
    key = {"d": "day", "h": "hour"}.get(mode, "day")
    result = {}
    for iface in data.get("interfaces", []):
        for entry in iface.get("traffic", {}).get(key, []):
            date = entry.get("date", {})
            k = "%04d-%02d-%02d" % (date.get("year", 0), date.get("month", 0), date.get("day", 0))
            if mode == "h":
                k += " %02d" % entry.get("time", {}).get("hour", 0)
            slot = result.setdefault(k, {"rx": 0, "tx": 0})
            slot["rx"] += entry.get("rx", 0)
            slot["tx"] += entry.get("tx", 0)
    return dict(sorted(result.items()))


def parse_proc_net_dev(text):
    """ /proc/net/dev metnini {arayüz: {rx, tx}} çevirir. """
    ifaces = {}
    for line in text.splitlines()[2:]:
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        parts = rest.split()
        if len(parts) >= 9:
            ifaces[name.strip()] = {"rx": int(parts[0]), "tx": int(parts[8])}
    return ifaces


def total_rx_tx(ifaces):
    """Döngü arayüzü (lo) hariç toplam (rx, tx). """
    rx = sum(v["rx"] for k, v in ifaces.items() if k != "lo")
    tx = sum(v["tx"] for k, v in ifaces.items() if k != "lo")
    return rx, tx


def parse_ss_listening(text):
    """ss -tulnp çıktısını dinleme soketleri listesine çevirir."""
    rows = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        netid, state = parts[0], parts[1]
        if state != "LISTEN" and not (netid == "udp" and state == "UNCONN"):
            continue
        local = parts[4]
        port = None
        if "%" in local.split("@")[0] and local.count(":") == 1:
            port = int(local.rsplit(":", 1)[1])
        elif ":" in local:
            try:
                port = int(local.rsplit(":", 1)[1])
            except ValueError:
                port = None
        process = pid = None
        m = re.search(r'"([^"]+)",pid=(\d+)', line)
        if m:
            process, pid = m.group(1), int(m.group(2))
        rows.append({"netid": netid, "addr": local, "port": port,
                     "process": process, "pid": pid})
    return rows


def parse_ss_tcp_info(text):
    """ss -tinap çıktısını soket başına bayt sayaçları listesine çevirir.

    Her soket iki satır: başlık (adresler + süreç) + girintili tcp_info satırı.
    bytes_sent / bytes_received yoksa soket atlanır (ör. TIME-WAIT).
    """
    socks = []
    current = None
    for line in text.splitlines():
        if line and not line[0].isspace():
            m = re.search(r'"([^"]+)",pid=(\d+)', line)
            addrs = line.split()
            current = {
                "process": m.group(1) if m else None,
                "pid": int(m.group(2)) if m else None,
                "local": addrs[3] if len(addrs) > 3 else "",
                "peer": addrs[4] if len(addrs) > 4 else "",
                "sent": 0, "received": 0,
            }
        elif current is not None:
            ms = re.search(r"bytes_sent:(\d+)", line)
            mr = re.search(r"bytes_received:(\d+)", line)
            if ms:
                current["sent"] = int(ms.group(1))
            if mr:
                current["received"] = int(mr.group(1))
            if ms or mr:
                socks.append(current)
                current = None
    return socks


def delta_by_process(before, after):
    """İki ss örneği arasındaki farkı süreç bazında toplar."""
    def key(s):
        return (s["process"], s["pid"], s["local"], s["peer"])
    bmap = {key(s): s for s in before}
    delta = {}
    for s in after:
        prev = bmap.get(key(s))
        if prev is None:
            continue
        name = s["process"] or ("pid:%s" % s["pid"])
        d = delta.setdefault(name, {"sent": 0, "received": 0})
        d["sent"] += max(0, s["sent"] - prev["sent"])
        d["received"] += max(0, s["received"] - prev["received"])
    return delta


def parse_nethogs_terse(text, keep="last"):
    """nethogs -t çıktısını {pid: {program, sent, received}} çevirir.

    Satır biçimi: program/pid/uid<TAB>sent<TAB>received
    keep='last' son örneklemi, keep='first' ilk örneklemi korur
    (iki örneklem arasındaki farkı almak için).
    """
    rows = {}
    for line in text.splitlines():
        sample = parse_nethogs_line(line)
        if sample is None:
            continue
        if keep == "last" or sample["pid"] not in rows:
            rows[sample["pid"]] = {"program": sample["program"],
                                   "sent": sample["sent"],
                                   "received": sample["received"]}
    return rows


def delta_nethogs(before, after):
    """İki nethogs örneği arasındaki fark."""
    delta = {}
    for pid, cur in after.items():
        prev = before.get(pid)
        if prev is None:
            continue
        delta[pid] = {"program": cur["program"],
                      "sent": max(0.0, cur["sent"] - prev["sent"]),
                      "received": max(0.0, cur["received"] - prev["received"])}
    return delta


def parse_meminfo(text):
    """/proc/meminfo metnini {total, available, used} (bayt) çevirir."""
    vals = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        parts = rest.split()
        if parts and parts[0].isdigit():
            vals[name] = int(parts[0]) * 1024
    total = vals.get("MemTotal", 0)
    available = vals.get("MemAvailable", 0)
    return {"total": total, "available": available,
            "used": max(0, total - available)}


def parse_uptime(text):
    """/proc/uptime metninden açılıştan beri geçen saniyeyi alır."""
    try:
        return float(text.split()[0])
    except (ValueError, IndexError):
        return 0


def parse_upgradable(text):
    """`apt list --upgradable` çıktısından yükseltilebilir paket sayısı."""
    return sum(1 for line in text.splitlines()
               if "[upgradable from:" in line)


def rate_between(prev, prev_ts, cur, cur_ts):
    """İki (rx, tx) örneği arasındaki hızı bayt/saniye cinsinden verir.

    prev/cur: (rx, ts) yerine (rx, tx) tuple; ts'ler epoch saniye.
    Sayaç sıfırlanırsa (negatif fark) 0 döner. dt<=0 -> (0, 0).
    """
    dt = cur_ts - prev_ts
    if dt <= 0:
        return (0, 0)
    drx = cur[0] - prev[0]
    dtx = cur[1] - prev[1]
    return (max(0, drx) / dt, max(0, dtx) / dt)


def sig_age_days(sig_mtime, now):
    """İmza dosyasının yaşını gün olarak verir."""
    return max(0, int((now - sig_mtime) // 86400))


def parse_nethogs_line(line):
    """nethogs -t tek satırını sözlüğe çevirir.

    nethogs 0.8.x gerçek trace biçimi:
        program/pid/uid<TAB>sent<TAB>received
    Değerler `-v 2` ile kümülatif bayttır. Geçersiz satırda None döner.
    """
    parts = line.split("\t")
    if len(parts) < 3:
        return None
    head = parts[0].strip()
    if "/" not in head:
        return None
    try:
        program, pid_s, uid_s = head.rsplit("/", 2)
        if not pid_s.isdigit() or not uid_s.isdigit():
            return None
        return {"pid": int(pid_s),
                "uid": int(uid_s),
                "program": program.strip(),
                "sent": float(parts[1]),
                "received": float(parts[2])}
    except ValueError:
        return None


def accumulate_sample(prev, sample):
    """Ardışık nethogs örnekleri arasındaki farkı bayt olarak verir.

    `prev` (pid -> son örnek) yerinde güncellenir. İlk örnekte, pid yeniden
    kullanılmışsa (program değişti) veya sayaç sıfırlandıysa güvenli davranır.
    """
    if sample is None:
        return None
    pid = sample["pid"]
    old = prev.get(pid)
    prev[pid] = sample
    if old is None or old["program"] != sample["program"]:
        return None
    sent = max(0.0, sample["sent"] - old["sent"])
    received = max(0.0, sample["received"] - old["received"])
    return {"program": sample["program"],
            "sent_bytes": int(round(sent)),
            "received_bytes": int(round(received))}


# --------------------------------------------------------------------------
# Günlük uygulama kullanımı — SQLite (toplayıcı servisi yazar, panel okur)
# --------------------------------------------------------------------------

def default_db_paths():
    """Toplayıcı DB'si için aranacak yollar (ilk bulunan okunur)."""
    paths = []
    env = os.environ.get("NETPANEL_DB")
    if env:
        paths.append(env)
    paths.append("/var/lib/netpanel/usage.db")
    paths.append(os.path.expanduser("~/.local/share/netpanel/usage.db"))
    return paths


def init_db(conn):
    """SQLite şemasını oluşturur (varsa dokunmaz)."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS app_daily (
            day TEXT NOT NULL,
            program TEXT NOT NULL,
            sent INTEGER NOT NULL DEFAULT 0,
            received INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (day, program)
        );
        CREATE TABLE IF NOT EXISTS day_totals (
            day TEXT PRIMARY KEY,
            sent INTEGER NOT NULL DEFAULT 0,
            received INTEGER NOT NULL DEFAULT 0
        );
    """)
    conn.commit()


def flush_usage(conn, day, totals):
    """{program: {sent, received}} toplamlarını güne ekler (upsert +)."""
    sent_all = received_all = 0
    for program, v in totals.items():
        sent = int(v.get("sent", 0))
        received = int(v.get("received", 0))
        sent_all += sent
        received_all += received
        conn.execute(
            "INSERT INTO app_daily(day, program, sent, received) "
            "VALUES(?,?,?,?) ON CONFLICT(day, program) DO UPDATE SET "
            "sent = sent + excluded.sent, "
            "received = received + excluded.received",
            (day, program, sent, received))
    conn.execute(
        "INSERT INTO day_totals(day, sent, received) VALUES(?,?,?) "
        "ON CONFLICT(day) DO UPDATE SET "
        "sent = sent + excluded.sent, received = received + excluded.received",
        (day, sent_all, received_all))
    conn.commit()


def short_program(name):
    """Tam yol/komut satırından kısa süreç adını çıkarır."""
    text = (name or "").strip()
    if not text:
        return name
    token = text.split()[0]
    return token.rsplit("/", 1)[-1] or text


def read_app_daily(db_path, day):
    """DB'den günün uygulama bazlı toplamlarını okur.

    Aynı süreç farklı komut satırlarıyla birden fazla satır üretmiş olabilir;
    kısa ada göre birleştirilir. Dosya yoksa/okunamıyorsa None döner.
    """
    if not db_path or not os.path.exists(db_path):
        return None
    try:
        uri = "file:%s?mode=ro" % urllib.parse.quote(os.path.abspath(db_path),
                                                     safe="/")
        conn = sqlite3.connect(uri, uri=True, timeout=2)
        try:
            rows = conn.execute(
                "SELECT program, sent, received FROM app_daily WHERE day=?",
                (day,)).fetchall()
            captured = conn.execute(
                "SELECT sent + received FROM day_totals WHERE day=?",
                (day,)).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    merged = {}
    for program, sent, received in rows:
        key = short_program(program)
        slot = merged.setdefault(key, {"sent": 0, "received": 0})
        slot["sent"] += sent
        slot["received"] += received
    result = [{"program": key, "sent": v["sent"], "received": v["received"],
               "total": v["sent"] + v["received"]}
              for key, v in merged.items()]
    result.sort(key=lambda r: -r["total"])
    return {
        "day": day,
        "rows": result,
        "captured": captured[0] if captured else 0,
    }


def format_bytes(n):
    """Baytı okunabilir biçime çevir (SI)."""
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1000 or unit == "TB":
            if unit == "B":
                return "%d B" % int(n)
            return "%.1f %s" % (n, unit)
        n /= 1000
    return "%.1f TB" % n


# --------------------------------------------------------------------------
# Panel — veri toplayıcılar (alt sistem komutlarını çalıştırır)
# --------------------------------------------------------------------------

def _default_run(argv, timeout=None):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return (p.returncode, p.stdout)
    except (subprocess.SubprocessError, OSError):
        return (1, "")


def _default_read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


class Panel:
    """Tüm veri toplama işlemleri; testlerde sahte run/read ile değiştirilebilir."""

    def __init__(self, run=None, read=None, mtime=None, now=None, sleep=None):
        self.run = run or _default_run
        self.read = read or _default_read
        self.mtime = mtime or os.path.getmtime
        self.now = now or time.time
        self.sleep = sleep or time.sleep
        self.disk_usage = shutil.disk_usage
        self.nethogs_bin = shutil.which("nethogs") or "/usr/sbin/nethogs"
        self.db_paths = default_db_paths()
        self.sudo_available = True
        self._last_sample = None   # (ts, rx, tx)
        self._apt_cache = None     # (ts, sayac)

    # -- canlı hız ---------------------------------------------------------
    def live_rate(self):
        ifaces = parse_proc_net_dev(self.read("/proc/net/dev"))
        rx, tx = total_rx_tx(ifaces)
        ts = self.now()
        prev = self._last_sample
        self._last_sample = (ts, rx, tx)
        if prev is None:
            return {"rx_bps": 0, "tx_bps": 0}
        r, t = rate_between((prev[1], prev[2]), prev[0], (rx, tx), ts)
        return {"rx_bps": round(r), "tx_bps": round(t)}

    # -- vnstat ------------------------------------------------------------
    def daily(self, today_key=None):
        if today_key is None:
            today_key = datetime.date.today().isoformat()
        rc, out = self.run(["vnstat", "--json", "d"], timeout=10)
        days = parse_vnstat(out if rc == 0 else "", "d")
        return dict(days.get(today_key, {"rx": 0, "tx": 0}))

    def days(self, limit=7):
        rc, out = self.run(["vnstat", "--json", "d"], timeout=10)
        days = parse_vnstat(out if rc == 0 else "", "d")
        return [{"key": k, "rx": v["rx"], "tx": v["tx"]}
                for k, v in list(days.items())[-limit:]]

    def hours(self, limit=24):
        rc, out = self.run(["vnstat", "--json", "h"], timeout=10)
        hours = parse_vnstat(out if rc == 0 else "", "h")
        return [{"key": k, "rx": v["rx"], "tx": v["tx"]}
                for k, v in list(hours.items())[-limit:]]

    # -- sudo oturumu (parola yalnızca kullanıcıdan alınır) ------------------
    def ensure_sudo(self):
        """`sudo -v` çalıştırır — parolayı terminalde kullanıcı girer.

        Panel asla parola istemez/çıkarmaz; yalnızca sudo'nun kendi
        isteğine izin verir. reddedilirse sudo_available False olur.
        """
        rc, _ = self.run(["sudo", "-v"], timeout=120)
        self.sudo_available = (rc == 0)
        return self.sudo_available

    def refresh_sudo(self):
        """sudo zaman damgası hâlâ geçerli mi, kontrol eder (parola sormaz)."""
        if not self.sudo_available:
            return
        rc, _ = self.run(["sudo", "-n", "true"], timeout=5)
        if rc != 0:
            self.sudo_available = False

    # -- ss yardımcı --------------------------------------------------------
    def _ss(self, args):
        argv = ["ss"] + args
        if self.sudo_available:
            rc, out = self.run(["sudo", "-n"] + argv, timeout=5)
            if rc != 0:
                self.sudo_available = False
                rc, out = self.run(argv, timeout=5)
            return rc, out
        return self.run(argv, timeout=5)

    def ports(self):
        rc, out = self._ss(["-tulnp"])
        return parse_ss_listening(out)

    # -- uygulama bazlı anlık ----------------------------------------------
    def apps(self, interval=1.5):
        self.refresh_sudo()
        # 1. tercih: nethogs (süreç başına, sudo gerektirir)
        if self.sudo_available:
            argv = ["sudo", "-n", self.nethogs_bin, "-t", "-d", "3", "-c", "2",
                    "-v", "2"]
            rc, out = self.run(argv, timeout=10)
            if rc == 0:
                first = parse_nethogs_terse(out, keep="first")
                last = parse_nethogs_terse(out, keep="last")
                source = delta_nethogs(first, last) if first != last else last
                rows = [{"name": v["program"],
                         "sent_bytes": int(round(v["sent"])),
                         "received_bytes": int(round(v["received"]))}
                        for v in source.values()]
                if rows:
                    return {"method": "nethogs", "interval_seconds": 3,
                            "rows": rows}
        # 2. yedek: ss soket sayaçları farkı (sudo yoksa yalnızca kendi süreçler)
        rc1, out1 = self._ss(["-tinap"])
        self.sleep(interval)
        rc2, out2 = self._ss(["-tinap"])
        delta = delta_by_process(parse_ss_tcp_info(out1),
                                 parse_ss_tcp_info(out2))
        rows = [{"name": n,
                 "sent_bytes": v["sent"],
                 "received_bytes": v["received"]}
                for n, v in sorted(
                    delta.items(),
                    key=lambda kv: -(kv[1]["sent"] + kv[1]["received"]))]
        return {"method": "ss", "interval_seconds": interval, "rows": rows}

    # -- günlük uygulama bazlı (toplayıcı DB'si) -----------------------------
    def app_daily(self, day=None):
        if day is None:
            day = datetime.date.today().isoformat()
        for path in self.db_paths:
            res = read_app_daily(path, day)
            if res is not None:
                res["available"] = True
                res["db_path"] = path
                return res
        return {"available": False, "rows": [], "captured": 0, "day": day}

    # -- sistem özeti --------------------------------------------------------
    def system(self):
        t = self.now()
        mem = parse_meminfo(self.read("/proc/meminfo"))
        uptime = parse_uptime(self.read("/proc/uptime"))
        total, used, free = self.disk_usage("/")
        if self._apt_cache is None or (t - self._apt_cache[0]) > 300:
            rc, out = self.run(["apt", "list", "--upgradable"], timeout=30)
            self._apt_cache = (t, parse_upgradable(out) if rc == 0 else 0)
        clamav_age = None
        for path in ("/var/lib/clamav/daily.cld", "/var/lib/clamav/daily.cvd"):
            try:
                clamav_age = sig_age_days(self.mtime(path), t)
                break
            except OSError:
                continue
        rc, out = self.run(["ss", "-tan"], timeout=5)
        conns = sum(1 for line in out.splitlines()
                    if line.split() and line.split()[0] == "ESTAB")
        return {"mem": mem, "uptime": uptime,
                "disk": {"total": total, "used": used, "free": free},
                "upgradable": self._apt_cache[1],
                "clamav_age_days": clamav_age,
                "connections": conns}


# --------------------------------------------------------------------------
# HTTP sunucusu
# --------------------------------------------------------------------------

INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetPanel</title>
<style>
:root{
  --green:#00ff9c; --green-dim:#0b3d2a; --cyan:#00e5ff; --amber:#ffb347;
  --red:#ff3860; --bg:#020604; --panel:rgba(0,18,10,.82);
  --line:rgba(0,255,156,.30); --text:#9fffd4; --muted:#4f9c7a;
}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{
  background:var(--bg); color:var(--text);
  font-family:"JetBrains Mono","Cascadia Mono","Fira Code",ui-monospace,Menlo,Consolas,monospace;
  font-size:14px; overflow-x:hidden;
}
#matrix{position:fixed;inset:0;z-index:0;opacity:.13;pointer-events:none}
.scanlines{position:fixed;inset:0;z-index:1;pointer-events:none;opacity:.35;
  background:repeating-linear-gradient(0deg,rgba(0,0,0,0) 0px,rgba(0,0,0,0) 2px,rgba(0,0,0,.22) 3px)}
.wrap{position:relative;z-index:2;max-width:1080px;margin:0 auto;padding:18px 16px 40px}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:14px;
  flex-wrap:wrap;padding:10px 4px 18px;border-bottom:1px solid var(--line);
  box-shadow:0 1px 0 rgba(0,229,255,.15)}
.brand{display:flex;align-items:baseline;gap:12px}
h1.glitch{position:relative;font-size:34px;letter-spacing:6px;color:var(--green);
  text-shadow:0 0 8px rgba(0,255,156,.8),0 0 24px rgba(0,255,156,.4);font-weight:700}
h1.glitch::before,h1.glitch::after{content:attr(data-text);position:absolute;left:0;top:0;
  width:100%;overflow:hidden;pointer-events:none}
h1.glitch::before{color:var(--cyan);animation:glitchA 2.7s infinite steps(2,end);clip-path:inset(0 0 55% 0)}
h1.glitch::after{color:var(--red);animation:glitchB 3.3s infinite steps(2,end);clip-path:inset(55% 0 0 0)}
@keyframes glitchA{0%,88%{transform:translate(0,0);opacity:0}90%{transform:translate(-3px,-2px);opacity:.85}94%{transform:translate(2px,1px);opacity:.7}100%{opacity:0}}
@keyframes glitchB{0%,84%{transform:translate(0,0);opacity:0}87%{transform:translate(3px,2px);opacity:.8}92%{transform:translate(-2px,1px);opacity:.6}100%{opacity:0}}
.sub{color:var(--muted);letter-spacing:3px;font-size:12px}
.header-right{display:flex;flex-direction:column;align-items:flex-end;gap:8px}
.topline{display:flex;align-items:center;gap:8px}
.badge{border:1px solid var(--line);background:var(--panel);padding:6px 12px;
  font-size:11px;letter-spacing:2px;color:var(--green);display:flex;align-items:center;gap:8px;
  box-shadow:0 0 12px rgba(0,255,156,.18) inset}
.led{width:9px;height:9px;border-radius:50%;background:var(--green);
  box-shadow:0 0 8px var(--green);animation:pulse 1.6s infinite}
@keyframes pulse{50%{opacity:.35}}
.lang{display:flex;border:1px solid var(--line);background:var(--panel)}
.lang button{background:transparent;border:0;color:var(--muted);font:inherit;
  font-size:10px;letter-spacing:2px;padding:5px 9px;cursor:pointer}
.lang button.on{color:var(--green);text-shadow:0 0 8px rgba(0,255,156,.7)}
.lang button:hover{color:var(--text)}
.clock{color:var(--cyan);font-size:20px;letter-spacing:4px;text-shadow:0 0 10px rgba(0,229,255,.6)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:20px}
@media(max-width:760px){.grid{grid-template-columns:1fr}}
.card{border:1px solid var(--line);background:var(--panel);position:relative;
  box-shadow:0 0 18px rgba(0,255,156,.07),inset 0 0 24px rgba(0,255,156,.05)}
.card::before{content:"";position:absolute;top:-1px;left:-1px;width:14px;height:14px;
  border-top:2px solid var(--green);border-left:2px solid var(--green)}
.card::after{content:"";position:absolute;bottom:-1px;right:-1px;width:14px;height:14px;
  border-bottom:2px solid var(--cyan);border-right:2px solid var(--cyan)}
.card-head{display:flex;align-items:center;gap:12px;padding:14px 16px;cursor:pointer;
  user-select:none;transition:background .15s}
.card-head:hover{background:rgba(0,255,156,.07)}
.card-title{font-size:12px;letter-spacing:3px;color:var(--muted);flex:1}
.card-value{font-size:26px;font-weight:700;color:var(--green);font-variant-numeric:tabular-nums;
  text-shadow:0 0 12px rgba(0,255,156,.55)}
.card-value.small{font-size:15px;color:var(--cyan);text-shadow:0 0 8px rgba(0,229,255,.5)}
.chev{color:var(--muted);font-size:13px;transition:transform .2s}
.card.open > .card-head .chev{transform:rotate(180deg)}
.card-body{display:none;padding:4px 16px 16px;border-top:1px dashed rgba(0,255,156,.22)}
.card.open .card-body{display:block}
.row2{display:flex;gap:14px;margin:12px 0}
.row2>div{flex:1;border:1px solid rgba(0,255,156,.18);padding:8px 10px;text-align:center}
.row2 b{display:block;font-size:18px;color:var(--text);margin-top:4px;font-variant-numeric:tabular-nums}
.row2 span{font-size:10px;letter-spacing:2px;color:var(--muted)}
h3{font-size:10px;letter-spacing:3px;color:var(--cyan);margin:14px 0 6px;
  border-left:3px solid var(--cyan);padding-left:8px}
table{width:100%;border-collapse:collapse;font-size:12px;font-variant-numeric:tabular-nums}
th{color:var(--muted);text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);
  font-size:10px;letter-spacing:2px}
td{padding:5px 8px;border-bottom:1px dotted rgba(0,255,156,.14);color:var(--text)}
tr:hover td{background:rgba(0,255,156,.06)}
td.num,th.num{text-align:right}
.down{color:var(--green)} .up{color:var(--cyan)}
.bar{height:8px;background:#03150c;border:1px solid rgba(0,255,156,.25);margin-top:5px;position:relative;overflow:hidden}
.bar>i{position:absolute;left:0;top:0;bottom:0;background:linear-gradient(90deg,var(--green-dim),var(--green));
  box-shadow:0 0 8px rgba(0,255,156,.7);transition:width .5s}
.bar.warn>i{background:linear-gradient(90deg,#5c3a00,var(--amber));box-shadow:0 0 8px rgba(255,179,71,.7)}
.sysgrid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:10px}
.sysbox{border:1px solid rgba(0,255,156,.18);padding:8px 10px;font-size:12px}
.sysbox .k{font-size:10px;letter-spacing:2px;color:var(--muted)}
.sysbox .v{font-size:15px;color:var(--text);margin-top:3px;font-variant-numeric:tabular-nums}
.method{font-size:10px;color:var(--amber);letter-spacing:1px}
footer{display:flex;justify-content:space-between;align-items:center;gap:14px;
  margin-top:22px;padding-top:14px;border-top:1px solid var(--line);flex-wrap:wrap}
.status{font-size:11px;letter-spacing:2px;color:var(--muted)}
.status b{color:var(--green)}
#shutdown{background:transparent;border:1px solid var(--red);color:var(--red);
  font:inherit;font-size:12px;letter-spacing:3px;padding:9px 22px;cursor:pointer;
  text-shadow:0 0 8px rgba(255,56,96,.6);transition:all .15s}
#shutdown:hover{background:rgba(255,56,96,.15);box-shadow:0 0 16px rgba(255,56,96,.5)}
.empty{color:var(--muted);font-size:11px;padding:6px 0;letter-spacing:1px}
.subsec{border-top:1px dashed rgba(0,255,156,.14);margin-top:12px}
.subsec-head{display:flex;align-items:center;gap:10px;cursor:pointer;
  user-select:none;padding:9px 0}
.subsec-head:hover .subsec-title{color:var(--text)}
.subsec-title{font-size:10px;letter-spacing:3px;color:var(--cyan);
  border-left:3px solid var(--cyan);padding-left:8px;flex:1}
.subsec .chev{color:var(--muted);font-size:12px;transition:transform .2s}
.subsec.open .chev{transform:rotate(180deg)}
.subsec-body{display:none;padding-top:4px}
.subsec.open .subsec-body{display:block}
</style>
</head>
<body>
<canvas id="matrix"></canvas>
<div class="scanlines"></div>
<div class="wrap">

<header>
  <div class="brand">
    <h1 class="glitch" data-text="NetPanel">NetPanel</h1>
    <span class="sub">// CYBER MONITOR v1.0</span>
  </div>
  <div class="header-right">
    <div class="topline">
      <div class="badge"><span class="led"></span> <span data-i18n="badgeLocal"></span></div>
      <div class="lang">
        <button id="lang-tr" data-lang="tr" type="button">TR</button>
        <button id="lang-en" data-lang="en" type="button">EN</button>
      </div>
    </div>
    <div class="clock" id="clock">00:00:00</div>
  </div>
</header>

<main class="grid">

  <section class="card" id="daily">
    <div class="card-head">
      <span class="card-title" data-i18n="dailyTitle"></span>
      <span class="card-value" id="daily-total">—</span>
      <span class="chev">▼</span>
    </div>
    <div class="card-body">
      <div class="row2">
        <div><span data-i18n="rx"></span><b class="down" id="daily-rx">—</b></div>
        <div><span data-i18n="tx"></span><b class="up" id="daily-tx">—</b></div>
      </div>
      <h3 data-i18n="perAppToday"></h3>
      <div id="appdaily"><div class="empty" data-i18n="loading"></div></div>
      <div class="subsec" id="sub-hours">
        <div class="subsec-head">
          <span class="subsec-title" data-i18n="hourly"></span>
          <span class="chev">▼</span>
        </div>
        <div class="subsec-body">
          <div id="hours"><div class="empty" data-i18n="openToLoad"></div></div>
        </div>
      </div>
      <div class="subsec" id="sub-days">
        <div class="subsec-head">
          <span class="subsec-title" data-i18n="last7"></span>
          <span class="chev">▼</span>
        </div>
        <div class="subsec-body">
          <div id="days"><div class="empty" data-i18n="openToLoad"></div></div>
        </div>
      </div>
    </div>
  </section>

  <section class="card" id="live">
    <div class="card-head">
      <span class="card-title" data-i18n="liveTitle"></span>
      <span class="card-value small" id="live-rate">↓ — / ↑ —</span>
      <span class="chev">▼</span>
    </div>
    <div class="card-body">
      <div class="row2">
        <div><span data-i18n="download"></span><b class="down" id="live-down">—</b></div>
        <div><span data-i18n="upload"></span><b class="up" id="live-up">—</b></div>
      </div>
      <h3><span data-i18n="perAppTraffic"></span> <span class="method" id="apps-method"></span></h3>
      <div id="apps"><div class="empty" data-i18n="startsLive"></div></div>
    </div>
  </section>

  <section class="card" id="ports">
    <div class="card-head">
      <span class="card-title" data-i18n="portsTitle"></span>
      <span class="card-value" id="ports-count">—</span>
      <span class="chev">▼</span>
    </div>
    <div class="card-body">
      <div id="portlist"><div class="empty" data-i18n="loading"></div></div>
    </div>
  </section>

  <section class="card" id="system">
    <div class="card-head">
      <span class="card-title" data-i18n="systemTitle"></span>
      <span class="card-value small" id="sys-brief">—</span>
      <span class="chev">▼</span>
    </div>
    <div class="card-body">
      <div class="sysgrid">
        <div class="sysbox"><div class="k" data-i18n="mem"></div><div class="v" id="mem-v">—</div>
          <div class="bar"><i id="mem-bar" style="width:0%"></i></div></div>
        <div class="sysbox"><div class="k" data-i18n="disk"></div><div class="v" id="disk-v">—</div>
          <div class="bar"><i id="disk-bar" style="width:0%"></i></div></div>
        <div class="sysbox"><div class="k" data-i18n="uptime"></div><div class="v" id="uptime-v">—</div></div>
        <div class="sysbox"><div class="k" data-i18n="pendingUpdates"></div><div class="v" id="apt-v">—</div></div>
        <div class="sysbox"><div class="k" data-i18n="clamavAge"></div><div class="v" id="clam-v">—</div></div>
        <div class="sysbox"><div class="k" data-i18n="activeConns"></div><div class="v" id="conn-v">—</div></div>
      </div>
    </div>
  </section>

</main>

<footer>
  <div class="status" id="status" data-i18n-html="statusReady"></div>
  <button id="shutdown" data-i18n="safeShutdown"></button>
</footer>

</div>
<script nonce="__NETPANEL_NONCE__">
"use strict";
var API_TOKEN="__NETPANEL_TOKEN__";

var I18N={
  en:{
    badgeLocal:"SECURE LOCAL CONNECTION — 127.0.0.1",
    dailyTitle:"DAILY USAGE", rx:"DOWNLOAD (RX)", tx:"UPLOAD (TX)",
    perAppToday:"PER-APP TODAY", loading:"LOADING...",
    hourly:"HOURLY BREAKDOWN", openToLoad:"LOADED WHEN OPENED...",
    last7:"LAST 7 DAYS",
    liveTitle:"LIVE TRAFFIC", download:"DOWNLOAD", upload:"UPLOAD",
    perAppTraffic:"PER-APP TRAFFIC", startsLive:"STARTS LIVE WHEN OPENED...",
    portsTitle:"OPEN PORTS", systemTitle:"SYSTEM SUMMARY",
    mem:"MEMORY", disk:"DISK (/)", uptime:"UPTIME",
    pendingUpdates:"PENDING UPDATES", clamavAge:"CLAMAV SIGNATURE AGE",
    activeConns:"ACTIVE CONNECTIONS", safeShutdown:"⟡ SAFE SHUTDOWN",
    statusReady:"SYSTEM READY // <b>LOCAL MODE</b> — NO EXTERNAL CONNECTIONS",
    statusScanning:"SCANNING // <b>NETHOGS/SS MEASUREMENT</b>...",
    statusReadFail:"COULD NOT READ DATA // <b>LOCAL SERVER ERROR</b>",
    statusMeasureFail:"MEASUREMENT FAILED (sudo permission?)",
    statusShutdown:"SAFE SHUTDOWN // <b>TERMINATING PROCESS</b>...",
    statusClosed:"PANEL CLOSED // <b>YOU MAY CLOSE THIS TAB</b>",
    thHour:"HOUR", thDate:"DATE", thApp:"APP", thSent:"SENT",
    thTotal:"TOTAL", thPort:"PORT", thType:"TYPE", thAddress:"ADDRESS",
    thProcess:"PROCESS", thPid:"PID",
    emptyNoRecords:"NO RECORDS", emptyNoToday:"NO RECORDS FOR TODAY",
    emptyReadFail:"COULD NOT READ RECORDS",
    emptyNoTraffic:"NO ACTIVE OUTBOUND TRAFFIC",
    emptyCollectorMissing:"COLLECTOR NOT INSTALLED — install.sh --with-collector",
    collectorCoverage:"COLLECTOR COVERAGE",
    unitPorts:"PORTS", unitPackages:"PACKAGES", unitDays:"DAYS", unitConns:"CONNECTIONS",
    dayShort:"d", hourShort:"h", minShort:"m"
  },
  tr:{
    badgeLocal:"GÜVENLİ YEREL BAĞLANTI — 127.0.0.1",
    dailyTitle:"GÜNLÜK KULLANIM", rx:"İNEN (RX)", tx:"AYRILAN (TX)",
    perAppToday:"BUGÜN UYGULAMA BAZLI", loading:"YÜKLENİYOR...",
    hourly:"SAATLİK DAĞILIM", openToLoad:"AÇINCA YÜKLENİR...",
    last7:"SON 7 GÜN",
    liveTitle:"ANLIK TRAFİK", download:"İNDİRME", upload:"YÜKLEME",
    perAppTraffic:"UYGULAMA BAZLI TRAFİK", startsLive:"KARTI AÇINCA CANLI BAŞLAR...",
    portsTitle:"AÇIK PORTLAR", systemTitle:"SİSTEM ÖZETİ",
    mem:"BELLEK", disk:"DİSK (/)", uptime:"AÇILIŞTAN BERİ",
    pendingUpdates:"BEKLEYEN GÜNCELLEME", clamavAge:"CLAMAV İMZA YAŞI",
    activeConns:"AKTİF BAĞLANTI", safeShutdown:"⟡ GÜVENLİ KAPAT",
    statusReady:"SİSTEM HAZIR // <b>YEREL MOD</b> — DIŞ BAĞLANTI YOK",
    statusScanning:"TARANIYOR // <b>NETHOGS/SS ÖLÇÜMÜ</b>...",
    statusReadFail:"VERİ OKUNAMADI // <b>YEREL SUNUCU HATASI</b>",
    statusMeasureFail:"ÖLÇÜM BAŞARISIZ (sudo izni?)",
    statusShutdown:"GÜVENLİ KAPATILIYOR // <b>SÜREÇ SONLANIYOR</b>...",
    statusClosed:"PANEL KAPANDI // <b>SEKMEYİ KAPATABİLİRSİNİZ</b>",
    thHour:"SAAT", thDate:"TARİH", thApp:"UYGULAMA", thSent:"GÖNDERİLEN",
    thTotal:"TOPLAM", thPort:"PORT", thType:"TİP", thAddress:"ADRES",
    thProcess:"SÜREÇ", thPid:"PID",
    emptyNoRecords:"KAYIT YOK", emptyNoToday:"BUGÜN İÇİN KAYIT YOK",
    emptyReadFail:"KAYIT OKUNAMADI",
    emptyNoTraffic:"AKTİF DIŞ TRAFİK YOK",
    emptyCollectorMissing:"TOPLAYICI KURULU DEĞİL — install.sh --with-collector",
    collectorCoverage:"TOPLAYICI KAPSAMI",
    unitPorts:"PORT", unitPackages:"PAKET", unitDays:"GÜN", unitConns:"BAĞLANTI",
    dayShort:"g", hourShort:"s", minShort:"dk"
  }
};

function pickLang(){
  try{
    var saved=localStorage.getItem("netpanel.lang");
    if(saved==="tr"||saved==="en")return saved;
  }catch(e){}
  var n=(navigator.language||navigator.userLanguage||"en").toLowerCase();
  return n.indexOf("tr")===0?"tr":"en";
}
var LANG=pickLang();
function t(k){
  var d=I18N[LANG]||I18N.en;
  if(d[k]!==undefined)return d[k];
  if(I18N.en[k]!==undefined)return I18N.en[k];
  return k;
}
function applyLang(){
  document.documentElement.lang=LANG;
  var nodes=document.querySelectorAll("[data-i18n]");
  for(var i=0;i<nodes.length;i++){
    nodes[i].textContent=t(nodes[i].getAttribute("data-i18n"));
  }
  var hn=document.querySelectorAll("[data-i18n-html]");
  for(var j=0;j<hn.length;j++){
    hn[j].innerHTML=t(hn[j].getAttribute("data-i18n-html"));
  }
  el("lang-tr").className=(LANG==="tr"?"on":"");
  el("lang-en").className=(LANG==="en"?"on":"");
}
function setLang(l){
  if(l!=="tr"&&l!=="en")return;
  LANG=l;
  try{localStorage.setItem("netpanel.lang",l);}catch(e){}
  applyLang();
  statusMsg("statusReady");
  refreshAll();
}

function fmt(b){
  var u=["B","KB","MB","GB","TB"],i=0,n=Number(b)||0;
  while(n>=1000&&i<u.length-1){n/=1000;i++;}
  return (i===0?Math.round(n):n.toFixed(1))+" "+u[i];
}
function fmtRate(b){return fmt(b)+"/s";}
function el(id){return document.getElementById(id);}
function esc(s){return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;")
  .replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");}

var open={};           /* açık kartlar */
var last={};           /* son yükleme zamanları */
var stopped=false;
var statusMsg=function(k){el("status").innerHTML=t(k);};

function api(path,opts){
  opts=opts||{};
  var headers=opts.headers||{};
  headers["X-NetPanel-Token"]=API_TOKEN;
  opts.headers=headers;
  return fetch(path,opts).then(function(r){
    if(!r.ok)throw new Error("HTTP "+r.status);
    return r.json();
  });
}

/* ---- veri yükleyiciler ---- */
function loadSummary(){
  api("/api/summary").then(function(d){
    var tot=(d.daily.rx||0)+(d.daily.tx||0);
    window.__dailyTotal=tot;
    el("daily-total").textContent=fmt(tot);
    el("daily-rx").textContent=fmt(d.daily.rx||0);
    el("daily-tx").textContent=fmt(d.daily.tx||0);
    el("live-down").textContent=fmtRate(d.live.rx_bps);
    el("live-up").textContent=fmtRate(d.live.tx_bps);
    el("live-rate").textContent="↓ "+fmtRate(d.live.rx_bps)+" / ↑ "+fmtRate(d.live.tx_bps);
  }).catch(function(){statusMsg("statusReadFail");});
}
function tableHours(rows){
  if(!rows.length)return '<div class="empty">'+t("emptyNoRecords")+'</div>';
  var h='<table><tr><th>'+t("thHour")+'</th><th class="num">'+t("rx")+
    '</th><th class="num">'+t("tx")+'</th></tr>';
  rows.forEach(function(r){
    h+='<tr><td>'+esc(r.key)+'</td><td class="num down">'+fmt(r.rx)+
       '</td><td class="num up">'+fmt(r.tx)+'</td></tr>';});
  return h+'</table>';
}
function tableDays(rows){
  if(!rows.length)return '<div class="empty">'+t("emptyNoRecords")+'</div>';
  var h='<table><tr><th>'+t("thDate")+'</th><th class="num">'+t("rx")+
    '</th><th class="num">'+t("tx")+'</th><th class="num">'+t("thTotal")+'</th></tr>';
  rows.forEach(function(r){
    h+='<tr><td>'+esc(r.key)+'</td><td class="num down">'+fmt(r.rx)+
       '</td><td class="num up">'+fmt(r.tx)+'</td><td class="num">'+fmt(r.rx+r.tx)+'</td></tr>';});
  return h+'</table>';
}
function loadHours(){
  api("/api/hours").then(function(d){
    el("hours").innerHTML=tableHours(d.rows);});
}
function loadDays(){
  api("/api/days").then(function(d){
    el("days").innerHTML=tableDays(d.rows);});
}
function loadAppDaily(){
  api("/api/app_daily").then(function(d){
    if(!d.available){
      el("appdaily").innerHTML='<div class="empty">'+t("emptyCollectorMissing")+'</div>';
      return;
    }
    var rows=d.rows||[];
    if(!rows.length){
      el("appdaily").innerHTML='<div class="empty">'+t("emptyNoToday")+'</div>';return;
    }
    var h='<table><tr><th>'+t("thApp")+'</th><th class="num">'+t("rx")+
      '</th><th class="num">'+t("thSent")+'</th><th class="num">'+t("thTotal")+'</th></tr>';
    rows.slice(0,20).forEach(function(r){
      h+='<tr><td>'+esc(r.program)+'</td><td class="num down">'+fmt(r.received)+
         '</td><td class="num up">'+fmt(r.sent)+'</td><td class="num">'+fmt(r.total)+'</td></tr>';});
    h+='</table>';
    var tot=Number(window.__dailyTotal)||0;
    if(tot>0&&d.captured>0){
      var pct=Math.min(100,Math.round(100*d.captured/tot));
      h+='<div class="empty">'+t("collectorCoverage")+': '+fmt(d.captured)+' / '+fmt(tot)+' (%'+pct+')</div>';
    }
    el("appdaily").innerHTML=h;
  }).catch(function(){
    el("appdaily").innerHTML='<div class="empty">'+t("emptyReadFail")+'</div>';});
}
function loadApps(){
  statusMsg("statusScanning");
  api("/api/apps").then(function(d){
    el("apps-method").textContent="["+String(d.method||"?").toUpperCase()+"]";
    var rows=d.rows||[];
    if(!rows.length){el("apps").innerHTML='<div class="empty">'+t("emptyNoTraffic")+'</div>';
      statusMsg("statusReady");return;}
    var h='<table><tr><th>'+t("thProcess")+'</th><th class="num">'+t("rx")+
      '</th><th class="num">'+t("thSent")+'</th></tr>';
    rows.slice(0,15).forEach(function(r){
      h+='<tr><td>'+esc(r.name||"?")+'</td><td class="num down">'+fmt(r.received_bytes)+
         '</td><td class="num up">'+fmt(r.sent_bytes)+'</td></tr>';});
    el("apps").innerHTML=h+'</table>';
    statusMsg("statusReady");
  }).catch(function(){el("apps").innerHTML='<div class="empty">'+t("statusMeasureFail")+'</div>';});
}
function loadPorts(){
  api("/api/ports").then(function(d){
    var rows=d.rows||[];
    el("ports-count").textContent=rows.length+" "+t("unitPorts");
    if(!rows.length){el("portlist").innerHTML='<div class="empty">'+t("emptyNoRecords")+'</div>';return;}
    var h='<table><tr><th>'+t("thPort")+'</th><th>'+t("thType")+'</th><th>'+t("thAddress")+
      '</th><th>'+t("thProcess")+'</th><th class="num">'+t("thPid")+'</th></tr>';
    rows.forEach(function(r){
      h+='<tr><td class="down">'+(r.port===null?"?":r.port)+'</td><td>'+esc(r.netid)+
         '</td><td>'+esc(r.addr)+'</td><td>'+esc(r.process||"—")+
         '</td><td class="num">'+(r.pid===null?"—":r.pid)+'</td></tr>';});
    el("portlist").innerHTML=h+'</table>';
  });
}
function fmtUptime(s){
  var d=Math.floor(s/86400),h=Math.floor((s%86400)/3600),m=Math.floor((s%3600)/60);
  return (d>0?d+t("dayShort")+" ":"")+h+t("hourShort")+" "+m+t("minShort");
}
function loadSystem(){
  api("/api/system").then(function(s){
    var mp=s.mem.total?Math.round(100*(s.mem.used/s.mem.total)):0;
    el("mem-v").textContent=fmt(s.mem.used)+" / "+fmt(s.mem.total)+" ("+mp+"%)";
    el("mem-bar").style.width=mp+"%";
    el("mem-bar").parentNode.className="bar"+(mp>85?" warn":"");
    var dp=s.disk.total?Math.round(100*(s.disk.used/s.disk.total)):0;
    el("disk-v").textContent=fmt(s.disk.used)+" / "+fmt(s.disk.total)+" ("+dp+"%)";
    el("disk-bar").style.width=dp+"%";
    el("disk-bar").parentNode.className="bar"+(dp>85?" warn":"");
    el("uptime-v").textContent=fmtUptime(s.uptime);
    el("apt-v").textContent=s.upgradable+" "+t("unitPackages");
    el("clam-v").textContent=(s.clamav_age_days===null?"—":s.clamav_age_days+" "+t("unitDays"));
    el("conn-v").textContent=s.connections+" "+t("unitConns");
    el("sys-brief").textContent="RAM "+mp+"% / DISK "+dp+"%";
  }).catch(function(){});
}

/* ---- dil değişimi ---- */
document.querySelectorAll(".lang button").forEach(function(b){
  b.addEventListener("click",function(){setLang(b.getAttribute("data-lang"));});
});

function refreshAll(){
  loadSummary();
  loadSystem();
  loadPorts();
  if(el("daily").classList.contains("open")){
    loadAppDaily();
    if(el("sub-hours").classList.contains("open"))loadHours();
    if(el("sub-days").classList.contains("open"))loadDays();
  }
  if(el("live").classList.contains("open"))loadApps();
}

/* ---- kart aç/kapa ---- */
["daily","live","ports","system"].forEach(function(id){
  var head=document.querySelector("#"+id+" .card-head");
  head.addEventListener("click",function(){
    var card=el(id);
    card.classList.toggle("open");
    open[id]=card.classList.contains("open");
    if(open[id]){
      if(id==="daily"){loadAppDaily();}
      if(id==="live"){loadApps();}
      if(id==="ports"){loadPorts();}
      if(id==="system"){loadSystem();}
    }
  });
});

/* ---- alt bölümler (saatlik / son 7 gün) aç-kapa ---- */
["sub-hours","sub-days"].forEach(function(id){
  var box=el(id);
  box.querySelector(".subsec-head").addEventListener("click",function(){
    box.classList.toggle("open");
    if(box.classList.contains("open")){
      if(id==="sub-hours")loadHours(); else loadDays();
    }
  });
});

/* ---- zamanlayıcı ---- */
setInterval(function(){
  if(stopped)return;
  loadSummary();
  var now=Date.now();
  if(open.daily&&(now-(last.daily||0)>10000)){
    last.daily=now;loadAppDaily();
    if(el("sub-hours").classList.contains("open"))loadHours();
    if(el("sub-days").classList.contains("open"))loadDays();
  }
  if(open.live&&(now-(last.live||0)>5000)){last.live=now;loadApps();}
  if(open.ports&&(now-(last.ports||0)>10000)){last.ports=now;loadPorts();}
  if(now-(last.sys||0)>15000){last.sys=now;loadSystem();}
},2000);

/* ---- saat ---- */
setInterval(function(){
  var d=new Date();
  function p(n){return (n<10?"0":"")+n;}
  el("clock").textContent=p(d.getHours())+":"+p(d.getMinutes())+":"+p(d.getSeconds());
},1000);

/* ---- kapat ---- */
el("shutdown").addEventListener("click",function(){
  statusMsg("statusShutdown");
  stopped=true;
  api("/api/shutdown",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"})
    .then(function(){setTimeout(function(){window.close();},400);})
    .catch(function(){});
  setTimeout(function(){
    statusMsg("statusClosed");},1200);
});

/* ---- matrix yağmuru (düşük FPS, gizliyken durur) ---- */
(function(){
  var c=el("matrix"),ctx=c.getContext("2d"),cols=[],fs=16,running=true;
  var glyphs="01ABCDEFGHIJKLMNOPQRSTUVWXYZ#$%&<>[]{}";
  function resize(){
    c.width=window.innerWidth;c.height=window.innerHeight;
    cols=Math.floor(c.width/fs);
  }
  resize();window.addEventListener("resize",resize);
  var drops=[];for(var i=0;i<cols;i++)drops[i]=Math.random()*-40;
  var lastFrame=0;
  function draw(ts){
    if(!running){requestAnimationFrame(draw);return;}
    if(ts-lastFrame>55){          /* ~18 fps — hafif */
      lastFrame=ts;
      ctx.fillStyle="rgba(2,6,4,.10)";ctx.fillRect(0,0,c.width,c.height);
      ctx.font=fs+"px monospace";
      for(var i=0;i<cols;i++){
        var ch=glyphs[Math.floor(Math.random()*glyphs.length)];
        ctx.fillStyle=(Math.random()>.92)?"#b7ffe0":"#00ff9c";
        ctx.fillText(ch,i*fs,drops[i]*fs);
        if(drops[i]*fs>c.height&&Math.random()>.975)drops[i]=0;
        drops[i]+=0.55;
      }
    }
    requestAnimationFrame(draw);
  }
  document.addEventListener("visibilitychange",function(){
    running=!document.hidden;});
  requestAnimationFrame(draw);
})();

applyLang();
loadSummary();loadSystem();loadPorts();
</script>
</body>
</html>"""


def create_server(panel, port=8765):
    """Port meşgulse (verilen port doluysa) rastgele port dener."""
    try:
        return make_server(panel, port)
    except OSError:
        return make_server(panel, 0)


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(prog="netpanel",
                                     description="Yerel ağ izleme paneli")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--no-sudo", action="store_true",
                        help="sudo parolası sorma (uygulama ölçümü ss yöntemine düşer)")
    args = parser.parse_args(argv)

    if not sys.platform.startswith("linux"):
        print("NetPanel runs on Linux only: it relies on /proc, vnstat, "
              "nethogs, ss and systemd.", file=sys.stderr)
        print("Windows and macOS are not supported. WSL2 only sees the "
              "VM's traffic, not the Windows host.", file=sys.stderr)
        return 2

    panel = Panel()

    # 1) Parola yalnızca kullanıcıdan alınır (sudo -v); panel kendine yetki vermez.
    if not args.no_sudo:
        print("  [1/2] requesting sudo (for nethogs + ss)...", flush=True)
        if panel.ensure_sudo():
            print("  ✓ sudo approved", flush=True)
        else:
            print("  ✗ sudo denied — falling back to ss measurement", flush=True)

    # 2) Panel başlatılır ve tarayıcıda açılır.
    server = create_server(panel, port=args.port)
    url = "http://127.0.0.1:%d" % server.server_address[1]
    print("=" * 52)
    print("  NetPanel // CYBER MONITOR")
    print("  %s" % url)
    print("  Stop: button in the panel or Ctrl+C")
    print("=" * 52, flush=True)
    if not args.no_browser:
        try:
            subprocess.Popen(["xdg-open", url],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        except OSError:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[netpanel] shutting down...")
    finally:
        server.server_close()
    return 0


def make_server(panel, port=8765):
    """Panel sunucusunu kurar.

    Güvenlik: yalnızca 127.0.0.1'e bağlanır, Host başlığını doğrular (DNS
    rebinding), her API isteğinde oturum token'ı ister ve tüm yanıtlara
    koruyucu başlıklar ekler.
    """
    api_token = secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        server_version = "NetPanel"
        sys_version = ""

        def log_message(self, *args):
            pass  # sessiz

        def _allowed_origin(self):
            portnum = self.server.server_address[1]
            return {"http://127.0.0.1:%d" % portnum,
                    "http://localhost:%d" % portnum}

        def _host_ok(self):
            host = (self.headers.get("Host") or "").strip().lower()
            portnum = self.server.server_address[1]
            return host in ("127.0.0.1:%d" % portnum,
                            "localhost:%d" % portnum)

        def _token_ok(self):
            provided = self.headers.get("X-NetPanel-Token") or ""
            return hmac.compare_digest(provided, api_token)

        def _send(self, code, body, ctype, csp=None):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if csp:
                self.send_header("Content-Security-Policy", csp)
            self.end_headers()
            self.wfile.write(data)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj, ensure_ascii=False),
                       "application/json; charset=utf-8")

        def _forbidden(self, reason):
            self._json({"error": reason}, 403)

        def do_GET(self):
            p = self.path.split("?")[0]
            panel = self.server.panel
            if not self._host_ok():
                self._forbidden("invalid host")
                return
            if p.startswith("/api/") and not self._token_ok():
                self._forbidden("invalid token")
                return
            try:
                if p == "/":
                    nonce = secrets.token_urlsafe(16)
                    body = (INDEX_HTML
                            .replace("__NETPANEL_NONCE__", nonce)
                            .replace("__NETPANEL_TOKEN__", api_token))
                    csp = ("default-src 'none'; script-src 'nonce-%s'; "
                           "style-src 'unsafe-inline'; img-src data:; "
                           "connect-src 'self'; font-src 'self'; "
                           "base-uri 'none'; form-action 'none'; "
                           "frame-ancestors 'none'" % nonce)
                    self._send(200, body, "text/html; charset=utf-8", csp)
                elif p == "/api/summary":
                    self._json({"live": panel.live_rate(),
                                "daily": panel.daily()})
                elif p == "/api/days":
                    self._json({"rows": panel.days()})
                elif p == "/api/hours":
                    self._json({"rows": panel.hours()})
                elif p == "/api/ports":
                    self._json({"rows": panel.ports()})
                elif p == "/api/apps":
                    self._json(panel.apps())
                elif p == "/api/app_daily":
                    self._json(panel.app_daily())
                elif p == "/api/system":
                    self._json(panel.system())
                else:
                    self._json({"error": "not found"}, 404)
            except Exception as exc:  # sunucu çökmesin
                print("[netpanel] internal error: %s" % exc, file=sys.stderr)
                self._json({"error": "internal error"}, 500)

        def do_POST(self):
            p = self.path.split("?")[0]
            if not self._host_ok():
                self._forbidden("invalid host")
                return
            origin = self.headers.get("Origin")
            if origin and origin.lower() not in self._allowed_origin():
                self._forbidden("invalid origin")
                return
            if not self._token_ok():
                self._forbidden("invalid token")
                return
            if p == "/api/shutdown":
                self._json({"ok": True})
                threading.Thread(target=self.server.shutdown,
                                 daemon=True).start()
            else:
                self._json({"error": "not found"}, 404)

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.panel = panel
    server.api_token = api_token
    return server


if __name__ == "__main__":
    import sys
    sys.exit(main())
