#!/usr/bin/env python3
"""NetPanel — günlük uygulama bazlı trafik toplayıcısı.

systemd servisi olarak root ile çalışır; nethogs'un trace modunu dinler ve
süreç bazlı trafik farklarını yerel SQLite veritabanına yazar.

Dışarı hiçbir veri göndermez; yalnızca yerel bir dosyaya yazar.

    sudo python3 netpanel_collector.py --db /var/lib/netpanel/usage.db
"""
import argparse
import datetime
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netpanel as np  # noqa: E402  (aynı dizindeki modül)


def open_db(path):
    """DB'yi açar, şemayı kurar ve yalnızca sahibinin okuyabileceği izni verir.

    Dosya normalde install.sh tarafından panel kullanıcısı adına 0600 olarak
    önceden oluşturulur; root servisi aynı dosyaya yazabildiği için sahiplik
    değişmez ve başka yerel kullanıcılar veriyi okuyamaz.
    """
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    np.init_db(conn)
    try:
        os.chmod(directory, 0o700)
        os.chmod(path, 0o600)
    except OSError:
        pass
    return conn


def flush(conn, day, pending):
    """Biriken toplamları DB'ye yazar ve tamponu boşaltır."""
    if pending:
        np.flush_usage(conn, day, pending)
        pending.clear()


def build_nethogs_cmd(nethogs_bin, interval):
    """nethogs trace komutunu kurar.

    nethogs 0.8.x trace çıktısını std::cout ile yazar ve boruya bağlıyken
    blok tamponlanır; `stdbuf -oL` satır tamponuna zorlar (aksi halde veri
    değil, saatlerce bekleyen birkaç KB tampon görürüz).
    """
    cmd = []
    stdbuf = shutil.which("stdbuf")
    if stdbuf:
        cmd += [stdbuf, "-oL"]
    cmd += [nethogs_bin, "-t", "-d", str(interval), "-v", "2"]
    return cmd


def collect(nethogs_bin, interval, flush_seconds, conn, stop_flag):
    """nethogs çıktısını okur; döngü sonunda son tamponu yazar."""
    proc = subprocess.Popen(
        build_nethogs_cmd(nethogs_bin, interval),
        stdout=subprocess.PIPE,
        text=True, bufsize=1)
    prev = {}
    pending = {}
    day = datetime.date.today().isoformat()
    last_flush = time.time()
    try:
        for line in proc.stdout:
            if stop_flag[0]:
                break
            sample = np.parse_nethogs_line(line)
            if sample is None:
                continue
            today = datetime.date.today().isoformat()
            if today != day:
                flush(conn, day, pending)
                day = today
                prev.clear()
                last_flush = time.time()
            delta = np.accumulate_sample(prev, sample)
            if delta:
                slot = pending.setdefault(
                    delta["program"], {"sent": 0, "received": 0})
                slot["sent"] += delta["sent_bytes"]
                slot["received"] += delta["received_bytes"]
            if time.time() - last_flush >= flush_seconds:
                flush(conn, day, pending)
                last_flush = time.time()
    except KeyboardInterrupt:
        pass
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        flush(conn, day, pending)
    if stop_flag[0]:
        return 0
    return proc.returncode or 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog="netpanel_collector",
                                     description="NetPanel günlük toplayıcı")
    parser.add_argument("--db", default="/var/lib/netpanel/usage.db")
    parser.add_argument("--interval", type=float, default=5.0,
                        help="nethogs örnekleme aralığı (sn)")
    parser.add_argument("--flush", type=float, default=60.0,
                        help="DB'ye yazma aralığı (sn)")
    args = parser.parse_args(argv)

    if os.geteuid() != 0:
        print("netpanel_collector must run as root "
              "(nethogs requires packet-capture privileges).", file=sys.stderr)
        return 2

    nethogs_bin = shutil.which("nethogs") or "/usr/sbin/nethogs"
    if not os.path.exists(nethogs_bin):
        print("nethogs not found — please install it.", file=sys.stderr)
        return 2

    stop_flag = [False]

    def on_term(signum, frame):
        stop_flag[0] = True

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)

    conn = open_db(args.db)
    print("netpanel_collector: monitoring started (%s, interval %ss, db %s)" %
          (nethogs_bin, args.interval, args.db), flush=True)
    try:
        rc = collect(nethogs_bin, args.interval, args.flush, conn, stop_flag)
    finally:
        conn.close()
    return rc


if __name__ == "__main__":
    sys.exit(main())
