# NetPanel

**A local-only Linux network monitor with a terminal-style web UI.**

NetPanel serves a single-page dashboard from `127.0.0.1` and shows daily,
hourly and per-app traffic, listening ports, and a compact system summary.
There is no telemetry, no external CDN, and no outbound network request.

[![License: MIT](docs/badges/license-mit.svg)](LICENSE)
[![Python 3.10+](docs/badges/python-3.10.svg)](https://www.python.org/)
[![tests](https://github.com/labirend/netpanel/actions/workflows/tests.yml/badge.svg)](https://github.com/labirend/netpanel/actions/workflows/tests.yml)

> Türkçe belge: [README.tr.md](README.tr.md)

<p align="center">
  <img src="docs/netpanel.gif" alt="NetPanel demo" width="100%">
</p>

## Features

- **Daily usage** — today's total download/upload (from `vnstat`)
- **Hourly breakdown** — last 24 hours, hour by hour
- **Last 7 days** — daily summary table
- **Per-app today** — which process received/sent how much
  (optional collector service; the section is hidden when not installed)
- **Live traffic** — current rate plus per-process breakdown (nethogs; falls
  back to `ss` socket counters when sudo is unavailable)
- **Open ports** — listening sockets with process name/PID
- **System summary** — RAM, disk, uptime, pending updates, ClamAV signature
  age, active connection count
- **Bilingual UI** — English and Turkish, selected from the browser language
  and switchable at any time
- Single Python file + browser; no external fonts, JS or CSS

## Requirements

- Python 3.10+ (standard library only)
- `vnstat` — daily/hourly totals
- `nethogs` — per-app measurement (recommended)
- `iproute2` (`ss`) — ports and fallback measurement
- `systemd` — only for the collector service

**Platform support:** Linux only. Windows and macOS are not supported because
the panel relies on `/proc`, `vnstat`, `nethogs`, `ss` and `systemd`. WSL2 can
run the panel, but it only sees the WSL VM's traffic — not the Windows host's.

Install the dependencies:

```bash
# Ubuntu / Debian
sudo apt install vnstat nethogs iproute2

# Fedora
sudo dnf install vnstat nethogs iproute

# Arch / Manjaro
sudo pacman -S vnstat nethogs iproute2
```

Enable vnstat (some distributions enable it automatically):

```bash
sudo systemctl enable --now vnstat
```

## Installation

### Option A — git

```bash
git clone https://github.com/labirend/netpanel.git
cd netpanel
./install.sh
```

### Option B — without git

1. Open <https://github.com/labirend/netpanel> in a browser.
2. **Code → Download ZIP**, then extract the archive.
3. Open a terminal in the extracted folder (usually `netpanel-main`) and run:

```bash
sh install.sh
```

Either method installs the files to `~/.local/share/netpanel/` and creates the
launcher `~/.local/bin/netpanel`. If `~/.local/bin` is not in your `PATH`, add
it to your shell profile.

### Optional: daily per-app collector

To persist per-app daily usage, install the small background service:

```bash
./install.sh --with-collector
```

About the service:

- Runs as root (nethogs needs packet-capture privileges); the installer asks
  for your sudo password once
- The privileged code is installed to `/usr/local/lib/netpanel/` (root-owned,
  mode 0755) — never run from a user-writable directory
- Writes only to a local SQLite database (`/var/lib/netpanel/usage.db`,
  mode 0600, owned by the installing user)
- Does not use the network and sends nothing anywhere
- Cost: ~10–20 MB RAM, usually below 1% CPU, a few KB of disk per day
- Hardened systemd unit (`NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectHome=read-only`, `ReadWritePaths=/var/lib/netpanel`)

If the collector is not installed the panel still works; only the
"per-app today" section is hidden.

Note: the collector only counts traffic while it is running, so the listed
total may be smaller than the daily total (the panel shows the coverage ratio).

## Usage

```bash
netpanel              # asks for sudo, starts the panel, opens the browser
netpanel --no-sudo    # no password; per-app measurement falls back to ss
netpanel --port 0     # pick a random free port
netpanel --no-browser # start the server only
```

Stop it with the **SAFE SHUTDOWN** button or `Ctrl+C`. Closing the panel
terminates the web server process (a separately installed collector keeps
running).

### Language

The UI defaults to Turkish when the browser language starts with `tr`, and to
English otherwise. The TR/EN switch in the header changes the language
instantly and the choice is persisted in `localStorage`.

## Security

- Listens on `127.0.0.1` only; never accepts remote connections
- Every API request requires a per-process random token injected into the page,
  so other websites cannot call the API (CSRF protection)
- `Host` header validation blocks DNS-rebinding attacks
- `Origin` validation on state-changing requests
- Strict Content-Security-Policy plus `X-Frame-Options`, `nosniff` and
  `Referrer-Policy` headers
- The page is fully self-contained: no external fonts, CDN, tracking or
  telemetry
- The panel never asks for or stores your sudo password; it only lets sudo
  prompt you (`sudo -v`). It does not create persistent `NOPASSWD` rules
- The collector writes only to a local file and never sends data over the
  network

## Architecture

```
                    ┌────────────────────────────────────────────┐
  browser ──HTTP──▶ │ netpanel.py                                │
  (127.0.0.1)       │  · HTTP server (token + Host/Origin checks) │
                    │  · embedded HTML/CSS/JS (TR/EN)             │
                    │  · Panel collectors                         │
                    └───────┬───────────┬───────────┬────────────┘
                            │           │           │
                       vnstat      ss / nethogs   /proc, apt, ClamAV
                            │           │           │
                            ▼           ▼           ▼
                     traffic DB    live sockets   system facts

  optional root service: netpanel_collector.py
      nethogs → per-process deltas → SQLite (/var/lib/netpanel/usage.db)
                                             │
                                    read by netpanel.py
```

`netpanel.py` contains pure parsing helpers (tested without touching the
system), a `Panel` data collector, the HTTP server, and the embedded UI.
`netpanel_collector.py` reuses the same parsers and database helpers.

## Troubleshooting

**The dashboard shows zero traffic.**
Check that vnstat is running and has data: `vnstat` and
`sudo systemctl status vnstat`. Give it a few minutes after installation.

**Per-app traffic says "measurement failed".**
nethogs needs sudo. Start without `--no-sudo` and approve the password prompt,
or install nethogs: `sudo apt install nethogs`.

**"per-app today" is missing.**
The collector is optional: run `./install.sh --with-collector` and check
`systemctl status netpanel-collector`.

**The port is already in use.**
NetPanel automatically falls back to a random free port. You can also pass
`--port 0`.

**The panel does not open in the browser.**
Start it with `--no-browser` and open the printed URL manually.

## Uninstall

```bash
# collector (if installed):
sudo systemctl disable --now netpanel-collector
sudo rm /etc/systemd/system/netpanel-collector.service
sudo systemctl daemon-reload
sudo rm -r /usr/local/lib/netpanel
sudo rm -r /var/lib/netpanel

# panel:
rm -f ~/.local/bin/netpanel
rm -r ~/.local/share/netpanel
```

## Tests

```bash
python3 -m unittest discover -s . -p 'test_*.py'
```

The suite covers the parsers, the collectors, the HTTP server (including the
security checks), the collector pipeline and the embedded UI.

## Contributing

Issues and pull requests are welcome. Please run the test suite before opening
a PR and keep the UI free of external resources.

## License

MIT — see [LICENSE](LICENSE).
