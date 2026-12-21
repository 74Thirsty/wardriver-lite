#!/usr/bin/env python3
"""
Wardriver Lite — standalone Parrot/Linux wireless connection and information TUI.

Usage:
  python3 wardriver.py
  python3 wifi_hunter.py --widget

Uses NetworkManager (nmcli) for scanning/connection and iw/ip for live details.
Other installed wireless/security tools are detected and recorded, but are never
run automatically. Active auditing/injection/deauthentication is deliberately
not part of this connection utility.
"""
from __future__ import annotations

import argparse
import curses
import json
import base64
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
CONFIG_PATH = APP_DIR / "wifi_hunter.json"
REFRESH_SECONDS = 2.0

TOOLS = {
    "network": ["nmcli", "iw", "ip", "rfkill", "iwconfig", "ifconfig"],
    "wireless_audit": ["airmon-ng", "airodump-ng", "aireplay-ng", "aircrack-ng",
                       "wash", "reaver", "bully", "wifite", "bettercap"],
    "mapping_and_analysis": ["nmap", "tshark", "tcpdump", "wireshark", "kismet"],
    "web_security": ["burpsuite", "burp"],
}

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def run(args, timeout=8):
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=timeout,
                           check=False, env={**os.environ, "LC_ALL": "C"})
        return p.stdout.strip(), p.stderr.strip(), p.returncode
    except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError) as e:
        return "", str(e), 127

def atomic_save(data):
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".wifi_hunter_", dir=str(CONFIG_PATH.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, CONFIG_PATH)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def load_config():
    default = {
        "app": {"name": "Wi-Fi Hunter", "config_version": 1,
                "created_at": now(), "last_started_at": None},
        "preferences": {"refresh_seconds": REFRESH_SECONDS,
                        "meter_green_max_dbm": -55,
                        "meter_yellow_max_dbm": -70},
        "machine": {"interfaces": [], "tools": {}},
        "known_networks": {},
        "history": {"last_scan_at": None, "last_connected": None},
    }
    if CONFIG_PATH.exists():
        try:
            with CONFIG_PATH.open(encoding="utf-8") as f:
                old = json.load(f)
            # Preserve user settings/history while adding any new default keys.
            for k, v in default.items():
                if k not in old:
                    old[k] = v
            for section in ("preferences", "machine", "history", "app"):
                for k, v in default[section].items():
                    old.setdefault(section, {}).setdefault(k, v)
            old.setdefault("known_networks", {})
            return old
        except (OSError, json.JSONDecodeError):
            # Do not overwrite a damaged config. Start in memory and preserve
            # the original under a timestamped recovery copy.
            backup = CONFIG_PATH.with_name("wifi_hunter.recovery-" +
                                           datetime.now().strftime("%Y%m%d-%H%M%S") + ".json")
            try:
                shutil.copy2(CONFIG_PATH, backup)
            except OSError:
                pass
    return default

def discover(config):
    tools = {}
    for group, names in TOOLS.items():
        tools[group] = {name: shutil.which(name) for name in names if shutil.which(name)}
    out, _, rc = run(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION",
                      "device", "status"])
    interfaces = []
    if rc == 0:
        for line in out.splitlines():
            parts = line.split(":", 3)
            if len(parts) >= 3 and parts[1] == "wifi":
                interfaces.append({"name": parts[0], "state": parts[2],
                                   "connection": parts[3] if len(parts) > 3 else ""})
    config["machine"]["tools"] = tools
    config["machine"]["interfaces"] = interfaces
    config["machine"]["discovered_at"] = now()
    return config

def wifi_device(config):
    interfaces = config.get("machine", {}).get("interfaces", [])
    connected = next((x for x in interfaces if x.get("state") == "connected"), None)
    return (connected or (interfaces[0] if interfaces else {})).get("name")

def scan_networks():
    run(["nmcli", "device", "wifi", "rescan"], timeout=12)
    out, err, rc = run(["nmcli", "-t", "--escape", "yes", "-f",
                        "IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY",
                        "device", "wifi", "list"], timeout=12)
    networks = []
    if rc != 0:
        return networks, err or "NetworkManager scan failed."
    for line in out.splitlines():
        # nmcli escapes colons and backslashes; split only unescaped colons.
        fields, buf, escaped = [], "", False
        for ch in line:
            if escaped:
                buf += ch
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == ":":
                fields.append(buf); buf = ""
            else:
                buf += ch
        fields.append(buf)
        if len(fields) < 8:
            continue
        in_use, ssid, bssid, chan, freq, rate, strength, security = fields[:8]
        if not ssid:
            ssid = "<Hidden network>"
        try:
            signal_pct = int(strength)
        except ValueError:
            signal_pct = 0
        item = {"in_use": in_use == "*", "ssid": ssid, "bssid": bssid,
                "channel": chan, "frequency": freq, "rate": rate,
                "signal_percent": signal_pct, "security": security or "Open"}
        networks.append(item)
    networks.sort(key=lambda n: (not n["in_use"], -n["signal_percent"], n["ssid"]))
    return networks, ""

def live_details(iface):
    data = {"interface": iface or "Unavailable", "signal_dbm": None,
            "tx_bitrate": None, "txpower_dbm": None, "ssid": None, "bssid": None,
            "channel": None, "frequency": None,
            "ipv4": [], "ipv6": [], "mac": None, "gateway": None}
    if not iface:
        return data
    out, _, rc = run(["iw", "dev", iface, "link"])
    if rc == 0:
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("SSID:"): data["ssid"] = s.split(":", 1)[1].strip()
            elif s.startswith("Connected to "): data["bssid"] = s.split()[2]
            elif s.startswith("signal:"):
                try: data["signal_dbm"] = int(s.split()[1])
                except (ValueError, IndexError): pass
            elif s.startswith("tx bitrate:"): data["tx_bitrate"] = s.split(":", 1)[1].strip()
    # Current TX power (separate iw info call; not present in `iw link`).
    out, _, rc = run(["iw", "dev", iface, "info"])
    if rc == 0:
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("txpower "):
                # e.g. "txpower 22.00 dBm"
                parts = s.split()
                try: data["txpower_dbm"] = float(parts[1])
                except (ValueError, IndexError): pass
                break
            elif s.startswith("channel "):
                # e.g. "channel 6 (2437 MHz), width: 20 MHz"
                parts = s.split()
                try: data["channel"] = parts[1]
                except (ValueError, IndexError): pass
                if "(" in s and "MHz" in s:
                    try:
                        data["frequency"] = s.split("(", 1)[1].split("MHz", 1)[0].strip() + " MHz"
                    except (ValueError, IndexError): pass
    out, _, _ = run(["ip", "-o", "address", "show", "dev", iface])
    for line in out.splitlines():
        parts = line.split()
        if "link/ether" in parts:
            try: data["mac"] = parts[parts.index("link/ether") + 1]
            except IndexError: pass
        for family in ("inet", "inet6"):
            if family in parts:
                try:
                    addr = parts[parts.index(family) + 1]
                    data["ipv4" if family == "inet" else "ipv6"].append(addr)
                except IndexError: pass
    out, _, _ = run(["ip", "route", "show", "default", "dev", iface])
    if out:
        parts = out.split()
        if "via" in parts:
            try: data["gateway"] = parts[parts.index("via") + 1]
            except IndexError: pass
    return data

def get_txpower(iface):
    """Return current TX power in dBm (float) or None."""
    if not iface:
        return None
    out, _, rc = run(["iw", "dev", iface, "info"])
    if rc != 0:
        return None
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("txpower "):
            parts = s.split()
            try:
                return float(parts[1])
            except (ValueError, IndexError):
                return None
    return None


def set_txpower(iface, mode, dbm=None):
    """Set TX power. mode is 'auto', 'fixed', or 'limit'. dbm is a number."""
    if not iface:
        return False, "No Wi-Fi interface."
    if not shutil.which("iw"):
        return False, "iw is not installed."
    cmd = ["iw", "dev", iface, "set", "txpower", mode]
    if mode in ("fixed", "limit"):
        if dbm is None:
            return False, "TX power value missing."
        # iw expects mBm (milli-dBm).
        mBm = int(round(float(dbm) * 100))
        cmd.append(str(mBm))
    # Use pkexec when not root so the user can authorize the change.
    if os.geteuid() != 0 and shutil.which("pkexec"):
        cmd = ["pkexec"] + cmd
    out, err, rc = run(cmd, timeout=20)
    if rc == 0:
        if mode == "auto":
            return True, "TX power set to auto (driver default)."
        return True, f"TX power set to {mode} {dbm:g} dBm."
    msg = (err or out or "Failed to set TX power.").strip()
    low = msg.lower()
    if "operation not permitted" in low or "permission" in low:
        msg += " (try running as root)"
    elif "invalid argument" in low or "not supported" in low:
        msg += " (not supported by this driver or blocked by regulatory limits)"
    return False, msg


def refresh_dns():
    """Flush the local DNS cache."""
    tried = []
    for base in ("resolvectl", "systemd-resolve"):
        if shutil.which(base):
            cmd = [base, "flush-caches"] if base == "resolvectl" else [base, "--flush-caches"]
            full = cmd
            if os.geteuid() != 0 and shutil.which("pkexec"):
                full = ["pkexec"] + cmd
            o, e, rc = run(full, timeout=20)
            tried.append((base, rc, (e or o).strip()))
            if rc == 0:
                return True, "DNS cache flushed."
    if shutil.which("nmcli"):
        o, e, rc = run(["nmcli", "general", "reload"], timeout=20)
        if rc == 0:
            return True, "NetworkManager reloaded."
        tried.append(("nmcli", rc, (e or o).strip()))
    msg = "; ".join(f"{n}: {m}" for n, _, m in tried) or "No DNS tool found."
    return False, msg[:200]


def ping_test():
    """Ping a well-known address and return a short summary."""
    if not shutil.which("ping"):
        return False, "ping is not installed."
    out, err, rc = run(["ping", "-c", "4", "-W", "2", "1.1.1.1"], timeout=20)
    text = (out or err or "").strip()
    for line in text.splitlines():
        if "packets transmitted" in line or "received" in line:
            return rc == 0, line.strip()
    return rc == 0, (text.splitlines()[-1] if text else "No result.")[:120]


def traceroute_test():
    """Run a short traceroute and return a short summary."""
    if shutil.which("traceroute"):
        cmd = ["traceroute", "-m", "10", "-w", "2", "1.1.1.1"]
    elif shutil.which("tracepath"):
        cmd = ["tracepath", "-m", "10", "1.1.1.1"]
    else:
        return False, "traceroute is not installed."
    out, err, rc = run(cmd, timeout=40)
    text = (out or err or "").strip()
    lines = text.splitlines()
    if not lines:
        return False, "No result."
    hops = len(lines) - 1
    last = lines[-1].strip()[:80]
    return rc == 0, f"{hops} hops; last: {last}"


def export_report(config, iface, networks, live):
    """Export network metadata only; never collect credentials or capture files."""
    import html
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = APP_DIR / f"wardriver-report-{stamp}"
    known = config.get("known_networks", {}) or {}
    rows = list(known.values()) if known else list(networks or [])
    rows.sort(key=lambda n: (-(n.get("signal_percent") or 0), str(n.get("ssid", ""))))
    live = live or {}
    tools = config.get("machine", {}).get("tools", {}) or {}
    tool_count = sum(len(v) for v in tools.values() if isinstance(v, dict))

    headers = ["SSID", "BSSID", "Channel", "Frequency", "Signal %", "Security"]
    table_rows = [[str(n.get(k, ""))[:80] for k in
                   ("ssid", "bssid", "channel", "frequency", "signal_percent", "security")]
                  for n in rows[:500]]
    title = "Wardriver Lite — Wireless Environment Report"
    generated = datetime.now().astimezone().isoformat(timespec="seconds")
    adapter = str(iface or "Unavailable")
    connection = str(live.get("ssid") or "Not connected")
    signal = (f"{live.get('signal_dbm')} dBm"
              if live.get("signal_dbm") is not None else "Unavailable")

    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import landscape, letter
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
        path = base.with_suffix(".pdf")
        doc = SimpleDocTemplate(str(path), pagesize=landscape(letter),
                                leftMargin=30, rightMargin=30, topMargin=30, bottomMargin=30)
        styles = getSampleStyleSheet()
        story = [Paragraph(html.escape(title), styles["Title"]),
                 Paragraph("Generated: " + html.escape(generated), styles["Normal"]),
                 Spacer(1, 10),
                 Paragraph("Adapter: " + html.escape(adapter), styles["Normal"]),
                 Paragraph("Connected network: " + html.escape(connection), styles["Normal"]),
                 Paragraph("Signal: " + html.escape(signal), styles["Normal"]),
                 Paragraph(f"Detected local tools: {tool_count}", styles["Normal"]),
                 Spacer(1, 10)]
        data = [headers] + table_rows if table_rows else [headers, ["No networks discovered"] + [""] * 5]
        table = Table(data, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#d9e2f3")),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
        ]))
        story.append(table)
        story.append(Spacer(1, 8))
        story.append(Paragraph(
            "Privacy: this report contains wireless network metadata only. "
            "It does not collect saved passwords, keys, packet captures, or handshake files.",
            styles["Normal"]))
        doc.build(story)
        return True, str(path)
    except ImportError:
        path = base.with_suffix(".html")
        network_html = "".join(
            "<tr>" + "".join("<td>" + html.escape(cell) + "</td>" for cell in row) + "</tr>"
            for row in table_rows
        ) or '<tr><td colspan="6">No networks discovered</td></tr>'
        page = f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>body{{font:14px sans-serif;margin:2rem}}table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #bbb;padding:.4rem;text-align:left}}th{{background:#e5edf7}}</style>
<h1>{html.escape(title)}</h1><p>Generated: {html.escape(generated)}</p>
<p>Adapter: {html.escape(adapter)} | Connected: {html.escape(connection)} | Signal: {html.escape(signal)}</p>
<p>Detected local tools: {tool_count}</p>
<table><thead><tr>{''.join('<th>'+html.escape(x)+'</th>' for x in headers)}</tr></thead>
<tbody>{network_html}</tbody></table>
<p><strong>Privacy:</strong> network metadata only. No saved passwords, keys, packet captures,
or handshake files are collected or included.</p></html>"""
        path.write_text(page, encoding="utf-8")
        return True, str(path)
    except Exception as exc:
        return False, f"Report export failed: {type(exc).__name__}: {exc}"

def draw_box(stdscr, y, x, h, w, title):
    stdscr.addstr(y, x, "┌" + "─" * max(0, w - 2) + "┐")
    for row in range(y + 1, y + h - 1):
        stdscr.addstr(row, x, "│")
        stdscr.addstr(row, x + w - 1, "│")
    stdscr.addstr(y + h - 1, x, "└" + "─" * max(0, w - 2) + "┘")
    if title:
        stdscr.addstr(y, x + 2, f" {title} "[:max(0, w - 4)])

def safe_add(stdscr, y, x, text, attr=0, maxw=None):
    height, width = stdscr.getmaxyx()
    if y < 0 or y >= height or x < 0 or x >= width:
        return
    limit = maxw if maxw is not None else width - x - 1
    try: stdscr.addnstr(y, x, str(text), max(0, min(limit, width - x - 1)), attr)
    except curses.error: pass

def tui(stdscr):
    curses.curs_set(0)
    curses.start_color()
    curses.use_default_colors()
    curses.init_pair(1, curses.COLOR_GREEN, -1)
    curses.init_pair(2, curses.COLOR_YELLOW, -1)
    curses.init_pair(3, curses.COLOR_RED, -1)
    curses.init_pair(4, curses.COLOR_CYAN, -1)
    curses.init_pair(5, curses.COLOR_BLACK, curses.COLOR_CYAN)
    config = discover(load_config())
    config["app"]["last_started_at"] = now()
    atomic_save(config)
    networks, scan_error = scan_networks()
    last_scan = time.monotonic()
    for n in networks: remember_network(config, n)
    config["history"]["last_scan_at"] = now()
    atomic_save(config)
    selected = 0
    detail = False
    message = "Ready. Press ? for help."
    while True:
        if time.monotonic() - last_scan > 60:
            config = discover(config)
            networks, scan_error = scan_networks()
            last_scan = time.monotonic()
            for n in networks: remember_network(config, n)
            config["history"]["last_scan_at"] = now()
            atomic_save(config)
        iface = wifi_device(config)
        live = live_details(iface)
        h, w = stdscr.getmaxyx()
        stdscr.erase()
        if h < 22 or w < 76:
            safe_add(stdscr, 0, 0, "Wi-Fi Hunter needs a terminal at least 76 columns × 22 rows.", curses.A_BOLD)
            safe_add(stdscr, 2, 0, f"Current size: {w} × {h}")
            safe_add(stdscr, 4, 0, "Enlarge the terminal, or press Q to quit.")
            stdscr.refresh()
            if stdscr.getch() in (ord("q"), ord("Q")): break
            continue

        safe_add(stdscr, 0, 2, "W A R D R I V E R   L I T E", curses.A_BOLD | curses.color_pair(4))
        safe_add(stdscr, 0, w - 29, "PARROT / LINUX  •  NETWORK", curses.A_DIM)
        draw_box(stdscr, 2, 1, 5, w - 2, "WIRELESS ADAPTER")
        safe_add(stdscr, 3, 3, f"Interface: {iface or 'No Wi-Fi interface detected'}", curses.A_BOLD)
        safe_add(stdscr, 4, 3, f"SSID: {live.get('ssid') or 'Not connected'}")
        safe_add(stdscr, 4, w // 2, f"BSSID: {live.get('bssid') or '—'}")
        safe_add(stdscr, 5, 3, f"MAC: {live.get('mac') or '—'}")
        safe_add(stdscr, 5, w // 2, f"IPv4: {', '.join(live['ipv4']) or '—'}")
        draw_box(stdscr, 8, 1, 5, w - 2, "LIVE SIGNAL  •  TUNER METER")
        draw_signal_meter(stdscr, 9, 3, live["signal_dbm"], 24)
        _, label = meter(live["signal_dbm"], config["preferences"], 24)
        safe_add(stdscr, 9, 30, label, curses.A_BOLD)
        txp = live.get('txpower_dbm')
        safe_add(stdscr, 10, 3, f"TX rate: {live.get('tx_bitrate') or '—'}    TX power: {txp if txp is None else f'{txp:g} dBm'}    Gateway: {live.get('gateway') or '—'}")
        safe_add(stdscr, 11, 3, f"IPv6: {', '.join(live['ipv6']) or '—'}")
        list_y, list_h = 14, h - 18
        draw_box(stdscr, list_y, 1, list_h, w - 2, "AVAILABLE NETWORKS  •  strongest first")
        headers = f"{'':1} {'SSID':<25} {'BSSID':<18} {'CH':>3} {'FREQ':>7} {'SIGNAL':>7}  SECURITY"
        safe_add(stdscr, list_y + 1, 3, headers, curses.A_BOLD | curses.color_pair(4))
        visible = max(1, list_h - 3)
        if selected >= len(networks): selected = max(0, len(networks) - 1)
        start = max(0, selected - visible + 1)
        for i, n in enumerate(networks[start:start + visible], start):
            row = list_y + 2 + i - start
            line = f"{'*' if n['in_use'] else ' '} {n['ssid'][:25]:<25} {n['bssid'][:18]:<18} {n['channel']:>3} {n['frequency']:>7} {n['signal_percent']:>6}%  {n['security'][:18]}"
            attr = curses.A_REVERSE if i == selected else (curses.color_pair(1) if n["signal_percent"] >= 70 else curses.color_pair(2) if n["signal_percent"] >= 40 else curses.color_pair(3))
            safe_add(stdscr, row, 3, line, attr)
        safe_add(stdscr, h - 4, 2,
                 "M monitor  D DNS  P ping  T trace  N rename  O NM restart  W wpa restart  ? help  Q quit",
                 curses.A_DIM)
        safe_add(stdscr, h - 3, 2, message[:w - 4], curses.color_pair(4))
        safe_add(stdscr, h - 2, 2,
                 f"{len(networks)} networks • scan {int(time.monotonic()-last_scan)}s ago • Widget: python3 wifi_hunter.py --widget",
                 curses.A_DIM)
        stdscr.refresh()
        stdscr.timeout(1000)
        key = stdscr.getch()
        if key in (ord("q"), ord("Q")):
            break
        elif key == curses.KEY_UP and networks:
            selected = max(0, selected - 1)
        elif key == curses.KEY_DOWN and networks:
            selected = min(len(networks) - 1, selected + 1)
        elif key in (ord("s"), ord("S")):
            message = "Scanning with NetworkManager…"
            networks, scan_error = scan_networks()
            last_scan = time.monotonic()
            for n in networks: remember_network(config, n)
            config["history"]["last_scan_at"] = now()
            atomic_save(config)
            message = scan_error or f"Scan complete: {len(networks)} networks found."
        elif key in (ord("r"), ord("R")):
            config = discover(config)
            networks, scan_error = scan_networks()
            last_scan = time.monotonic()
            for n in networks: remember_network(config, n)
            atomic_save(config)
            message = scan_error or "Adapter and tool inventory refreshed."
        elif key in (ord("d"), ord("D")):
            ok, result = refresh_dns()
            message = ("DNS: " if ok else "DNS failed: ") + result
        elif key in (ord("p"), ord("P")):
            ok, result = ping_test()
            message = ("Ping OK: " if ok else "Ping failed: ") + result
        elif key in (ord("t"), ord("T")):
            ok, result = traceroute_test()
            message = ("Traceroute: " if ok else "Traceroute failed: ") + result
        elif key in (10, 13, curses.KEY_ENTER) and networks:
            n = networks[selected]
            message = (f"{n['ssid']} | BSSID {n['bssid']} | channel {n['channel']} | "
                       f"{n['frequency']} MHz | {n['signal_percent']}% | {n['security']}")
        elif key in (ord("?"), ord("h"), ord("H")):
            stdscr.erase()
            draw_box(stdscr, 2, 2, min(19, h - 4), w - 4, "WI-FI HUNTER — QUICK HELP")
            help_lines = [
                "UP / DOWN     Move through discovered wireless networks",
                "ENTER         Show selected network details",
                "C             Connect to the selected network",
                "S             Rescan nearby networks",
                "R             Refresh adapter and installed-tool inventory",
                "E             Export a privacy-preserving PDF/HTML report",
                "+ / -         Adjust local adapter TX power if supported",
                "D             Flush the local DNS cache",
                "P             Ping 1.1.1.1",
                "T             Traceroute to 1.1.1.1",
                "Q             Quit (saved network history remains)",
                "",
                "SAFETY AND PRIVACY",
                "Passive discovery and local diagnostics only.",
                "Audit tools are inventoried, never launched by this app.",
                "No saved Wi-Fi credentials or capture files are collected.",
                "Network services are never restarted by the app.",
                "",
                "DESKTOP SIGNAL WIDGET",
                "Run: python3 wardriver.py --widget",
                "The meter refreshes every two seconds.",
                "",
                "CONFIGURATION",
                f"Settings and discovered network history: {CONFIG_PATH}",
                "Passwords entered for a user-selected connection are not saved.",
                "",
                "Press any key to return."
            ]
            for idx, line in enumerate(help_lines[:min(17, h - 6)]):
                safe_add(stdscr, 4 + idx, 5, line, curses.A_BOLD if line in ("DESKTOP SIGNAL WIDGET", "SIGNAL METER", "CONFIGURATION") else 0)
            stdscr.refresh()
            stdscr.timeout(-1)
            stdscr.getch()
            stdscr.timeout(1000)
        elif key in (ord("e"), ord("E")):
            iface = wifi_device(config)
            live = live_details(iface)
            ok, path = export_report(config, iface, networks, live)
            message = ("Exported report: " + path) if ok else ("Export failed: " + str(path))
        elif key in (ord("+"), ord("=")):
            iface = wifi_device(config)
            current = get_txpower(iface)
            target = (current if current is not None else 20.0) + 1.0
            curses.endwin()
            ok, result = set_txpower(iface, "fixed", target)
            stdscr.clear()
            stdscr.refresh()
            curses.reset_prog_mode()
            curses.curs_set(0)
            message = result
        elif key in (ord("-"), ord("_")):
            iface = wifi_device(config)
            current = get_txpower(iface)
            if current is None:
                message = "Current TX power unknown."
            else:
                target = current - 1.0
                curses.endwin()
                ok, result = set_txpower(iface, "fixed", target)
                stdscr.clear()
                stdscr.refresh()
                curses.reset_prog_mode()
                curses.curs_set(0)
                message = result
        elif key in (ord("c"), ord("C")) and networks:
            # curses is suspended while getpass prompts in the terminal.
            curses.endwin()
            ok, result = connect_network(networks[selected])
            config["history"]["last_connected"] = {"ssid": networks[selected]["ssid"],
                                                    "bssid": networks[selected]["bssid"],
                                                    "at": now()} if ok else config["history"].get("last_connected")
            if ok: remember_network(config, networks[selected])
            atomic_save(config)
            message = result.replace("\n", " ")[:w - 8]
            stdscr.clear()
            stdscr.refresh()
            # Reinitialize curses after external terminal prompt.
            curses.reset_prog_mode()
            curses.curs_set(0)
            networks, scan_error = scan_networks()
            last_scan = time.monotonic()
    atomic_save(config)

def widget():
    try:
        import tkinter as tk
    except ImportError:
        print("Tkinter is not installed. Install your distro's python3-tk package to use --widget.")
        return 2
    config = discover(load_config())
    atomic_save(config)
    root = tk.Tk()
    root.title("Wi-Fi Hunter")
    try:
        icon = Path(__file__).resolve().parent / "wardriver_lite" / "icon.png"
        if not icon.is_file():
            icon = Path(__file__).resolve().parent / "icon_generated.png"
        if icon.is_file():
            root.iconphoto(True, tk.PhotoImage(file=str(icon)))
    except Exception:
        pass
    root.attributes("-topmost", True)
    root.resizable(False, False)
    root.configure(bg="#101820")
    title = tk.Label(root, text="WI-FI HUNTER", fg="#7dd3fc", bg="#101820",
                     font=("DejaVu Sans", 9, "bold"))
    title.pack(padx=12, pady=(9, 2), anchor="w")
    meter_frame = tk.Frame(root, bg="#101820")
    meter_frame.pack(padx=12, anchor="w")
    meter_segments = []
    for i in range(12):
        color = "#ef4444" if i < 4 else "#eab308" if i < 8 else "#22c55e"
        label = tk.Label(meter_frame, text="░", fg=color, bg="#101820",
                         font=("DejaVu Sans Mono", 17, "bold"))
        label.pack(side="left")
        meter_segments.append(label)
    detail_label = tk.Label(root, text="Waiting for connection…", fg="#e5e7eb",
                            bg="#101820", font=("DejaVu Sans", 9))
    detail_label.pack(padx=12, pady=(2, 9), anchor="w")
    def tick():
        nonlocal config
        config = discover(config)
        live = live_details(wifi_device(config))
        dbm = live["signal_dbm"]
        if dbm is None:
            for i, segment in enumerate(meter_segments):
                segment.config(text="░")
            detail_label.config(text="Not connected")
        else:
            width = len(meter_segments)
            filled = max(0, min(width, round(width * max(0, min(1, (dbm + 100) / 50)))))
            for i, segment in enumerate(meter_segments):
                color = "#ef4444" if i < 4 else "#eab308" if i < 8 else "#22c55e"
                segment.config(text="█" if i < filled else "░", fg=color)
            txp = live.get('txpower_dbm')
            txp_text = "" if txp is None else f"  •  TX {txp:g} dBm"
            detail_label.config(text=f"{live.get('ssid') or 'Connected'}  •  {dbm} dBm{txp_text}")
        root.after(2000, tick)
    tick()
    root.mainloop()
    return 0

def main():
    parser = argparse.ArgumentParser(
        description="Wardriver Lite wireless discovery TUI and live signal widget",
        epilog="Desktop widget: python3 wardriver.py --widget")
    parser.add_argument("--widget", action="store_true", help="open compact desktop signal meter")\n    parser.add_argument("--diagnostics", action="store_true", help="print cross-platform system and tool inventory as JSON")
    args = parser.parse_args()
    if args.widget:
        return widget()
    if not shutil.which("nmcli"):
        print("NetworkManager's nmcli is required. This script does not replace a network manager.")
        return 1
    try:
        curses.wrapper(tui)
    except KeyboardInterrupt:
        pass
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
