#!/usr/bin/env python3
"""
Wi-Fi Hunter — standalone Parrot/Linux wireless connection and information TUI.

Usage:
  python3 wifi_hunter.py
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
            "tx_bitrate": None, "ssid": None, "bssid": None,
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

def meter(dbm, prefs, width=10):
    if dbm is None:
        return " " * width, "No live signal"
    # Stronger (less negative) than green threshold = green; then yellow; then red.
    green = prefs.get("meter_green_max_dbm", -55)
    yellow = prefs.get("meter_yellow_max_dbm", -70)
    if dbm >= green: level = 4
    elif dbm >= yellow: level = 3
    elif dbm >= -80: level = 2
    else: level = 1
    filled = max(1, min(width, round(width * level / 4)))
    return "█" * filled + "░" * (width - filled), f"{dbm} dBm"

def draw_signal_meter(stdscr, y, x, dbm, width=24):
    """Draw a left-to-right red → yellow → green segmented signal meter."""
    if dbm is None:
        safe_add(stdscr, y, x, "░" * width, curses.A_DIM)
        return
    # Map approximately -100 dBm (empty) through -50 dBm (full).
    level = max(0.0, min(1.0, (dbm + 100.0) / 50.0))
    filled = max(0, min(width, round(width * level)))
    for i in range(width):
        # Color is based on position: red at the left, yellow in the middle,
        # green at the right. Only segments up to the measured level are lit.
        if i < width // 3:
            pair = 3
        elif i < (2 * width) // 3:
            pair = 2
        else:
            pair = 1
        char = "█" if i < filled else "░"
        attr = curses.color_pair(pair) | (curses.A_BOLD if i < filled else curses.A_DIM)
        safe_add(stdscr, y, x + i, char, attr)

def remember_network(config, n):
    key = n.get("bssid") or n.get("ssid")
    if not key:
        return
    old = config["known_networks"].get(key, {})
    old.update(n)
    old["last_seen_at"] = now()
    old["first_seen_at"] = old.get("first_seen_at", now())
    config["known_networks"][key] = old

def connect_network(network):
    ssid = network["ssid"]
    if ssid == "<Hidden network>":
        return False, "Hidden networks are not supported by this quick-connect flow."
    security = network.get("security", "")
    if security and security.lower() not in ("--", "none", "open"):
        import getpass
        password = getpass.getpass(f"Password for {ssid}: ")
        if not password:
            return False, "No password entered."
        # Pass password as a distinct argv value; never store it in config.
        out, err, rc = run(["nmcli", "device", "wifi", "connect", network["bssid"],
                            "password", password], timeout=35)
    else:
        out, err, rc = run(["nmcli", "device", "wifi", "connect", network["bssid"]],
                           timeout=35)
    return rc == 0, out or err or ("Connected." if rc == 0 else "Connection failed.")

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
    selected = 0
    detail = False
    message = "↑/↓ select  Enter details/connect  S scan  C connect  R refresh  Q quit"
    while True:
        config = discover(config) if time.monotonic() - last_scan > 60 else config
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

        safe_add(stdscr, 0, 2, "W I - F I   H U N T E R", curses.A_BOLD | curses.color_pair(4))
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
        safe_add(stdscr, 10, 3, "WEAK  RED  →  YELLOW  →  GREEN  STRONG", curses.A_DIM)
        safe_add(stdscr, 10, 3, f"TX rate: {live.get('tx_bitrate') or '—'}    Gateway: {live.get('gateway') or '—'}")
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
                 "KEYS  ↑/↓ Select   ENTER Info   C Connect   S Scan   R Refresh   ? Help   Q Quit",
                 curses.A_BOLD | curses.color_pair(4))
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
        elif key in (10, 13, curses.KEY_ENTER) and networks:
            n = networks[selected]
            message = (f"{n['ssid']} | BSSID {n['bssid']} | channel {n['channel']} | "
                       f"{n['frequency']} MHz | {n['signal_percent']}% | {n['security']}")
        elif key in (ord("?"), ord("h"), ord("H")):
            stdscr.erase()
            draw_box(stdscr, 2, 2, min(19, h - 4), w - 4, "WI-FI HUNTER — QUICK HELP")
            help_lines = [
                "UP / DOWN     Move through discovered wireless networks",
                "ENTER         Show selected network details in the status line",
                "C             Connect to the selected network",
                "S             Rescan nearby networks",
                "R             Refresh adapter and installed-tool discovery",
                "Q             Quit (your saved network history remains)",
                "",
                "DESKTOP SIGNAL WIDGET",
                "Exit the TUI, then run:",
                "  python3 wifi_hunter.py --widget",
                "The small always-on-top meter refreshes every two seconds.",
                "",
                "SIGNAL METER",
                "RED (left) = weak  •  YELLOW (middle) = fair  •  GREEN (right) = strong",
                "The meter fills from left to right as signal strength improves.",
                "",
                "CONFIGURATION",
                f"Settings and discovered network history: {CONFIG_PATH}",
                "Passwords are requested by NetworkManager and are not saved here.",
                "",
                "Press any key to return."
            ]
            for idx, line in enumerate(help_lines[:min(17, h - 6)]):
                safe_add(stdscr, 4 + idx, 5, line, curses.A_BOLD if line in ("DESKTOP SIGNAL WIDGET", "SIGNAL METER", "CONFIGURATION") else 0)
            stdscr.refresh()
            stdscr.timeout(-1)
            stdscr.getch()
            stdscr.timeout(1000)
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
            detail_label.config(text=f"{live.get('ssid') or 'Connected'}  •  {dbm} dBm")
        root.after(2000, tick)
    tick()
    root.mainloop()
    return 0

def main():
    parser = argparse.ArgumentParser(
        description="Parrot/Linux wireless TUI and live signal widget",
        epilog="Desktop widget: python3 wifi_hunter.py --widget")
    parser.add_argument("--widget", action="store_true", help="open compact desktop signal meter")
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
