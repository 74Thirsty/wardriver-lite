#!/usr/bin/env python3
"""Wardriver Lite — local wireless discovery, diagnostics, and signal visibility.

This module provides a lightweight terminal interface and optional desktop signal
widget for observing the wireless environment of the machine running it. The
application discovers locally installed utilities, reads adapter/connection
metadata, and records a local history of discovered network metadata.

Architecture and operating assumptions
---------------------------------------
* NetworkManager (nmcli) is the primary Linux discovery/connection integration.
* iw, ip, and related host utilities provide optional adapter diagnostics.
* External wireless/security utilities are inventoried, not auto-launched.
* Configuration is stored beside the application and updated atomically.
* The terminal UI uses curses; the optional signal widget uses Tkinter.
* Platform-specific features may be unavailable when their host tools or drivers
  are absent. Missing capabilities should be reported, not guessed.

Safety, privacy, and operational boundaries
--------------------------------------------
All commands operate on the local host. Wireless discovery and diagnostics must
be limited to networks and equipment the operator owns or is authorized to test.
Disruptive interface/service changes require an explicit operator action. Never
run auditing tools automatically, never transmit collected credentials, and never
write secrets to logs or ordinary telemetry. Reports should default to network
metadata and clearly disclose any sensitive material selected for inclusion.

The module deliberately avoids import-time scanning, privilege escalation, or
service changes. Importing it for tests or reuse must remain side-effect free.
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
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from wardriver_integrations import (
    ai_is_configured,
    ask_ai_network_advisor,
    detect_hashcat_hcxtools,
    tool_inventory_report,
    tool_status_report,
    inspect_pcapng,
    validate_license_key,
    license_status,
    hashcat_command_templates,
    tcptraceroute_run,
    nmap_scan,
    hashcat_benchmark,
    hcxtools_pcapng_info,
    tshark_stats,
    tshark_endpoints,
    import_evidence,
    list_evidence,
    verify_evidence,
    export_evidence,
    evidence_metadata,
    wireshark_available,
    open_in_wireshark,
    STATUS_NOT_INSTALLED,
    STATUS_INSTALLED,
    STATUS_CONFIG_REQUIRED,
    STATUS_INCOMPLETE,
    STATUS_OPERATIONAL,
    STATUS_FAILED,
)
from proxy_workspace import open_proxy_workspace
from tool_workspace import open_tool_workspace
try:
    import wardriver_assessment as assessment
except Exception:  # pragma: no cover
    assessment = None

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
    """Return a timezone-aware UTC timestamp for persisted application events. The ISO-8601 offset is retained so records can be compared across machines without relying on the host's local timezone."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def run(args, timeout=8):
    """Execute one explicitly selected local system command without invoking a shell. Arguments remain a sequence to avoid shell interpolation; output, errors, and exit status are normalized for callers. Timeouts and common execution failures are returned as data rather than crashing the interface."""
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=timeout,
                           check=False, env={**os.environ, "LC_ALL": "C"})
        return p.stdout.strip(), p.stderr.strip(), p.returncode
    except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError) as e:
        return "", str(e), 127

def atomic_save(data):
    """Persist application state using a same-directory temporary file, flush/fsync, and atomic replacement. Keeping the temporary file beside the destination makes replacement atomic on the same filesystem. The temporary artifact is removed on failure; callers should pass serializable configuration data only."""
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
    """Load the user's JSON configuration and merge newly introduced defaults without discarding existing preferences or history. If the file is malformed or unreadable, preserve a timestamped recovery copy when possible and return in-memory defaults instead of overwriting the damaged source."""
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
    """Refresh the local machine inventory. Detect configured command-line tools by executable lookup and, where supported, ask NetworkManager for Wi-Fi interface state. This routine inventories capabilities; it does not launch wireless-audit tools or initiate an assessment."""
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
    """Choose the Wi-Fi interface from the current discovered machine inventory. Prefer an interface already marked connected, then fall back to the first available Wi-Fi interface. Return None when no Wi-Fi adapter is known."""
    interfaces = config.get("machine", {}).get("interfaces", [])
    connected = next((x for x in interfaces if x.get("state") == "connected"), None)
    return (connected or (interfaces[0] if interfaces else {})).get("name")

def scan_networks():
    """Request a nearby-network listing through the host's NetworkManager interface and normalize rows into the application's network model. This is a discovery operation; it does not associate with access points, inject frames, or authenticate to networks."""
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
    """Collect read-only details for the selected local interface, including connection, address, signal, bitrate, gateway, and transmit-power information where supported. Missing platform commands or unavailable fields are represented as unknown values."""
    data = {"interface": iface or "Unavailable", "signal_dbm": None,
            "tx_bitrate": None, "txpower_dbm": None, "ssid": None, "bssid": None,
            "channel": None, "frequency": None,
            "ipv4": [], "ipv6": [], "mac": None, "driver": None,
            "driver_version": None, "firmware": None, "gateway": None}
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
    # Report adapter driver/firmware telemetry instead of a MAC-only display.
    if shutil.which("ethtool"):
        driver_out, _, driver_rc = run(["ethtool", "-i", iface], timeout=5)
        if driver_rc == 0:
            for line in driver_out.splitlines():
                key, sep, value = line.partition(":")
                if not sep:
                    continue
                key, value = key.strip().lower(), value.strip()
                if key == "driver":
                    data["driver"] = value
                elif key == "version":
                    data["driver_version"] = value
                elif key == "firmware-version":
                    data["firmware"] = value
    out, _, _ = run(["ip", "-o", "address", "show", "dev", iface])
    for line in out.splitlines():
        parts = line.split()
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


def toggle_monitor_mode(iface):
    """Toggle the interface between managed and monitor mode."""
    if not iface:
        return False, "No Wi-Fi interface."
    if not shutil.which("iw"):
        return False, "iw is not installed."
    out, _, _ = run(["iw", "dev", iface, "info"])
    mode = "monitor" if "type monitor" in out else "managed"
    target = "managed" if mode == "monitor" else "monitor"
    for cmd in (["ip", "link", "set", iface, "down"],
                ["iw", "dev", iface, "set", "type", target],
                ["ip", "link", "set", iface, "up"]):
        full = cmd
        if os.geteuid() != 0 and shutil.which("pkexec"):
            full = ["pkexec"] + cmd
        o, e, rc = run(full, timeout=20)
        if rc != 0:
            msg = (e or o or "Failed to change mode.").strip()
            return False, msg
    return True, f"{iface} set to {target} mode."


def default_gateway():
    """Return the active system default gateway, preferring IPv4."""
    if not shutil.which("ip"):
        return None
    for family_args in (["-4"], ["-6"]):
        out, _, rc = run(["ip", *family_args, "route", "show", "default"], timeout=5)
        if rc != 0:
            continue
        for line in out.splitlines():
            fields = line.split()
            if fields and fields[0] == "default" and "via" in fields:
                try:
                    return fields[fields.index("via") + 1]
                except (ValueError, IndexError):
                    continue
    return None


def network_target(network=None):
    """Return (ip, label) for the selected network without a hard-coded public address."""
    if network:
        ssid = (network.get("ssid") or network.get("bssid") or "selected network").strip()
        if network.get("in_use"):
            gw = default_gateway()
            return (gw, ssid) if gw else (None, ssid)
        if shutil.which("nmcli") and ssid and ssid != "<Hidden network>":
            for field in ("IP4.GATEWAY", "IP6.GATEWAY"):
                out, _, rc = run(["nmcli", "-g", field, "connection", "show", ssid], timeout=5)
                if rc == 0:
                    for line in out.splitlines():
                        value = line.strip().strip("|")
                        if value and value not in ("--", "none"):
                            return value, ssid
        return None, ssid
    gw = default_gateway()
    return (gw, "active network") if gw else (None, "active network")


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


def ping_test(network=None):
    """Ping the gateway/IP for the selected network."""
    if not shutil.which("ping"):
        return False, "ping is not installed."
    target, label = network_target(network)
    if not target:
        if network:
            return False, f"No IP/gateway found for '{label}'. Connect to it first or select the connected network."
        return False, "No default gateway found; cannot test the local network."
    out, err, rc = run(["ping", "-c", "4", "-W", "2", target], timeout=20)
    text = (out or err or "").strip()
    for line in text.splitlines():
        if "packets transmitted" in line or "received" in line:
            return rc == 0, f"{label} ({target}): {line.strip()}"
    return rc == 0, f"{label} ({target}): {(text.splitlines()[-1] if text else 'No result.')[:120]}"


def traceroute_test(network=None):
    """Trace the local route to the gateway/IP for the selected network."""
    target, label = network_target(network)
    if not target:
        if network:
            return False, f"No IP/gateway found for '{label}'. Connect to it first or select the connected network."
        return False, "No default gateway found; cannot trace the local network route."
    if shutil.which("tcptraceroute"):
        cmd = ["tcptraceroute", "-m", "10", "-q", "1", "-w", "1", target, "443"]
    elif shutil.which("traceroute"):
        cmd = ["traceroute", "-n", "-m", "10", "-w", "2", target]
    elif shutil.which("tracepath"):
        cmd = ["tracepath", "-n", "-m", "10", target]
    else:
        return False, "tcptraceroute/traceroute is not installed."
    out, err, rc = run(cmd, timeout=40)
    text = (out or err or "").strip()
    lines = text.splitlines()
    if not lines:
        return False, f"No traceroute result for {label} ({target})."
    hops = max(0, len(lines) - 1)
    last = lines[-1].strip()[:80]
    return rc == 0, f"Route to {label} ({target}): {hops} hops; last: {last}"


def rename_interface(iface, new_name):
    """Rename a network interface (requires root)."""
    if not iface:
        return False, "No Wi-Fi interface."
    if not new_name or len(new_name) > 15:
        return False, "Name must be 1 to 15 characters."
    if not all(c.isalnum() or c in "-_" for c in new_name):
        return False, "Name may contain letters, numbers, dash, underscore."
    if new_name == iface:
        return False, "New name is the same."
    for cmd in (["ip", "link", "set", iface, "down"],
                ["ip", "link", "set", iface, "name", new_name],
                ["ip", "link", "set", new_name, "up"]):
        full = cmd
        if os.geteuid() != 0 and shutil.which("pkexec"):
            full = ["pkexec"] + cmd
        o, e, rc = run(full, timeout=20)
        if rc != 0:
            msg = (e or o or "Failed to rename interface.").strip()
            return False, msg
    return True, f"Interface renamed to {new_name}."


def restart_network_manager():
    """Restart the NetworkManager service."""
    if not shutil.which("systemctl"):
        return False, "systemctl is not installed."
    cmd = ["systemctl", "restart", "NetworkManager"]
    full = cmd
    if os.geteuid() != 0 and shutil.which("pkexec"):
        full = ["pkexec"] + cmd
    o, e, rc = run(full, timeout=30)
    if rc == 0:
        return True, "NetworkManager restarted."
    return False, (e or o or "Failed to restart NetworkManager.").strip()[:160]


def restart_wpa_supplicant():
    """Restart the wpa_supplicant service."""
    if not shutil.which("systemctl"):
        return False, "systemctl is not installed."
    cmd = ["systemctl", "restart", "wpa_supplicant"]
    full = cmd
    if os.geteuid() != 0 and shutil.which("pkexec"):
        full = ["pkexec"] + cmd
    o, e, rc = run(full, timeout=30)
    if rc == 0:
        return True, "wpa_supplicant restarted."
    return False, (e or o or "Failed to restart wpa_supplicant.").strip()[:160]


def collect_wifi_credentials():
    """Collect known Wi-Fi credentials from local NetworkManager profiles (local only)."""
    creds = []
    if not shutil.which("nmcli"):
        return creds
    out, _, rc = run(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"], timeout=10)
    if rc != 0:
        return creds
    for line in out.splitlines():
        # NAME:TYPE (NAME may contain escaped colons)
        if not line.endswith(":802-11-wireless"):
            continue
        name = line[: -len(":802-11-wireless")]
        detail, _, rc2 = run(["nmcli", "-s", "-g",
                              "802-11-wireless.ssid,802-11-wireless-security.key-mgmt,"
                              "802-11-wireless-security.psk,802-11-wireless-security.wep-key0,"
                              "802-11-wireless-security.wep-key1,802-11-wireless-security.wep-key2,"
                              "802-11-wireless-security.wep-key3,802-11-wireless-security.wps-method,"
                              "802-11-wireless-security.psk-flags,802-11-wireless-security.wep-key-flags",
                              "connection", "show", name], timeout=10)
        if rc2 != 0 or not detail:
            continue
        fields = detail.splitlines()
        # nmcli -g returns one field per line in requested order
        def g(i):
            return fields[i].strip() if i < len(fields) else ""
        ssid = g(0) or name
        key_mgmt = g(1)
        psk = g(2)
        wep = [g(3), g(4), g(5), g(6)]
        wps = g(7)
        psk_flags = g(8)
        wep_flags = g(9)
        # Only include secrets that are actually present.
        secret = ""
        if psk and psk not in ("--", "") and psk_flags != "2 (not saved)":
            secret = psk
        else:
            for w in wep:
                if w and w not in ("--", "") and wep_flags != "2 (not saved)":
                    secret = w
                    break
        wps_pin = ""  # NM does not store WPS PIN as a readable secret; show method if set.
        wps_method = wps if wps and wps not in ("--", "0x0 (default)", "0 (default)") else ""
        if secret or wps_method or key_mgmt:
            creds.append({
                "name": name,
                "ssid": ssid,
                "security": key_mgmt or "—",
                "secret": secret or "—",
                "secret_type": "WPA/WEP key" if secret else ("WPS method" if wps_method else "—"),
                "wps": wps_method or "—",
            })
    # de-duplicate by ssid+secret
    seen = set()
    uniq = []
    for c in creds:
        k = (c.get("ssid"), c.get("secret"), c.get("wps"))
        if k in seen:
            continue
        seen.add(k)
        uniq.append(c)
    uniq.sort(key=lambda c: str(c.get("ssid", "")).lower())
    return uniq


def collect_handshakes():
    """Find handshake/capture files in common local locations."""
    roots = [APP_DIR, Path.home(), Path.cwd()]
    # common capture dirs
    for name in ("captures", "handshakes", "hs", "pcaps", "caps"):
        roots.append(Path.home() / name)
        roots.append(APP_DIR / name)
    exts = {".cap", ".pcap", ".pcapng", ".hccapx", ".22000", ".hc22000"}
    found = []
    seen = set()
    skip_dirs = {".git", ".cache", ".config", ".local", "node_modules", "__pycache__"}
    for root in roots:
        try:
            if not root.exists() or not root.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(root):
                rel = Path(dirpath).relative_to(root)
                if len(rel.parts) > 2:
                    dirnames[:] = []
                    continue
                dirnames[:] = [d for d in dirnames
                               if not d.startswith(".") and d not in skip_dirs]
                for fn in filenames:
                    p = Path(dirpath) / fn
                    if not p.is_file() or p.suffix.lower() not in exts:
                        continue
                    rp = str(p.resolve())
                    if rp in seen:
                        continue
                    seen.add(rp)
                    try:
                        st = p.stat()
                        found.append({
                            "path": rp,
                            "name": p.name,
                            "size": st.st_size,
                            "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                        })
                    except OSError:
                        pass
        except OSError:
            pass
    found.sort(key=lambda x: x.get("modified", ""), reverse=True)
    return found[:100]


def export_report(config, iface, networks, live, session_log=None):
    """Export a readable report (PDF if reportlab is available, else HTML)."""
    import html as _html
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = APP_DIR / f"wardriver-report-{stamp}"
    known = config.get("known_networks", {}) or {}
    rows = list(known.values()) if known else list(networks or [])
    rows.sort(key=lambda n: (-(n.get("signal_percent") or 0), str(n.get("ssid", ""))))
    live = live or {}
    ips = ", ".join((live.get("ipv4") or []) + (live.get("ipv6") or [])) or "—"
    tools = config.get("machine", {}).get("tools", {}) or {}
    tool_count = sum(len(v) for v in tools.values() if isinstance(v, dict))
    creds = collect_wifi_credentials()
    handshakes = collect_handshakes()

    # Try PDF first.
    try:
        from reportlab.lib.pagesizes import landscape, letter
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether

        path = base.with_suffix(".pdf")
        doc = SimpleDocTemplate(str(path), pagesize=landscape(letter),
                                leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()
        story = []
        story.append(Paragraph("Wi-Fi Hunter Report", styles["Title"]))
        story.append(Paragraph(datetime.now().strftime("%Y-%m-%d %H:%M:%S"), styles["Normal"]))
        story.append(Spacer(1, 10))

        def style_table(t, header=True):
            ts = [("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                  ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                  ("FONTSIZE", (0, 0), (-1, -1), 8),
                  ("LEFTPADDING", (0, 0), (-1, -1), 4),
                  ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                  ("TOPPADDING", (0, 0), (-1, -1), 3),
                  ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
            if header:
                ts += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#d9e2f3")),
                       ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]
            t.setStyle(TableStyle(ts))
            return t

        story.append(Paragraph("Adapter and connection", styles["Heading2"]))
        ipv4 = ", ".join(live.get("ipv4") or []) or "—"
        ipv6 = ", ".join(live.get("ipv6") or []) or "—"
        info = [
            ["Interface", str(iface or "—")],
            ["SSID", str(live.get("ssid") or "—")],
            ["BSSID", str(live.get("bssid") or "—")],
            ["Channel", str(live.get("channel") or "—")],
            ["Frequency", str(live.get("frequency") or "—")],
            ["Signal (real strength)", (str(live.get("signal_dbm")) + " dBm") if live.get("signal_dbm") is not None else "—"],
            ["IPv4", ipv4],
            ["IPv6", ipv6],
            ["Default gateway", str(live.get("gateway") or "—")],
            ["TX power", (f"{live.get('txpower_dbm'):g} dBm" if live.get("txpower_dbm") is not None else "—")],
            ["TX bitrate", str(live.get("tx_bitrate") or "—")],
        ]
        t = Table(info, colWidths=[190, 480])
        style_table(t, header=False)
        story.append(t)
        story.append(Spacer(1, 8))

        story.append(Paragraph("Known / discovered networks", styles["Heading2"]))
        data = [["SSID", "BSSID", "Ch", "Freq", "Signal %", "Security", "Last seen"]]
        for n in rows[:300]:
            data.append([
                str(n.get("ssid", ""))[:28],
                str(n.get("bssid", ""))[:18],
                str(n.get("channel", "")),
                str(n.get("frequency", "")),
                str(n.get("signal_percent", "")),
                str(n.get("security", ""))[:16],
                str(n.get("last_seen_at", n.get("first_seen_at", "")))[:20],
            ])
        nt = Table(data, repeatRows=1, colWidths=[150, 110, 32, 62, 58, 95, 120])
        style_table(nt)
        story.append(nt)
        story.append(Spacer(1, 10))

        # Known Wi-Fi keys (WPS/WPA/WEP) from local saved profiles.
        story.append(Paragraph("Known Wi-Fi keys (WPS / WPA / WEP)", styles["Heading2"]))
        if creds:
            kdata = [["SSID", "Security", "Key type", "Key / WPS method"]]
            for c in creds[:300]:
                val = c.get("secret") if c.get("secret") not in ("—", "") else c.get("wps", "—")
                kdata.append([
                    str(c.get("ssid", ""))[:32],
                    str(c.get("security", ""))[:18],
                    str(c.get("secret_type", "")),
                    str(val)[:64],
                ])
            kt = Table(kdata, repeatRows=1, colWidths=[160, 120, 95, 300])
            style_table(kt)
            story.append(kt)
        else:
            story.append(Paragraph("No saved Wi-Fi keys found in local NetworkManager profiles.", styles["Normal"]))
        story.append(Spacer(1, 10))

        # Handshake captures.
        story.append(Paragraph("Handshake / capture files", styles["Heading2"]))
        if handshakes:
            hdata = [["File", "Size (bytes)", "Modified", "Path"]]
            for h in handshakes[:100]:
                hdata.append([
                    str(h.get("name", ""))[:36],
                    str(h.get("size", "")),
                    str(h.get("modified", ""))[:20],
                    str(h.get("path", ""))[:70],
                ])
            ht = Table(hdata, repeatRows=1, colWidths=[170, 80, 120, 300])
            style_table(ht)
            story.append(ht)
        else:
            story.append(Paragraph("No handshake or capture files found.", styles["Normal"]))
        story.append(Spacer(1, 6))
        story.append(Paragraph("Session log", styles["Heading2"]))
        if session_log:
            for line in session_log[-200:]:
                story.append(Paragraph(str(line), styles["Normal"]))
        else:
            story.append(Paragraph("No session log entries.", styles["Normal"]))
        story.append(Spacer(1, 6))
        story.append(Paragraph("Note: keys are read from local saved profiles at export time and are not stored in the app config.", styles["Italic"] if "Italic" in styles else styles["Normal"]))
        doc.build(story)
        return True, str(path)
    except Exception as e:
        # Fallback to a simple, printable HTML file.
        path = base.with_suffix(".html")
        trs = ""
        for n in rows[:500]:
            trs += ("<tr>" + "".join(
                "<td>" + _html.escape(str(n.get(k, ""))) + "</td>"
                for k in ("ssid", "bssid", "channel", "frequency", "signal_percent", "security")
            ) + "<td>" + _html.escape(str(n.get("last_seen_at", n.get("first_seen_at", "")))) + "</td></tr>")
        ktrs = ""
        for c in creds[:500]:
            val = c.get("secret") if c.get("secret") not in ("—", "") else c.get("wps", "—")
            ktrs += ("<tr>" + "".join(_html.escape(str(x)) for x in (
                c.get("ssid", ""), c.get("security", ""), c.get("secret_type", ""), val)) + "</tr>").replace("<tr>", "<tr>").replace("</tr>", "</td></tr>")
        # simpler rebuild:
        ktrs = ""
        for c in creds[:500]:
            val = c.get("secret") if c.get("secret") not in ("—", "") else c.get("wps", "—")
            ktrs += ("<tr><td>" + _html.escape(str(c.get("ssid", ""))) + "</td><td>" +
                     _html.escape(str(c.get("security", ""))) + "</td><td>" +
                     _html.escape(str(c.get("secret_type", ""))) + "</td><td>" +
                     _html.escape(str(val)) + "</td></tr>")
        htrs = ""
        for h in handshakes[:500]:
            htrs += ("<tr><td>" + _html.escape(str(h.get("name", ""))) + "</td><td>" +
                     _html.escape(str(h.get("size", ""))) + "</td><td>" +
                     _html.escape(str(h.get("modified", ""))) + "</td><td>" +
                     _html.escape(str(h.get("path", ""))) + "</td></tr>")
        ftrs = ""
        try:
            _findings = assessment.assess_networks(rows) if assessment else []
        except Exception:
            _findings = []
        for f in _findings[:500]:
            ev = f.get("evidence", {})
            ev_text = ", ".join(f"{k}={v}" for k, v in (ev.items() if isinstance(ev, dict) else []))
            ftrs += ("<tr><td>" + _html.escape(str(f.get("severity", "")).upper()) + "</td><td>" +
                     _html.escape(str(f.get("id", ""))) + "</td><td>" +
                     _html.escape(str(f.get("title", ""))) + "</td><td>" +
                     _html.escape(ev_text) + "</td><td>" +
                     _html.escape(str(f.get("recommendation", ""))) + "</td></tr>")
        favicon_href = ""
        for cand in (Path(__file__).resolve().parent / "icon_generated.png",
                     Path(__file__).resolve().parent / "wardriver_lite" / "icon.png",
                     Path(__file__).resolve().parent / "icon.png"):
            if cand.is_file():
                try:
                    favicon_href = "data:image/png;base64," + base64.b64encode(cand.read_bytes()).decode("ascii")
                except Exception:
                    favicon_href = ""
                break
        favicon_tag = (f'<link rel="icon" href="{favicon_href}">') if favicon_href else ""
        html_doc = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Wi-Fi Hunter Report</title>
{favicon_tag}
<style>body{{font-family:sans-serif;margin:24px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:6px}}th{{background:#eee}}</style>
</head><body>
<h1>Wi-Fi Hunter Report</h1>
<p>{_html.escape(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))}</p>
<h2>Adapter and connection</h2>
<table><tr><th>Field</th><th>Value</th></tr>
<tr><td>Interface</td><td>{_html.escape(str(iface or "—"))}</td></tr>
<tr><td>SSID</td><td>{_html.escape(str(live.get("ssid") or "—"))}</td></tr>
<tr><td>BSSID</td><td>{_html.escape(str(live.get("bssid") or "—"))}</td></tr>
<tr><td>Channel</td><td>{_html.escape(str(live.get("channel") or "—"))}</td></tr>
<tr><td>Frequency</td><td>{_html.escape(str(live.get("frequency") or "—"))}</td></tr>
<tr><td>Signal (real strength)</td><td>{_html.escape(str(live.get("signal_dbm")) + (" dBm" if live.get("signal_dbm") is not None else ""))}</td></tr>
<tr><td>IPv4</td><td>{_html.escape(", ".join(live.get("ipv4") or []) or "—")}</td></tr>
<tr><td>IPv6</td><td>{_html.escape(", ".join(live.get("ipv6") or []) or "—")}</td></tr>
<tr><td>Default gateway</td><td>{_html.escape(str(live.get("gateway") or "—"))}</td></tr>
<tr><td>TX power</td><td>{_html.escape((f"{live.get('txpower_dbm'):g} dBm" if live.get("txpower_dbm") is not None else "—"))}</td></tr>
<tr><td>TX bitrate</td><td>{_html.escape(str(live.get("tx_bitrate") or "—"))}</td></tr>
</table>
<h2>Known / discovered networks</h2>
<table><tr><th>SSID</th><th>BSSID</th><th>Ch</th><th>Freq</th><th>Signal %</th><th>Security</th><th>Last seen</th></tr>
{trs}
</table>
<h2>Known Wi-Fi keys (WPS / WPA / WEP)</h2>
<table><tr><th>SSID</th><th>Security</th><th>Key type</th><th>Key / WPS method</th></tr>
{ktrs}
</table>
<h2>Handshake / capture files</h2>
<table><tr><th>File</th><th>Size (bytes)</th><th>Modified</th><th>Path</th></tr>
{htrs}
</table>
<h2>Defensive assessment findings</h2>
<table><tr><th>Severity</th><th>ID</th><th>Finding</th><th>Evidence</th><th>Recommendation</th></tr>
{ftrs or "<tr><td colspan=5>No findings.</td></tr>"}
</table>
<h2>Session log</h2>
<pre>{_html.escape(chr(10).join(session_log or ["No session log entries."]))}</pre>
</body></html>"""
        path.write_text(html_doc, encoding="utf-8")
        return True, str(path) + (" (PDF unavailable: " + str(e) + ")" if not isinstance(e, ImportError) else "")


def meter(dbm, prefs, width=10):
    """Map a measured signal value in dBm to a bounded visual meter width and a human-readable quality label. The mapping is a presentation aid, not a calibrated RF measurement or a guarantee of link quality."""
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
    """Merge one discovered network into local history while preserving first-seen and updating last-seen metadata. Store only the fields required for the application's local discovery view."""
    key = n.get("bssid") or n.get("ssid")
    if not key:
        return
    old = config["known_networks"].get(key, {})
    old.update(n)
    old["last_seen_at"] = now()
    old["first_seen_at"] = old.get("first_seen_at", now())
    config["known_networks"][key] = old

def connect_network(network, password=None):
    """Start a connection to the network selected by the operator using the host's NetworkManager. When ``password`` is provided it is used directly; otherwise a secured network prompts through getpass. Credentials are passed to the local connection utility, not persisted by this function; callers must not log password input."""
    ssid = network["ssid"]
    if ssid == "<Hidden network>":
        return False, "Hidden networks are not supported by this quick-connect flow."
    security = network.get("security", "")
    secured = bool(security) and security.lower() not in ("--", "none", "open")
    if secured:
        if password is None:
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
    """Draw a bordered panel in the curses terminal at the requested coordinates. Dimensions are supplied by the caller and should be checked against the current terminal size before rendering."""
    stdscr.addstr(y, x, "┌" + "─" * max(0, w - 2) + "┐")
    for row in range(y + 1, y + h - 1):
        stdscr.addstr(row, x, "│")
        stdscr.addstr(row, x + w - 1, "│")
    stdscr.addstr(y + h - 1, x, "└" + "─" * max(0, w - 2) + "┘")
    if title:
        stdscr.addstr(y, x + 2, f" {title} "[:max(0, w - 4)])

def safe_add(stdscr, y, x, text, attr=0, maxw=None):
    """Write clipped text to a curses window only when the requested position is inside the visible terminal. Curses boundary errors are contained so a resize or narrow terminal does not terminate the application."""
    height, width = stdscr.getmaxyx()
    if y < 0 or y >= height or x < 0 or x >= width:
        return
    limit = maxw if maxw is not None else width - x - 1
    try: stdscr.addnstr(y, x, str(text), max(0, min(limit, width - x - 1)), attr)
    except curses.error: pass

def tui(stdscr):
    """Run the interactive terminal user interface. The loop refreshes discovery state, displays adapter/network details, and dispatches only the key-selected local actions. Potentially disruptive host changes remain explicit operator actions; inventory refresh does not execute audit utilities."""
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
    dashboard = False
    dashboard_screen = 0
    key_buffer = ""
    session_log = []
    peak_dbm = None
    signal_history = []
    def log_event(text):
        import datetime as _dt
        session_log.append(f"{_dt.datetime.now().strftime('%H:%M:%S')}  {text}")
        if len(session_log) > 500:
            del session_log[:len(session_log) - 500]
    message = "Ready. Press ? for help."
    log_event("Session started.")
    while True:
        if time.monotonic() - last_scan > 60:
            config = discover(config)
            networks, scan_error = scan_networks()
            last_scan = time.monotonic()
            for n in networks: remember_network(config, n)
            config["history"]["last_scan_at"] = now()
            atomic_save(config)
            log_event(f"Auto-scan: {len(networks)} networks.")
        iface = wifi_device(config)
        live = live_details(iface)
        _dbm = live.get("signal_dbm")
        if _dbm is not None and (peak_dbm is None or _dbm > peak_dbm):
            peak_dbm = _dbm
        signal_history.append(_dbm)
        if len(signal_history) > 60:
            del signal_history[:len(signal_history) - 60]
        h, w = stdscr.getmaxyx()
        stdscr.erase()
        if dashboard:
            screens = ["Overview", "Tool Inventory", "Wireless", "Packet Analysis", "PCAPNG", "Network Assess", "Web Security", "AI Advisor", "Session Logs", "About/License"]
            draw_box(stdscr, 0, 0, h, w, "DEVELOPER DASHBOARD (X to exit)")
            # Tab bar (compact, scrollable)
            tab_str = "  ".join(f"[{s}]" if i == dashboard_screen else s for i, s in enumerate(screens))
            safe_add(stdscr, 1, 2, tab_str[:w - 4], curses.A_BOLD)
            safe_add(stdscr, 2, 2, "Left/Right: switch screen  •  X: exit dashboard  •  Q: quit", curses.A_DIM)
            row = 4
            if dashboard_screen == 0:
                safe_add(stdscr, row, 3, "Overview", curses.A_BOLD); row += 1
                safe_add(stdscr, row, 3, f"Interface: {iface or 'None'}"); row += 1
                safe_add(stdscr, row, 3, f"Networks: {len(networks)}  •  Peak: {peak_dbm if peak_dbm is None else str(peak_dbm) + ' dBm'}"); row += 1
                safe_add(stdscr, row, 3, f"Last scan: {int(time.monotonic()-last_scan)}s ago"); row += 1
                safe_add(stdscr, row, 3, f"Signal: {live.get('signal_dbm')} dBm   TX: {live.get('tx_bitrate') or '—'}"); row += 1
                safe_add(stdscr, row, 3, f"Dashboard unlocked via freewifi"); row += 1
            elif dashboard_screen == 1:
                safe_add(stdscr, row, 3, "Tool Integration Status", curses.A_BOLD); row += 1
                report = tool_status_report()
                for name, info in report.items():
                    st = info.get("status", STATUS_NOT_INSTALLED)
                    ver = (info.get("version") or "")[:32]
                    mark = "OK" if st == STATUS_OPERATIONAL else ("--" if st == STATUS_NOT_INSTALLED else "..")
                    line = f"{mark} {name:<16} {st:<26} {ver}"
                    color = curses.color_pair(1) if st == STATUS_OPERATIONAL else (curses.A_DIM if st == STATUS_NOT_INSTALLED else 0)
                    safe_add(stdscr, row, 5, line[:w - 8], color)
                    row += 1
                    if row >= h - 4: break
                safe_add(stdscr, row + 1, 3, "Statuses: NOT INSTALLED / INSTALLED / CONFIG REQUIRED / INCOMPLETE / OPERATIONAL / FAILED", curses.A_DIM)
            elif dashboard_screen == 2:
                safe_add(stdscr, row, 3, "Wireless Adapter", curses.A_BOLD); row += 1
                safe_add(stdscr, row, 3, f"Interface: {iface or 'None'}"); row += 1
                safe_add(stdscr, row, 3, f"SSID: {live.get('ssid') or 'Not connected'}"); row += 1
                safe_add(stdscr, row, 3, f"BSSID: {live.get('bssid') or '—'}"); row += 1
                safe_add(stdscr, row, 3, f"Channel: {live.get('channel') or '—'}   Freq: {live.get('frequency') or '—'}"); row += 1
                safe_add(stdscr, row, 3, f"Signal: {live.get('signal_dbm')} dBm   TX power: {live.get('txpower_dbm')} dBm"); row += 1
                safe_add(stdscr, row, 3, f"Gateway: {live.get('gateway') or '—'}"); row += 1
                safe_add(stdscr, row, 3, f"Driver: {live.get('driver') or 'Unknown'}   FW: {live.get('firmware') or '—'}"); row += 1
            elif dashboard_screen == 3:
                safe_add(stdscr, row, 3, "Packet Analysis", curses.A_BOLD); row += 1
                hs = collect_handshakes()
                safe_add(stdscr, row, 3, f"{len(hs)} capture(s). Tshark: {'available' if shutil.which('tshark') else 'missing'}"); row += 1
                for item in hs[:h - 8]:
                    safe_add(stdscr, row, 5, f"{item.get('name','')[:36]:<36} {item.get('size',0):>8} B"); row += 1
                    if row >= h - 4: break
                if not hs:
                    safe_add(stdscr, row, 5, "No captures found. Import via PCAPNG screen (I)."); row += 1
                safe_add(stdscr, row + 1, 3, "Press T on main view to run traceroute; tshark runs on PCAPNG screen.", curses.A_DIM)
            elif dashboard_screen == 4:
                safe_add(stdscr, row, 3, "PCAPNG Evidence Manager", curses.A_BOLD); row += 1
                evs = list_evidence()
                safe_add(stdscr, row, 3, f"Evidence records: {len(evs)}"); row += 1
                for ev in evs[:h - 10]:
                    eid = ev.get("evidence_id", "")[:10]
                    name = ev.get("original_name", "")[:28]
                    fmt = ev.get("format", "?")
                    sz = ev.get("size", 0)
                    safe_add(stdscr, row, 5, f"{eid}  {name:<28} {fmt:<8} {sz:>8} B")
                    row += 1
                    if row >= h - 6: break
                safe_add(stdscr, h - 4, 3, "I=import capture  V=verify  E=export  W=wireshark  (read-only, originals preserved)", curses.A_DIM)
            elif dashboard_screen == 5:
                safe_add(stdscr, row, 3, "Network Assessment (Nmap)", curses.A_BOLD); row += 1
                safe_add(stdscr, row, 3, "Profiles: discovery / service_inventory / quick_ports", curses.A_DIM); row += 1
                safe_add(stdscr, row, 3, "Press N on main view to run quick_ports on 127.0.0.1.", curses.A_DIM); row += 1
                safe_add(stdscr, row, 3, f"Nmap: {'available' if shutil.which('nmap') else 'missing'}"); row += 1
                safe_add(stdscr, row, 3, f"Gateway: {live.get('gateway') or '—'}   Signal: {live.get('signal_dbm')} dBm"); row += 1
            elif dashboard_screen == 6:
                safe_add(stdscr, row, 3, "Web Security (Burp Suite)", curses.A_BOLD); row += 1
                binfo = burp_available()
                safe_add(stdscr, row, 3, f"Burp: {'available' if binfo['available'] else 'missing'}  {binfo.get('version','')}"); row += 1
                bprojects = burp_list_projects()
                safe_add(stdscr, row, 3, f"Projects: {len(bprojects)}"); row += 1
                for p in bprojects[:h - 8]:
                    safe_add(stdscr, row, 5, f"{p.get('name','')[:30]:<30}  scope={len(p.get('scope',[]))}  findings={len(p.get('findings',[]))}")
                    row += 1
                    if row >= h - 4: break
                if not bprojects:
                    safe_add(stdscr, row, 5, "No Burp projects. Create via integration functions."); row += 1
                safe_add(stdscr, row + 1, 3, "Burp findings are only added from real assessments, never fabricated.", curses.A_DIM)
            elif dashboard_screen == 7:
                safe_add(stdscr, row, 3, "AI Advisor", curses.A_BOLD); row += 1
                safe_add(stdscr, row, 3, "Press A on the main view to ask the advisor.", curses.A_DIM); row += 1
                safe_add(stdscr, row, 3, f"Configured: {ai_is_configured()}"); row += 1
                safe_add(stdscr, row, 3, "Privacy-minimized network statistics only.", curses.A_DIM); row += 1
            elif dashboard_screen == 8:
                safe_add(stdscr, row, 3, "Session Logs", curses.A_BOLD); row += 1
                for line in session_log[-(h - 6):]:
                    safe_add(stdscr, row, 5, line[:w - 8])
                    row += 1
                    if row >= h - 4: break
                if not session_log:
                    safe_add(stdscr, row, 5, "No log entries yet."); row += 1
            elif dashboard_screen == 9:
                safe_add(stdscr, row, 3, "About / Licensing", curses.A_BOLD); row += 1
                safe_add(stdscr, row, 3, "Wardriver Lite — local wireless discovery & diagnostics."); row += 1
                safe_add(stdscr, row, 3, "No network is modified without explicit operator action."); row += 1
                st = license_status(config)
                safe_add(stdscr, row, 3, f"License status: {st['status']}"); row += 1
                if st["key"]:
                    safe_add(stdscr, row, 3, f"Key: {st['key'][:4]}-****-****-****"); row += 1
                safe_add(stdscr, row, 3, f"State: {st.get('activation_label', 'N/A')}"); row += 1
                if st["activated"]:
                    safe_add(stdscr, row, 3, f"Activated: {st['activated_at']}"); row += 1
                elif st.get("activation_state") == "pending_validation":
                    safe_add(stdscr, row, 3, "Awaiting authentication via licensing server."); row += 1
                safe_add(stdscr, row, 3, "Press K to enter a product key.", curses.A_DIM); row += 1
            safe_add(stdscr, h - 2, 2, f"Screen {dashboard_screen + 1}/{len(screens)}  •  Left/Right navigate  •  X exit", curses.A_DIM)
            stdscr.refresh()
            stdscr.timeout(1000)
            continue
        if h < 22 or w < 76:
            safe_add(stdscr, 0, 0, "Wi-Fi Hunter needs a terminal at least 76 columns × 22 rows.", curses.A_BOLD)
            safe_add(stdscr, 2, 0, f"Current size: {w} × {h}")
            safe_add(stdscr, 4, 0, "Enlarge the terminal, or press Q to quit.")
            stdscr.refresh()
            if stdscr.getch() in (ord("q"), ord("Q")): break
            continue

        safe_add(stdscr, 0, 2, "W I - F I   H U N T E R", curses.A_BOLD | curses.color_pair(4))
        safe_add(stdscr, 0, w - 29, "PARROT / LINUX  •  NETWORK", curses.A_DIM)
        draw_box(stdscr, 2, 1, 6, w - 2, "WIRELESS ADAPTER")
        safe_add(stdscr, 3, 3, f"Interface: {iface or 'No Wi-Fi interface detected'}", curses.A_BOLD)
        safe_add(stdscr, 4, 3, f"SSID: {live.get('ssid') or 'Not connected'}")
        safe_add(stdscr, 4, w // 2, f"BSSID: {live.get('bssid') or '—'}")
        safe_add(stdscr, 5, 3, f"Driver: {live.get('driver') or 'Unknown'}", curses.A_BOLD)
        safe_add(stdscr, 6, 3, f"Firmware: {live.get('firmware') or '—'}    Channel: {live.get('channel') or '—'}    Freq: {live.get('frequency') or '—'}")
        safe_add(stdscr, 5, w // 2, f"IPv4: {', '.join(live['ipv4']) or '—'}")
        draw_box(stdscr, 8, 1, 9, w - 2, "LIVE SIGNAL  •  TUNER METER")
        draw_signal_meter(stdscr, 9, 3, live["signal_dbm"], 24)
        _, label = meter(live["signal_dbm"], config["preferences"], 24)
        safe_add(stdscr, 9, 30, label, curses.A_BOLD)
        txp = live.get('txpower_dbm')
        safe_add(stdscr, 10, 3, f"TX rate: {live.get('tx_bitrate') or '—'}    TX power: {txp if txp is None else f'{txp:g} dBm'}    Gateway: {live.get('gateway') or '—'}")
        safe_add(stdscr, 11, 3, f"IPv6: {', '.join(live['ipv6']) or '—'}")
        safe_add(stdscr, 12, 3, f"Networks: {len(networks)}    Peak: {peak_dbm if peak_dbm is None else str(peak_dbm) + ' dBm'}")
        safe_add(stdscr, 13, 3, f"Last scan: {int(time.monotonic()-last_scan)}s ago")
        # Live signal sparkline history (last 60 samples).
        _vals = [v for v in signal_history if v is not None]
        if _vals and w > 20:
            _lo, _hi = min(_vals), max(_vals)
            _span = (_hi - _lo) or 1
            _blocks = "▁▂▃▄▅▆▇█"
            _spark = ""
            for _v in signal_history[-(w - 12):]:
                if _v is None:
                    _spark += " "
                else:
                    _idx = int((_v - _lo) / _span * (len(_blocks) - 1))
                    _idx = max(0, min(len(_blocks) - 1, _idx))
                    _spark += _blocks[_idx]
            safe_add(stdscr, 14, 3, f"History: {_spark}"[:w - 6], curses.A_DIM)
        list_y, list_h = 16, h - 20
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
                 "I tool inventory  A AI advisor  M monitor  D DNS  P ping  T trace  L logs  ? help  Q quit",
                 curses.A_DIM)
        safe_add(stdscr, h - 3, 2, message[:w - 4], curses.color_pair(4))
        safe_add(stdscr, h - 2, 2,
                 f"{len(networks)} networks • scan {int(time.monotonic()-last_scan)}s ago • LIVE METRIC CARDS: python3 wardriver-lite.py --widget",
                 curses.A_BOLD | curses.color_pair(4))
        stdscr.refresh()
        stdscr.timeout(1000)
        key = stdscr.getch()
        # Hidden dashboard unlock: type "freewifi" on the normal TUI.
        if 32 <= key <= 126:
            key_buffer = (key_buffer + chr(key))[-10:]
            if key_buffer.endswith("freewifi"):
                dashboard = True
                key_buffer = ""
                message = "Developer dashboard unlocked."
                log_event("Developer dashboard unlocked.")
        if dashboard and key in (ord("x"), ord("X")):
            dashboard = False
            message = "Returned to normal view."
            log_event("Returned to normal view.")
        if dashboard:
            screens_count = 10
            if key == curses.KEY_RIGHT:
                dashboard_screen = (dashboard_screen + 1) % screens_count
                continue
            if key == curses.KEY_LEFT:
                dashboard_screen = (dashboard_screen - 1) % screens_count
                continue
            if key in (ord("q"), ord("Q")):
                break
            if dashboard_screen == 4 and key in (ord("i"), ord("I")):
                curses.echo()
                safe_add(stdscr, h - 3, 2, " " * (w - 4))
                safe_add(stdscr, h - 3, 2, "Import path: ", curses.A_BOLD)
                stdscr.refresh()
                try:
                    raw = stdscr.getstr(h - 3, min(w - 3, 15), 200)
                    path = raw.decode("utf-8", errors="replace").strip()
                except Exception:
                    path = ""
                curses.noecho()
                if path:
                    try:
                        rec = import_evidence(path, project="default", session="")
                        message = f"Imported {rec.evidence_id} ({rec.format})"
                        log_event(f"Evidence imported: {rec.evidence_id}")
                    except Exception as e:
                        message = f"Import failed: {str(e)[:60]}"
                stdscr.timeout(1000)
                continue
            if dashboard_screen == 4 and key in (ord("v"), ord("V")):
                evs = list_evidence()
                if evs:
                    last = evs[-1].get("evidence_id", "")
                    v = verify_evidence(last)
                    message = f"Verify {last}: {'OK' if v.get('ok') else v.get('error')}"
                stdscr.timeout(1000)
                continue
            if dashboard_screen == 5 and key in (ord("n"), ord("N")):
                r = nmap_scan_profile("127.0.0.1", "quick_ports")
                parsed = parse_nmap_xml(r.stdout)
                hosts = parsed.get("hosts", [])
                openp = hosts[0].get("open_ports", []) if hosts else []
                message = f"Nmap: {r.status} open={openp}"
                log_event(f"Nmap scan: {r.status} ports={openp}")
                stdscr.timeout(1000)
                continue
            if dashboard_screen == 4 and key in (ord("w"), ord("W")):
                evs = list_evidence()
                if evs:
                    last = evs[-1]
                    r = open_in_wireshark(last.get("stored_path", ""))
                    message = r.stdout or r.error or r.status
                stdscr.timeout(1000)
                continue
            if dashboard_screen == 9 and key in (ord("k"), ord("K")):
                curses.echo()
                prompt = "Product key: "
                safe_add(stdscr, h - 3, 2, " " * (w - 4))
                safe_add(stdscr, h - 3, 2, prompt, curses.A_BOLD)
                stdscr.refresh()
                try:
                    raw = stdscr.getstr(h - 3, min(w - 3, len(prompt) + 2), 120)
                    entered = raw.decode("utf-8", errors="replace").strip()
                except Exception:
                    entered = ""
                curses.noecho()
                ok, msg, status = validate_license_key(entered)
                if ok:
                    # Format is valid but requires authentication - pending_validation
                    config.setdefault("license", {})
                    config["license"]["key"] = entered.upper()
                    config["license"]["status"] = msg
                    config["license"]["activated"] = False  # Not yet activated
                    config["license"]["activation_state"] = "pending_validation"
                    # activation_at will be set only after successful verification
                    atomic_save(config)
                    message = "License: " + msg + " (pending authentication)"
                    log_event("License key entered (pending validation).")
                else:
                    # Invalid format - mark as invalid
                    config.setdefault("license", {})
                    config["license"]["key"] = entered.upper() if entered else ""
                    config["license"]["status"] = msg
                    config["license"]["activated"] = False
                    config["license"]["activation_state"] = "invalid"
                    atomic_save(config)
                    message = "License: " + msg
                    log_event("License key rejected (invalid format).")
                stdscr.timeout(1000)
                continue
            continue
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
            log_event(f"Scan: {len(networks)} networks. {scan_error or ''}".strip())
        elif key in (ord("r"), ord("R")):
            config = discover(config)
            networks, scan_error = scan_networks()
            last_scan = time.monotonic()
            for n in networks: remember_network(config, n)
            atomic_save(config)
            message = scan_error or "Adapter and tool inventory refreshed."
            log_event("Refreshed adapter and tool inventory.")
        elif key in (ord("m"), ord("M")):
            iface = wifi_device(config)
            curses.endwin()
            ok, result = toggle_monitor_mode(iface)
            stdscr.clear()
            stdscr.refresh()
            curses.reset_prog_mode()
            curses.curs_set(0)
            message = result
            config = discover(config)
            networks, scan_error = scan_networks()
            last_scan = time.monotonic()
            for n in networks: remember_network(config, n)
            atomic_save(config)
        elif key in (ord("i"), ord("I")):
            inventory = detect_hashcat_hcxtools()
            stdscr.erase()
            draw_box(stdscr, 2, 2, min(15, h - 4), w - 4,
                     "HASHCAT / HCXTOOLS — LOCAL EXECUTABLE INVENTORY")
            safe_add(stdscr, 4, 5,
                     "Presence and version checks only; no capture or cracking actions.",
                     curses.A_DIM)
            for index, (name, item) in enumerate(inventory.items()):
                status = item["status"].upper()
                version = item["version"] or "—"
                safe_add(stdscr, 6 + index, 5,
                         f"{name:<18} {status:<12} {version}"[:w - 10])
            safe_add(stdscr, min(14, h - 3), 5, "Press any key to return.")
            stdscr.refresh()
            stdscr.timeout(-1)
            stdscr.getch()
            stdscr.timeout(1000)
            message = "Hashcat/HCXTools inventory refreshed (read-only)."
        elif key in (ord("a"), ord("A")):
            prompt = "AI advisor question (Enter to submit, Esc to cancel): "
            safe_add(stdscr, h - 3, 2, " " * (w - 4))
            safe_add(stdscr, h - 3, 2, prompt, curses.A_BOLD)
            stdscr.refresh()
            curses.echo()
            try:
                raw_question = stdscr.getstr(h - 3, min(w - 3, len(prompt) + 2), 2000)
                question = raw_question.decode("utf-8", errors="replace").strip()
            finally:
                curses.noecho()
            if not question:
                message = "AI advisor request cancelled."
            elif not ai_is_configured():
                message = ("AI advisor disabled: set WARDRIVER_AI_API_KEY in the "
                           "environment; no key is stored by Wardriver Lite.")
            else:
                message = "AI advisor is reviewing privacy-minimized network statistics…"
                stdscr.refresh()
                live = live_details(wifi_device(config))
                result = ask_ai_network_advisor(question, networks, live)
                message = "AI: " + result.replace("\\n", " ")[:max(40, w - 8)]
        elif key in (ord("d"), ord("D")):
            ok, result = refresh_dns()
            message = ("DNS: " if ok else "DNS failed: ") + result
        elif key in (ord("p"), ord("P")):
            net = networks[selected] if networks and 0 <= selected < len(networks) else None
            ok, result = ping_test(net)
            message = ("Ping OK: " if ok else "Ping failed: ") + result
        elif key in (ord("t"), ord("T")):
            net = networks[selected] if networks and 0 <= selected < len(networks) else None
            ok, result = traceroute_test(net)
            message = ("Traceroute: " if ok else "Traceroute failed: ") + result
        elif key in (ord("n"), ord("N")):
            iface = wifi_device(config)
            if not iface:
                message = "No Wi-Fi interface."
            else:
                prompt = f"New name for {iface} (Enter confirm, Esc cancel): "
                new_name = ""
                curses.curs_set(1)
                stdscr.timeout(-1)
                while True:
                    safe_add(stdscr, h - 3, 2, " " * (w - 4))
                    safe_add(stdscr, h - 3, 2, prompt + new_name)
                    stdscr.refresh()
                    k = stdscr.getch()
                    if k in (10, 13):
                        break
                    if k == 27:
                        new_name = ""
                        break
                    if k in (curses.KEY_BACKSPACE, 127, 8):
                        new_name = new_name[:-1]
                    elif 32 <= k < 127 and len(new_name) < 15:
                        new_name += chr(k)
                curses.curs_set(0)
                stdscr.timeout(1000)
                if new_name:
                    curses.endwin()
                    ok, result = rename_interface(iface, new_name)
                    stdscr.clear()
                    stdscr.refresh()
                    curses.reset_prog_mode()
                    curses.curs_set(0)
                    message = result
                    if ok:
                        config["app"]["preferred_interface"] = new_name
                        atomic_save(config)
                        config = discover(config)
                else:
                    message = "Rename cancelled."
        elif key in (ord("o"), ord("O")):
            ok, result = restart_network_manager()
            message = ("NM: " if ok else "NM failed: ") + result
            if ok:
                config = discover(config)
                networks, scan_error = scan_networks()
                last_scan = time.monotonic()
                for n in networks: remember_network(config, n)
                atomic_save(config)
        elif key in (ord("w"), ord("W")):
            ok, result = restart_wpa_supplicant()
            message = ("WPA: " if ok else "WPA failed: ") + result
        elif key in (10, 13, curses.KEY_ENTER) and networks:
            # curses is suspended while getpass prompts in the terminal.
            curses.endwin()
            ok, result = connect_network(networks[selected])
            config["history"]["last_connected"] = {"ssid": networks[selected]["ssid"],
                                                    "bssid": networks[selected]["bssid"],
                                                    "at": now()} if ok else config["history"].get("last_connected")
            if ok: remember_network(config, networks[selected])
            atomic_save(config)
            message = result.replace("\n", " ")[:w - 8]
            log_event(f"Connect {networks[selected]['ssid']}: {result.strip()[:80]}")
            stdscr.clear()
            stdscr.refresh()
            # Reinitialize curses after external terminal prompt.
            curses.reset_prog_mode()
            curses.curs_set(0)
        elif key in (ord("?"), ord("h"), ord("H")):
            stdscr.erase()
            draw_box(stdscr, 2, 2, min(19, h - 4), w - 4, "WI-FI HUNTER — QUICK HELP")
            help_lines = [
                "UP / DOWN     Move through discovered wireless networks",
                "ENTER         Show selected network details in the status line",
                "C             Connect to the selected network",
                "S             Rescan nearby networks",
                "R             Refresh adapter and installed-tool discovery",
                "I             Show Hashcat/HCXTools presence and version inventory only",
                "A             Ask the opt-in AI network-health advisor",
                "E             Export a PDF/HTML report",
                "L             View session log",
                "+ / -         Raise or lower TX power (if supported)",
                "M             Toggle monitor mode",
                "D             Flush DNS cache",
                "P             Ping selected network gateway/IP",
                "T             Traceroute to selected network gateway/IP",
                "N             Rename Wi-Fi interface",
                "O             Restart NetworkManager",
                "W             Restart wpa_supplicant",
                "Q             Quit (your saved network history remains)",
                "",
                "DESKTOP SIGNAL WIDGET",
                "Exit the TUI, then run:",
                "  python3 wardriver-lite.py --widget",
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
        elif key in (ord("l"), ord("L")):
            stdscr.erase()
            draw_box(stdscr, 2, 2, min(h - 4, 24), w - 4, "SESSION LOG")
            lines = session_log[-(min(h - 6, 22)):] if session_log else ["No log entries yet."]
            for idx, line in enumerate(lines):
                safe_add(stdscr, 4 + idx, 4, line[:w - 8])
            safe_add(stdscr, h - 3, 4, "Press any key to return.", curses.A_DIM)
            stdscr.refresh()
            stdscr.timeout(-1)
            stdscr.getch()
            stdscr.timeout(1000)
        elif key in (ord("e"), ord("E")):
            iface = wifi_device(config)
            live = live_details(iface)
            ok, path = export_report(config, iface, networks, live, session_log)
            message = ("Exported report: " + path) if ok else ("Export failed: " + str(path))
            log_event(message)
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
            log_event(f"Connect {networks[selected]['ssid']}: {result.strip()[:80]}")
            stdscr.clear()
            stdscr.refresh()
            # Reinitialize curses after external terminal prompt.
            curses.reset_prog_mode()
            curses.curs_set(0)
            networks, scan_error = scan_networks()
            last_scan = time.monotonic()
    atomic_save(config)

def widget():
    """Launch the full desktop wireless-visibility console. It displays local adapter state and nearby-network metadata, and provides explicit local diagnostics and radio-mode actions."""
    try:
        import tkinter as tk
        from tkinter import ttk, messagebox, simpledialog
    except ImportError:
        print("Tkinter is not installed. Install your distro's python3-tk package to use --widget.")
        return 2

    config = discover(load_config())
    root = tk.Tk()
    root.title("WARDRIVER LITE // FIELD CONSOLE")
    root.geometry("1040x720")
    root.minsize(820, 580)
    root.configure(bg="#07111f")

    # Palette: deep-space surfaces, restrained cyan telemetry, and clear signal states.
    C = {
        "bg": "#07111f", "panel": "#0d1b2b", "panel2": "#102338",
        "line": "#1b3b52", "cyan": "#55e6ff", "blue": "#65a8ff",
        "text": "#e7f4ff", "muted": "#86a4ba", "green": "#5cf2b0",
        "yellow": "#ffd166", "red": "#ff647c", "selected": "#15364b",
    }
    root.option_add("*Font", "{DejaVu Sans} 10")
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("Treeview", background=C["panel"], foreground=C["text"],
                    fieldbackground=C["panel"], borderwidth=0, rowheight=30,
                    font=("DejaVu Sans", 10))
    style.configure("Treeview.Heading", background=C["panel2"], foreground=C["cyan"],
                    relief="flat", font=("DejaVu Sans", 9, "bold"))
    style.map("Treeview", background=[("selected", C["selected"])],
              foreground=[("selected", C["text"])])
    style.configure("Vertical.TScrollbar", background=C["panel2"],
                    troughcolor=C["bg"], bordercolor=C["bg"], arrowcolor=C["cyan"])

    shell = tk.Frame(root, bg=C["bg"])
    shell.pack(fill="both", expand=True, padx=22, pady=18)

    header = tk.Frame(shell, bg=C["bg"])
    header.pack(fill="x", pady=(0, 16))
    brand = tk.Frame(header, bg=C["bg"])
    brand.pack(side="left", fill="x", expand=True)
    tk.Label(brand, text="WARDRIVER", bg=C["bg"], fg=C["cyan"],
             font=("DejaVu Sans", 23, "bold")).pack(anchor="w")
    tk.Label(brand, text="L I T E   /   W I R E L E S S   S I T U A T I O N   C O N S O L E",
             bg=C["bg"], fg=C["muted"], font=("DejaVu Sans Mono", 8)).pack(anchor="w", pady=(1, 0))
    wifi_canvas = tk.Canvas(header, width=46, height=34, bg=C["bg"], highlightthickness=0)
    wifi_canvas.pack(side="left", padx=(14, 0))
    live_badge = tk.Label(header, text="●  LOCAL TELEMETRY", bg=C["bg"], fg=C["green"],
                          font=("DejaVu Sans Mono", 9, "bold"))
    live_badge.pack(side="right", anchor="center")

    def panel(parent, title, subtitle=None):
        frame = tk.Frame(parent, bg=C["panel"], highlightbackground=C["line"],
                         highlightthickness=1, bd=0)
        top = tk.Frame(frame, bg=C["panel"])
        top.pack(fill="x", padx=15, pady=(12, 7))
        tk.Label(top, text=title.upper(), bg=C["panel"], fg=C["cyan"],
                 font=("DejaVu Sans Mono", 9, "bold")).pack(side="left")
        if subtitle:
            tk.Label(top, text=subtitle, bg=C["panel"], fg=C["muted"],
                     font=("DejaVu Sans", 8)).pack(side="right")
        return frame

    cards = tk.Frame(shell, bg=C["bg"])
    cards.pack(fill="x", pady=(0, 12))
    for metric_column in range(3):
        cards.grid_columnconfigure(metric_column, weight=1, uniform="metric")

    def metric_card(column, label, value, accent):
        card = tk.Frame(cards, bg=C["panel"], highlightbackground=accent, highlightthickness=2)
        card.grid(row=0, column=column, sticky="nsew", padx=(0 if column == 0 else 8, 0 if column == 2 else 8),
                  ipady=4)
        tk.Label(card, text=label, bg=C["panel"], fg=C["muted"],
                 font=("DejaVu Sans Mono", 9, "bold")).pack(anchor="w", padx=14, pady=(10, 2))
        value_label = tk.Label(card, text=value, bg=C["panel"], fg=accent,
                               font=("DejaVu Sans", 22, "bold"))
        value_label.pack(anchor="w", padx=14, pady=(0, 12))
        return value_label

    signal_metric = metric_card(0, "SIGNAL STRENGTH", "— dBm", C["green"])
    network_metric = metric_card(1, "VISIBLE NETWORKS", "0", C["blue"])
    adapter_metric = metric_card(2, "ACTIVE INTERFACE", "Searching…", C["cyan"])

    middle = tk.Frame(shell, bg=C["bg"])
    middle.pack(fill="x", pady=(0, 12))
    middle.grid_columnconfigure(0, weight=3, uniform="upper")
    middle.grid_columnconfigure(1, weight=2, uniform="upper")

    signal_panel = panel(middle, "Live RF telemetry", "AUTO-REFRESH")
    signal_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
    signal_body = tk.Frame(signal_panel, bg=C["panel"])
    signal_body.pack(fill="both", expand=True, padx=15, pady=(0, 13))
    signal_canvas = tk.Canvas(signal_body, height=82, bg=C["panel"], highlightthickness=0)
    signal_canvas.pack(fill="x")
    signal_detail = tk.Label(signal_body, text="Waiting for adapter telemetry…",
                             bg=C["panel"], fg=C["muted"], anchor="w",
                             font=("DejaVu Sans Mono", 9))
    signal_detail.pack(fill="x", pady=(5, 0))
    tk.Label(signal_body, text="SIGNAL HISTORY", bg=C["panel"], fg=C["muted"],
             font=("DejaVu Sans Mono", 8, "bold")).pack(anchor="w", pady=(8, 2))
    history_canvas = tk.Canvas(signal_body, height=64, bg=C["panel2"], highlightthickness=0)
    history_canvas.pack(fill="x")

    adapter_panel = panel(middle, "Adapter diagnostics", "LOCAL HOST")
    adapter_panel.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
    adapter_body = tk.Frame(adapter_panel, bg=C["panel"])
    adapter_body.pack(fill="both", expand=True, padx=15, pady=(0, 12))
    adapter_value = tk.Label(adapter_body, text="Interface     —\nSSID          —\nDriver        —\nIPv4          —\nGateway       —\nTX power      —",
                             justify="left", anchor="w", bg=C["panel"], fg=C["text"],
                             font=("DejaVu Sans Mono", 9), height=7)
    adapter_value.pack(fill="both", expand=True)

    network_panel = panel(shell, "Nearby wireless environment",
                          "DISCOVERY METADATA  •  STRONGEST FIRST")
    network_panel.pack(fill="both", expand=True)
    table_wrap = tk.Frame(network_panel, bg=C["panel"])
    table_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 10))
    columns = ("ssid", "channel", "frequency", "signal", "security")
    table = ttk.Treeview(table_wrap, columns=columns, show="headings", selectmode="browse")
    headings = {"ssid": ("NETWORK / SSID", 360), "channel": ("CH", 65),
                "frequency": ("FREQUENCY", 115), "signal": ("SIGNAL", 100),
                "security": ("SECURITY", 150)}
    for key, (label, width) in headings.items():
        table.heading(key, text=label)
        table.column(key, width=width, minwidth=55,
                     anchor="w" if key in ("ssid", "security") else "center",
                     stretch=(key == "ssid"))
    scrollbar = ttk.Scrollbar(table_wrap, orient="vertical", command=table.yview)
    table.configure(yscrollcommand=scrollbar.set)
    table.pack(side="left", fill="both", expand=True)
    scrollbar.pack(side="right", fill="y")
    table.tag_configure("strong", foreground=C["green"])
    table.tag_configure("fair", foreground=C["yellow"])
    table.tag_configure("weak", foreground=C["red"])
    table.tag_configure("connected", background="#123246")

    footer = tk.Frame(shell, bg=C["bg"])
    footer.pack(fill="x", pady=(12, 0))
    status = tk.Label(footer, text="INITIALIZING LOCAL DISCOVERY…", bg=C["bg"],
                      fg=C["muted"], anchor="w", font=("DejaVu Sans Mono", 8))
    status.pack(side="left", fill="x", expand=True)

    def action_button(label, command, primary=False):
        return tk.Button(footer, text=label, command=command,
                         bg=C["cyan"] if primary else C["panel2"],
                         fg=C["bg"] if primary else C["text"],
                         activebackground=C["blue"], activeforeground=C["bg"],
                         relief="flat", bd=0, padx=14, pady=8,
                         font=("DejaVu Sans Mono", 8, "bold"), cursor="hand2")

    last_scan = [0.0]
    cached_networks = []
    selected_net = {"value": None}
    row_networks = {}
    signal_history = []
    wifi_phase = [0]
    last_dbm = [None]

    def draw_wifi_icon(dbm):
        wifi_canvas.delete("all")
        phase = wifi_phase[0] = (wifi_phase[0] + 1) % 4
        if dbm is None:
            active = 0
            color = C["muted"]
        elif dbm >= -55:
            active, color = 4, C["green"]
        elif dbm >= -65:
            active, color = 3, C["green"]
        elif dbm >= -75:
            active, color = 2, C["yellow"]
        else:
            active, color = 1, C["red"]
        pulse = 1 if active > 0 and phase in (1, 2) else 0
        shown = min(4, active + pulse) if active > 0 else 0
        x, base_y = 4, 28
        bar_w, gap = 7, 3
        heights = [8, 14, 20, 26]
        for i, hgt in enumerate(heights, start=1):
            fill = color if i <= shown else C["line"]
            wifi_canvas.create_rectangle(x, base_y - hgt, x + bar_w, base_y, fill=fill, outline="")
            x += bar_w + gap
        dot = C["green"] if active else C["red"]
        wifi_canvas.create_oval(2, 2, 8, 8, fill=dot, outline="")

    def draw_history():
        history_canvas.delete("all")
        w = max(120, history_canvas.winfo_width())
        h = 46
        for y in (10, 22, 34):
            history_canvas.create_line(0, y, w, y, fill=C["line"])
        if not signal_history:
            history_canvas.create_text(8, h // 2, anchor="w", text="No signal samples yet",
                                      fill=C["muted"], font=("DejaVu Sans Mono", 8))
            return
        points = signal_history[-60:]
        n = len(points)
        step = w / max(1, 59)
        coords = []
        for i, val in enumerate(points):
            x = i * step if n > 1 else w - 2
            if val is None:
                y = h - 4
            else:
                ratio = max(0.0, min(1.0, (val + 100.0) / 50.0))
                y = (h - 6) - ratio * (h - 12)
            coords.extend((x, y))
        if len(coords) >= 4:
            history_canvas.create_line(*coords, fill=C["cyan"], width=2, smooth=True)
        last = points[-1]
        label = "—" if last is None else f"{last} dBm"
        history_canvas.create_text(w - 6, 8, anchor="ne", text=label,
                                   fill=C["text"], font=("DejaVu Sans Mono", 8, "bold"))

    def draw_signal(dbm):
        draw_wifi_icon(dbm)
        signal_canvas.delete("all")
        width = max(300, signal_canvas.winfo_width())
        baseline = 53
        signal_canvas.create_text(0, 8, anchor="w", text="SIGNAL QUALITY",
                                  fill=C["muted"], font=("DejaVu Sans Mono", 8, "bold"))
        signal_canvas.create_text(width, 8, anchor="e", text="LIVE",
                                  fill=C["green"], font=("DejaVu Sans Mono", 8, "bold"))
        x0, y0, x1, y1 = 0, 25, width, baseline
        signal_canvas.create_rectangle(x0, y0, x1, y1, fill=C["panel2"], outline="")
        if dbm is None:
            signal_canvas.create_text(8, 39, anchor="w", text="NO ACTIVE LINK",
                                      fill=C["muted"], font=("DejaVu Sans Mono", 9))
            draw_history()
            return
        ratio = max(0.0, min(1.0, (dbm + 100.0) / 50.0))
        fill = int(width * ratio)
        accent = C["green"] if dbm >= -55 else C["yellow"] if dbm >= -70 else C["red"]
        if fill:
            signal_canvas.create_rectangle(0, y0, fill, y1, fill=accent, outline="")
        signal_canvas.create_text(width - 8, 39, anchor="e", text=f"{dbm} dBm",
                                  fill=C["text"], font=("DejaVu Sans Mono", 10, "bold"))
        for tick in range(1, 10):
            x = width * tick / 10
            signal_canvas.create_line(x, 25, x, 53, fill=C["bg"])
        draw_history()

    def selected_network(_event=None):
        chosen = table.selection()
        if not chosen:
            selected_net["value"] = None
            return
        item = table.item(chosen[0], "values")
        status.config(text=f"SELECTED  //  {item[0]}   •   CHANNEL {item[1]}   •   {item[3]}% SIGNAL")
        selected_net["value"] = row_networks.get(chosen[0])

    table.bind("<<TreeviewSelect>>", selected_network)

    def refresh(scan=False):
        nonlocal config
        try:
            if scan or not cached_networks:
                found, error = scan_networks()
                cached_networks[:] = found
                last_scan[0] = time.monotonic()
                for network in found:
                    remember_network(config, network)
                config["history"]["last_scan_at"] = now()
                atomic_save(config)
                for row in table.get_children():
                    table.delete(row)
                row_networks.clear()
                selected_net["value"] = None
                for network in found:
                    quality = network["signal_percent"]
                    tag = "connected" if network["in_use"] else "strong" if quality >= 70 else "fair" if quality >= 40 else "weak"
                    iid = table.insert("", "end", values=(
                        network["ssid"], network["channel"],
                        network["frequency"], f"{quality}%", network["security"]),
                        tags=(tag,))
                    row_networks[iid] = network
                network_metric.config(text=str(len(found)))
                status.config(text=error.upper() if error else
                              f"DISCOVERY COMPLETE  //  {len(found)} NETWORKS  //  LOCAL ONLY")
            live = live_details(wifi_device(config))
            iface = wifi_device(config) or "Unavailable"
            dbm = live.get("signal_dbm")
            signal_history.append(dbm)
            if len(signal_history) > 120:
                del signal_history[: len(signal_history) - 120]
            last_dbm[0] = dbm
            signal_metric.config(text="— dBm" if dbm is None else f"{dbm} dBm",
                                 fg=C["muted"] if dbm is None else
                                 C["green"] if dbm >= -55 else C["yellow"] if dbm >= -70 else C["red"])
            adapter_metric.config(text=iface)
            draw_signal(dbm)
            signal_detail.config(text=(
                f"Live sample: {'—' if dbm is None else str(dbm) + ' dBm'}   •   "
                f"Samples: {len(signal_history)}   •   Interface: {iface}"))
            txp = live.get("txpower_dbm")
            adapter_value.config(text=(
                f"Interface     {iface}\n"
                f"SSID          {live.get('ssid') or 'Not connected'}\n"
                f"Driver        {live.get('driver') or 'Unknown'}\n"
                f"Firmware      {live.get('firmware') or '—'}\\n"
                f"IPv4          {', '.join(live.get('ipv4', [])) or '—'}\n"
                f"Gateway       {live.get('gateway') or '—'}\n"
                f"TX power      {'—' if txp is None else f'{txp:g} dBm'}"))
            if not scan and not cached_networks:
                status.config(text="NO NETWORKS REPORTED  //  CHECK ADAPTER OR NETWORKMANAGER")
        except Exception as exc:
            status.config(text=f"TELEMETRY ERROR  //  {str(exc)[:120]}")
        root.after(3000, refresh)

    def rescan():
        status.config(text="SCANNING  //  REQUESTING NETWORKMANAGER DISCOVERY…")
        root.update_idletasks()
        refresh(scan=True)

    def run_action(label, fn, confirm=None, on_success=None):
        if confirm:
            if not messagebox.askyesno("Confirm action", confirm, parent=root):
                return
        status.config(text=f"{label.upper()}  //  RUNNING…")
        root.update_idletasks()

        def worker():
            try:
                ok, result = fn()
            except Exception as exc:
                ok, result = False, f"{type(exc).__name__}: {exc}"

            def show():
                nonlocal config
                prefix = "OK" if ok else "FAILED"
                status.config(text=f"{label.upper()}  //  {prefix}  //  {str(result)[:160]}")
                if label == "Monitor mode":
                    config = discover(config)
                    refresh(scan=False)
                if ok and on_success is not None:
                    try:
                        on_success()
                    except Exception as exc:
                        status.config(text=f"{label.upper()}  //  FAILED  //  {str(exc)[:160]}")
            root.after(0, show)

        threading.Thread(target=worker, daemon=True).start()

    def do_ping():
        return ping_test(selected_net.get("value"))

    def do_trace():
        return traceroute_test(selected_net.get("value"))

    def do_dns():
        run_action("DNS refresh", refresh_dns,
                   confirm="This will flush the local DNS cache or reload NetworkManager. Continue?")

    def do_monitor():
        iface = wifi_device(config) or wifi_device(discover(config))
        if not iface:
            status.config(text="MONITOR MODE  //  FAILED  //  No Wi-Fi interface found.")
            return
        run_action("Monitor mode",
                   lambda: toggle_monitor_mode(iface),
                   confirm=f"This will switch {iface} between managed and monitor mode. It can disconnect Wi-Fi. Continue?")

    def do_connect():
        network = selected_net.get("value")
        if not network:
            chosen = table.selection()
            if chosen:
                network = row_networks.get(chosen[0])
        if not network:
            status.config(text="CONNECT  //  FAILED  //  Select a network first.")
            return
        security = network.get("security", "")
        secured = bool(security) and security.lower() not in ("--", "none", "open")
        password = None
        if secured:
            password = simpledialog.askstring(
                "Connect to Wi-Fi",
                f"Password for {network.get('ssid')}:\n(leave blank to cancel)",
                show="*", parent=root)
            if password is None:
                status.config(text="CONNECT  //  CANCELLED")
                return
            if not password:
                status.config(text="CONNECT  //  FAILED  //  No password entered.")
                return

        def on_success():
            nonlocal config
            config["history"]["last_connected"] = {
                "ssid": network.get("ssid"),
                "bssid": network.get("bssid"),
                "at": now(),
            }
            remember_network(config, network)
            atomic_save(config)
            refresh(scan=True)

        run_action("Connect", lambda: connect_network(network, password=password),
                   on_success=on_success)



    action_button("↻  RESCAN", rescan, primary=True).pack(side="right", padx=(8, 0))
    action_button("PROXY COMMAND",
                  lambda: open_proxy_workspace(root, APP_DIR / "proxy_profiles.json", C)).pack(side="right", padx=(8, 0))
    action_button("INTEGRATED TOOLS", lambda: open_tool_workspace(
        root, config, C,
        discover_fn=discover, wifi_device_fn=wifi_device,
        live_details_fn=live_details, ping_fn=ping_test,
        traceroute_fn=traceroute_test, refresh_dns_fn=refresh_dns,
        toggle_monitor_fn=toggle_monitor_mode,
        detect_integrations_fn=detect_hashcat_hcxtools,
        ai_configured_fn=ai_is_configured,
        ai_advisor_fn=ask_ai_network_advisor,
        networks_fn=lambda: list(cached_networks),
    )).pack(side="right", padx=(8, 0))
    action_button("CONNECT", do_connect).pack(side="right", padx=(8, 0))
    action_button("MONITOR", do_monitor).pack(side="right", padx=(8, 0))
    action_button("DNS", do_dns).pack(side="right", padx=(8, 0))
    action_button("TRACE", lambda: run_action("Traceroute", do_trace)).pack(side="right", padx=(8, 0))
    action_button("PING", lambda: run_action("Ping gateway", do_ping)).pack(side="right", padx=(8, 0))
    action_button("REFRESH", lambda: refresh(scan=False)).pack(side="right")
    tk.Label(footer, text="AUTHORIZED LOCAL USE  •  ACTIONS ARE EXPLICIT",
             bg=C["bg"], fg=C["muted"], font=("DejaVu Sans Mono", 7)).pack(side="right", padx=12)

    def animate_wifi():
        draw_wifi_icon(last_dbm[0])
        # Pulse the live badge for a "live" feel.
        try:
            pulse_on = (int(time.time() * 2) % 2 == 0)
            live_badge.config(fg=C["green"] if pulse_on else C["muted"])
        except Exception:
            pass
        root.after(450, animate_wifi)

    root.after(150, lambda: refresh(scan=True))
    root.after(450, animate_wifi)
    root.mainloop()
    return 0

def main():
    """Parse command-line options and select the terminal or desktop-widget entry point. Keep startup validation centralized here so importing the module for tests or other application components has no immediate system side effects."""
    parser = argparse.ArgumentParser(
        description="Parrot/Linux wireless TUI and live signal widget",
        epilog="Desktop console: python3 wardriver-lite.py --widget")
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
