#!/usr/bin/env python3
"""Wardriver Lite desktop control center.

Read-only discovery is the default. Network-changing actions are explicit,
visible, and limited to the local machine and networks the user administers.
"""
from __future__ import annotations

import json
import queue
import shutil
import subprocess
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime


BG = "#0b1220"
PANEL = "#111d2e"
PANEL2 = "#17263a"
TEXT = "#e5edf7"
MUTED = "#91a4bb"
CYAN = "#67e8f9"
GREEN = "#4ade80"
AMBER = "#fbbf24"
RED = "#fb7185"

TOOLS = {
    "Network foundation": ["nmcli", "iw", "ip", "rfkill", "iwconfig", "ifconfig"],
    "Wireless analysis (inventory only)": ["airmon-ng", "airodump-ng", "aircrack-ng", "wash", "reaver", "bully", "wifite"],
    "Packet and network visibility": ["tshark", "tcpdump", "wireshark", "kismet", "nmap"],
    "Web assessment (inventory only)": ["burpsuite", "burp", "nikto", "nuclei"],
}


def command(args, timeout=12):
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=timeout,
                           check=False, env={**__import__("os").environ, "LC_ALL": "C"})
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


class WardriverGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("WARDRIVER LITE  |  Wireless Intelligence")
        self.root.geometry("1180x780")
        self.root.minsize(940, 640)
        self.root.configure(bg=BG)
        self.events = queue.Queue()
        self.networks = []
        self.interfaces = []
        self.current_iface = None
        self.last_scan = "Not scanned"
        self._style()
        self._layout()
        self.refresh_all()
        self.root.after(150, self._drain_events)
        self.root.after(5000, self._periodic_refresh)

    def _style(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=TEXT, fieldbackground=PANEL,
                        bordercolor=PANEL2, font=("DejaVu Sans", 10))
        style.configure("TFrame", background=BG)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Muted.TLabel", background=BG, foreground=MUTED)
        style.configure("Title.TLabel", background=BG, foreground=CYAN,
                        font=("DejaVu Sans", 18, "bold"))
        style.configure("Metric.TLabel", background=PANEL, foreground=TEXT,
                        font=("DejaVu Sans", 19, "bold"))
        style.configure("MetricName.TLabel", background=PANEL, foreground=MUTED)
        style.configure("TButton", background=PANEL2, foreground=TEXT, padding=(12, 8))
        style.map("TButton", background=[("active", "#24415c")])
        style.configure("Accent.TButton", background="#075985", foreground="white")
        style.configure("Treeview", background=PANEL, foreground=TEXT,
                        fieldbackground=PANEL, rowheight=29, borderwidth=0)
        style.configure("Treeview.Heading", background=PANEL2, foreground=CYAN,
                        font=("DejaVu Sans", 9, "bold"))
        style.map("Treeview", background=[("selected", "#164e63")])
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL2, foreground=MUTED,
                        padding=(18, 10))
        style.map("TNotebook.Tab", background=[("selected", "#164e63")],
                  foreground=[("selected", "white")])

    def _layout(self):
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=24, pady=(18, 12))
        tk.Label(header, text="WARDRIVER LITE", bg=BG, fg=CYAN,
                 font=("DejaVu Sans", 19, "bold")).pack(side="left")
        tk.Label(header, text="WIRELESS DISCOVERY  /  SIGNAL INTELLIGENCE",
                 bg=BG, fg=MUTED, font=("DejaVu Sans", 9)).pack(side="left", padx=18, pady=(8, 0))
        self.status = tk.StringVar(value="Initializing local adapter discovery…")
        tk.Label(header, textvariable=self.status, bg=BG, fg=GREEN,
                 font=("DejaVu Sans", 9)).pack(side="right", pady=(8, 0))

        self.tabs = ttk.Notebook(self.root)
        self.tabs.pack(fill="both", expand=True, padx=20, pady=(0, 16))
        self.overview = ttk.Frame(self.tabs)
        self.network_tab = ttk.Frame(self.tabs)
        self.diagnostics_tab = ttk.Frame(self.tabs)
        self.tools_tab = ttk.Frame(self.tabs)
        self.settings_tab = ttk.Frame(self.tabs)
        for frame, title in ((self.overview, "Overview"), (self.network_tab, "Networks"),
                             (self.diagnostics_tab, "Diagnostics"), (self.tools_tab, "Tool inventory"),
                             (self.settings_tab, "System")):
            self.tabs.add(frame, text=title)
        self._build_overview()
        self._build_networks()
        self._build_diagnostics()
        self._build_tools()
        self._build_system()

        footer = tk.Frame(self.root, bg=BG)
        footer.pack(fill="x", padx=24, pady=(0, 12))
        tk.Label(footer, text="Authorized network administration only  •  Local adapter operations",
                 bg=BG, fg=MUTED, font=("DejaVu Sans", 8)).pack(side="left")
        self.footer_time = tk.StringVar(value="")
        tk.Label(footer, textvariable=self.footer_time, bg=BG, fg=MUTED,
                 font=("DejaVu Sans", 8)).pack(side="right")

    def _metric(self, parent, title, variable):
        card = tk.Frame(parent, bg=PANEL, padx=18, pady=15,
                        highlightbackground=PANEL2, highlightthickness=1)
        tk.Label(card, text=title.upper(), bg=PANEL, fg=MUTED,
                 font=("DejaVu Sans", 8, "bold")).pack(anchor="w")
        tk.Label(card, textvariable=variable, bg=PANEL, fg=TEXT,
                 font=("DejaVu Sans", 20, "bold")).pack(anchor="w", pady=(7, 0))
        return card

    def _build_overview(self):
        frame = self.overview
        tk.Label(frame, text="Network command center", bg=BG, fg=TEXT,
                 font=("DejaVu Sans", 17, "bold")).pack(anchor="w", padx=20, pady=(20, 4))
        tk.Label(frame, text="Live local wireless status and nearby network visibility.",
                 bg=BG, fg=MUTED).pack(anchor="w", padx=20, pady=(0, 16))
        row = tk.Frame(frame, bg=BG)
        row.pack(fill="x", padx=20)
        self.metric_iface = tk.StringVar(value="—")
        self.metric_networks = tk.StringVar(value="—")
        self.metric_signal = tk.StringVar(value="—")
        self.metric_tools = tk.StringVar(value="—")
        for title, var in (("Wi-Fi interface", self.metric_iface),
                           ("Networks found", self.metric_networks),
                           ("Signal strength", self.metric_signal),
                           ("Tools detected", self.metric_tools)):
            self._metric(row, title, var).pack(side="left", fill="x", expand=True, padx=(0, 10))
        body = tk.Frame(frame, bg=BG)
        body.pack(fill="both", expand=True, padx=20, pady=18)
        left = tk.Frame(body, bg=PANEL, padx=18, pady=16)
        left.pack(side="left", fill="both", expand=True, padx=(0, 10))
        tk.Label(left, text="ACTIVE CONNECTION", bg=PANEL, fg=CYAN,
                 font=("DejaVu Sans", 9, "bold")).pack(anchor="w")
        self.connection_text = tk.StringVar(value="Waiting for adapter data…")
        tk.Label(left, textvariable=self.connection_text, bg=PANEL, fg=TEXT,
                 justify="left", anchor="nw", font=("DejaVu Sans", 11),
                 wraplength=460).pack(fill="both", expand=True, anchor="nw", pady=12)
        right = tk.Frame(body, bg=PANEL, padx=18, pady=16)
        right.pack(side="left", fill="both", expand=True)
        tk.Label(right, text="QUICK ACTIONS", bg=PANEL, fg=CYAN,
                 font=("DejaVu Sans", 9, "bold")).pack(anchor="w", pady=(0, 12))
        ttk.Button(right, text="Scan nearby networks", style="Accent.TButton",
                   command=self.scan_networks).pack(fill="x", pady=4)
        ttk.Button(right, text="Refresh adapter inventory",
                   command=self.refresh_all).pack(fill="x", pady=4)
        ttk.Button(right, text="Run connectivity check",
                   command=lambda: self.run_diagnostic("ping")).pack(fill="x", pady=4)
        ttk.Button(right, text="Open network table",
                   command=lambda: self.tabs.select(self.network_tab)).pack(fill="x", pady=4)
        self.activity = tk.Text(right, height=8, bg="#08111d", fg=MUTED,
                                insertbackground=TEXT, relief="flat", wrap="word",
                                font=("DejaVu Sans Mono", 8))
        self.activity.pack(fill="both", expand=True, pady=(12, 0))
        self._log("Wardriver Lite desktop control center ready.")

    def _build_networks(self):
        frame = self.network_tab
        bar = tk.Frame(frame, bg=BG)
        bar.pack(fill="x", padx=18, pady=16)
        tk.Label(bar, text="Nearby wireless networks", bg=BG, fg=TEXT,
                 font=("DejaVu Sans", 15, "bold")).pack(side="left")
        ttk.Button(bar, text="Rescan", style="Accent.TButton",
                   command=self.scan_networks).pack(side="right")
        columns = ("ssid", "bssid", "channel", "frequency", "signal", "security", "active")
        self.network_tree = ttk.Treeview(frame, columns=columns, show="headings")
        widths = {"ssid": 220, "bssid": 150, "channel": 70, "frequency": 95,
                  "signal": 90, "security": 160, "active": 75}
        labels = {"ssid": "SSID", "bssid": "BSSID", "channel": "CHANNEL",
                  "frequency": "FREQUENCY", "signal": "SIGNAL", "security": "SECURITY",
                  "active": "CONNECTED"}
        for col in columns:
            self.network_tree.heading(col, text=labels[col])
            self.network_tree.column(col, width=widths[col], anchor="w")
        self.network_tree.pack(fill="both", expand=True, padx=18, pady=(0, 10))
        self.network_hint = tk.StringVar(value="Scanning uses NetworkManager and does not attempt to access protected networks.")
        tk.Label(frame, textvariable=self.network_hint, bg=BG, fg=MUTED).pack(anchor="w", padx=20, pady=(0, 12))

    def _build_diagnostics(self):
        frame = self.diagnostics_tab
        tk.Label(frame, text="Connectivity diagnostics", bg=BG, fg=TEXT,
                 font=("DejaVu Sans", 15, "bold")).pack(anchor="w", padx=20, pady=(20, 8))
        controls = tk.Frame(frame, bg=BG)
        controls.pack(fill="x", padx=20, pady=8)
        for label, action in (("Ping test", "ping"), ("Route trace", "trace"), ("Flush local DNS cache", "dns")):
            ttk.Button(controls, text=label, command=lambda a=action: self.run_diagnostic(a)).pack(side="left", padx=(0, 8))
        self.diag_output = tk.Text(frame, bg="#08111d", fg=TEXT, insertbackground=TEXT,
                                   relief="flat", wrap="word", padx=14, pady=12,
                                   font=("DejaVu Sans Mono", 9))
        self.diag_output.pack(fill="both", expand=True, padx=20, pady=(8, 20))
        self.diag_output.insert("end", "Choose a diagnostic above. DNS flush only clears the local resolver cache; it does not rewrite DNS settings.\n")

    def _build_tools(self):
        frame = self.tools_tab
        tk.Label(frame, text="Installed tool inventory", bg=BG, fg=TEXT,
                 font=("DejaVu Sans", 15, "bold")).pack(anchor="w", padx=20, pady=(20, 4))
        tk.Label(frame, text="Detection only: tools are not launched automatically.",
                 bg=BG, fg=MUTED).pack(anchor="w", padx=20, pady=(0, 12))
        self.tool_tree = ttk.Treeview(frame, columns=("group", "tool", "status", "path"),
                                      show="headings")
        for col, title, width in (("group", "CATEGORY", 260), ("tool", "TOOL", 190),
                                  ("status", "STATUS", 110), ("path", "EXECUTABLE", 430)):
            self.tool_tree.heading(col, text=title)
            self.tool_tree.column(col, width=width, anchor="w")
        self.tool_tree.pack(fill="both", expand=True, padx=20, pady=(0, 20))

    def _build_system(self):
        frame = self.settings_tab
        tk.Label(frame, text="System and adapter status", bg=BG, fg=TEXT,
                 font=("DejaVu Sans", 15, "bold")).pack(anchor="w", padx=20, pady=(20, 12))
        self.system_text = tk.Text(frame, bg="#08111d", fg=TEXT, relief="flat",
                                   wrap="word", padx=14, pady=12,
                                   font=("DejaVu Sans Mono", 9))
        self.system_text.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        ttk.Button(frame, text="Refresh system report", command=self.refresh_all).pack(anchor="e", padx=20, pady=(0, 16))

    def _log(self, text):
        stamp = datetime.now().strftime("%H:%M:%S")
        self.activity.insert("end", f"[{stamp}] {text}\n")
        self.activity.see("end")

    def _background(self, label, fn, key):
        self.status.set(label)
        def worker():
            try:
                result = fn()
                self.events.put(("result", key, result))
            except Exception as exc:
                self.events.put(("error", label, str(exc)))
        threading.Thread(target=worker, daemon=True).start()

    def _drain_events(self):
        try:
            while True:
                kind, label, payload = self.events.get_nowait()
                if kind == "error":
                    self.status.set("Operation failed")
                    self._log(f"{label}: {payload}")
                    messagebox.showerror("Wardriver Lite", payload, parent=self.root)
                else:
                    handler = getattr(self, f"_complete_{label}", None)
                    if handler:
                        handler(payload)
                    self.status.set("Ready")
        except queue.Empty:
            pass
        self.root.after(150, self._drain_events)

    def refresh_all(self):
        self._background("Refreshing local system inventory…", self._collect_system, "refresh")

    def _collect_system(self):
        rc, out, err = command(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"])
        interfaces = []
        if rc == 0:
            for line in out.splitlines():
                parts = line.split(":", 3)
                if len(parts) >= 3 and parts[1] == "wifi":
                    interfaces.append({"name": parts[0], "state": parts[2],
                                       "connection": parts[3] if len(parts) > 3 else ""})
        tools = {name: shutil.which(name) for group in TOOLS.values() for name in group}
        iface = next((x for x in interfaces if x["state"] == "connected"),
                     interfaces[0] if interfaces else None)
        live = {}
        if iface:
            _, link, _ = command(["iw", "dev", iface["name"], "link"])
            _, info, _ = command(["iw", "dev", iface["name"], "info"])
            _, addr, _ = command(["ip", "-o", "address", "show", "dev", iface["name"]])
            live = {"link": link, "info": info, "address": addr}
        return {"interfaces": interfaces, "tools": tools, "selected": iface, "live": live,
                "platform": __import__("platform").platform(), "nmcli_error": err}

    def _complete_refresh(self, data):
        self.interfaces = data["interfaces"]
        selected = data["selected"]
        self.current_iface = selected["name"] if selected else None
        found = sum(1 for p in data["tools"].values() if p)
        self.metric_iface.set(self.current_iface or "Not found")
        self.metric_tools.set(str(found))
        self.tool_tree.delete(*self.tool_tree.get_children())
        for group, names in TOOLS.items():
            for name in names:
                path = data["tools"].get(name)
                self.tool_tree.insert("", "end", values=(group, name,
                    "AVAILABLE" if path else "NOT INSTALLED", path or "—"))
        live = data["live"]
        self.connection_text.set(
            f"Interface: {self.current_iface or 'Unavailable'}\n"
            f"State: {selected['state'] if selected else 'No wireless interface'}\n"
            f"Connection: {selected['connection'] if selected else '—'}\n\n"
            f"{live.get('link') or 'No active wireless link.'}\n{live.get('info') or ''}\n"
            f"{live.get('address') or ''}")
        self.system_text.delete("1.0", "end")
        self.system_text.insert("end", f"Platform: {data['platform']}\n")
        self.system_text.insert("end", f"Network interface: {self.current_iface or 'Unavailable'}\n")
        self.system_text.insert("end", f"NetworkManager: {'available' if shutil.which('nmcli') else 'missing'}\n")
        self.system_text.insert("end", f"Wireless tools detected: {found}\n\n")
        self.system_text.insert("end", live.get("info", "No adapter information available."))
        self._log("Adapter and tool inventory refreshed.")

    def scan_networks(self):
        self._background("Scanning nearby Wi-Fi networks…", self._scan, "scan")

    def _scan(self):
        if not shutil.which("nmcli"):
            return {"error": "NetworkManager (nmcli) is not installed.", "networks": []}
        command(["nmcli", "device", "wifi", "rescan"], timeout=15)
        rc, out, err = command(["nmcli", "-t", "--escape", "yes", "-f",
            "IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY", "device", "wifi", "list"], timeout=18)
        networks = []
        if rc:
            return {"error": err or "Network scan failed.", "networks": []}
        for line in out.splitlines():
            fields, buf, escaped = [], "", False
            for char in line:
                if escaped:
                    buf += char; escaped = False
                elif char == "\\\\":
                    escaped = True
                elif char == ":":
                    fields.append(buf); buf = ""
                else:
                    buf += char
            fields.append(buf)
            if len(fields) < 8:
                continue
            active, ssid, bssid, channel, freq, rate, strength, security = fields[:8]
            try: strength = int(strength)
            except ValueError: strength = 0
            networks.append({"active": active == "*", "ssid": ssid or "<Hidden>",
                "bssid": bssid, "channel": channel, "frequency": freq,
                "rate": rate, "signal": strength, "security": security or "Open"})
        networks.sort(key=lambda x: (not x["active"], -x["signal"], x["ssid"]))
        return {"networks": networks, "error": ""}

    def _complete_scan(self, data):
        self.networks = data["networks"]
        self.network_tree.delete(*self.network_tree.get_children())
        for n in self.networks:
            self.network_tree.insert("", "end", values=(n["ssid"], n["bssid"], n["channel"],
                n["frequency"], f'{n["signal"]}%', n["security"], "YES" if n["active"] else ""))
        self.metric_networks.set(str(len(self.networks)))
        self.last_scan = datetime.now().strftime("%H:%M:%S")
        self.network_hint.set(data.get("error") or f"Last scan: {self.last_scan}  •  {len(self.networks)} networks")
        self._log(data.get("error") or f"Scan complete: {len(self.networks)} networks discovered.")

    def run_diagnostic(self, action):
        self._background(f"Running {action}", lambda: self._diagnostic(action), action)

    def _diagnostic(self, action):
        if action == "ping":
            return command(["ping", "-c", "4", "-W", "2", "1.1.1.1"], timeout=15)
        if action == "trace":
            tool = shutil.which("traceroute") or shutil.which("tracepath")
            if not tool:
                return (127, "", "Neither traceroute nor tracepath is installed.")
            args = [tool, "-m", "10", "1.1.1.1"] if tool.endswith("tracepath") else [tool, "-m", "10", "-w", "2", "1.1.1.1"]
            return command(args, timeout=35)
        if action == "dns":
            if shutil.which("resolvectl"):
                return command(["resolvectl", "flush-caches"], timeout=15)
            if shutil.which("systemd-resolve"):
                return command(["systemd-resolve", "--flush-caches"], timeout=15)
            return (127, "", "No supported local DNS cache utility found.")
        return (2, "", "Unknown diagnostic.")

    def _complete_ping(self, result): self._show_diag("PING", result)
    def _complete_trace(self, result): self._show_diag("ROUTE TRACE", result)
    def _complete_dns(self, result): self._show_diag("DNS CACHE FLUSH", result)

    def _show_diag(self, title, result):
        rc, out, err = result
        text = out or err or "Command completed without output."
        self.diag_output.insert("end", f"\n--- {title} | {'SUCCESS' if rc == 0 else 'FAILED'} ---\n{text}\n")
        self.diag_output.see("end")
        self._log(f"{title}: {'success' if rc == 0 else 'failed'}")

    def _periodic_refresh(self):
        if not self.root.winfo_exists():
            return
        self.footer_time.set(datetime.now().strftime("LOCAL %Y-%m-%d  %H:%M:%S"))
        self.root.after(5000, self._periodic_refresh)


def launch():
    root = tk.Tk()
    from wardriver_lite_access import install_hidden_menu, APP_VERSION\n    install_hidden_menu(root, APP_VERSION)\n    app = WardriverGUI(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(launch())
