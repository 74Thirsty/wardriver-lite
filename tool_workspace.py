"""Tkinter workspace for real, bounded Wardriver diagnostic integrations.

Operational diagnostics run through the application's existing functions. Tool
presence checks are explicitly labeled inventory-only; wireless audit and
credential-recovery utilities are never launched from this workspace.
"""
from __future__ import annotations

import copy
import os
import queue
import threading
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk


def open_tool_workspace(parent, config, palette, *, discover_fn, wifi_device_fn,
                        live_details_fn, ping_fn, traceroute_fn, refresh_dns_fn,
                        detect_integrations_fn, ai_configured_fn, ai_advisor_fn,
                        networks_fn, toggle_monitor_fn=None):
    """Open the integrated diagnostics panel using the app's real functions."""
    colors = palette or {}
    bg = colors.get("bg", "#07111f")
    panel = colors.get("panel", "#0d1b2b")
    panel2 = colors.get("panel2", "#102338")
    cyan = colors.get("cyan", "#55e6ff")
    fg = colors.get("text", "#e7f4ff")
    muted = colors.get("muted", "#86a4ba")
    green = colors.get("green", "#5cf2b0")
    red = colors.get("red", "#ff647c")

    window = tk.Toplevel(parent)
    window.title("WARDRIVER // INTEGRATED TOOLS")
    window.geometry("900x650")
    window.configure(bg=bg)
    jobs = queue.Queue()
    closed = threading.Event()

    tk.Label(window, text="INTEGRATED TOOLS", bg=bg, fg=cyan,
             font=("DejaVu Sans", 19, "bold")).pack(anchor="w", padx=20, pady=(16, 2))
    tk.Label(window, text="LIVE DIAGNOSTICS  /  LOCAL INVENTORY  /  EXPLICIT ACTIONS",
             bg=bg, fg=muted, font=("DejaVu Sans Mono", 8)).pack(anchor="w", padx=22)

    status_var = tk.StringVar(value="READY  //  Select an operation.")
    tk.Label(window, textvariable=status_var, bg=bg, fg=muted,
             anchor="w", font=("DejaVu Sans Mono", 8)).pack(fill="x", padx=22, pady=8)

    output = tk.Text(window, bg=panel, fg=fg, insertbackground=fg,
                     relief="flat", wrap="word", padx=14, pady=12,
                     font=("DejaVu Sans Mono", 9), height=22)
    output.pack(fill="both", expand=True, padx=20, pady=(0, 12))
    output.insert("end", "Tool results will appear here.\n\n"
                         "Operational integrations call the same diagnostic functions "
                         "used by Wardriver's terminal interface. Presence-only tools "
                         "are never described as operational.\n")
    output.configure(state="disabled")

    def show(title, body, ok=True):
        output.configure(state="normal")
        output.delete("1.0", "end")
        output.insert("end", title + "\n" + "=" * min(72, max(12, len(title))) + "\n\n")
        output.insert("end", str(body).strip() + "\n")
        output.configure(state="disabled")
        status_var.set(("COMPLETE" if ok else "CHECK RESULT") + "  //  " + title)

    def run_job(title, fn):
        status_var.set("RUNNING  //  " + title)
        def worker():
            try:
                result = fn()
                jobs.put((title, result, None))
            except Exception as exc:
                jobs.put((title, None, f"{type(exc).__name__}: {exc}"))
        threading.Thread(target=worker, daemon=True).start()

    def poll():
        if closed.is_set():
            return
        try:
            while True:
                title, result, error = jobs.get_nowait()
                if error:
                    show(title, error, False)
                else:
                    show(title, result)
        except queue.Empty:
            pass
        window.after(100, poll)

    def format_result(value):
        if isinstance(value, tuple) and len(value) == 2:
            ok, detail = value
            return ("SUCCESS" if ok else "FAILED") + "\n" + str(detail)
        if isinstance(value, dict):
            return "\n".join(f"{key}: {val}" for key, val in value.items())
        return str(value)

    def adapter_diagnostics():
        fresh = discover_fn(copy.deepcopy(config))
        iface = wifi_device_fn(fresh)
        live = live_details_fn(iface)
        if isinstance(live, dict):
            # Keep raw interface MAC data out of the operator-facing summary.
            visible = {key: value for key, value in live.items() if key != "mac"}
        else:
            visible = {"details": live}
        return {"Wi-Fi interface": iface or "Unavailable", **visible}

    def inventory():
        fresh = discover_fn(copy.deepcopy(config))
        groups = fresh.get("machine", {}).get("tools", {}) or {}
        lines = ["LOCAL EXECUTABLE INVENTORY — PRESENCE CHECKS ONLY"]
        for group, tools in groups.items():
            lines.append(f"\n{group.upper()}")
            if not tools:
                lines.append("  No listed executables found.")
            else:
                lines.extend(f"  {name}: FOUND ({path})" for name, path in tools.items())
        lines.append("\nHASHCAT / HCXTOOLS — VERSION INVENTORY ONLY")
        for name, item in detect_integrations_fn().items():
            lines.append(f"  {name}: {item.get('status', 'unknown')} "
                         f"{item.get('version', '')}".rstrip())
        lines.append("\nLIMIT: listed wireless-audit utilities are detected only; "
                     "they are not launched or treated as operational integrations.")
        return "\n".join(lines)

    def do_ping():
        return format_result(ping_fn())

    def do_trace():
        return format_result(traceroute_fn())

    def do_monitor():
        if toggle_monitor_fn is None:
            show("MONITOR MODE UNAVAILABLE", "Monitor-mode integration is not wired into this workspace.", False)
            return
        iface = wifi_device_fn(config)
        if not iface:
            show("MONITOR MODE UNAVAILABLE", "No Wi-Fi interface found.", False)
            return
        if not messagebox.askyesno(
            "Confirm monitor mode toggle",
            f"This will switch {iface} between managed and monitor mode. It can disconnect Wi-Fi. Continue?",
            parent=window,
        ):
            return
        run_job("MONITOR MODE TOGGLE", lambda: format_result(toggle_monitor_fn(iface)))

    def do_dns():
        if not messagebox.askyesno(
            "Confirm DNS cache refresh",
            "This requests a local DNS cache flush or NetworkManager reload. Continue?",
            parent=window,
        ):
            return
        run_job("DNS CACHE REFRESH", lambda: format_result(refresh_dns_fn()))

    def do_ai():
        if not ai_configured_fn():
            show("AI ADVISOR NOT CONFIGURED",
                 "No AI request was sent. Set WARDRIVER_AI_API_KEY, or point "
                 "WARDRIVER_AI_BASE_URL at a local provider such as Ollama, "
                 "before launching Wardriver. The key is not stored in the "
                 "application configuration.")
            return
        question = simpledialog.askstring(
            "AI network-health advisor",
            "Ask for defensive network-health guidance. Only aggregate network "
            "statistics and your question are sent to the configured HTTPS provider:",
            parent=window,
        )
        if not question or not question.strip():
            return
        run_job("AI NETWORK-HEALTH ADVISOR",
                lambda: ai_advisor_fn(question.strip(), networks_fn(),
                                      live_details_fn(wifi_device_fn(config))))

    controls = tk.Frame(window, bg=bg)
    controls.pack(fill="x", padx=18, pady=(0, 16))
    actions = (
        ("ADAPTER DIAGNOSTICS", lambda: run_job("ADAPTER DIAGNOSTICS", adapter_diagnostics)),
        ("TOOL INVENTORY", lambda: run_job("TOOL INVENTORY", inventory)),
        ("PING TEST", lambda: run_job("PING TEST", do_ping)),
        ("TRACEROUTE", lambda: run_job("TRACEROUTE", do_trace)),
        ("MONITOR MODE", do_monitor),
        ("FLUSH DNS", do_dns),
        ("AI ADVISOR", do_ai),
    )
    for label, command in actions:
        tk.Button(controls, text=label, command=command, bg=panel2, fg=fg,
                  activebackground=cyan, relief="flat", padx=9, pady=8,
                  font=("DejaVu Sans Mono", 7, "bold")).pack(side="left", padx=3)

    def on_close():
        closed.set()
        window.destroy()

    window.protocol("WM_DELETE_WINDOW", on_close)
    window.after(100, poll)
    return window
