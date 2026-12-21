"""Tkinter workspace for managing explicitly configured proxy-chain profiles."""
from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

from proxy_chain import load_profiles, save_profiles, probe_endpoint, validate_endpoint, enabled_chain


def open_proxy_workspace(parent, config_path, palette=None):
    """Open the PROXY COMMAND workspace; changes remain local and opt-in."""
    colors = palette or {}
    bg = colors.get("bg", "#07111f")
    panel = colors.get("panel", "#0d1b2b")
    panel2 = colors.get("panel2", "#102338")
    cyan = colors.get("cyan", "#55e6ff")
    text = colors.get("text", "#e7f4ff")
    muted = colors.get("muted", "#86a4ba")
    green = colors.get("green", "#5cf2b0")
    red = colors.get("red", "#ff647c")

    window = tk.Toplevel(parent)
    window.title("WARDRIVER // PROXY COMMAND")
    window.geometry("900x620")
    window.configure(bg=bg)
    data = load_profiles(config_path)
    current_name = data["active_profile"]

    title = tk.Label(window, text="PROXY COMMAND", bg=bg, fg=cyan,
                     font=("DejaVu Sans", 20, "bold"))
    title.pack(anchor="w", padx=20, pady=(18, 2))
    tk.Label(window, text="LOCAL ROUTE PROFILES  /  EXPLICIT CONFIGURATION ONLY",
             bg=bg, fg=muted, font=("DejaVu Sans Mono", 8)).pack(anchor="w", padx=22)

    top = tk.Frame(window, bg=bg)
    top.pack(fill="x", padx=20, pady=14)
    profile_var = tk.StringVar(value=current_name)
    tk.Label(top, text="PROFILE", bg=bg, fg=muted).pack(side="left")
    profile_box = ttk.Combobox(top, textvariable=profile_var, state="readonly", width=28,
                               values=list(data["profiles"]))
    profile_box.pack(side="left", padx=8)

    body = tk.Frame(window, bg=panel, highlightbackground=colors.get("line", "#1b3b52"),
                    highlightthickness=1)
    body.pack(fill="both", expand=True, padx=20, pady=(0, 12))
    columns = ("order", "enabled", "name", "protocol", "host", "port", "status")
    tree = ttk.Treeview(body, columns=columns, show="headings", height=12)
    widths = {"order": 55, "enabled": 75, "name": 150, "protocol": 90,
              "host": 220, "port": 70, "status": 150}
    for col in columns:
        tree.heading(col, text=col.upper())
        tree.column(col, width=widths[col], anchor="center")
    tree.pack(fill="both", expand=True, padx=12, pady=12)
    status = tk.StringVar(value="ROUTE INACTIVE  //  No system-wide proxy changes are made.")
    tk.Label(window, textvariable=status, bg=bg, fg=muted,
             font=("DejaVu Sans Mono", 8), anchor="w").pack(fill="x", padx=22, pady=4)

    def rows():
        return data["profiles"].get(profile_var.get(), [])

    def render():
        tree.delete(*tree.get_children())
        for index, row in enumerate(rows(), 1):
            tree.insert("", "end", iid=str(index - 1),
                        values=(index, "ON" if row["enabled"] else "OFF",
                                row["name"], row["protocol"], row["host"], row["port"], "NOT TESTED"))

    def persist():
        data["active_profile"] = profile_var.get() if profile_var.get() in data["profiles"] else ""
        save_profiles(config_path, data)
        status.set("PROFILE SAVED LOCALLY  //  No credentials stored; no traffic routed.")

    def choose_profile(_event=None):
        if profile_var.get() not in data["profiles"]:
            data["profiles"][profile_var.get()] = []
        render()

    def new_profile():
        name = simpledialog.askstring("New proxy profile", "Profile name:", parent=window)
        if not name:
            return
        name = name.strip()
        if not name or len(name) > 64:
            messagebox.showerror("Invalid name", "Use 1–64 characters.", parent=window)
            return
        data["profiles"].setdefault(name, [])
        profile_var.set(name)
        profile_box.configure(values=list(data["profiles"]))
        render()
        persist()

    def add_endpoint():
        form = tk.Toplevel(window)
        form.title("Add proxy endpoint")
        form.configure(bg=panel)
        fields = {}
        for index, (label, default) in enumerate((("Name", ""), ("Protocol", "SOCKS5"),
                                                   ("Host", ""), ("Port", "1080"))):
            tk.Label(form, text=label, bg=panel, fg=text).grid(row=index, column=0, sticky="w", padx=12, pady=7)
            var = tk.StringVar(value=default)
            fields[label] = var
            if label == "Protocol":
                ttk.Combobox(form, textvariable=var, values=("SOCKS4", "SOCKS5", "HTTP", "HTTPS"),
                             state="readonly", width=28).grid(row=index, column=1, padx=12, pady=7)
            else:
                tk.Entry(form, textvariable=var, width=32).grid(row=index, column=1, padx=12, pady=7)

        def commit():
            try:
                row = validate_endpoint({"name": fields["Name"].get(), "protocol": fields["Protocol"].get(),
                                         "host": fields["Host"].get(), "port": fields["Port"].get()})
                rows().append(row)
                persist()
                render()
                form.destroy()
            except (ValueError, TypeError) as exc:
                messagebox.showerror("Invalid endpoint", str(exc), parent=form)
        tk.Button(form, text="ADD ENDPOINT", command=commit, bg=cyan, fg=bg,
                  relief="flat").grid(row=4, column=0, columnspan=2, pady=12)

    def selected_index():
        selection = tree.selection()
        return int(selection[0]) if selection else None

    def move(delta):
        index = selected_index()
        target = index + delta if index is not None else None
        if target is None or not 0 <= target < len(rows()):
            return
        rows()[index], rows()[target] = rows()[target], rows()[index]
        persist()
        render()
        tree.selection_set(str(target))

    def toggle():
        index = selected_index()
        if index is None:
            return
        rows()[index]["enabled"] = not rows()[index]["enabled"]
        persist()
        render()

    def remove():
        index = selected_index()
        if index is None:
            return
        rows().pop(index)
        persist()
        render()

    def diagnose():
        index = selected_index()
        if index is None:
            messagebox.showinfo("Select endpoint", "Choose a configured endpoint first.", parent=window)
            return
        status.set("TESTING CONFIGURED ENDPOINT…")
        window.update_idletasks()
        result = probe_endpoint(rows()[index])
        values = list(tree.item(str(index), "values"))
        values[-1] = f'{result["status"].upper()}'
        tree.item(str(index), values=values)
        color = green if result["status"] == "reachable" else red
        status.set(f'{result["status"].upper()}  //  {result["detail"]}  //  {result["latency_ms"]} ms'
                   if result["latency_ms"] is not None else
                   f'{result["status"].upper()}  //  {result["detail"]}')
        # Status text remains descriptive; endpoint rows are never auto-removed.

    def chain_status():
        active = enabled_chain(rows())
        if not active:
            status.set("NO ACTIVE HOPS  //  Add and enable at least one endpoint.")
        else:
            route = "  →  ".join(f'{row["protocol"]}:{row["host"]}:{row["port"]}' for row in active)
            status.set(f"ORDERED PROFILE  //  {route}  //  Not applied to system or apps.")

    buttons = tk.Frame(window, bg=bg)
    buttons.pack(fill="x", padx=20, pady=(0, 18))
    actions = (("NEW PROFILE", new_profile), ("ADD HOP", add_endpoint),
               ("MOVE ↑", lambda: move(-1)), ("MOVE ↓", lambda: move(1)),
               ("ENABLE / DISABLE", toggle), ("REMOVE", remove),
               ("TEST HOP", diagnose), ("VIEW ROUTE", chain_status))
    for label, command in actions:
        tk.Button(buttons, text=label, command=command, bg=panel2, fg=text,
                  activebackground=cyan, relief="flat", padx=8, pady=7,
                  font=("DejaVu Sans Mono", 7, "bold")).pack(side="left", padx=3)
    profile_box.bind("<<ComboboxSelected>>", choose_profile)
    if current_name:
        profile_var.set(current_name)
    elif data["profiles"]:
        profile_var.set(next(iter(data["profiles"])))
    render()
    return window
