"""Wardriver Lite local access controls and product-license client.

This module deliberately contains no embedded licensing secret. Product keys are
validated by a separately operated HTTPS licensing service. Set
WARDRIVER_LICENSE_API to that service's base URL before enabling activation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

APP_VERSION = "0.0.11"
TRIGGER = "freewifi"
ITERATIONS = 600_000
MAX_FAILURES = 5
LOCK_SECONDS = 300
CONFIG_HOME = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
STATE_DIR = CONFIG_HOME / "wardriver-lite"
STATE_FILE = STATE_DIR / "access.json"


class AccessError(Exception):
    """Expected access-control or licensing error."""


def _load() -> dict[str, Any]:
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError):
        raise AccessError("Access state is unreadable; it was not overwritten.")


def _save(data: dict[str, Any]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(STATE_DIR, 0o700)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=".access-", dir=str(STATE_DIR))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, STATE_FILE)
        os.chmod(STATE_FILE, 0o600)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _password_record(password: str, salt: bytes | None = None) -> dict[str, str]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    return {"salt": salt.hex(), "hash": digest.hex(), "algorithm": "pbkdf2_sha256",
            "iterations": str(ITERATIONS)}


def password_configured() -> bool:
    return bool(_load().get("admin_password"))


def set_admin_password(password: str) -> None:
    if len(password) < 14:
        raise AccessError("Use at least 14 characters for the administrator password.")
    state = _load()
    state["admin_password"] = _password_record(password)
    state["failed_attempts"] = 0
    state["locked_until"] = 0
    _save(state)


def verify_admin_password(password: str) -> bool:
    state = _load()
    now = int(time.time())
    if int(state.get("locked_until", 0)) > now:
        raise AccessError("Administrator login is temporarily locked. Try again later.")
    record = state.get("admin_password")
    if not record:
        return False
    try:
        salt = bytes.fromhex(record["salt"])
        expected = bytes.fromhex(record["hash"])
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                                     int(record.get("iterations", ITERATIONS)))
    except (KeyError, ValueError, TypeError):
        raise AccessError("Administrator password record is invalid.")
    if hmac.compare_digest(actual, expected):
        state["failed_attempts"] = 0
        state["locked_until"] = 0
        _save(state)
        return True
    failures = int(state.get("failed_attempts", 0)) + 1
    state["failed_attempts"] = failures
    if failures >= MAX_FAILURES:
        state["failed_attempts"] = 0
        state["locked_until"] = now + LOCK_SECONDS
    _save(state)
    return False


def installation_id() -> str:
    state = _load()
    value = state.get("installation_id")
    if not isinstance(value, str) or len(value) < 32:
        value = secrets.token_hex(24)
        state["installation_id"] = value
        _save(state)
    return value


def license_status() -> dict[str, Any]:
    return _load().get("license", {"status": "unactivated", "tier": "Lite", "features": {}})


def _license_request(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    base = os.environ.get("WARDRIVER_LICENSE_API", "").strip().rstrip("/")
    product_id = os.environ.get("WARDRIVER_LICENSE_PRODUCT_ID", "").strip()
    if not base.startswith("https://"):
        raise AccessError("Licensing service is not configured. Set WARDRIVER_LICENSE_API to its HTTPS base URL.")
    if not product_id:
        raise AccessError("Licensing product is not configured. Set WARDRIVER_LICENSE_PRODUCT_ID to the Wardriver Lite product ID.")
    body = {"product_id": product_id, "device_fingerprint": installation_id(),
            "app_version": APP_VERSION, **payload}
    request = urllib.request.Request(
        base + path, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=12) as response:
            result = json.loads(response.read(65537).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code in (400, 401, 403, 404, 409, 410, 423, 429):
            raise AccessError(f"Licensing service rejected the request (HTTP {exc.code}).")
        raise AccessError(f"Licensing service returned HTTP {exc.code}.")
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise AccessError("Could not contact the licensing service.")
    if not isinstance(result, dict):
        raise AccessError("Licensing service returned an invalid response.")
    return result


def activate_product_key(product_key: str, app_version: str = APP_VERSION) -> dict[str, Any]:
    """Activate a Wardriver Lite key using the existing Universal Licensing Server."""
    key = product_key.strip() if isinstance(product_key, str) else ""
    if not key or len(key) > 200:
        raise AccessError("Enter a valid product key.")
    result = _license_request("/v1/activate", {"license_key": key, "app_version": app_version})
    if result.get("valid") is not True or result.get("status") != "active":
        reason = str(result.get("errorReason") or result.get("status") or "invalid")[:80]
        raise AccessError(f"License activation failed: {reason}.")
    policy = result.get("policy") if isinstance(result.get("policy"), dict) else {}
    license_data = {
        "status": "active",
        "tier": "Licensed",
        "features": policy.get("features", {}),
        "max_devices": policy.get("max_devices"),
        "active_devices": result.get("active_devices"),
        "activation_id": str(result.get("activation_id", ""))[:80],
        "product_id": os.environ.get("WARDRIVER_LICENSE_PRODUCT_ID", "").strip(),
        "license_key": key,
        "activated_at": int(time.time()),
        "last_validated_at": int(time.time()),
    }
    state = _load()
    state["license"] = license_data
    _save(state)
    return license_data


def validate_product_key() -> dict[str, Any]:
    """Refresh cached entitlement against the existing licensing service."""
    state = _load()
    license_data = state.get("license", {})
    key = license_data.get("license_key")
    if not isinstance(key, str) or not key:
        raise AccessError("No product key has been activated on this installation.")
    result = _license_request("/v1/validate", {"license_key": key})
    if result.get("valid") is not True or result.get("status") != "active":
        license_data["status"] = str(result.get("status") or "invalid")[:40]
        state["license"] = license_data
        _save(state)
        raise AccessError(f"License validation failed: {license_data['status']}.")
    license_data.update({
        "status": "active",
        "features": result.get("features", {}),
        "expires_at": result.get("expires_at"),
        "max_devices": result.get("max_devices"),
        "last_validated_at": int(time.time()),
    })
    state["license"] = license_data
    _save(state)
    return license_data

def install_hidden_menu(root: Any, app_version: str = APP_VERSION) -> None:
    """Bind the concealed trigger and present a Tkinter licensing/admin dialog."""
    import tkinter as tk
    from tkinter import messagebox, simpledialog

    buffer = ""

    def show_admin() -> None:
        nonlocal buffer
        buffer = ""
        first_setup = not password_configured()
        if first_setup:
            first = simpledialog.askstring(
                "Set administrator password",
                "Create the hidden-menu administrator password (14+ characters):",
                show="*", parent=root)
            if first is None:
                return
            confirm = simpledialog.askstring("Confirm password", "Re-enter the password:",
                                             show="*", parent=root)
            if first != confirm:
                messagebox.showerror("Wardriver Lite", "Passwords did not match.", parent=root)
                return
            try:
                set_admin_password(first)
            except AccessError as exc:
                messagebox.showerror("Wardriver Lite", str(exc), parent=root)
                return
            accepted = True
        else:
            password = simpledialog.askstring("Administrator access",
                                              "Administrator password:", show="*", parent=root)
            if password is None:
                return
            try:
                accepted = verify_admin_password(password)
            except AccessError as exc:
                messagebox.showwarning("Wardriver Lite", str(exc), parent=root)
                return
        if not accepted:
            messagebox.showerror("Wardriver Lite", "Access denied.", parent=root)
            return

        window = tk.Toplevel(root)
        window.title("Wardriver Lite — Administration")
        window.configure(bg="#101820")
        window.geometry("520x390")
        window.transient(root)
        tk.Label(window, text="HIDDEN ADMINISTRATION", fg="#7dd3fc", bg="#101820",
                 font=("DejaVu Sans", 14, "bold")).pack(anchor="w", padx=18, pady=(18, 8))
        status = license_status()
        summary = tk.Label(
            window,
            text=f"License: {status.get('status', 'unknown').upper()}  |  "
                 f"Tier: {status.get('tier', '—')}\n"
                 f"Expires: {status.get('expires_at') or 'Not provided'}",
            fg="#e5e7eb", bg="#101820", justify="left")
        summary.pack(anchor="w", padx=18, pady=8)

        def activate() -> None:
            key = simpledialog.askstring("Activate product key", "Enter product key:",
                                         parent=window)
            if not key:
                return
            try:
                updated = activate_product_key(key, app_version)
            except AccessError as exc:
                messagebox.showerror("Activation failed", str(exc), parent=window)
                return
            summary.config(text=f"License: ACTIVE  |  Tier: {updated['tier']}\n"
                                f"Expires: {updated.get('expires_at') or 'Not provided'}")
            messagebox.showinfo("Wardriver Lite", "Product key activated.", parent=window)

        def validate_license_now() -> None:
            try:
                updated = validate_product_key()
            except AccessError as exc:
                messagebox.showerror("License validation failed", str(exc), parent=window)
                return
            summary.config(text=f"License: ACTIVE  |  Tier: {updated.get('tier', 'Licensed')}\\n"
                                f"Last validated: {updated.get('last_validated_at', '—')}")
            messagebox.showinfo("Wardriver Lite", "License is valid.", parent=window)

        def change_password() -> None:
            old = simpledialog.askstring("Change administrator password",
                                         "Current password:", show="*", parent=window)
            if old is None:
                return
            try:
                if not verify_admin_password(old):
                    messagebox.showerror("Wardriver Lite", "Current password is incorrect.",
                                         parent=window)
                    return
            except AccessError as exc:
                messagebox.showwarning("Wardriver Lite", str(exc), parent=window)
                return
            new = simpledialog.askstring("New administrator password",
                                         "New password (14+ characters):",
                                         show="*", parent=window)
            if new is None:
                return
            confirm = simpledialog.askstring("Confirm password", "Re-enter new password:",
                                             show="*", parent=window)
            if new != confirm:
                messagebox.showerror("Wardriver Lite", "Passwords did not match.", parent=window)
                return
            try:
                set_admin_password(new)
                messagebox.showinfo("Wardriver Lite", "Administrator password updated.",
                                    parent=window)
            except AccessError as exc:
                messagebox.showerror("Wardriver Lite", str(exc), parent=window)

        for label, callback in (("Activate product key", activate),
                                ("Validate current license", validate_license_now),
                                ("Change administrator password", change_password)):
            tk.Button(window, text=label, command=callback, bg="#164e63", fg="white",
                      activebackground="#0e7490", relief="flat", padx=12, pady=8
                      ).pack(fill="x", padx=18, pady=6)
        tk.Label(window, text="Product-key issuance, revocation, and tier policy are managed "
                              "by the licensing server—not by the desktop client.",
                 fg="#94a3b8", bg="#101820", wraplength=470, justify="left"
                 ).pack(anchor="w", padx=18, pady=12)

    def on_key(event: Any) -> None:
        nonlocal buffer
        char = getattr(event, "char", "")
        if not char or len(char) != 1 or not char.isprintable():
            return
        buffer = (buffer + char)[-len(TRIGGER):]
        if buffer == TRIGGER:
            show_admin()

    root.bind_all("<KeyPress>", on_key, add="+")
