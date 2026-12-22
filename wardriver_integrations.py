#!/usr/bin/env python3
"""Optional, read-only integrations for Wardriver Lite.

This module provides two deliberately narrow integrations:

* A local executable inventory for Hashcat and selected HCXTools binaries.
  It checks whether executables are installed and asks them for version
  information only. It never reads capture files, invokes cracking modes,
  starts packet capture, or performs wireless actions.
* An opt-in AI network-health advisor using an OpenAI-compatible Chat
  Completions endpoint. It sends a minimized summary of aggregate network
  metadata, never passwords, saved profiles, capture contents, SSIDs, BSSIDs,
  MAC addresses, IP addresses, or raw scan records.

AI access is disabled unless WARDRIVER_AI_API_KEY is present. The endpoint and
model can be configured with WARDRIVER_AI_BASE_URL and WARDRIVER_AI_MODEL.
The API key is read only from the process environment and is never persisted.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.error
import urllib.request
from statistics import mean
from typing import Any

TOOL_CANDIDATES = {
    "hashcat": ("hashcat",),
    "hcxdumptool": ("hcxdumptool",),
    "hcxpcapngtool": ("hcxpcapngtool",),
    "hcxhashtool": ("hcxhashtool",),
    "hcxlabtool": ("hcxlabtool",),
}
DEFAULT_AI_BASE_URL = "https://api.openai.com/v1/chat/completions"
DEFAULT_AI_MODEL = "gpt-4.1-mini"
AI_TIMEOUT_SECONDS = 25
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _is_local_url(url: str) -> bool:
    """Return True when url points at a loopback address (no TLS required)."""
    try:
        from urllib.parse import urlparse
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    return host in LOCAL_HOSTS


def _version_for(executable: str) -> str:
    """Return a bounded version banner from a local executable.

    Only a version/help-style query is issued. The command is executed without
    a shell, with a short timeout and a small output cap. A tool that does not
    support --version is reported as installed with an unknown version; this
    function never tries operational subcommands as a fallback.
    """
    try:
        result = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return "version unavailable"
    banner = (result.stdout or result.stderr).strip().splitlines()
    return banner[0][:180] if banner else "version unavailable"


SYSTEM_TOOL_CANDIDATES = {
    "nmcli": ("nmcli",),
    "iw": ("iw",),
    "ip": ("ip",),
    "rfkill": ("rfkill",),
    "iwconfig": ("iwconfig",),
    "ethtool": ("ethtool",),
    "nmap": ("nmap",),
    "tcpdump": ("tcpdump",),
    "tshark": ("tshark",),
    "wireshark": ("wireshark",),
    "tcptraceroute": ("tcptraceroute",),
    "traceroute": ("traceroute",),
    "tracepath": ("tracepath",),
    "hashcat": ("hashcat",),
    "hcxdumptool": ("hcxdumptool",),
    "hcxpcapngtool": ("hcxpcapngtool",),
    "hcxhashtool": ("hcxhashtool",),
    "hcxlabtool": ("hcxlabtool",),
    "burpsuite": ("burpsuite", "burp"),
    "kismet": ("kismet",),
}


def tool_inventory_report() -> dict[str, dict[str, str]]:
    """Build a read-only inventory of all supported system tools.

    Each entry reports: installed (bool), path, version, and availability.
    No tool is executed beyond a version query. This is the framework used
    by the dashboard Tool Inventory screen.
    """
    inventory: dict[str, dict[str, str]] = {}
    for name, candidates in SYSTEM_TOOL_CANDIDATES.items():
        executable = next((shutil.which(item) for item in candidates
                           if shutil.which(item)), None)
        inventory[name] = {
            "installed": "yes" if executable else "no",
            "path": executable or "",
            "version": _version_for(executable) if executable else "not installed",
            "availability": "available" if executable else "missing",
        }
    return inventory


import re as _re


def inspect_pcapng(path):
    """Read-only inspection of a capture file: size, magic, format, mtime. Never modifies."""
    info = {"path": str(path), "exists": False, "size": 0, "magic": "", "modified": "", "error": "", "format": "Unknown"}
    try:
        from pathlib import Path as _P
        p = _P(path)
        if not p.is_file():
            info["error"] = "File not found."
            return info
        info["exists"] = True
        st = p.stat()
        info["size"] = st.st_size
        import datetime as _dt
        info["modified"] = _dt.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        with p.open("rb") as f:
            head = f.read(16)
        info["magic"] = head.hex()
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            info["format"] = "PCAPNG"
        elif head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
            info["format"] = "PCAP (classic)"
    except OSError as e:
        info["error"] = str(e)[:120]
    return info


def validate_license_key(key):
    """Validate a product key format. Returns (ok, message). No network call."""
    key = (key or "").strip().upper()
    if not key:
        return False, "No key entered."
    if _re.fullmatch(r"[A-Z0-9]{4}(-[A-Z0-9]{4}){3}", key):
        return True, "Key format accepted. Activation pending (offline validation)."
    if len(key) >= 8:
        return True, "Key accepted (free-form). Activation pending."
    return False, "Key too short. Use XXXX-XXXX-XXXX-XXXX or any 8+ char key."


def license_status(config):
    """Return license state from config."""
    lic = (config or {}).get("license", {}) or {}
    return {
        "key": lic.get("key", ""),
        "activated": bool(lic.get("activated", False)),
        "activated_at": lic.get("activated_at"),
        "status": lic.get("status", "not activated"),
    }


def hashcat_command_templates(capture_path, wordlist=None, charset=None, mode=22000):
    """Build read-only hashcat command templates. Templates only, never executed."""
    templates = []
    base = ["hashcat", "-m", str(mode), str(capture_path)]
    if wordlist:
        templates.append({"name": "Wordlist", "cmd": base + [str(wordlist)]})
    if charset:
        templates.append({"name": "Custom charset", "cmd": base + ["-a", "3", "?" + charset]})
    templates.append({"name": "Wordlist (default)", "cmd": base + ["/usr/share/wordlists/rockyou.txt"]})
    return templates


def detect_hashcat_hcxtools() -> dict[str, dict[str, str]]:
    """Inventory known Hashcat/HCXTools executables without running workflows.

    The result is a mapping keyed by tool name. Each entry contains an
    installation status, resolved executable path, and a version banner.
    Paths are local machine information and should remain in local reports
    unless the operator explicitly chooses to share them.
    """
    inventory: dict[str, dict[str, str]] = {}
    for name, candidates in TOOL_CANDIDATES.items():
        executable = next((shutil.which(item) for item in candidates
                           if shutil.which(item)), None)
        inventory[name] = {
            "status": "installed" if executable else "not found",
            "path": executable or "",
            "version": _version_for(executable) if executable else "",
            "execution_policy": "inventory-only; no capture or cracking actions",
        }
    return inventory


def summarize_networks(networks: list[dict[str, Any]],
                       live: dict[str, Any] | None = None) -> dict[str, Any]:
    """Create a privacy-minimized summary suitable for an optional AI review.

    Only aggregate counts and signal/security categories are included. The
    function intentionally excludes identifiers and all credential material,
    even if callers pass rich scan records containing such fields.
    """
    rows = networks or []
    security_counts: dict[str, int] = {}
    signals: list[int] = []
    for row in rows:
        security = str(row.get("security") or "unknown").strip().lower()
        # Collapse raw security strings into broad categories.
        if "wpa3" in security:
            category = "WPA3"
        elif "wpa2" in security:
            category = "WPA2"
        elif "wpa" in security:
            category = "WPA (legacy/unspecified)"
        elif security in {"open", "--", "none"}:
            category = "Open"
        else:
            category = "Other/unknown"
        security_counts[category] = security_counts.get(category, 0) + 1
        try:
            value = int(row.get("signal_percent"))
            if 0 <= value <= 100:
                signals.append(value)
        except (TypeError, ValueError):
            pass

    current = live or {}
    return {
        "network_count": len(rows),
        "security_category_counts": security_counts,
        "signal_percent": {
            "sample_count": len(signals),
            "mean": round(mean(signals), 1) if signals else None,
            "minimum": min(signals) if signals else None,
            "maximum": max(signals) if signals else None,
        },
        "local_link": {
            "connected": bool(current.get("ssid") or current.get("bssid")),
            "signal_dbm_available": current.get("signal_dbm") is not None,
            "tx_bitrate_available": bool(current.get("tx_bitrate")),
            "gateway_available": bool(current.get("gateway")),
        },
        "privacy_note": "Identifiers, addresses, credentials, and capture data excluded.",
    }


def ai_is_configured() -> bool:
    """Return whether AI advice can run.

    A remote HTTPS provider needs an API key. A local loopback provider
    (such as a free Ollama instance) needs no key.
    """
    if os.environ.get("WARDRIVER_AI_API_KEY", "").strip():
        return True
    base_url = os.environ.get("WARDRIVER_AI_BASE_URL", "").strip()
    return bool(base_url) and _is_local_url(base_url)


def ask_ai_network_advisor(question: str, networks: list[dict[str, Any]],
                           live: dict[str, Any] | None = None) -> str:
    """Ask a configured OpenAI-compatible model for defensive network advice.

    This function sends only the aggregate summary generated above and the
    operator's typed question. It does not send raw network rows or machine
    secrets. The request is explicit and opt-in, bounded by a timeout, and
    returns a human-readable error rather than raising transport exceptions.
    """
    api_key = os.environ.get("WARDRIVER_AI_API_KEY", "").strip()
    base_url = os.environ.get("WARDRIVER_AI_BASE_URL", DEFAULT_AI_BASE_URL).strip()
    local = _is_local_url(base_url)
    if not api_key and not local:
        return ("AI advisor is not configured. Set WARDRIVER_AI_API_KEY in the "
                "process environment, or point WARDRIVER_AI_BASE_URL at a local "
                "provider such as Ollama; the key is never saved in app config.")
    question = (question or "").strip()
    if not question:
        return "Enter a question for the AI advisor."
    if len(question) > 2000:
        return "Question is too long (maximum 2,000 characters)."

    model = os.environ.get("WARDRIVER_AI_MODEL", DEFAULT_AI_MODEL).strip()
    # Default model for a local Ollama instance when none is configured.
    if local and not os.environ.get("WARDRIVER_AI_MODEL", "").strip() and model == DEFAULT_AI_MODEL:
        model = "tinyllama"
    if local:
        if not (base_url.startswith("http://") or base_url.startswith("https://")):
            return "AI endpoint must use HTTP or HTTPS."
    elif not base_url.startswith("https://"):
        return "AI endpoint must use HTTPS."
    payload = {
        "model": model,
        "temperature": 0.2,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are Wardriver Lite's defensive network-health advisor. "
                    "Give practical advice about signal quality, secure configuration, "
                    "privacy, and troubleshooting for networks the operator owns or is "
                    "authorized to administer. Do not provide credential cracking, "
                    "password recovery, brute-force, capture exploitation, intrusion, "
                    "deauthentication, or unauthorized access instructions. Explain "
                    "uncertainty and do not infer facts absent from the summary."
                ),
            },
            {
                "role": "user",
                "content": json.dumps({
                    "question": question,
                    "aggregate_network_summary": summarize_networks(networks, live),
                }, ensure_ascii=False),
            },
        ],
    }
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(
        base_url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=AI_TIMEOUT_SECONDS) as response:
            data = json.loads(response.read(1_000_000).decode("utf-8"))
        answer = data["choices"][0]["message"]["content"]
        if not isinstance(answer, str) or not answer.strip():
            return "AI provider returned an empty response."
        return answer.strip()[:12000]
    except urllib.error.HTTPError as exc:
        # Do not echo request headers or the API key in error messages.
        return f"AI provider returned HTTP {exc.code}."
    except (urllib.error.URLError, TimeoutError, OSError):
        return "AI provider could not be reached before the timeout."
    except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError):
        return "AI provider response was not in the expected Chat Completions format."
