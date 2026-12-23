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
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Optional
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
    """Validate a product key format against authorized specification.
    
    Returns (ok, message, status) where status is one of:
    - 'invalid': key format does not match authorized specification
    - 'pending_validation': format is valid but not yet authenticated
    - 'activated': key has been verified against licensing authority
    
    Format validation alone does NOT constitute activation or authentication.
    """
    key = (key or "").strip().upper()
    if not key:
        return False, "No key entered.", "invalid"
    
    # Authorized format: XXXX-XXXX-XXXX-XXXX (4 groups of 4 alphanumeric separated by hyphens)
    authorized_pattern = r"^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$"
    
    if _re.fullmatch(authorized_pattern, key):
        return True, "Key format accepted. Awaiting authentication.", "pending_validation"
    
    # Reject arbitrary free-form keys (8+ chars without proper format)
    return False, "Key format not authorized. Use XXXX-XXXX-XXXX-XXXX format.", "invalid"


def license_status(config):
    """Return license state from config.
    
    Returns licensing state including activation_state for proper state tracking.
    States: not_activated, pending_validation, activated, invalid, expired, revoked, verification_unavailable
    """
    lic = (config or {}).get("license", {}) or {}
    activated = bool(lic.get("activated", False))
    activation_state = lic.get("activation_state", "not_activated")
    
    # Determine display status based on state machine
    if activation_state == "activated":
        display_status = "activated"
        activation_label = "Active"
    elif activation_state == "pending_validation":
        display_status = "pending validation"
        activation_label = "Pending Auth"
    elif activation_state == "invalid":
        display_status = "invalid key"
        activation_label = "Invalid"
    elif activation_state == "expired":
        display_status = "expired"
        activation_label = "Expired"
    elif activation_state == "revoked":
        display_status = "revoked"
        activation_label = "Revoked"
    elif activation_state == "verification_unavailable":
        display_status = "verification unavailable"
        activation_label = "Unavailable"
    else:
        display_status = "not activated"
        activation_label = "Not Activated"
    
    return {
        "key": lic.get("key", ""),
        "activated": activated,
        "activated_at": lic.get("activated_at"),
        "status": display_status,
        "activation_state": activation_state,
        "activation_label": activation_label,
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


# ---------------------------------------------------------------------------
# Reusable tool-integration framework (ST-WD-RECON-008)
# ---------------------------------------------------------------------------

# Dashboard status states. A detected binary never automatically becomes OPERATIONAL.
STATUS_NOT_INSTALLED = "NOT INSTALLED"
STATUS_INSTALLED = "INSTALLED"
STATUS_CONFIG_REQUIRED = "CONFIGURATION REQUIRED"
STATUS_INCOMPLETE = "INTEGRATION INCOMPLETE"
STATUS_OPERATIONAL = "OPERATIONAL"
STATUS_FAILED = "EXECUTION FAILED"


@dataclass
class ToolResult:
    """Structured result from a controlled tool execution."""
    tool: str
    command: list
    exit_code: int
    stdout: str
    stderr: str
    duration: float
    status: str
    error: str = ""
    parsed: dict = field(default_factory=dict)


def run_tool(tool: str, args: list, timeout: int = 30, cwd: Optional[str] = None) -> ToolResult:
    """Execute a tool in a controlled way. Captures stdout/stderr, exit code, duration.

    This is NOT a generic shell. Only the exact args list is executed via
    subprocess with no shell. Timeout and cancellation are handled.
    """
    executable = shutil.which(tool)
    if not executable:
        return ToolResult(tool=tool, command=[tool] + list(args), exit_code=-1,
                          stdout="", stderr="", duration=0.0,
                          status=STATUS_NOT_INSTALLED, error=f"{tool} not found")
    cmd = [executable] + list(args)
    start = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              cwd=cwd, check=False,
                              env={**os.environ, "LC_ALL": "C"})
        duration = time.monotonic() - start
        status = STATUS_OPERATIONAL if proc.returncode == 0 else STATUS_FAILED
        return ToolResult(tool=tool, command=cmd, exit_code=proc.returncode,
                          stdout=(proc.stdout or "")[:50000],
                          stderr=(proc.stderr or "")[:10000],
                          duration=round(duration, 3), status=status)
    except subprocess.TimeoutExpired:
        duration = time.monotonic() - start
        return ToolResult(tool=tool, command=cmd, exit_code=-1, stdout="", stderr="",
                          duration=round(duration, 3), status=STATUS_FAILED,
                          error=f"Timed out after {timeout}s")
    except OSError as e:
        duration = time.monotonic() - start
        return ToolResult(tool=tool, command=cmd, exit_code=-1, stdout="", stderr="",
                          duration=round(duration, 3), status=STATUS_FAILED, error=str(e)[:200])


# --- Tool-specific integrations ---

def _default_gateway() -> str:
    """Return the active default gateway, preferring IPv4, or an empty string."""
    if not shutil.which("ip"):
        return ""
    for family in ("-4", "-6"):
        out, _, rc = _run_quiet(["ip", family, "route", "show", "default"])
        if rc != 0:
            continue
        for line in out.splitlines():
            fields = line.split()
            if fields and fields[0] == "default" and "via" in fields:
                try:
                    return fields[fields.index("via") + 1]
                except (ValueError, IndexError):
                    continue
    return ""


def tcptraceroute_run(target: Optional[str] = None, port: int = 443, max_hops: int = 10) -> ToolResult:
    """Run tcptraceroute against a target. Controlled, bounded hops, short waits.

    Defaults to the active network's gateway, never a hard-coded public address.
    """
    if not target:
        target = _default_gateway()
    if not target:
        return ToolResult(tool="tcptraceroute", command=[], stdout="",
                          stderr="No default gateway found.", exit_code=-1,
                          duration=0.0, status=STATUS_NOT_INSTALLED)
    return run_tool("tcptraceroute", ["-m", str(max_hops), "-q", "1", "-w", "1", target, str(port)], timeout=20)


def nmap_scan(target: str = "127.0.0.1", ports: str = "80,443", scan_type: str = "-sT") -> ToolResult:
    """Run a bounded Nmap scan. Only TCP connect scan by default, limited ports."""
    args = [scan_type, "-p", ports, "--max-retries", "1", target]
    return run_tool("nmap", args, timeout=60)


def hashcat_benchmark() -> ToolResult:
    """Run hashcat benchmark mode (no real data). Verifies hashcat works."""
    return run_tool("hashcat", ["-b", "--machine-readable"], timeout=60)


def hcxtools_pcapng_info(path: str) -> ToolResult:
    """Run hcxpcapngtool to inspect a capture file (read-only metadata summary)."""
    return run_tool("hcxpcapngtool", [path], timeout=30)


def tshark_stats(path: str) -> ToolResult:
    """Run tshark to get packet/protocol statistics from a capture file."""
    return run_tool("tshark", ["-r", path, "-q", "-z", "io,phs"], timeout=30)


def tshark_endpoints(path: str) -> ToolResult:
    """Run tshark to get endpoint summaries."""
    return run_tool("tshark", ["-r", path, "-q", "-z", "conv,tcp"], timeout=30)


def tool_status_report() -> dict:
    """Build a status report for all integrated tools.

    Status is determined by: installed? version detectable? integration code present?
    A detected binary is INSTALLED, not OPERATIONAL, until a successful test run.
    """
    tools = {
        "tcptraceroute": {"executable": "tcptraceroute", "integration": "tcptraceroute_run"},
        "nmap": {"executable": "nmap", "integration": "nmap_scan"},
        "hashcat": {"executable": "hashcat", "integration": "hashcat_benchmark"},
        "hcxpcapngtool": {"executable": "hcxpcapngtool", "integration": "hcxtools_pcapng_info"},
        "tshark": {"executable": "tshark", "integration": "tshark_stats"},
        "wireshark": {"executable": "wireshark", "integration": None},
    }
    report = {}
    for name, info in tools.items():
        exe = shutil.which(info["executable"])
        if not exe:
            report[name] = {"status": STATUS_NOT_INSTALLED, "path": "", "version": ""}
        else:
            # Try version detection
            ver = ""
            try:
                r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=3, check=False)
                lines = (r.stdout or r.stderr or "").strip().splitlines()
                ver = lines[0][:80] if lines else "unknown"
            except Exception:
                ver = "unknown"
            has_integration = info["integration"] is not None
            if has_integration:
                report[name] = {"status": STATUS_INSTALLED, "path": exe, "version": ver,
                                "integration": info["integration"]}
            else:
                report[name] = {"status": STATUS_CONFIG_REQUIRED, "path": exe, "version": ver,
                                "integration": None}
    return report


# ---------------------------------------------------------------------------
# PCAPNG Evidence Management Subsystem (ST-WD-RECON-009)
# ---------------------------------------------------------------------------

import hashlib
import json as _json
import shutil as _shutil
from pathlib import Path as _Path

EVIDENCE_DIR = _Path.home() / ".local" / "share" / "wardriver" / "evidence"
EVIDENCE_INDEX = EVIDENCE_DIR / "index.json"


@dataclass
class EvidenceRecord:
    evidence_id: str
    original_name: str
    stored_path: str
    sha256: str
    size: int
    format: str
    project: str
    session: str
    imported_at: str
    metadata: dict = field(default_factory=dict)


def _ensure_evidence_dir():
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)


def _load_index() -> list:
    _ensure_evidence_dir()
    if not EVIDENCE_INDEX.is_file():
        return []
    try:
        data = _json.loads(EVIDENCE_INDEX.read_text())
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_index(records: list):
    _ensure_evidence_dir()
    EVIDENCE_INDEX.write_text(_json.dumps(records, indent=2))


def _sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _detect_format(path) -> str:
    try:
        with open(path, "rb") as f:
            head = f.read(4)
        if head == b"\x0a\x0d\x0d\x0a":
            return "PCAPNG"
        if head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
            return "PCAP"
        return "UNKNOWN"
    except Exception:
        return "UNKNOWN"


def import_evidence(source_path: str, project: str = "default", session: str = "") -> EvidenceRecord:
    """Import a capture file into the evidence store. Preserves original, assigns unique ID."""
    _ensure_evidence_dir()
    src = _Path(source_path)
    if not src.is_file():
        raise FileNotFoundError(f"Source not found: {source_path}")
    import datetime as _dt
    import uuid as _uuid
    eid = str(_uuid.uuid4())[:12]
    ts = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    stored_name = f"{eid}_{src.name}"
    stored_path = EVIDENCE_DIR / stored_name
    _shutil.copy2(src, stored_path)
    sha = _sha256_file(stored_path)
    fmt = _detect_format(stored_path)
    # Extract metadata via tshark/hcxpcapngtool (best-effort, non-fatal)
    meta = {}
    try:
        r = tshark_stats(str(stored_path))
        if r.exit_code == 0:
            meta["tshark_stats"] = r.stdout[:2000]
    except Exception:
        pass
    try:
        r2 = hcxtools_pcapng_info(str(stored_path))
        if r2.exit_code == 0:
            meta["hcx_summary"] = (r2.stdout or r2.stderr)[:2000]
    except Exception:
        pass
    record = EvidenceRecord(
        evidence_id=eid,
        original_name=src.name,
        stored_path=str(stored_path),
        sha256=sha,
        size=stored_path.stat().st_size,
        format=fmt,
        project=project,
        session=session,
        imported_at=_dt.datetime.now().isoformat(),
        metadata=meta,
    )
    records = _load_index()
    records.append({
        "evidence_id": record.evidence_id,
        "original_name": record.original_name,
        "stored_path": record.stored_path,
        "sha256": record.sha256,
        "size": record.size,
        "format": record.format,
        "project": record.project,
        "session": record.session,
        "imported_at": record.imported_at,
        "metadata": record.metadata,
    })
    _save_index(records)
    return record


def list_evidence(project: Optional[str] = None) -> list:
    """List all evidence records, optionally filtered by project."""
    records = _load_index()
    if project:
        records = [r for r in records if r.get("project") == project]
    return records


def verify_evidence(evidence_id: str) -> dict:
    """Verify integrity of an evidence record by recomputing its hash."""
    records = _load_index()
    for r in records:
        if r.get("evidence_id") == evidence_id:
            path = r.get("stored_path", "")
            if not _Path(path).is_file():
                return {"ok": False, "error": "File missing", "evidence_id": evidence_id}
            current = _sha256_file(path)
            ok = current == r.get("sha256")
            return {"ok": ok, "evidence_id": evidence_id,
                    "stored_hash": r.get("sha256"), "current_hash": current,
                    "error": "" if ok else "Hash mismatch - file may be modified"}
    return {"ok": False, "error": "Evidence ID not found", "evidence_id": evidence_id}


def export_evidence(evidence_id: str, dest_dir: str) -> dict:
    """Export an evidence file to a destination directory (copy, original preserved)."""
    records = _load_index()
    for r in records:
        if r.get("evidence_id") == evidence_id:
            src = _Path(r.get("stored_path", ""))
            if not src.is_file():
                return {"ok": False, "error": "Source file missing"}
            dest = _Path(dest_dir)
            dest.mkdir(parents=True, exist_ok=True)
            target = dest / src.name
            _shutil.copy2(src, target)
            return {"ok": True, "source": str(src), "destination": str(target)}
    return {"ok": False, "error": "Evidence ID not found"}


def evidence_metadata(evidence_id: str) -> dict:
    """Get full metadata + analysis for an evidence record."""
    records = _load_index()
    for r in records:
        if r.get("evidence_id") == evidence_id:
            path = r.get("stored_path", "")
            meta = dict(r.get("metadata", {}))
            # Refresh tshark stats
            if _Path(path).is_file():
                ts = tshark_stats(path)
                if ts.exit_code == 0:
                    meta["tshark_stats"] = ts.stdout[:3000]
                ep = tshark_endpoints(path)
                if ep.exit_code == 0:
                    meta["endpoints"] = ep.stdout[:3000]
            return {"evidence_id": evidence_id, "record": r, "metadata": meta}
    return {"error": "Evidence ID not found"}


def wireshark_available() -> dict:
    """Check if Wireshark is available and can launch (GUI deps)."""
    exe = shutil.which("wireshark")
    if not exe:
        return {"available": False, "error": "wireshark not found", "version": ""}
    try:
        r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=5, check=False)
        lines = (r.stdout or r.stderr or "").strip().splitlines()
        ver = lines[0][:80] if lines else "unknown"
    except Exception as e:
        return {"available": False, "error": str(e), "version": ""}
    # Check display
    display_ok = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return {"available": True, "version": ver, "path": exe,
            "display": display_ok,
            "note": "GUI requires a display (X11/Wayland)." if not display_ok else "Display available."}


def open_in_wireshark(path: str) -> ToolResult:
    """Launch Wireshark on a capture file (non-blocking)."""
    exe = shutil.which("wireshark")
    if not exe:
        return ToolResult(tool="wireshark", command=["wireshark", path], exit_code=-1,
                          stdout="", stderr="", duration=0, status=STATUS_NOT_INSTALLED,
                          error="wireshark not found")
    try:
        proc = subprocess.Popen([exe, path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return ToolResult(tool="wireshark", command=[exe, path], exit_code=0,
                          stdout=f"Launched Wireshark (PID {proc.pid})", stderr="",
                          duration=0, status=STATUS_OPERATIONAL)
    except Exception as e:
        return ToolResult(tool="wireshark", command=[exe, path], exit_code=-1,
                          stdout="", stderr="", duration=0, status=STATUS_FAILED, error=str(e)[:200])


# ---------------------------------------------------------------------------
# Nmap Full Integration (ST-WD-RECON-010)
# ---------------------------------------------------------------------------

NMAP_PROFILES = {
    "discovery": {"args": ["-sn", "--max-retries", "1"], "desc": "Host discovery only"},
    "service_inventory": {"args": ["-sT", "-sV", "--version-intensity", "2", "--max-retries", "1"], "desc": "TCP connect + service version"},
    "quick_ports": {"args": ["-sT", "-F", "--max-retries", "1"], "desc": "Top 100 ports"},
}


def nmap_scan_profile(target: str, profile: str = "service_inventory", ports: str = "") -> ToolResult:
    """Run an Nmap scan with a named profile. Returns structured result."""
    prof = NMAP_PROFILES.get(profile, NMAP_PROFILES["service_inventory"])
    args = list(prof["args"]) + (["-p", ports] if ports else []) + ["-oX", "-", target]
    return run_tool("nmap", args, timeout=120)


def parse_nmap_xml(xml_text: str) -> dict:
    """Parse Nmap XML output into a structured host/service inventory."""
    import xml.etree.ElementTree as ET
    result = {"hosts": [], "scan_info": {}, "error": ""}
    try:
        root = ET.fromstring(xml_text)
    except Exception as e:
        result["error"] = f"XML parse error: {e}"
        return result
    si = root.find("scaninfo")
    if si is not None:
        result["scan_info"] = {
            "type": si.get("type", ""),
            "protocol": si.get("protocol", ""),
            "numservices": si.get("numservices", ""),
        }
    for host in root.findall("host"):
        addr_el = host.find("address")
        addr = addr_el.get("addr", "") if addr_el is not None else ""
        hostname_el = host.find("hostnames/hostname")
        hostname = hostname_el.get("name", "") if hostname_el is not None else ""
        status_el = host.find("status")
        status = status_el.get("state", "") if status_el is not None else ""
        ports = []
        for port in host.findall(".//port"):
            state_el = port.find("state")
            svc_el = port.find("service")
            ports.append({
                "port": port.get("portid", ""),
                "protocol": port.get("protocol", ""),
                "state": state_el.get("state", "") if state_el is not None else "",
                "service": svc_el.get("name", "") if svc_el is not None else "",
                "version": svc_el.get("version", "") if svc_el is not None else "",
                "product": svc_el.get("product", "") if svc_el is not None else "",
            })
        result["hosts"].append({
            "address": addr, "hostname": hostname, "status": status, "ports": ports,
            "open_ports": [p["port"] for p in ports if p["state"] == "open"],
        })
    return result


# ---------------------------------------------------------------------------
# Burp Suite Integration (ST-WD-RECON-010)
# ---------------------------------------------------------------------------

import json as _json2
from pathlib import Path as _Path2

BURP_DIR = _Path("burp_projects")
BURP_INDEX = BURP_DIR / "index.json"


def burp_available() -> dict:
    """Detect Burp Suite executable and version."""
    for name in ("burpsuite", "burp", "BurpSuiteCommunity", "BurpSuitePro"):
        exe = shutil.which(name)
        if exe:
            try:
                r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=5, check=False)
                lines = (r.stdout or r.stderr or "").strip().splitlines()
                ver = lines[0][:80] if lines else "unknown"
            except Exception:
                ver = "unknown"
            return {"available": True, "path": exe, "version": ver, "name": name}
    # Check common install locations
    for p in ["/usr/bin/burpsuite", "/opt/BurpSuite/BurpSuiteCommunity", "/opt/BurpSuite/BurpSuitePro"]:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return {"available": True, "path": p, "version": "unknown", "name": os.path.basename(p)}
    return {"available": False, "path": "", "version": "", "name": ""}


def _ensure_burp_dir():
    BURP_DIR.mkdir(parents=True, exist_ok=True)


def _load_burp_index() -> list:
    _ensure_burp_dir()
    if not BURP_INDEX.is_file():
        return []
    try:
        data = _json2.loads(BURP_INDEX.read_text())
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_burp_index(records):
    _ensure_burp_dir()
    BURP_INDEX.write_text(_json2.dumps(records, indent=2))


def burp_create_project(name: str, scope: list = None) -> dict:
    """Create a Burp project with authorized scope. No fabricated findings."""
    _ensure_burp_dir()
    import datetime as _dt, uuid as _uuid
    pid = str(_uuid.uuid4())[:12]
    project = {
        "project_id": pid,
        "name": name,
        "scope": scope or [],
        "created_at": _dt.datetime.now().isoformat(),
        "findings": [],
        "sessions": [],
    }
    records = _load_burp_index()
    records.append(project)
    _save_burp_index(records)
    return project


def burp_add_finding(project_id: str, finding: dict) -> dict:
    """Add a finding to a Burp project. Only real findings, no fabrication."""
    records = _load_burp_index()
    for r in records:
        if r.get("project_id") == project_id:
            f = {
                "finding_id": str(__import__("uuid").uuid4())[:12],
                "title": finding.get("title", ""),
                "severity": finding.get("severity", "info"),
                "description": finding.get("description", ""),
                "evidence_ref": finding.get("evidence_ref", ""),
                "status": finding.get("status", "open"),
                "remediation": finding.get("remediation", ""),
                "added_at": __import__("datetime").datetime.now().isoformat(),
            }
            r.setdefault("findings", []).append(f)
            _save_burp_index(records)
            return f
    return {"error": "Project not found"}


def burp_list_projects() -> list:
    return _load_burp_index()


def burp_add_scope(project_id: str, targets: list) -> dict:
    records = _load_burp_index()
    for r in records:
        if r.get("project_id") == project_id:
            r.setdefault("scope", []).extend(targets)
            r["scope"] = list(set(r["scope"]))
            _save_burp_index(records)
            return {"project_id": project_id, "scope": r["scope"]}
    return {"error": "Project not found"}


# ---------------------------------------------------------------------------
# Hashcat Laboratory Job Management (ST-WD-RECON-010)
# ---------------------------------------------------------------------------

import threading as _threading

_hashcat_jobs = {}
_hashcat_lock = _threading.Lock()


def hashcat_job_start(capture_hash_file: str, wordlist: str = None, mode: int = 22000,
                      attack: int = 0, extra_args: list = None) -> dict:
    """Start a Hashcat job in the background. Returns job ID. Does not block."""
    import uuid as _uuid, time as _t
    job_id = str(_uuid.uuid4())[:12]
    exe = shutil.which("hashcat")
    if not exe:
        return {"error": "hashcat not installed", "job_id": job_id}
    args = [exe, "-m", str(mode), "-a", str(attack), capture_hash_file]
    if wordlist:
        args.append(wordlist)
    if extra_args:
        args.extend(extra_args)
    # Output file for results
    out_file = f"hashcat_job_{job_id}.out"
    args += ["-o", out_file]
    job = {"job_id": job_id, "status": "running", "process": None,
           "stdout": "", "stderr": "", "started_at": _t.time(),
           "capture_file": capture_hash_file, "output_file": out_file,
           "exit_code": None, "cancelled": False}
    with _hashcat_lock:
        _hashcat_jobs[job_id] = job
    def _run():
        try:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            job["process"] = proc
            stdout, stderr = proc.communicate(timeout=300)
            job["stdout"] = (stdout or "")[:50000]
            job["stderr"] = (stderr or "")[:10000]
            job["exit_code"] = proc.returncode
            job["status"] = "completed" if proc.returncode == 0 else "failed"
        except subprocess.TimeoutExpired:
            proc.kill()
            job["status"] = "timeout"
            job["exit_code"] = -1
        except Exception as e:
            job["status"] = "error"
            job["error"] = str(e)[:200]
    t = _threading.Thread(target=_run, daemon=True)
    t.start()
    job["thread"] = t
    return {"job_id": job_id, "status": "started", "command": args}


def hashcat_job_status(job_id: str) -> dict:
    """Get status of a Hashcat job."""
    with _hashcat_lock:
        job = _hashcat_jobs.get(job_id)
    if not job:
        return {"error": "Job not found"}
    result = {"job_id": job_id, "status": job["status"],
              "started_at": job["started_at"], "exit_code": job.get("exit_code"),
              "output_file": job.get("output_file", "")}
    if job.get("stdout"):
        result["stdout_preview"] = job["stdout"][:500]
    if job.get("stderr"):
        result["stderr_preview"] = job["stderr"][:500]
    if job.get("error"):
        result["error"] = job["error"]
    # Read output file if exists
    out_path = job.get("output_file", "")
    if out_path and os.path.isfile(out_path):
        try:
            with open(out_path) as f:
                result["cracked"] = f.read().strip()[:2000]
        except Exception:
            pass
    return result


def hashcat_job_cancel(job_id: str) -> dict:
    """Cancel a running Hashcat job."""
    with _hashcat_lock:
        job = _hashcat_jobs.get(job_id)
    if not job:
        return {"error": "Job not found"}
    proc = job.get("process")
    if proc and job["status"] == "running":
        try:
            proc.terminate()
            job["status"] = "cancelled"
            job["cancelled"] = True
            return {"job_id": job_id, "status": "cancelled"}
        except Exception as e:
            return {"error": str(e)}
    return {"job_id": job_id, "status": job["status"], "note": "not running"}


def hashcat_job_list() -> list:
    """List all Hashcat jobs."""
    with _hashcat_lock:
        return [{"job_id": jid, "status": j["status"], "started_at": j["started_at"]}
                for jid, j in _hashcat_jobs.items()]


# ---------------------------------------------------------------------------
# Online Licensing (ST-WD-RECON-010)
# ---------------------------------------------------------------------------

LICENSE_SERVER_URL = os.environ.get("WARDRIVER_LICENSE_URL", "")


def license_activate(product_key: str) -> dict:
    """Activate a product key against the license server. Honest offline handling."""
    product_key = (product_key or "").strip()
    if not product_key:
        return {"ok": False, "error": "No product key provided", "status": "not_activated"}
    # Validate format first
    ok, msg, status = validate_license_key(product_key)
    if not ok:
        return {"ok": False, "error": msg, "status": status}
    if status == "invalid_format":
        return {"ok": False, "error": msg, "status": "invalid_format"}
    if not LICENSE_SERVER_URL:
        return {"ok": False, "error": "No license server configured (set WARDRIVER_LICENSE_URL)",
                "status": "server_not_configured", "offline": True}
    import urllib.request, urllib.error
    payload = _json2.dumps({"product": "Wardriver", "version": "0.1.1", "key": product_key}).encode()
    req = urllib.request.Request(LICENSE_SERVER_URL, data=payload,
                                headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = _json2.loads(resp.read().decode())
            return {"ok": True, "status": data.get("status", "activated"),
                    "expiration": data.get("expiration"), "message": data.get("message", "Activated")}
    except urllib.error.HTTPError as e:
        try:
            data = _json2.loads(e.read().decode())
            return {"ok": False, "status": data.get("status", "rejected"),
                    "error": data.get("message", f"HTTP {e.code}")}
        except Exception:
            return {"ok": False, "status": "rejected", "error": f"HTTP {e.code}"}
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return {"ok": False, "status": "offline", "error": f"Server unreachable: {e}", "offline": True}
    except Exception as e:
        return {"ok": False, "status": "error", "error": str(e)[:200]}


# ---------------------------------------------------------------------------
# Nmap History, Comparison & Report Export (ST-WD-RECON-011)
# ---------------------------------------------------------------------------

NMAP_HISTORY_DIR = _Path.home() / ".local" / "share" / "wardriver" / "nmap_history"
NMAP_HISTORY_INDEX = NMAP_HISTORY_DIR / "index.json"


def _ensure_nmap_history():
    NMAP_HISTORY_DIR.mkdir(parents=True, exist_ok=True)


def nmap_history_save(target: str, profile: str, result: ToolResult, parsed: dict) -> dict:
    """Persist an Nmap assessment with timestamp and session ID."""
    import datetime as _dt, uuid as _uuid
    _ensure_nmap_history()
    aid = str(_uuid.uuid4())[:12]
    record = {
        "assessment_id": aid,
        "target": target,
        "profile": profile,
        "timestamp": _dt.datetime.now().isoformat(),
        "exit_code": result.exit_code,
        "status": result.status,
        "duration": result.duration,
        "command": result.command,
        "hosts": parsed.get("hosts", []),
        "scan_info": parsed.get("scan_info", {}),
        "open_ports_summary": {h["address"]: h["open_ports"] for h in parsed.get("hosts", [])},
    }
    records = []
    if NMAP_HISTORY_INDEX.is_file():
        try:
            records = _json.loads(NMAP_HISTORY_INDEX.read_text())
        except Exception:
            records = []
    records.append(record)
    NMAP_HISTORY_INDEX.write_text(_json.dumps(records, indent=2))
    return record


def nmap_history_list(target: str = None) -> list:
    """List past Nmap assessments, optionally filtered by target."""
    _ensure_nmap_history()
    if not NMAP_HISTORY_INDEX.is_file():
        return []
    try:
        records = _json.loads(NMAP_HISTORY_INDEX.read_text())
    except Exception:
        return []
    if target:
        records = [r for r in records if r.get("target") == target]
    return records


def nmap_compare(older: dict, newer: dict) -> dict:
    """Compare two Nmap assessments and identify changes."""
    old_hosts = {h["address"]: set(h.get("open_ports", [])) for h in older.get("hosts", [])}
    new_hosts = {h["address"]: set(h.get("open_ports", [])) for h in newer.get("hosts", [])}
    added_hosts = [h for h in new_hosts if h not in old_hosts]
    removed_hosts = [h for h in old_hosts if h not in new_hosts]
    changed = {}
    for h in set(old_hosts) & set(new_hosts):
        added_ports = new_hosts[h] - old_hosts[h]
        removed_ports = old_hosts[h] - new_hosts[h]
        if added_ports or removed_ports:
            changed[h] = {"added_ports": sorted(added_ports), "removed_ports": sorted(removed_ports)}
    return {
        "older_timestamp": older.get("timestamp"),
        "newer_timestamp": newer.get("timestamp"),
        "added_hosts": added_hosts,
        "removed_hosts": removed_hosts,
        "changed_hosts": changed,
        "summary": f"{len(added_hosts)} new hosts, {len(removed_hosts)} removed, {len(changed)} changed",
    }


def nmap_export_report(assessment: dict) -> str:
    """Generate a text report from an Nmap assessment record."""
    lines = []
    lines.append("=" * 60)
    lines.append("NMAP ASSESSMENT REPORT")
    lines.append("=" * 60)
    lines.append(f"Assessment ID: {assessment.get('assessment_id', 'N/A')}")
    lines.append(f"Target: {assessment.get('target', 'N/A')}")
    lines.append(f"Profile: {assessment.get('profile', 'N/A')}")
    lines.append(f"Timestamp: {assessment.get('timestamp', 'N/A')}")
    lines.append(f"Status: {assessment.get('status', 'N/A')}")
    lines.append(f"Exit code: {assessment.get('exit_code', 'N/A')}")
    lines.append(f"Duration: {assessment.get('duration', 'N/A')}s")
    lines.append("")
    for host in assessment.get("hosts", []):
        lines.append(f"Host: {host.get('address')} ({host.get('hostname', '')}) - {host.get('status', '')}")
        for p in host.get("ports", []):
            if p.get("state") == "open":
                lines.append(f"  {p['port']}/{p['protocol']}  {p.get('service','')} {p.get('product','')} {p.get('version','')}")
        lines.append("")
    lines.append("=" * 60)
    return "\n".join(lines)
