"""Local proxy-chain profile management and endpoint diagnostics.

This module manages operator-supplied proxy endpoints only. It does not scan
networks, alter system proxy settings, store credentials, or silently reroute
traffic. Endpoint diagnostics test TCP reachability and TLS negotiation for
HTTPS proxies; they do not claim that an authenticated proxy can relay traffic.
"""
from __future__ import annotations

import json
import socket
import ssl
import time
from pathlib import Path
from typing import Any

SUPPORTED_PROTOCOLS = {"SOCKS4", "SOCKS5", "HTTP", "HTTPS"}
DEFAULT_TIMEOUT = 4.0


def validate_endpoint(endpoint: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize one manually configured proxy endpoint."""
    protocol = str(endpoint.get("protocol", "")).upper()
    host = str(endpoint.get("host", "")).strip()
    port = int(endpoint.get("port", 0))
    if protocol not in SUPPORTED_PROTOCOLS:
        raise ValueError("Protocol must be SOCKS4, SOCKS5, HTTP, or HTTPS.")
    if not host or len(host) > 253 or any(ch.isspace() for ch in host):
        raise ValueError("Enter a valid proxy hostname or IP address.")
    if not 1 <= port <= 65535:
        raise ValueError("Proxy port must be between 1 and 65535.")
    return {
        "name": str(endpoint.get("name") or f"{protocol} {host}:{port}")[:64],
        "protocol": protocol, "host": host, "port": port,
        "enabled": bool(endpoint.get("enabled", True)),
    }


def load_profiles(path: str | Path) -> dict[str, Any]:
    """Load local profiles; malformed or missing files yield an empty store."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("profiles", {}), dict):
            return {"active_profile": "", "profiles": {}}
        cleaned = {}
        for name, rows in data.get("profiles", {}).items():
            if isinstance(name, str) and isinstance(rows, list):
                cleaned[name] = [validate_endpoint(row) for row in rows if isinstance(row, dict)]
        active = data.get("active_profile", "")
        return {"active_profile": active if active in cleaned else "", "profiles": cleaned}
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return {"active_profile": "", "profiles": {}}


def save_profiles(path: str | Path, data: dict[str, Any]) -> None:
    """Persist endpoint metadata only; credentials are intentionally unsupported."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    safe = {"active_profile": str(data.get("active_profile", "")),
            "profiles": {}}
    for name, rows in data.get("profiles", {}).items():
        if not isinstance(name, str) or not name.strip() or len(name) > 64:
            raise ValueError("Profile names must contain 1–64 characters.")
        safe["profiles"][name] = [validate_endpoint(row) for row in rows]
    if safe["active_profile"] not in safe["profiles"]:
        safe["active_profile"] = ""
    temp = target.with_suffix(target.suffix + ".tmp")
    temp.write_text(json.dumps(safe, indent=2) + "\n", encoding="utf-8")
    temp.replace(target)


def probe_endpoint(endpoint: dict[str, Any], timeout: float = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Check TCP reachability and HTTPS TLS setup for one configured endpoint."""
    item = validate_endpoint(endpoint)
    started = time.monotonic()
    try:
        raw = socket.create_connection((item["host"], item["port"]), timeout=timeout)
        with raw:
            if item["protocol"] == "HTTPS":
                context = ssl.create_default_context()
                with context.wrap_socket(raw, server_hostname=item["host"]) as secured:
                    secured.getpeercert()
            elapsed = (time.monotonic() - started) * 1000
        return {"status": "reachable", "latency_ms": round(elapsed, 1),
                "detail": "TCP reachable; HTTPS TLS verified." if item["protocol"] == "HTTPS"
                else "TCP reachable; proxy protocol/authentication not yet verified."}
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        return {"status": "unreachable", "latency_ms": None,
                "detail": f"{type(exc).__name__}: {str(exc)[:160]}"}


def enabled_chain(profile: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return validated enabled hops in their configured order."""
    return [validate_endpoint(row) for row in profile if row.get("enabled", True)]
