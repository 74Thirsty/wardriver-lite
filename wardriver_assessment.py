#!/usr/bin/env python3
"""Defensive wireless assessment helpers for Wardriver Lite.

This module turns already-collected scan rows into findings, evidence, and
remediation guidance. It does not run packet capture, deauthentication,
cracking, or any other active attack. It only reads the aggregate scan data
that Wardriver already collects.
"""
from __future__ import annotations

from typing import Any


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _security_category(security: str | None) -> str:
    value = str(security or "").strip().lower()
    if value in {"", "open", "--", "none", "unknown"}:
        return "open"
    if "wep" in value:
        return "wep"
    if "wpa3" in value:
        return "wpa3"
    if "wpa2" in value:
        return "wpa2"
    if "wpa" in value:
        return "wpa"
    return "other"


def assess_networks(networks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return a list of defensive findings for the given scan rows."""
    findings: list[dict[str, Any]] = []
    seen_ssids: dict[str, list[str]] = {}

    for row in networks or []:
        ssid = str(row.get("ssid") or "").strip() or "<hidden>"
        bssid = str(row.get("bssid") or "").strip() or "—"
        security = row.get("security")
        category = _security_category(security)
        signal = row.get("signal_percent")
        channel = row.get("channel")
        evidence = {
            "ssid": ssid,
            "bssid": bssid,
            "channel": channel,
            "security": security or "unknown",
            "signal_percent": signal,
        }

        if category == "open":
            findings.append({
                "id": "OPEN_NETWORK",
                "severity": "high",
                "title": "Open (unencrypted) network detected",
                "evidence": evidence,
                "recommendation": (
                    "Disable open access. Enable WPA2 or WPA3 with a strong "
                    "passphrase on equipment you administer."
                ),
            })
        elif category == "wep":
            findings.append({
                "id": "WEP_NETWORK",
                "severity": "critical",
                "title": "WEP encryption detected",
                "evidence": evidence,
                "recommendation": (
                    "Replace WEP with WPA2 or WPA3 immediately. WEP is "
                    "broken and offers no real protection."
                ),
            })
        elif category == "wpa":
            findings.append({
                "id": "LEGACY_WPA",
                "severity": "medium",
                "title": "Legacy WPA encryption detected",
                "evidence": evidence,
                "recommendation": (
                    "Upgrade to WPA2 or WPA3. Legacy WPA has known weaknesses."
                ),
            })
        elif category == "wpa2":
            findings.append({
                "id": "WPA2_OK",
                "severity": "info",
                "title": "WPA2 network detected",
                "evidence": evidence,
                "recommendation": (
                    "WPA2 is acceptable. Prefer WPA3 where both endpoints support it."
                ),
            })
        elif category == "wpa3":
            findings.append({
                "id": "WPA3_OK",
                "severity": "info",
                "title": "WPA3 network detected",
                "evidence": evidence,
                "recommendation": "No change needed. Keep firmware updated.",
            })

        try:
            if isinstance(signal, int) and signal < 40:
                findings.append({
                    "id": "WEAK_SIGNAL",
                    "severity": "low",
                    "title": "Weak signal on detected network",
                    "evidence": evidence,
                    "recommendation": (
                        "Reposition the access point or reduce interference. "
                        "Weak signal can indicate coverage gaps."
                    ),
                })
        except (TypeError, ValueError):
            pass

        seen_ssids.setdefault(ssid, []).append(bssid)

    # Duplicate SSID across different BSSIDs may indicate a rogue AP.
    for ssid, bssids in seen_ssids.items():
        unique = {b for b in bssids if b and b != "—"}
        if len(unique) > 1:
            findings.append({
                "id": "DUPLICATE_SSID",
                "severity": "medium",
                "title": "Same SSID advertised by multiple access points",
                "evidence": {"ssid": ssid, "bssids": sorted(unique)},
                "recommendation": (
                    "Verify all BSSIDs belong to you. Multiple BSSIDs for one "
                    "SSID can indicate a rogue or misconfigured access point."
                ),
            })

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["id"]))
    return findings


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Count findings by severity."""
    counts: dict[str, int] = {}
    for finding in findings or []:
        sev = str(finding.get("severity") or "unknown")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def render_markdown_report(findings: list[dict[str, Any]]) -> str:
    """Render findings as a Markdown report."""
    lines = ["# Wardriver Lite — Defensive Wireless Assessment", ""]
    counts = summarize_findings(findings)
    if counts:
        lines.append("## Summary")
        for sev in ("critical", "high", "medium", "low", "info"):
            if sev in counts:
                lines.append(f"- {sev}: {counts[sev]}")
        lines.append("")
    if not findings:
        lines.append("No findings. No networks assessed or all networks look healthy.")
        return "\n".join(lines) + "\n"
    lines.append("## Findings")
    for finding in findings:
        lines.append(f"### {finding['severity'].upper()} — {finding['title']}")
        lines.append(f"- ID: `{finding['id']}`")
        ev = finding.get("evidence", {})
        if isinstance(ev, dict):
            for key, value in ev.items():
                lines.append(f"- {key}: {value}")
        lines.append(f"- Recommendation: {finding['recommendation']}")
        lines.append("")
    return "\n".join(lines)
