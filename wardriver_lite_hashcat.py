#!/usr/bin/env python3
"""
Wi-Fi Hunter — hashcat + HCX offline capture/crack integration.

Handles PCAP ingestion, hcxpcapngtool conversion to hashcat format,
and hashcat WPA/WPA2 PSK cracking. Detection-only for the live capture
tools (hcxdumptool); cracking runs only on files the operator supplies.

Usage:
  python3 wardriver_lite_hashcat.py --detect
  python3 wardriver_lite_hashcat.py --convert capture.pcap -o out.hc22000
  python3 wardriver_lite_hashcat.py --crack out.hc22000 -w wordlist.txt
  python3 wardriver_lite_hashcat.py --pipeline capture.pcap -w wordlist.txt
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HCX_TOOLS = {
    "capture": ["hcxdumptool", "hcxpcapngtool"],
    "crack": ["hashcat"],
}

# hashcat mode 22000 = WPA-PBKDF2-PMKID+EAPOL (modern replacement for 2500/16800)
HC_MODE_WPA = "22000"


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run(args, timeout=8):
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=timeout,
                           check=False, env={**os.environ, "LC_ALL": "C"})
        return p.stdout.strip(), p.stderr.strip(), p.returncode
    except (FileNotFoundError, subprocess.TimeoutExpired, PermissionError) as e:
        return "", str(e), 127


def detect_tools():
    """Return {group: {tool: path_or_None}} for HCX/hashcat tooling."""
    found = {group: {} for group in HCX_TOOLS}
    for group, names in HCX_TOOLS.items():
        for name in names:
            found[group][name] = shutil.which(name)
    return found


def require_tool(name, group):
    path = shutil.which(name)
    if not path:
        raise FileNotFoundError(
            f"{name} not found on PATH (group: {group}). "
            f"Install it and retry.")
    return path


def convert_pcap(pcap_path, out_path=None):
    """Run hcxpcapngtool: PCAP/PCAPNG -> hashcat 22000 hash file."""
    pcap_path = Path(pcap_path)
    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP not found: {pcap_path}")
    tool = require_tool("hcxpcapngtool", "capture")
    if out_path is None:
        out_path = pcap_path.with_suffix(".hc22000")
    else:
        out_path = Path(out_path)
    cmd = [tool, "-o", str(out_path), str(pcap_path)]
    out, err, rc = run(cmd, timeout=120)
    if rc != 0:
        raise RuntimeError(f"hcxpcapngtool failed (rc={rc}): {err or out}")
    if not out_path.exists() or out_path.stat().st_size == 0:
        raise RuntimeError(
            "Conversion produced no output — PCAP likely has no "
            "EAPOL handshakes or PMKIDs.")
    return out_path, out


def crack_hashes(hash_file, wordlist, hashcat_bin=None, extra_args=None,
                 session=None, potfile=None, timeout=0):
    """Run hashcat in WPA mode 22000 against a wordlist.

    timeout=0 means no timeout (cracking can run long). Returns
    (success, stdout, stderr, returncode).
    """
    hash_file = Path(hash_file)
    wordlist = Path(wordlist)
    if not hash_file.exists():
        raise FileNotFoundError(f"Hash file not found: {hash_file}")
    if not wordlist.exists():
        raise FileNotFoundError(f"Wordlist not found: {wordlist}")
    tool = hashcat_bin or require_tool("hashcat", "crack")
    if session is None:
        session = f"wardriver-{int(time.time())}"
    cmd = [tool, "-m", HC_MODE_WPA, "-a", "0", str(hash_file),
           str(wordlist), "--session", session, "--force", "--status", "--status-timer", "10"]
    if potfile:
        cmd += ["--potfile-path", str(potfile)]
    if extra_args:
        cmd += list(extra_args)
    out, err, rc = run(cmd, timeout=timeout if timeout > 0 else None)
    return rc == 0, out, err, rc


def show_results(hash_file, potfile=None):
    """Pull cracked passwords from hashcat's --show output."""
    tool = require_tool("hashcat", "crack")
    cmd = [tool, "-m", HC_MODE_WPA, "--show", str(hash_file)]
    if potfile:
        cmd += ["--potfile-path", str(potfile)]
    out, err, rc = run(cmd, timeout=60)
    results = []
    if rc == 0 and out:
        for line in out.splitlines():
            # format: hash:password (hash may contain colons)
            if ":" in line:
                hash_part, _, password = line.rpartition(":")
                results.append({"hash": hash_part, "password": password})
    return results


def pipeline(pcap_path, wordlist, out_dir=None, extra_hashcat_args=None):
    """End-to-end: PCAP -> hc22000 -> crack -> report cracked creds."""
    pcap_path = Path(pcap_path)
    if out_dir is None:
        out_dir = pcap_path.parent
    else:
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

    report = {"started_at": now(), "pcap": str(pcap_path),
              "wordlist": str(wordlist), "steps": {}}

    # Step 1: convert
    t0 = time.time()
    hash_file, conv_out = convert_pcap(pcap_path, out_dir / (pcap_path.stem + ".hc22000"))
    report["steps"]["convert"] = {"rc": 0, "elapsed_s": round(time.time() - t0, 2),
                                     "hash_file": str(hash_file), "output": conv_out[:500]}

    # Step 2: crack
    t0 = time.time()
    potfile = out_dir / (pcap_path.stem + ".potfile")
    ok, out, err, rc = crack_hashes(hash_file, wordlist, potfile=potfile,
                                    extra_args=extra_hashcat_args)
    report["steps"]["crack"] = {"rc": rc, "elapsed_s": round(time.time() - t0, 2),
                                    "stdout": out[:1000], "stderr": err[:1000]}

    # Step 3: results
    t0 = time.time()
    creds = show_results(hash_file, potfile=potfile)
    report["steps"]["results"] = {"elapsed_s": round(time.time() - t0, 2),
                                      "cracked": creds}
    report["finished_at"] = now()
    report["success"] = len(creds) > 0
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description="Wi-Fi Hunter hashcat/HCX module")
    ap.add_argument("--detect", action="store_true", help="Show tool detection map")
    ap.add_argument("--convert", type=Path, help="PCAP/PCAPNG to convert")
    ap.add_argument("-o", "--output", type=Path, help="Output hash file path")
    ap.add_argument("--crack", type=Path, help="hc22000 hash file to crack")
    ap.add_argument("-w", "--wordlist", type=Path, help="Wordlist for cracking")
    ap.add_argument("--pipeline", type=Path, help="PCAP to run end-to-end")
    ap.add_argument("--out-dir", type=Path, help="Output directory for pipeline")
    ap.add_argument("--json", action="store_true", help="Emit pipeline report as JSON")
    args = ap.parse_args(argv)

    if args.detect:
        print(json.dumps(detect_tools(), indent=2))
        return 0

    if args.convert:
        out, msg = convert_pcap(args.convert, args.output)
        print(f"Converted: {out}")
        if msg:
            print(msg)
        return 0

    if args.crack:
        if not args.wordlist:
            ap.error("--crack requires -w/--wordlist")
        ok, out, err, rc = crack_hashes(args.crack, args.wordlist)
        print(out)
        if err:
            print(err, file=sys.stderr)
        creds = show_results(args.crack)
        for c in creds:
            print(f"CRACKED: {c['password']}")
        return 0 if creds else rc

    if args.pipeline:
        if not args.wordlist:
            ap.error("--pipeline requires -w/--wordlist")
        report = pipeline(args.pipeline, args.wordlist, out_dir=args.out_dir)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"PCAP: {report['pcap']}")
            print(f"Hash file: {report['steps']['convert']['hash_file']}")
            print(f"Crack rc: {report['steps']['crack']['rc']}")
            for c in report["steps"]["results"]["cracked"]:
                print(f"CRACKED -> {c['password']}")
            if not report["success"]:
                print("No passwords cracked.")
        return 0 if report["success"] else 1

    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
