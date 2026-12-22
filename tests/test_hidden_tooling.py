import os
import tempfile
from pathlib import Path

import wardriver_integrations as wi


def test_tool_inventory_report_shape():
    inv = wi.tool_inventory_report()
    assert isinstance(inv, dict)
    assert len(inv) > 0
    for name, info in inv.items():
        assert "installed" in info
        assert "path" in info
        assert "version" in info
        assert "availability" in info
        assert info["availability"] in ("available", "missing")


def test_inspect_pcapng_missing():
    info = wi.inspect_pcapng("/nonexistent/file.pcapng")
    assert info["exists"] is False
    assert info["error"]


def test_inspect_pcapng_real():
    with tempfile.NamedTemporaryFile(suffix=".pcapng", delete=False) as f:
        f.write(b"\x0a\x0d\x0d\x0a" + b"\x00" * 8)
        path = f.name
    try:
        info = wi.inspect_pcapng(path)
        assert info["exists"] is True
        assert info["format"] == "PCAPNG"
        assert info["size"] > 0
    finally:
        os.unlink(path)


def test_validate_license_key():
    ok, msg = wi.validate_license_key("ABCD-1234-EFGH-5678")
    assert ok is True
    ok2, _ = wi.validate_license_key("short")
    assert ok2 is False
    ok3, _ = wi.validate_license_key("")
    assert ok3 is False


def test_license_status_default():
    st = wi.license_status({"license": {}})
    assert st["activated"] is False
    assert st["key"] == ""


def test_hashcat_templates():
    tpls = wi.hashcat_command_templates("/tmp/cap.22000", wordlist="/tmp/wi.txt", charset="abc")
    assert len(tpls) >= 2
    names = [t["name"] for t in tpls]
    assert any("Wordlist" in n for n in names)
    assert any("charset" in n.lower() or "Custom" in n for n in names)
    for t in tpls:
        assert "cmd" in t
        assert "hashcat" in t["cmd"][0]


def test_run_tool_nmap():
    r = wi.run_tool("nmap", ["-sT", "-p", "80", "--max-retries", "1", "127.0.0.1"], timeout=30)
    assert r.tool == "nmap"
    assert r.exit_code == 0
    assert "Nmap" in r.stdout
    assert r.status == wi.STATUS_OPERATIONAL


def test_run_tool_missing():
    r = wi.run_tool("nonexistent_tool_xyz", ["--version"], timeout=5)
    assert r.status == wi.STATUS_NOT_INSTALLED
    assert r.exit_code == -1


def test_tool_status_report():
    report = wi.tool_status_report()
    assert "nmap" in report
    assert "hashcat" in report
    assert report["nmap"]["status"] in (wi.STATUS_INSTALLED, wi.STATUS_OPERATIONAL)


def test_hcxtools_pcapng():
    import glob, os
    caps = glob.glob(os.path.expanduser("~/**/*.pcapng"), recursive=True)
    if not caps:
        return
    r = wi.hcxtools_pcapng_info(caps[0])
    assert r.exit_code == 0
    assert "summary capture file" in (r.stdout + r.stderr).lower() or "reading from" in (r.stdout + r.stderr).lower()


def test_tshark_stats():
    import glob, os
    caps = glob.glob(os.path.expanduser("~/**/*.pcapng"), recursive=True)
    if not caps:
        return
    r = wi.tshark_stats(caps[0])
    assert r.exit_code == 0
    assert "Protocol" in r.stdout or "frames" in r.stdout
