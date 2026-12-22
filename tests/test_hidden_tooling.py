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
