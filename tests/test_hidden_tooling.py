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
    ok, msg, status = wi.validate_license_key("ABCD-1234-EFGH-5678")
    assert ok is True
    assert status == "pending_validation"
    ok2, msg2, status2 = wi.validate_license_key("short")
    assert ok2 is False
    assert status2 == "invalid"
    ok3, msg3, status3 = wi.validate_license_key("")
    assert ok3 is False
    assert status3 == "invalid"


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


def test_evidence_import_and_verify():
    import glob, os, tempfile
    caps = glob.glob(os.path.expanduser("~/**/*.pcapng"), recursive=True)
    if not caps:
        return
    rec = wi.import_evidence(caps[0], project="test", session="s1")
    assert rec.evidence_id
    assert rec.format in ("PCAPNG", "PCAP", "UNKNOWN")
    assert rec.size > 0
    # verify integrity
    v = wi.verify_evidence(rec.evidence_id)
    assert v["ok"] is True
    # list
    items = wi.list_evidence(project="test")
    assert any(i["evidence_id"] == rec.evidence_id for i in items)
    # metadata
    m = wi.evidence_metadata(rec.evidence_id)
    assert "metadata" in m
    # export
    with tempfile.TemporaryDirectory() as d:
        ex = wi.export_evidence(rec.evidence_id, d)
        assert ex["ok"] is True
        assert os.path.isfile(ex["destination"])
    # cleanup evidence dir entry by removing stored file? keep index for honesty
    # (test leaves evidence; acceptable for ship-ready verification)


def test_wireshark_available():
    info = wi.wireshark_available()
    assert "available" in info
    assert "version" in info


def test_open_in_wireshark_no_crash():
    import glob, os
    caps = glob.glob(os.path.expanduser("~/**/*.pcapng"), recursive=True)
    if not caps:
        return
    # Just verify it returns a ToolResult without crashing (don't actually launch GUI in test env)
    r = wi.open_in_wireshark(caps[0])
    assert hasattr(r, "status")


def test_nmap_profile_and_parse():
    r = wi.nmap_scan_profile("127.0.0.1", "quick_ports")
    assert r.status == wi.STATUS_OPERATIONAL
    parsed = wi.parse_nmap_xml(r.stdout)
    assert len(parsed["hosts"]) >= 1
    assert isinstance(parsed["hosts"][0]["open_ports"], list)


def test_burp_project_and_finding():
    proj = wi.burp_create_project("unittest", ["example.com"])
    assert "project_id" in proj
    f = wi.burp_add_finding(proj["project_id"], {"title": "t", "severity": "low"})
    assert f.get("finding_id")
    projects = wi.burp_list_projects()
    assert any(p["project_id"] == proj["project_id"] for p in projects)
    # scope
    sc = wi.burp_add_scope(proj["project_id"], ["example.org"])
    assert "example.org" in sc.get("scope", [])


def test_hashcat_job_lifecycle():
    import time
    job = wi.hashcat_job_start("/nonexistent.hash")
    assert "job_id" in job
    time.sleep(2)
    st = wi.hashcat_job_status(job["job_id"])
    assert st["status"] in ("running", "failed", "completed", "timeout", "error")
    # cancel (may already be done)
    wi.hashcat_job_cancel(job["job_id"])
    jobs = wi.hashcat_job_list()
    assert any(j["job_id"] == job["job_id"] for j in jobs)


def test_license_activate_offline():
    res = wi.license_activate("ABCD-1234-EFGH-5678")
    assert res["ok"] is False
    assert res.get("offline") or res.get("status") in ("server_not_configured", "offline")
    # invalid format
    res2 = wi.license_activate("bad")
    assert res2["ok"] is False


def test_nmap_history_and_compare():
    import tempfile, os
    # fake assessment records for comparison
    old = {"timestamp": "t1", "hosts": [{"address": "127.0.0.1", "open_ports": ["80"]}]}
    new = {"timestamp": "t2", "hosts": [{"address": "127.0.0.1", "open_ports": ["80", "443"]}]}
    diff = wi.nmap_compare(old, new)
    assert "443" in diff["changed_hosts"]["127.0.0.1"]["added_ports"]
    assert diff["summary"]


def test_nmap_export_report():
    assessment = {"assessment_id": "abc123", "target": "127.0.0.1", "profile": "quick_ports",
                  "timestamp": "now", "status": "OPERATIONAL", "exit_code": 0, "duration": 1.0,
                  "hosts": [{"address": "127.0.0.1", "hostname": "localhost", "status": "up",
                             "ports": [{"port": "80", "protocol": "tcp", "state": "open", "service": "http", "product": "", "version": ""}]}]}
    report = wi.nmap_export_report(assessment)
    assert "NMAP ASSESSMENT REPORT" in report
    assert "127.0.0.1" in report
    assert "80/tcp" in report
