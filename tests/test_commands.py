"""Tests for validated argv builders across all reconnaissance tools."""

from __future__ import annotations

from pathlib import Path

import pytest

from gluetun_recon_mcp import (
    NucleiSeverity,
    ScanProfile,
    ValidationError,
    build_dnsx_command,
    build_ffuf_command,
    build_httpx_command,
    build_katana_command,
    build_nmap_command,
    build_nuclei_command,
    build_subfinder_command,
)


def test_build_nmap_command_uses_end_of_options_marker() -> None:
    cmd = build_nmap_command("192.0.2.10", "/app/engagements/lab/nmap.txt", ports="80,443")
    assert cmd == [
        "nmap",
        "-oN",
        "/app/engagements/lab/nmap.txt",
        "-p",
        "80,443",
        "--",
        "192.0.2.10",
    ]

    profile_cmd = build_nmap_command(
        "example.com", "/app/engagements/lab/nmap.txt", profile=ScanProfile.QUICK
    )
    assert profile_cmd[-2:] == ["--", "example.com"]
    assert "--top-ports" in profile_cmd

    with pytest.raises(ValidationError):
        build_nmap_command("--script=evil", "/tmp/out.txt")

    with pytest.raises(ValidationError):
        build_nmap_command("192.0.2.10", "/tmp/out.txt", ports="80;id")

    with pytest.raises(ValidationError):
        build_nmap_command("192.0.2.10", "/tmp/out.txt", profile="unsafe")


def test_build_ffuf_command_enforces_fuzz_and_wordlist_containment(tmp_path: Path) -> None:
    wl_dir = tmp_path / "wordlists"
    wl_file = wl_dir / "common.txt"
    wl_dir.mkdir()
    wl_file.write_text("admin\n", encoding="utf-8")

    cmd = build_ffuf_command("https://example.com/FUZZ", "common.txt", wl_dir, "/tmp/out.json")
    assert cmd[0] == "ffuf"
    assert str(wl_file.resolve()) in cmd

    with pytest.raises(ValidationError):
        build_ffuf_command("https://example.com/", "common.txt", wl_dir, "/tmp/out.json")

    with pytest.raises(ValidationError):
        build_ffuf_command("https://example.com/FUZZ", "../../etc/passwd", wl_dir, "/tmp/out.json")


def test_other_tool_builders_validate_inputs() -> None:
    assert build_subfinder_command("example.com", "/app/engagements/a/sub.txt")[0] == "subfinder"
    assert build_dnsx_command("example.com", "/app/engagements/a/dns.txt")[0] == "dnsx"
    assert build_katana_command("https://example.com", "/app/engagements/a/k.txt")[0] == "katana"

    httpx_cmd = build_httpx_command(
        ["example.com", "https://api.example.com"],
        "/app/engagements/a/h.json",
        input_file="/app/engagements/a/targets.txt",
    )
    assert httpx_cmd[0] == "httpx-pd"

    nuclei_cmd = build_nuclei_command(
        "https://example.com",
        "/app/engagements/a/n.json",
        severities=[NucleiSeverity.HIGH, "critical"],
        tags=["cve", "misconfig"],
    )
    assert "-severity" in nuclei_cmd
    assert "high,critical" in nuclei_cmd
    assert "-tags" in nuclei_cmd
    assert "cve,misconfig" in nuclei_cmd

    with pytest.raises(ValidationError):
        build_subfinder_command("example.com; id", "/tmp/out.txt")
    with pytest.raises(ValidationError):
        build_httpx_command([], "/tmp/out.json", input_file="/tmp/in.txt")
    with pytest.raises(ValidationError):
        build_httpx_command(["$(whoami)"], "/tmp/out.json", input_file="/tmp/in.txt")
    with pytest.raises(ValidationError):
        build_nuclei_command("example.com", "/tmp/out.json", tags=["-update"])
