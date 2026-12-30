"""Smoke tests for the MCP server factory and tool registry."""

from __future__ import annotations

from pathlib import Path

from gluetun_recon_mcp import FLEET, TOOL_CONTAINERS, create_server


def test_create_server_registers_fleet_and_tools(tmp_path: Path) -> None:
    server = create_server(
        engagements_dir=tmp_path / "engagements",
        wordlist_dir=tmp_path / "wordlists",
        compose_file=tmp_path / "docker-compose.yml",
    )
    assert server.name == "gluetun-recon-mcp"
    assert "gluetun" in FLEET
    assert TOOL_CONTAINERS["nmap"] == "ports"
    assert TOOL_CONTAINERS["ffuf"] == "crawl"
    assert TOOL_CONTAINERS["nuclei"] == "scan"
