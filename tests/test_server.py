"""Smoke and unit tests for the MCP server factory and tool registry."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from gluetun_recon_mcp import FLEET, TOOL_CONTAINERS, JobManager, create_server
from gluetun_recon_mcp import server as server_mod
from gluetun_recon_mcp.server import _container_wordlist_path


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


def test_container_wordlist_path_remaps_host_to_mount(tmp_path: Path) -> None:
    wl_dir = tmp_path / "wordlists"
    wl_file = wl_dir / "discovery" / "common.txt"
    wl_file.parent.mkdir(parents=True)
    wl_file.write_text("admin\n", encoding="utf-8")

    assert _container_wordlist_path(wl_file, wl_dir) == "/wordlists/discovery/common.txt"


def test_start_ffuf_remaps_wordlist_path_in_docker_exec_argv(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    eng_dir = tmp_path / "engagements"
    wl_dir = tmp_path / "wordlists"
    wl_file = wl_dir / "dirs" / "common.txt"
    wl_file.parent.mkdir(parents=True)
    wl_file.write_text("admin\n", encoding="utf-8")

    captured: dict[str, Any] = {}

    class RecordingHandle:
        @property
        def pid(self) -> int:
            return 4242

        def poll(self) -> int | None:
            return 0

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def terminate(self) -> None:
            return None

        def kill(self) -> None:
            return None

    class RecordingRunner:
        def spawn(
            self,
            command: list[str],
            *,
            cwd: Path | None = None,
            stdout_path: Path | None = None,
            stderr_path: Path | None = None,
        ) -> RecordingHandle:
            captured["command"] = command
            return RecordingHandle()

    monkeypatch.setattr(server_mod, "_container_status", lambda _name: "running")
    manager = JobManager(eng_dir, runner=RecordingRunner())
    server = create_server(
        engagements_dir=eng_dir,
        wordlist_dir=wl_dir,
        compose_file=tmp_path / "docker-compose.yml",
        job_manager=manager,
    )

    from mcp.types import CallToolRequest, CallToolRequestParams

    handler = server.request_handlers[CallToolRequest]
    req = CallToolRequest(
        method="tools/call",
        params=CallToolRequestParams(
            name="start_ffuf",
            arguments={
                "target_url": "https://example.com/FUZZ",
                "wordlist": "dirs/common.txt",
                "engagement": "demo-eng",
            },
        ),
    )
    asyncio.run(handler(req))

    cmd = captured["command"]
    assert cmd[:4] == ["docker", "exec", "crawl", "ffuf"]
    wl_idx = cmd.index("-w") + 1
    assert cmd[wl_idx] == "/wordlists/dirs/common.txt"
    assert str(wl_dir) not in cmd[wl_idx]
