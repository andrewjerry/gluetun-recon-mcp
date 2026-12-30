"""MCP stdio server orchestrating Gluetun-bound reconnaissance tool containers."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
from pathlib import Path
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

from gluetun_recon_mcp.commands import (
    build_dnsx_command,
    build_ffuf_command,
    build_httpx_command,
    build_katana_command,
    build_nmap_command,
    build_nuclei_command,
    build_subfinder_command,
)
from gluetun_recon_mcp.jobs import JobManager, JobState
from gluetun_recon_mcp.validation import (
    ScanProfile,
    ValidationError,
    validate_engagement,
    validate_timeout,
)

__all__ = ["FLEET", "TOOL_CONTAINERS", "create_server", "main"]

FLEET: tuple[str, ...] = ("gluetun", "recon", "crawl", "scan", "ports")
TOOL_CONTAINERS: dict[str, str] = {
    "subfinder": "recon",
    "httpx-pd": "recon",
    "katana": "crawl",
    "ffuf": "crawl",
    "nuclei": "scan",
    "nmap": "ports",
    "dnsx": "ports",
}


def _json_text(payload: dict[str, Any]) -> list[TextContent]:
    return [TextContent(type="text", text=json.dumps(payload, indent=2))]


def _error(message: str, *, recoverable: bool = False) -> list[TextContent]:
    return _json_text({"error": True, "message": message, "recoverable": recoverable})


def _container_status(container: str) -> str:
    try:
        result = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Status}}", container],
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return result.stdout.strip() if result.returncode == 0 else "not found"
    except Exception:
        return "error"


def _container_output_path(host_output: Path, engagements_dir: Path) -> str:
    rel = host_output.resolve(strict=False).relative_to(engagements_dir.resolve(strict=False))
    return f"/app/engagements/{rel.as_posix()}"


def _container_wordlist_path(host_wordlist: Path, wordlist_dir: Path) -> str:
    rel = host_wordlist.resolve(strict=False).relative_to(wordlist_dir.resolve(strict=False))
    return f"/wordlists/{rel.as_posix()}"


def _docker_exec(container: str, tool_argv: list[str]) -> list[str]:
    return ["docker", "exec", container, *tool_argv]


def create_server(
    *,
    engagements_dir: Path | None = None,
    wordlist_dir: Path | None = None,
    compose_file: Path | None = None,
    job_manager: JobManager | None = None,
) -> Server:
    """Create the MCP Server instance with explicit, testable configuration paths."""
    base_dir = Path(os.environ.get("GLUETUN_RECON_HOME", Path.cwd()))
    eng_dir = (engagements_dir or base_dir / "engagements").resolve(strict=False)
    wl_dir = (wordlist_dir or base_dir / "wordlists").resolve(strict=False)
    compose = (compose_file or base_dir / "docker-compose.yml").resolve(strict=False)
    manager = job_manager or JobManager(eng_dir, state_file=eng_dir / ".job_tracker.json")
    server = Server("gluetun-recon-mcp")

    def _preflight(container: str) -> list[TextContent] | None:
        status = _container_status(container)
        if status != "running":
            return _error(
                f"Container '{container}' is {status}. Start the fleet with docker compose up -d.",
                recoverable=True,
            )
        return None

    def _output_for(engagement: str, phase: str, filename: str) -> Path:
        clean_eng = validate_engagement(engagement)
        out = eng_dir / clean_eng / phase / filename
        out.parent.mkdir(parents=True, exist_ok=True)
        return out

    @server.list_tools()  # type: ignore[untyped-decorator,no-untyped-call]
    async def list_tools() -> list[Tool]:
        return [
            Tool(
                name="get_tool_status",
                description="Report status of the Gluetun VPN and tool containers.",
                inputSchema={"type": "object", "properties": {}, "required": []},
            ),
            Tool(
                name="start_subfinder",
                description="Run validated passive subdomain enumeration with subfinder.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "engagement": {"type": "string"},
                        "timeout_seconds": {"type": "number", "default": 300},
                    },
                    "required": ["target", "engagement"],
                },
            ),
            Tool(
                name="start_httpx",
                description="Probe validated targets with httpx-pd.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "targets": {"type": "array", "items": {"type": "string"}},
                        "engagement": {"type": "string"},
                        "rate_limit": {"type": "integer", "default": 50},
                        "timeout_seconds": {"type": "number", "default": 300},
                    },
                    "required": ["targets", "engagement"],
                },
            ),
            Tool(
                name="start_katana",
                description="Crawl a validated URL with katana.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target_url": {"type": "string"},
                        "engagement": {"type": "string"},
                        "depth": {"type": "integer", "default": 3},
                        "rate_limit": {"type": "integer", "default": 50},
                        "timeout_seconds": {"type": "number", "default": 300},
                    },
                    "required": ["target_url", "engagement"],
                },
            ),
            Tool(
                name="start_ffuf",
                description="Fuzz a validated URL containing FUZZ using a contained wordlist.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target_url": {"type": "string"},
                        "wordlist": {"type": "string"},
                        "engagement": {"type": "string"},
                        "rate_limit": {"type": "integer", "default": 50},
                        "timeout_seconds": {"type": "number", "default": 300},
                    },
                    "required": ["target_url", "wordlist", "engagement"],
                },
            ),
            Tool(
                name="start_nuclei",
                description="Run a validated nuclei scan against a target.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "engagement": {"type": "string"},
                        "severities": {"type": "array", "items": {"type": "string"}},
                        "tags": {"type": "array", "items": {"type": "string"}},
                        "rate_limit": {"type": "integer", "default": 50},
                        "timeout_seconds": {"type": "number", "default": 600},
                    },
                    "required": ["target", "engagement"],
                },
            ),
            Tool(
                name="start_nmap",
                description="Run a validated nmap scan against a target host, IP, or CIDR.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "engagement": {"type": "string"},
                        "ports": {"type": "string"},
                        "profile": {
                            "type": "string",
                            "enum": [p.value for p in ScanProfile],
                            "default": ScanProfile.STANDARD.value,
                        },
                        "timeout_seconds": {"type": "number", "default": 600},
                    },
                    "required": ["target", "engagement"],
                },
            ),
            Tool(
                name="start_dnsx",
                description="Enumerate DNS records for a validated domain using dnsx.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "engagement": {"type": "string"},
                        "rate_limit": {"type": "integer", "default": 50},
                        "timeout_seconds": {"type": "number", "default": 300},
                    },
                    "required": ["target", "engagement"],
                },
            ),
            Tool(
                name="get_job_status",
                description="Return tracked job state and exact subprocess exit_code.",
                inputSchema={
                    "type": "object",
                    "properties": {"job_id": {"type": "string"}},
                    "required": ["job_id"],
                },
            ),
            Tool(
                name="list_jobs",
                description="List tracked jobs with optional state filter.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "state": {
                            "type": "string",
                            "enum": [s.value for s in JobState],
                        },
                    },
                    "required": [],
                },
            ),
            Tool(
                name="cancel_job",
                description="Terminate a running job and record its final exit_code.",
                inputSchema={
                    "type": "object",
                    "properties": {"job_id": {"type": "string"}},
                    "required": ["job_id"],
                },
            ),
            Tool(
                name="read_job_output",
                description="Read output produced by a job inside its engagement directory.",
                inputSchema={
                    "type": "object",
                    "properties": {"job_id": {"type": "string"}},
                    "required": ["job_id"],
                },
            ),
        ]

    @server.call_tool()  # type: ignore[untyped-decorator]
    async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
        try:
            if name == "get_tool_status":
                return _json_text(
                    {
                        "compose_file": str(compose),
                        "containers": {c: _container_status(c) for c in FLEET},
                    }
                )

            if name == "start_subfinder":
                err = _preflight("recon")
                if err:
                    return err
                engagement = arguments["engagement"]
                out = _output_for(engagement, "recon/subdomains", "subdomains.txt")
                tool_argv = build_subfinder_command(
                    arguments["target"], _container_output_path(out, eng_dir)
                )
                timeout = validate_timeout(arguments.get("timeout_seconds", 300))
                record = manager.start_job(
                    "subfinder",
                    arguments["target"],
                    engagement,
                    _docker_exec("recon", tool_argv),
                    output_file=out,
                    timeout_seconds=timeout,
                )
                return _json_text(record.to_dict())

            if name == "start_httpx":
                err = _preflight("recon")
                if err:
                    return err
                engagement = arguments["engagement"]
                targets = list(arguments["targets"])
                input_path = _output_for(engagement, "recon/technologies", "targets.txt")
                out = _output_for(engagement, "recon/technologies", "httpx-results.json")
                tool_argv = build_httpx_command(
                    targets,
                    _container_output_path(out, eng_dir),
                    rate_limit=arguments.get("rate_limit", 50),
                    input_file=_container_output_path(input_path, eng_dir),
                )
                input_path.write_text("\n".join(targets) + "\n", encoding="utf-8")
                timeout = validate_timeout(arguments.get("timeout_seconds", 300))
                record = manager.start_job(
                    "httpx-pd",
                    ",".join(targets[:3]),
                    engagement,
                    _docker_exec("recon", tool_argv),
                    output_file=out,
                    timeout_seconds=timeout,
                )
                return _json_text(record.to_dict())

            if name == "start_katana":
                err = _preflight("crawl")
                if err:
                    return err
                engagement = arguments["engagement"]
                out = _output_for(engagement, "enumeration/crawl", "crawl-results.txt")
                tool_argv = build_katana_command(
                    arguments["target_url"],
                    _container_output_path(out, eng_dir),
                    depth=arguments.get("depth", 3),
                    rate_limit=arguments.get("rate_limit", 50),
                )
                timeout = validate_timeout(arguments.get("timeout_seconds", 300))
                record = manager.start_job(
                    "katana",
                    arguments["target_url"],
                    engagement,
                    _docker_exec("crawl", tool_argv),
                    output_file=out,
                    timeout_seconds=timeout,
                )
                return _json_text(record.to_dict())

            if name == "start_ffuf":
                err = _preflight("crawl")
                if err:
                    return err
                engagement = arguments["engagement"]
                out = _output_for(engagement, "enumeration/directories", "ffuf-results.json")
                tool_argv = build_ffuf_command(
                    arguments["target_url"],
                    arguments["wordlist"],
                    wl_dir,
                    _container_output_path(out, eng_dir),
                    rate_limit=arguments.get("rate_limit", 50),
                )
                wl_idx = tool_argv.index("-w") + 1
                tool_argv[wl_idx] = _container_wordlist_path(Path(tool_argv[wl_idx]), wl_dir)
                timeout = validate_timeout(arguments.get("timeout_seconds", 300))
                record = manager.start_job(
                    "ffuf",
                    arguments["target_url"],
                    engagement,
                    _docker_exec("crawl", tool_argv),
                    output_file=out,
                    timeout_seconds=timeout,
                )
                return _json_text(record.to_dict())

            if name == "start_nuclei":
                err = _preflight("scan")
                if err:
                    return err
                engagement = arguments["engagement"]
                out = _output_for(engagement, "testing/nuclei", "nuclei-results.json")
                tool_argv = build_nuclei_command(
                    arguments["target"],
                    _container_output_path(out, eng_dir),
                    severities=arguments.get("severities"),
                    tags=arguments.get("tags"),
                    rate_limit=arguments.get("rate_limit", 50),
                )
                timeout = validate_timeout(arguments.get("timeout_seconds", 600))
                record = manager.start_job(
                    "nuclei",
                    arguments["target"],
                    engagement,
                    _docker_exec("scan", tool_argv),
                    output_file=out,
                    timeout_seconds=timeout,
                )
                return _json_text(record.to_dict())

            if name == "start_nmap":
                err = _preflight("ports")
                if err:
                    return err
                engagement = arguments["engagement"]
                out = _output_for(engagement, "recon/ports", "nmap-scan.txt")
                tool_argv = build_nmap_command(
                    arguments["target"],
                    _container_output_path(out, eng_dir),
                    ports=arguments.get("ports"),
                    profile=arguments.get("profile", ScanProfile.STANDARD.value),
                )
                timeout = validate_timeout(arguments.get("timeout_seconds", 600))
                record = manager.start_job(
                    "nmap",
                    arguments["target"],
                    engagement,
                    _docker_exec("ports", tool_argv),
                    output_file=out,
                    timeout_seconds=timeout,
                )
                return _json_text(record.to_dict())

            if name == "start_dnsx":
                err = _preflight("ports")
                if err:
                    return err
                engagement = arguments["engagement"]
                out = _output_for(engagement, "recon/dns", "dns-results.txt")
                tool_argv = build_dnsx_command(
                    arguments["target"],
                    _container_output_path(out, eng_dir),
                    rate_limit=arguments.get("rate_limit", 50),
                )
                timeout = validate_timeout(arguments.get("timeout_seconds", 300))
                record = manager.start_job(
                    "dnsx",
                    arguments["target"],
                    engagement,
                    _docker_exec("ports", tool_argv),
                    output_file=out,
                    timeout_seconds=timeout,
                )
                return _json_text(record.to_dict())

            if name == "get_job_status":
                record_opt = manager.get_job(arguments["job_id"])
                if record_opt is None:
                    return _error(f"Job not found: {arguments['job_id']}")
                return _json_text(record_opt.to_dict())

            if name == "list_jobs":
                state_raw = arguments.get("state")
                state_filter = JobState(state_raw) if state_raw else None
                records = manager.list_jobs(state=state_filter)
                return _json_text({"jobs": [r.to_dict() for r in records]})

            if name == "cancel_job":
                return _json_text(manager.cancel_job(arguments["job_id"]).to_dict())

            if name == "read_job_output":
                content = manager.read_job_output(arguments["job_id"])
                return _json_text({"job_id": arguments["job_id"], "content": content})

            return _error(f"Unknown tool: {name}")
        except (ValidationError, KeyError, FileNotFoundError, ValueError) as exc:
            return _error(str(exc))

    return server


async def _run_stdio() -> None:
    server = create_server()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def main() -> None:
    """CLI entrypoint running the MCP server over stdio."""
    asyncio.run(_run_stdio())


if __name__ == "__main__":
    main()
