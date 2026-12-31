# gluetun-recon-mcp

<!-- mcp-name: io.github.andrewjerry/gluetun-recon-mcp -->

[![CI](https://github.com/andrewjerry/gluetun-recon-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/gluetun-recon-mcp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/gluetun-recon-mcp)](https://pypi.org/project/gluetun-recon-mcp/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

Containerized recon MCP orchestrator. Locks tool egress behind a Gluetun WireGuard killswitch, validates every CLI argument before building `shell=False` argv lists, and tracks subprocess lifecycles with explicit exit codes.

## Quickstart

Install with `uv`:

```bash
uv pip install gluetun-recon-mcp
```

Or add it to Claude Code / Cursor:

```json
{
  "mcpServers": {
    "gluetun-recon": {
      "command": "uvx",
      "args": ["gluetun-recon-mcp"],
      "env": {
        "GLUETUN_RECON_HOME": "/path/to/gluetun-recon-mcp"
      }
    }
  }
}
```

Validate tool arguments and run a tracked job offline:

```python
from gluetun_recon_mcp import (
    JobManager,
    build_nmap_command,
)

cmd = build_nmap_command("192.0.2.10", "/app/engagements/demo/nmap.txt", ports="80,443")
manager = JobManager("./engagements")
job = manager.start_job("nmap", "192.0.2.10", "demo", cmd)
done = manager.wait_job(job.job_id)
print(cmd, done.state.value, done.exit_code)
```

Running `uv run python examples/quickstart.py` prints:

```text
nmap argv:   ['nmap', '-oN', '/app/engagements/demo/nmap.txt', '-p', '80,443', '--', '192.0.2.10']
ffuf argv:   ['ffuf', '-u', 'https://example.com/FUZZ', '-w', '<tmp>/wordlists/common.txt', '-rate', '50', '-of', 'json', '-o', '/app/engagements/demo/ffuf.json']
nuclei argv: ['nuclei', '-target', 'https://example.com', '-rl', '50', '-json', '-o', '/app/engagements/demo/nuclei.json', '-severity', 'high,critical', '-tags', 'cve', '-silent']
flag injection blocked:     True
wordlist traversal blocked: True
tracked job state:          completed (exit_code=0)
subprocess exit_code check: completed (exit_code=0)
```

For the containerized stack, copy `.env.example` to `.env`, add your own VPN credentials, and run `make build && make start`.

## Scope

Validates targets, URLs, port specs, wordlist paths, engagement names, and scan options before constructing explicit `list[str]` argv arrays (`shell=False`, no `extra_args` passthrough). Tracks background subprocesses with `JobManager` (`running`, `completed`, `failed`, `timed_out`, `cancelled`), redirects stdout/stderr to engagement log files or `DEVNULL` to avoid 64 KiB pipe deadlocks, and binds `recon`, `crawl`, `scan`, and `ports` containers to Gluetun (`network_mode: "service:gluetun"`, `FIREWALL=on`, DoH DNS) alongside a loopback-only DVWA lab target (`127.0.0.1:8080:80`).

Shell invocation, raw CLI flag passthrough, VPN subscriptions, bundled credentials/OpenVPN configs/wordlists, and external bug bounty authorization checks are out of scope. Operators are responsible for targeting only authorized systems.

## Design Notes

- **No flag injection or shell interpolation:** `validation.py` rejects leading dashes, whitespace, control characters, shell metacharacters, userinfo, and out-of-range ports. `build_nmap_command` inserts `--` before the target operand. `validate_wordlist` and `validate_output_path` reject `..` segments and resolve symlinks before checking `is_relative_to()`. `start_ffuf` remaps validated host wordlists to `/wordlists/<rel>` before calling `docker exec`.
- **Explicit exit-code tracking:** `JobManager` holds `ProcessHandle` objects directly and calls `poll()` / `wait()` under an `RLock`, distinguishing clean exit (`0`), non-zero failure, timeout (`terminate()` then `kill()`), and cancellation while atomically persisting job state.
- **Container hardening:** `base`, `recon`, `crawl`, and `scan` run as non-root `USER recon` (UID `10001`). `ports` stays root for `nmap` raw-socket scans (`-sS` / OS detection) and can switch to `USER recon` if only TCP connect (`-sT`) scans are needed.
- **Minimal runtime footprint:** Only `mcp>=1.26.0,<2` (MIT) is required at runtime to stay compatible with the v1 `Server` API.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
