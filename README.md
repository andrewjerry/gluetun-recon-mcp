# gluetun-recon-mcp

[![CI](https://github.com/andrewjerry/gluetun-recon-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/gluetun-recon-mcp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/gluetun-recon-mcp)](https://github.com/andrewjerry/gluetun-recon-mcp/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)

Containerized reconnaissance MCP orchestrator that locks tool egress behind a Gluetun WireGuard killswitch, validates every CLI argument to block flag injection, and tracks subprocess lifecycles with explicit exit codes.

## Quickstart

Install the package (or run directly with `uv`):

```bash
uv pip install gluetun-recon-mcp
```

Validate tool arguments, block injection/traversal attempts, and run a tracked job offline:

```python
from gluetun_recon_mcp import (
    JobManager,
    ValidationError,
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

To run the containerized stack locally, copy `.env.example` to `.env`, supply your own VPN credentials, and start the fleet with `make build && make start`.

## Scope & Non-Goals

**Does**

- Validates every target, URL, port specification, wordlist path, engagement name, and bounded scan option before building explicit `list[str]` argv arrays with `shell=False` and zero `extra_args` passthrough.
- Tracks background subprocesses through a thread-safe `JobManager` that records real `exit_code` values (`running`, `completed`, `failed`, `timed_out`, `cancelled`), enforces timeouts (`terminate()` then `kill()`), and confines outputs inside the engagement directory.
- Provides an MCP stdio server (`gluetun-recon-mcp`) and Docker Compose stack binding `recon`, `crawl`, `scan`, and `ports` containers to Gluetun (`network_mode: "service:gluetun"`, `FIREWALL=on`, DoH DNS) plus an isolated loopback-bound DVWA lab target (`127.0.0.1:8080:80`).

**Does not**

- Does not invoke a shell, accept raw CLI flags (`extra_args`), or bypass argument validation for any wrapped tool (`nmap`, `ffuf`, `nuclei`, `subfinder`, `httpx-pd`, `katana`, `dnsx`).
- Does not manage VPN subscriptions, store credentials, or ship OpenVPN configs or wordlists in the package or container images.
- Does not enforce external bug bounty authorization or program scope policies; operators are responsible for targeting only authorized systems.

## Design Notes

- **No flag injection or shell interpolation:** `validation.py` rejects leading dashes, whitespace, control characters, shell metacharacters, userinfo, and out-of-range ports; `build_nmap_command` inserts `--` before the target operand; `validate_wordlist` and `validate_output_path` reject `..` segments and resolve symlinks before checking `is_relative_to()`.
- **Explicit exit-code tracking over `kill -0`:** `JobManager` holds `ProcessHandle` objects directly and calls `poll()` / `wait()` under an `RLock`, distinguishing clean exit (`0`), non-zero failure, timeout, and cancellation while atomically persisting job state.
- **Minimal runtime footprint:** Only `mcp>=1.26.0,<2` (MIT) is required at runtime; `mcp` is capped below v2 to stay compatible with the v1 `Server` API.

## Status

Active v0.x — APIs may shift before v1.0.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
