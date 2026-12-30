# gluetun-recon-mcp

Containerized security reconnaissance MCP orchestrator kernel-bound to a Gluetun VPN killswitch with an isolated DVWA test range.

**Target format:** Python / `uv` MCP server + Docker Compose container fleet

## Planned Capabilities

- Host MCP control plane orchestrating ephemeral Alpine/musl tool containers
- Container egress locked to a Gluetun WireGuard killswitch with DNS-over-HTTPS
- Strict input validation preventing CLI argument/flag injection
- Disk-synchronized task state tracking and pre-flight health checks
- Isolated DVWA test network for safe local verification

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
