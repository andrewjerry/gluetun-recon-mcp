"""Offline quickstart exercising validation, argv construction, and JobManager."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from gluetun_recon_mcp import (
    JobManager,
    NucleiSeverity,
    ValidationError,
    build_ffuf_command,
    build_nmap_command,
    build_nuclei_command,
)


class MockHandle:
    def __init__(self, pid: int = 4242) -> None:
        self._pid = pid

    @property
    def pid(self) -> int:
        return self._pid

    def poll(self) -> int:
        return 0

    def wait(self, timeout: float | None = None) -> int:
        return 0

    def terminate(self) -> None:
        return None

    def kill(self) -> None:
        return None


class MockRunner:
    def spawn(
        self,
        command: list[str],
        *,
        cwd: Path | None = None,
        stdout_path: Path | None = None,
        stderr_path: Path | None = None,
    ) -> MockHandle:
        return MockHandle()


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wl_dir = root / "wordlists"
        wl_dir.mkdir()
        (wl_dir / "common.txt").write_text("admin\nhealth\n", encoding="utf-8")

        nmap_cmd = build_nmap_command(
            "192.0.2.10", "/app/engagements/demo/nmap.txt", ports="80,443"
        )
        ffuf_cmd = build_ffuf_command(
            "https://example.com/FUZZ", "common.txt", wl_dir, "/app/engagements/demo/ffuf.json"
        )
        nuclei_cmd = build_nuclei_command(
            "https://example.com",
            "/app/engagements/demo/nuclei.json",
            severities=[NucleiSeverity.HIGH, NucleiSeverity.CRITICAL],
            tags=["cve"],
        )

        # Demonstrate blocked flag injection and wordlist traversal.
        blocked_flag = False
        try:
            build_nmap_command("-oN /tmp/pwn", "/app/engagements/demo/nmap.txt")
        except ValidationError:
            blocked_flag = True

        blocked_traversal = False
        try:
            build_ffuf_command(
                "https://example.com/FUZZ",
                "../secret.txt",
                wl_dir,
                "/app/engagements/demo/ffuf.json",
            )
        except ValidationError:
            blocked_traversal = True

        manager = JobManager(root / "engagements", runner=MockRunner())
        job = manager.start_job("nmap", "192.0.2.10", "demo", nmap_cmd)
        done = manager.wait_job(job.job_id)

        assert done.exit_code == 0, f"Expected exit_code 0, got {done.exit_code}"
        assert blocked_flag and blocked_traversal

        print(f"nmap argv:   {nmap_cmd}")
        print(f"ffuf argv:   {ffuf_cmd}")
        print(f"nuclei argv: {nuclei_cmd}")
        print(f"flag injection blocked:     {blocked_flag}")
        print(f"wordlist traversal blocked: {blocked_traversal}")
        print(f"tracked job state:          {done.state.value} (exit_code={done.exit_code})")

        # Quick real subprocess sanity check with Python itself.
        real_mgr = JobManager(root / "engagements")
        real_job = real_mgr.start_job(
            "selfcheck",
            "127.0.0.1",
            "demo",
            [sys.executable, "-c", "pass"],
        )
        real_done = real_mgr.wait_job(real_job.job_id)
        assert real_done.exit_code == 0
        print(
            f"subprocess exit_code check: {real_done.state.value} (exit_code={real_done.exit_code})"
        )


if __name__ == "__main__":
    main()
