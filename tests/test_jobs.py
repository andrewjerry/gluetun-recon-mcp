"""Tests for JobManager explicit subprocess exit-code tracking."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from gluetun_recon_mcp import JobManager, JobState, ValidationError


class FakeHandle:
    """Deterministic ProcessHandle stub for offline lifecycle testing."""

    def __init__(self, pid: int, exit_code: int | None = None, *, ignore_terminate: bool = False):
        self._pid = pid
        self._exit_code = exit_code
        self._ignore_terminate = ignore_terminate
        self.terminated = False
        self.killed = False

    @property
    def pid(self) -> int:
        return self._pid

    def poll(self) -> int | None:
        return self._exit_code

    def wait(self, timeout: float | None = None) -> int:
        if self._exit_code is None:
            raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout or 0)
        return self._exit_code

    def terminate(self) -> None:
        self.terminated = True
        if not self._ignore_terminate:
            self._exit_code = -15

    def kill(self) -> None:
        self.killed = True
        self._exit_code = -9


class FakeRunner:
    def __init__(self, handle: FakeHandle) -> None:
        self._handle = handle
        self.commands: list[list[str]] = []

    def spawn(self, command: list[str], *, cwd: Path | None = None) -> FakeHandle:
        self.commands.append(command)
        return self._handle


def test_job_manager_tracks_real_exit_code_zero(tmp_path: Path) -> None:
    state_file = tmp_path / "engagements" / ".job_tracker.json"
    manager = JobManager(tmp_path / "engagements", state_file=state_file)
    out = tmp_path / "engagements" / "lab-01" / "out.txt"

    record = manager.start_job(
        "probe",
        "example.com",
        "lab-01",
        [sys.executable, "-c", "print('ok')"],
        output_file=out,
        timeout_seconds=10,
    )
    done = manager.wait_job(record.job_id)

    assert done.state is JobState.COMPLETED
    assert done.exit_code == 0
    assert done.completed_at is not None

    persisted = json.loads(state_file.read_text(encoding="utf-8"))
    assert persisted[record.job_id]["exit_code"] == 0
    assert persisted[record.job_id]["state"] == "completed"


def test_job_manager_tracks_nonzero_exit_code(tmp_path: Path) -> None:
    manager = JobManager(tmp_path / "engagements")
    record = manager.start_job(
        "probe",
        "example.com",
        "lab-01",
        [sys.executable, "-c", "import sys; sys.exit(42)"],
        timeout_seconds=10,
    )
    done = manager.wait_job(record.job_id)

    assert done.state is JobState.FAILED
    assert done.exit_code == 42


def test_job_manager_enforces_timeout_with_terminate_then_kill(tmp_path: Path) -> None:
    handle = FakeHandle(pid=12345, exit_code=None, ignore_terminate=True)
    manager = JobManager(tmp_path / "engagements", runner=FakeRunner(handle))

    record = manager.start_job(
        "scan",
        "192.0.2.10",
        "lab-01",
        ["nmap", "--", "192.0.2.10"],
        timeout_seconds=1.0,
    )
    timed_out = manager.wait_job(record.job_id, timeout=1.0)

    assert timed_out.state is JobState.TIMED_OUT
    assert timed_out.exit_code == -9
    assert handle.terminated is True
    assert handle.killed is True


def test_job_manager_cancel_records_cancelled_state(tmp_path: Path) -> None:
    handle = FakeHandle(pid=23456, exit_code=None)
    manager = JobManager(tmp_path / "engagements", runner=FakeRunner(handle))

    record = manager.start_job(
        "crawl",
        "https://example.com",
        "lab-01",
        ["katana", "-u", "https://example.com"],
    )
    cancelled = manager.cancel_job(record.job_id)

    assert cancelled.state is JobState.CANCELLED
    assert cancelled.exit_code == -15
    assert handle.terminated is True


def test_job_manager_rejects_output_escape_and_symlink_read(tmp_path: Path) -> None:
    eng_root = tmp_path / "engagements"
    manager = JobManager(eng_root)
    outside = tmp_path / "secret.txt"
    outside.write_text("sensitive", encoding="utf-8")

    with pytest.raises(ValidationError):
        manager.start_job(
            "subfinder",
            "example.com",
            "lab-01",
            ["subfinder", "-d", "example.com"],
            output_file=outside,
        )

    handle = FakeHandle(pid=34567, exit_code=0)
    manager2 = JobManager(eng_root, runner=FakeRunner(handle))
    out_file = eng_root / "lab-01" / "result.txt"
    record = manager2.start_job(
        "subfinder",
        "example.com",
        "lab-01",
        ["subfinder", "-d", "example.com"],
        output_file=out_file,
    )
    # Replace output path with a symlink pointing outside after job creation.
    out_file.symlink_to(outside)
    with pytest.raises(ValidationError):
        manager2.read_job_output(record.job_id)


def test_no_kill_dash_zero_in_source_package() -> None:
    src_dir = Path(__file__).resolve().parent.parent / "src" / "gluetun_recon_mcp"
    for py_file in src_dir.glob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert '"kill", "-0"' not in text
        assert "kill -0" not in text
