"""Thread-safe subprocess job tracking with explicit exit codes.

Tracks live ProcessHandle instances directly via poll()/wait() so exit status,
timeouts, and cancellations are accurately recorded without external PID probing.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import tempfile
import threading
import time
import uuid
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from gluetun_recon_mcp.validation import (
    ValidationError,
    validate_engagement,
    validate_output_path,
    validate_timeout,
)

__all__ = [
    "JobManager",
    "JobRecord",
    "JobState",
    "ProcessHandle",
    "ProcessRunner",
    "SubprocessRunner",
]

_TERMINATE_GRACE_SECONDS = 2.0


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class JobState(StrEnum):
    """Lifecycle states for a tracked background command."""

    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"


@dataclass
class JobRecord:
    """Immutable-ish snapshot of a tracked job returned to callers."""

    job_id: str
    tool: str
    target: str
    engagement: str
    command: tuple[str, ...]
    state: JobState
    exit_code: int | None
    pid: int | None
    output_file: str | None
    started_at: str
    completed_at: str | None = None
    timeout_seconds: float | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["state"] = self.state.value
        data["command"] = list(self.command)
        return data


class ProcessHandle(Protocol):
    """Minimal process handle interface compatible with subprocess.Popen."""

    @property
    def pid(self) -> int: ...

    def poll(self) -> int | None: ...

    def wait(self, timeout: float | None = None) -> int: ...

    def terminate(self) -> None: ...

    def kill(self) -> None: ...


class ProcessRunner(Protocol):
    """Pluggable process launcher (allows deterministic offline testing)."""

    def spawn(
        self,
        command: list[str],
        *,
        cwd: Path | None = None,
        stdout_path: Path | None = None,
        stderr_path: Path | None = None,
    ) -> ProcessHandle: ...


class SubprocessRunner:
    """Default runner executing argv lists directly with shell=False.

    Redirects stdout/stderr to log files when supplied (or DEVNULL otherwise)
    so subprocesses writing >64 KiB can never deadlock on full OS pipes.
    """

    def spawn(
        self,
        command: list[str],
        *,
        cwd: Path | None = None,
        stdout_path: Path | None = None,
        stderr_path: Path | None = None,
    ) -> ProcessHandle:
        stdout_fh = stdout_path.open("wb") if stdout_path is not None else None
        stderr_fh = stderr_path.open("wb") if stderr_path is not None else None
        try:
            return subprocess.Popen(
                list(command),
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=stdout_fh if stdout_fh is not None else subprocess.DEVNULL,
                stderr=stderr_fh if stderr_fh is not None else subprocess.DEVNULL,
                cwd=cwd,
                start_new_session=True,
            )
        finally:
            if stdout_fh is not None:
                stdout_fh.close()
            if stderr_fh is not None:
                stderr_fh.close()


def _validate_command(command: Sequence[str]) -> tuple[str, ...]:
    if isinstance(command, (str, bytes)) or not command:
        raise ValidationError("command must be a non-empty sequence of strings")
    result: list[str] = []
    for part in command:
        if not isinstance(part, str) or not part:
            raise ValidationError("command arguments must be non-empty strings")
        if "\x00" in part:
            raise ValidationError("command arguments must not contain NUL bytes")
        result.append(part)
    return tuple(result)


def _stop_process(handle: ProcessHandle, grace_seconds: float = _TERMINATE_GRACE_SECONDS) -> int:
    """Terminate a process gracefully, escalating to kill() if it does not exit."""
    code = handle.poll()
    if code is not None:
        return code
    try:
        handle.terminate()
    except OSError:
        code = handle.poll()
        return code if code is not None else -1
    try:
        return handle.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            handle.kill()
        return handle.wait(timeout=grace_seconds)


class JobManager:
    """Thread-safe manager tracking subprocess lifecycles and exact exit codes."""

    def __init__(
        self,
        engagements_dir: str | Path,
        *,
        runner: ProcessRunner | None = None,
        state_file: str | Path | None = None,
    ) -> None:
        self._engagements_dir = Path(engagements_dir).resolve(strict=False)
        self._runner: ProcessRunner = runner if runner is not None else SubprocessRunner()
        self._state_file = Path(state_file) if state_file is not None else None
        self._lock = threading.RLock()
        self._jobs: dict[str, JobRecord] = {}
        self._handles: dict[str, ProcessHandle] = {}
        self._deadlines: dict[str, float] = {}

    @property
    def engagements_dir(self) -> Path:
        return self._engagements_dir

    def _persist_locked(self) -> None:
        if self._state_file is None:
            return
        self._state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {job_id: record.to_dict() for job_id, record in self._jobs.items()}
        fd, tmp_name = tempfile.mkstemp(dir=self._state_file.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2)
            os.replace(tmp_name, self._state_file)
        except Exception:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def start_job(
        self,
        tool: str,
        target: str,
        engagement: str,
        command: Sequence[str],
        *,
        output_file: str | Path | None = None,
        timeout_seconds: float | None = None,
        cwd: Path | None = None,
    ) -> JobRecord:
        """Spawn a validated command and begin tracking its exact exit code."""
        clean_engagement = validate_engagement(engagement)
        argv = _validate_command(command)
        clean_timeout = validate_timeout(timeout_seconds) if timeout_seconds is not None else None

        engagement_dir = self._engagements_dir / clean_engagement
        engagement_dir.mkdir(parents=True, exist_ok=True)

        job_id = f"job-{tool}-{uuid.uuid4().hex[:12]}"
        resolved_output: str | None = None
        stdout_log: Path | None = None
        stderr_log: Path | None = None
        if output_file is not None:
            safe_out = validate_output_path(output_file, engagement_dir)
            safe_out.parent.mkdir(parents=True, exist_ok=True)
            resolved_output = str(safe_out)
            stdout_log = safe_out.parent / f"{job_id}.stdout.log"
            stderr_log = safe_out.parent / f"{job_id}.stderr.log"

        handle = self._runner.spawn(
            list(argv),
            cwd=cwd,
            stdout_path=stdout_log,
            stderr_path=stderr_log,
        )
        started_at = _utc_now_iso()

        record = JobRecord(
            job_id=job_id,
            tool=tool,
            target=target,
            engagement=clean_engagement,
            command=argv,
            state=JobState.RUNNING,
            exit_code=None,
            pid=handle.pid,
            output_file=resolved_output,
            started_at=started_at,
            timeout_seconds=clean_timeout,
        )

        with self._lock:
            self._jobs[job_id] = record
            self._handles[job_id] = handle
            if clean_timeout is not None:
                self._deadlines[job_id] = time.monotonic() + clean_timeout
            self._persist_locked()
            return JobRecord(**asdict(record))

    def _finalize_locked(
        self,
        job_id: str,
        state: JobState,
        exit_code: int | None,
        *,
        error: str | None = None,
    ) -> JobRecord:
        record = self._jobs[job_id]
        record.state = state
        record.exit_code = exit_code
        record.completed_at = _utc_now_iso()
        record.error = error
        self._handles.pop(job_id, None)
        self._deadlines.pop(job_id, None)
        self._persist_locked()
        return JobRecord(**asdict(record))

    def poll_job(self, job_id: str) -> JobRecord:
        """Poll a job's real subprocess exit code and enforce configured timeouts."""
        with self._lock:
            record = self._jobs.get(job_id)
            if record is None:
                raise KeyError(f"unknown job_id: {job_id}")
            if record.state is not JobState.RUNNING:
                return JobRecord(**asdict(record))

            handle = self._handles.get(job_id)
            if handle is None:
                return JobRecord(**asdict(record))

            exit_code = handle.poll()
            if exit_code is not None:
                state = JobState.COMPLETED if exit_code == 0 else JobState.FAILED
                return self._finalize_locked(job_id, state, exit_code)

            deadline = self._deadlines.get(job_id)
            if deadline is not None and time.monotonic() >= deadline:
                final_code = _stop_process(handle)
                return self._finalize_locked(
                    job_id,
                    JobState.TIMED_OUT,
                    final_code,
                    error=f"job exceeded timeout of {record.timeout_seconds}s",
                )

            return JobRecord(**asdict(record))

    def wait_job(self, job_id: str, *, timeout: float | None = None) -> JobRecord:
        """Block until a job exits, enforcing either explicit or configured timeout."""
        with self._lock:
            record = self._jobs.get(job_id)
            if record is None:
                raise KeyError(f"unknown job_id: {job_id}")
            if record.state is not JobState.RUNNING:
                return JobRecord(**asdict(record))
            handle = self._handles.get(job_id)
            if handle is None:
                return JobRecord(**asdict(record))
            deadline = self._deadlines.get(job_id)

        wait_budget: float | None = None
        if timeout is not None:
            wait_budget = validate_timeout(timeout)
        if deadline is not None:
            remaining = max(0.0, deadline - time.monotonic())
            wait_budget = remaining if wait_budget is None else min(wait_budget, remaining)

        try:
            exit_code = handle.wait(timeout=wait_budget)
        except subprocess.TimeoutExpired:
            with self._lock:
                current = self._jobs[job_id]
                if current.state is not JobState.RUNNING:
                    return JobRecord(**asdict(current))
                final_code = _stop_process(handle)
                return self._finalize_locked(
                    job_id,
                    JobState.TIMED_OUT,
                    final_code,
                    error="job exceeded timeout",
                )

        with self._lock:
            current = self._jobs[job_id]
            if current.state is not JobState.RUNNING:
                return JobRecord(**asdict(current))
            state = JobState.COMPLETED if exit_code == 0 else JobState.FAILED
            return self._finalize_locked(job_id, state, exit_code)

    def cancel_job(self, job_id: str) -> JobRecord:
        """Terminate a running job and record JobState.CANCELLED with its exit code."""
        with self._lock:
            record = self._jobs.get(job_id)
            if record is None:
                raise KeyError(f"unknown job_id: {job_id}")
            if record.state is not JobState.RUNNING:
                return JobRecord(**asdict(record))
            handle = self._handles.get(job_id)
            if handle is None:
                return self._finalize_locked(job_id, JobState.CANCELLED, None)
            final_code = _stop_process(handle)
            return self._finalize_locked(
                job_id,
                JobState.CANCELLED,
                final_code,
                error="cancelled by caller",
            )

    def get_job(self, job_id: str) -> JobRecord | None:
        with self._lock:
            record = self._jobs.get(job_id)
            if record is None:
                return None
            if record.state is JobState.RUNNING:
                return self.poll_job(job_id)
            return JobRecord(**asdict(record))

    def list_jobs(self, *, state: JobState | None = None) -> list[JobRecord]:
        with self._lock:
            ids = list(self._jobs.keys())
        records = [self.poll_job(job_id) for job_id in ids]
        if state is not None:
            records = [r for r in records if r.state is state]
        return sorted(records, key=lambda r: r.started_at, reverse=True)

    def read_job_output(self, job_id: str, *, max_bytes: int = 1_048_576) -> str:
        """Read a job's output file after re-verifying engagement directory containment."""
        record = self.get_job(job_id)
        if record is None:
            raise KeyError(f"unknown job_id: {job_id}")
        if record.output_file is None:
            raise FileNotFoundError(f"job {job_id} has no output_file configured")

        engagement_dir = self._engagements_dir / record.engagement
        safe_path = validate_output_path(record.output_file, engagement_dir)
        if not safe_path.is_file():
            raise FileNotFoundError(f"output file not found: {safe_path}")

        with safe_path.open("rb") as handle:
            data = handle.read(max_bytes)
        return data.decode("utf-8", errors="replace")
