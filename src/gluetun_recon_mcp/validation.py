"""Strict input validation preventing CLI flag injection and path traversal."""

from __future__ import annotations

import ipaddress
import math
import re
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit

__all__ = [
    "NucleiSeverity",
    "ScanProfile",
    "ValidationError",
    "validate_depth",
    "validate_engagement",
    "validate_output_path",
    "validate_ports",
    "validate_rate_limit",
    "validate_severities",
    "validate_tags",
    "validate_target",
    "validate_timeout",
    "validate_url",
    "validate_wordlist",
]

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SHELL_META_RE = re.compile(r"[;&|`$()<>'\"\\!*?{}\[\]~#\s]")
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_PORT_SPEC_RE = re.compile(r"^(\d{1,5}(?:-\d{1,5})?)(?:,(\d{1,5}(?:-\d{1,5})?))*$")
_ENGAGEMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

_MAX_HOSTNAME_LENGTH = 253
_MAX_URL_LENGTH = 2048
_MIN_PORT = 1
_MAX_PORT = 65535
_MAX_TAG_COUNT = 20


class ValidationError(ValueError):
    """Raised when a tool argument fails strict security validation."""


class ScanProfile(StrEnum):
    """Allowlisted nmap scan profiles."""

    QUICK = "quick"
    STANDARD = "standard"
    THOROUGH = "thorough"


class NucleiSeverity(StrEnum):
    """Allowlisted nuclei severity levels."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def _require_non_empty_str(value: str, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{field} must be a non-empty string")
    if _CONTROL_CHAR_RE.search(value):
        raise ValidationError(f"{field} must not contain control characters")
    if value.startswith("-"):
        raise ValidationError(f"{field} must not start with '-'")
    return value


def _is_valid_hostname(host: str) -> bool:
    candidate = host[:-1] if host.endswith(".") else host
    if not candidate or len(candidate) > _MAX_HOSTNAME_LENGTH:
        return False
    labels = candidate.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        return False
    # Reject all-numeric final label when multi-label (RFC 1123 / avoids ambiguous IP forms).
    return not (len(labels) > 1 and labels[-1].isdigit())


def validate_target(target: str) -> str:
    """Validate an RFC hostname, IPv4/IPv6 address, or IPv4/IPv6 CIDR block.

    Rejects leading dashes, whitespace, shell metacharacters, schemes, and userinfo.
    """
    value = _require_non_empty_str(target, "target")
    if _SHELL_META_RE.search(value):
        raise ValidationError("target contains disallowed whitespace or metacharacters")
    if "@" in value or "://" in value:
        raise ValidationError("target must not contain URL scheme or userinfo")

    # Try exact IP address first.
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass

    # Try CIDR notation.
    if "/" in value:
        try:
            network = ipaddress.ip_network(value, strict=False)
            return str(network)
        except ValueError as exc:
            raise ValidationError(f"invalid CIDR target: {value!r}") from exc

    if _is_valid_hostname(value):
        return value.lower()

    raise ValidationError(f"invalid hostname, IP, or CIDR target: {value!r}")


def validate_url(url: str) -> str:
    """Validate an http:// or https:// URL with a strict host check and no userinfo."""
    value = _require_non_empty_str(url, "url")
    if len(value) > _MAX_URL_LENGTH:
        raise ValidationError(f"url exceeds maximum length of {_MAX_URL_LENGTH}")
    if any(ch.isspace() for ch in value):
        raise ValidationError("url must not contain whitespace")
    if "\\" in value or "`" in value or "$(" in value or "${" in value:
        raise ValidationError("url contains disallowed shell characters")

    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"}:
        raise ValidationError("url scheme must be http or https")
    if not parsed.netloc:
        raise ValidationError("url must include a host")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValidationError("url must not contain userinfo")

    hostname = parsed.hostname
    if not hostname:
        raise ValidationError("url must include a valid hostname")
    validate_target(hostname)

    # Accessing parsed.port raises ValueError for non-numeric or out-of-range ports.
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError("url contains an invalid port") from exc
    if port is not None and not (_MIN_PORT <= port <= _MAX_PORT):
        raise ValidationError(f"url port must be between {_MIN_PORT} and {_MAX_PORT}")

    return value


def validate_ports(ports: str) -> str:
    """Validate an nmap-style port list or range specification (1..65535)."""
    value = _require_non_empty_str(ports, "ports")
    if not _PORT_SPEC_RE.match(value):
        raise ValidationError(
            "ports must match comma-separated numbers or ranges (e.g. '80,443,8000-8080')"
        )

    for segment in value.split(","):
        if "-" in segment:
            start_s, end_s = segment.split("-", 1)
            start, end = int(start_s), int(end_s)
            if not (_MIN_PORT <= start <= _MAX_PORT and _MIN_PORT <= end <= _MAX_PORT):
                raise ValidationError(f"port range out of bounds ({_MIN_PORT}-{_MAX_PORT})")
            if start > end:
                raise ValidationError(f"port range start {start} exceeds end {end}")
        else:
            port = int(segment)
            if not (_MIN_PORT <= port <= _MAX_PORT):
                raise ValidationError(f"port {port} out of bounds ({_MIN_PORT}-{_MAX_PORT})")

    return value


def validate_wordlist(
    path: str | Path,
    wordlist_dir: str | Path,
    *,
    must_exist: bool = True,
) -> Path:
    """Resolve a wordlist path strictly inside wordlist_dir, blocking '..' and symlink escapes."""
    raw = str(path)
    _require_non_empty_str(raw, "wordlist")

    raw_path = Path(raw)
    if ".." in raw_path.parts:
        raise ValidationError("wordlist path must not contain '..' traversal segments")

    base_dir = Path(wordlist_dir).resolve(strict=False)
    candidate = raw_path if raw_path.is_absolute() else base_dir / raw_path

    # resolve() follows symlinks, so a symlink pointing outside base_dir fails is_relative_to().
    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(base_dir) or resolved == base_dir:
        raise ValidationError("wordlist path escapes the allowed wordlist directory")

    if must_exist and not resolved.is_file():
        raise ValidationError(f"wordlist file does not exist: {raw!r}")

    return resolved


def validate_output_path(path: str | Path, engagement_dir: str | Path) -> Path:
    """Ensure an output path resolves strictly inside the engagement directory."""
    raw = str(path)
    _require_non_empty_str(raw, "output_file")

    raw_path = Path(raw)
    if ".." in raw_path.parts:
        raise ValidationError("output_file must not contain '..' traversal segments")

    base_dir = Path(engagement_dir).resolve(strict=False)
    candidate = raw_path if raw_path.is_absolute() else base_dir / raw_path
    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(base_dir) or resolved == base_dir:
        raise ValidationError("output_file escapes the engagement directory")

    return resolved


def validate_engagement(name: str) -> str:
    """Validate an engagement identifier (1-64 chars: [A-Za-z0-9_-], starts alphanumeric)."""
    value = _require_non_empty_str(name, "engagement")
    if not _ENGAGEMENT_RE.match(value):
        raise ValidationError(
            "engagement must be 1-64 characters matching ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"
        )
    return value


def validate_rate_limit(rate_limit: int, *, minimum: int = 1, maximum: int = 1000) -> int:
    """Validate a bounded positive integer rate limit (requests/sec)."""
    if isinstance(rate_limit, bool) or not isinstance(rate_limit, int):
        raise ValidationError("rate_limit must be an integer")
    if not (minimum <= rate_limit <= maximum):
        raise ValidationError(f"rate_limit must be between {minimum} and {maximum}")
    return rate_limit


def validate_depth(depth: int, *, minimum: int = 1, maximum: int = 10) -> int:
    """Validate a bounded crawl depth integer."""
    if isinstance(depth, bool) or not isinstance(depth, int):
        raise ValidationError("depth must be an integer")
    if not (minimum <= depth <= maximum):
        raise ValidationError(f"depth must be between {minimum} and {maximum}")
    return depth


def validate_timeout(
    timeout: int | float,
    *,
    minimum: float = 1.0,
    maximum: float = 3600.0,
) -> float:
    """Validate a bounded finite timeout in seconds."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValidationError("timeout must be a number")
    val = float(timeout)
    if not math.isfinite(val) or not (minimum <= val <= maximum):
        raise ValidationError(f"timeout must be finite and between {minimum} and {maximum} seconds")
    return val


def validate_severities(severities: list[NucleiSeverity | str] | None) -> list[str]:
    """Validate a list of allowlisted nuclei severity levels."""
    if not severities:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in severities:
        raw = item.value if isinstance(item, NucleiSeverity) else item
        if not isinstance(raw, str):
            raise ValidationError("severity entries must be strings or NucleiSeverity")
        lowered = raw.lower()
        try:
            member = NucleiSeverity(lowered)
        except ValueError as exc:
            allowed = ", ".join(s.value for s in NucleiSeverity)
            raise ValidationError(f"invalid severity {raw!r}; allowed: {allowed}") from exc
        if member.value not in seen:
            seen.add(member.value)
            out.append(member.value)
    return out


def validate_tags(tags: list[str] | None) -> list[str]:
    """Validate nuclei template tags against a strict lowercase alphanumeric pattern."""
    if not tags:
        return []
    if len(tags) > _MAX_TAG_COUNT:
        raise ValidationError(f"at most {_MAX_TAG_COUNT} tags are allowed")
    out: list[str] = []
    seen: set[str] = set()
    for tag in tags:
        value = _require_non_empty_str(tag, "tag").lower()
        if not _TAG_RE.match(value):
            raise ValidationError(f"invalid tag {tag!r}")
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out
