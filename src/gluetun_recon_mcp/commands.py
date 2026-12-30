"""Validated argv builders for containerized reconnaissance binaries.

Every builder returns an explicit list[str] suitable for subprocess(..., shell=False)
with zero raw extra_args passthrough.
"""

from __future__ import annotations

from pathlib import Path

from gluetun_recon_mcp.validation import (
    NucleiSeverity,
    ScanProfile,
    ValidationError,
    validate_depth,
    validate_ports,
    validate_rate_limit,
    validate_severities,
    validate_tags,
    validate_target,
    validate_url,
    validate_wordlist,
)

__all__ = [
    "build_dnsx_command",
    "build_ffuf_command",
    "build_httpx_command",
    "build_katana_command",
    "build_nmap_command",
    "build_nuclei_command",
    "build_subfinder_command",
]

_NMAP_PROFILE_ARGS: dict[ScanProfile, list[str]] = {
    ScanProfile.QUICK: ["-T4", "--top-ports", "100"],
    ScanProfile.STANDARD: ["-T3", "--top-ports", "1000"],
    ScanProfile.THOROUGH: ["-T3", "-sV", "--top-ports", "1000"],
}


def build_subfinder_command(
    target: str,
    output_file: str,
    *,
    silent: bool = True,
) -> list[str]:
    """Build a validated subfinder argv list."""
    clean_target = validate_target(target)
    cmd = ["subfinder", "-d", clean_target, "-o", output_file]
    if silent:
        cmd.append("-silent")
    return cmd


def build_httpx_command(
    targets: list[str],
    output_file: str,
    *,
    rate_limit: int = 50,
    input_file: str | None = None,
) -> list[str]:
    """Build a validated httpx-pd argv list.

    Each inline target is strictly validated before callers write it to input_file.
    """
    if not targets:
        raise ValidationError("targets must contain at least one host or URL")
    for item in targets:
        if item.startswith(("http://", "https://")):
            validate_url(item)
        else:
            validate_target(item)
    clean_rate = validate_rate_limit(rate_limit)
    if not input_file:
        raise ValidationError("input_file is required for httpx-pd")
    return [
        "httpx-pd",
        "-l",
        input_file,
        "-rl",
        str(clean_rate),
        "-json",
        "-o",
        output_file,
    ]


def build_katana_command(
    target_url: str,
    output_file: str,
    *,
    depth: int = 3,
    rate_limit: int = 50,
    silent: bool = True,
) -> list[str]:
    """Build a validated katana argv list."""
    clean_url = validate_url(target_url)
    clean_depth = validate_depth(depth)
    clean_rate = validate_rate_limit(rate_limit)
    cmd = [
        "katana",
        "-u",
        clean_url,
        "-depth",
        str(clean_depth),
        "-rl",
        str(clean_rate),
        "-o",
        output_file,
    ]
    if silent:
        cmd.append("-silent")
    return cmd


def build_ffuf_command(
    target_url: str,
    wordlist: str | Path,
    wordlist_dir: str | Path,
    output_file: str,
    *,
    rate_limit: int = 50,
    must_exist: bool = True,
) -> list[str]:
    """Build a validated ffuf argv list with wordlist containment enforcement."""
    clean_url = validate_url(target_url)
    if "FUZZ" not in clean_url:
        raise ValidationError("ffuf target_url must contain the FUZZ placeholder")
    clean_wordlist = validate_wordlist(wordlist, wordlist_dir, must_exist=must_exist)
    clean_rate = validate_rate_limit(rate_limit)
    return [
        "ffuf",
        "-u",
        clean_url,
        "-w",
        str(clean_wordlist),
        "-rate",
        str(clean_rate),
        "-of",
        "json",
        "-o",
        output_file,
    ]


def build_nuclei_command(
    target: str,
    output_file: str,
    *,
    severities: list[NucleiSeverity | str] | None = None,
    tags: list[str] | None = None,
    rate_limit: int = 50,
    silent: bool = True,
) -> list[str]:
    """Build a validated nuclei argv list."""
    if target.startswith(("http://", "https://")):
        clean_target = validate_url(target)
    else:
        clean_target = validate_target(target)
    clean_severities = validate_severities(severities)
    clean_tags = validate_tags(tags)
    clean_rate = validate_rate_limit(rate_limit)

    cmd = [
        "nuclei",
        "-target",
        clean_target,
        "-rl",
        str(clean_rate),
        "-json",
        "-o",
        output_file,
    ]
    if clean_severities:
        cmd.extend(["-severity", ",".join(clean_severities)])
    if clean_tags:
        cmd.extend(["-tags", ",".join(clean_tags)])
    if silent:
        cmd.append("-silent")
    return cmd


def build_nmap_command(
    target: str,
    output_file: str,
    *,
    ports: str | None = None,
    profile: ScanProfile | str = ScanProfile.STANDARD,
) -> list[str]:
    """Build a validated nmap argv list using '--' before the target positional argument."""
    clean_target = validate_target(target)
    try:
        resolved_profile = profile if isinstance(profile, ScanProfile) else ScanProfile(profile)
    except ValueError as exc:
        allowed = ", ".join(p.value for p in ScanProfile)
        raise ValidationError(f"invalid scan profile {profile!r}; allowed: {allowed}") from exc

    cmd = ["nmap", "-oN", output_file]
    if ports is not None:
        clean_ports = validate_ports(ports)
        cmd.extend(["-p", clean_ports])
    else:
        cmd.extend(_NMAP_PROFILE_ARGS[resolved_profile])
    # End-of-options marker prevents target from ever being parsed as a flag.
    cmd.extend(["--", clean_target])
    return cmd


def build_dnsx_command(
    target: str,
    output_file: str,
    *,
    rate_limit: int = 50,
    silent: bool = True,
) -> list[str]:
    """Build a validated dnsx argv list."""
    clean_target = validate_target(target)
    clean_rate = validate_rate_limit(rate_limit)
    cmd = ["dnsx", "-d", clean_target, "-rl", str(clean_rate), "-o", output_file]
    if silent:
        cmd.append("-silent")
    return cmd
