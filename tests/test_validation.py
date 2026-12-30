"""Tests for strict argument validation and anti-flag-injection controls."""

from __future__ import annotations

from pathlib import Path

import pytest

from gluetun_recon_mcp import (
    NucleiSeverity,
    ValidationError,
    validate_depth,
    validate_engagement,
    validate_output_path,
    validate_ports,
    validate_rate_limit,
    validate_severities,
    validate_tags,
    validate_target,
    validate_timeout,
    validate_url,
    validate_wordlist,
)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("example.com", "example.com"),
        ("SUB.EXAMPLE.COM", "sub.example.com"),
        ("dvwa", "dvwa"),
        ("192.0.2.10", "192.0.2.10"),
        ("198.51.100.0/24", "198.51.100.0/24"),
        ("2001:db8::1", "2001:db8::1"),
        ("2001:db8::/32", "2001:db8::/32"),
    ],
)
def test_validate_target_accepts_valid_inputs(value: str, expected: str) -> None:
    assert validate_target(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "-oN",
        "-oN /tmp/pwn",
        "--script=evil",
        "example.com; id",
        "$(whoami)",
        "`id`",
        "example.com | cat /etc/passwd",
        "example.com\n-x",
        "user@example.com",
        "https://example.com",
        "example.com/path",
        "999.999.999.999",
        "a" * 64 + ".example.com",
        "example.123",
    ],
)
def test_validate_target_rejects_injection_and_malformed(value: str) -> None:
    with pytest.raises(ValidationError):
        validate_target(value)


@pytest.mark.parametrize(
    "value",
    [
        "https://example.com",
        "http://192.0.2.10:8080/FUZZ",
        "https://app.example.com/search?q=test&page=1",
        "http://[2001:db8::1]:8443/api",
    ],
)
def test_validate_url_accepts_valid_http_urls(value: str) -> None:
    assert validate_url(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "-u https://example.com",
        "ftp://example.com",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://" + "user" + ":" + "pass" + "@example.com",
        "https://example.com/path with spaces",
        "https://example.com/$(whoami)",
        "https://example.com/`id`",
        "https://example.com\r\nInjected: 1",
        "https://-evil.example.com",
        "https://example.com:99999",
    ],
)
def test_validate_url_rejects_invalid_or_injected_urls(value: str) -> None:
    with pytest.raises(ValidationError):
        validate_url(value)


@pytest.mark.parametrize(
    "value",
    ["80", "443", "80,443", "1-1024", "22,80,443,8000-8080", "65535"],
)
def test_validate_ports_accepts_valid_specs(value: str) -> None:
    assert validate_ports(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "0",
        "70000",
        "100-50",
        "80;id",
        "--top-ports 100",
        "-p 80",
        "80, 443",
        "80,",
        "0-80",
        "80-65536",
    ],
)
def test_validate_ports_rejects_invalid_specs(value: str) -> None:
    with pytest.raises(ValidationError):
        validate_ports(value)


def test_validate_wordlist_allows_contained_file(tmp_path: Path) -> None:
    wl_dir = tmp_path / "wordlists"
    wl_file = wl_dir / "dirs" / "common.txt"
    wl_file.parent.mkdir(parents=True)
    wl_file.write_text("admin\nlogin\n", encoding="utf-8")

    assert validate_wordlist("dirs/common.txt", wl_dir) == wl_file.resolve()
    assert validate_wordlist(wl_file, wl_dir) == wl_file.resolve()


def test_validate_wordlist_rejects_traversal_and_symlink_escape(tmp_path: Path) -> None:
    wl_dir = tmp_path / "wordlists"
    wl_dir.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("do-not-read\n", encoding="utf-8")

    with pytest.raises(ValidationError):
        validate_wordlist("../secret.txt", wl_dir)

    with pytest.raises(ValidationError):
        validate_wordlist(outside, wl_dir)

    link = wl_dir / "escape.txt"
    link.symlink_to(outside)
    with pytest.raises(ValidationError):
        validate_wordlist(link, wl_dir)

    with pytest.raises(ValidationError):
        validate_wordlist("-w /etc/passwd", wl_dir)


def test_validate_output_path_blocks_traversal_and_symlink(tmp_path: Path) -> None:
    eng_dir = tmp_path / "engagements" / "lab-01"
    eng_dir.mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("nope", encoding="utf-8")

    assert validate_output_path("recon/out.txt", eng_dir) == (eng_dir / "recon/out.txt").resolve()

    with pytest.raises(ValidationError):
        validate_output_path("../escape.txt", eng_dir)

    link = eng_dir / "sym.txt"
    link.symlink_to(outside)
    with pytest.raises(ValidationError):
        validate_output_path(link, eng_dir)


@pytest.mark.parametrize("name", ["example-lab", "lab_01", "A", "test123"])
def test_validate_engagement_accepts_valid_names(name: str) -> None:
    assert validate_engagement(name) == name


@pytest.mark.parametrize(
    "name",
    ["", "../etc", "a/b", "-flag", ".hidden", "has space", "a" * 65, "lab;id"],
)
def test_validate_engagement_rejects_traversal_and_invalid(name: str) -> None:
    with pytest.raises(ValidationError):
        validate_engagement(name)


def test_validate_bounds_and_enums() -> None:
    assert validate_rate_limit(50) == 50
    assert validate_depth(3) == 3
    assert validate_timeout(30) == 30.0
    assert validate_severities([NucleiSeverity.HIGH, "critical", "high"]) == ["high", "critical"]
    assert validate_tags(["cve", "misconfig", "cve"]) == ["cve", "misconfig"]

    for bad_int in (True, False, 0, -1, 10_000):
        with pytest.raises(ValidationError):
            validate_rate_limit(bad_int)  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        validate_depth(99)
    with pytest.raises(ValidationError):
        validate_timeout(float("inf"))
    with pytest.raises(ValidationError):
        validate_severities(["extreme"])
    with pytest.raises(ValidationError):
        validate_tags(["-u"])
