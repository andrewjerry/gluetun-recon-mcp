"""Structural security assertions on docker-compose.yml and Dockerfiles."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_docker_compose_enforces_vpn_killswitch_and_loopback_dvwa() -> None:
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")

    assert "image: gluetun-recon-base" in compose
    assert "FIREWALL=${FIREWALL:-on}" in compose
    assert "DNS_UPSTREAM_RESOLVER_TYPE=${DNS_UPSTREAM_RESOLVER_TYPE:-doh}" in compose
    assert '"127.0.0.1:8080:80"' in compose
    assert '"127.0.0.1:8000:8000"' in compose
    assert compose.count('network_mode: "service:gluetun"') == 4


def test_dockerfiles_use_renamed_base_image() -> None:
    for service in ("recon", "crawl", "scan", "ports"):
        dockerfile = (ROOT / "docker" / service / "Dockerfile").read_text(encoding="utf-8")
        assert "FROM gluetun-recon-base" in dockerfile


def test_images_avoid_latest_and_non_root_user_configured() -> None:
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert ":latest" not in compose

    for service in ("base", "recon", "crawl", "scan", "ports"):
        dockerfile = (ROOT / "docker" / service / "Dockerfile").read_text(encoding="utf-8")
        assert ":latest" not in dockerfile
        if service != "ports":
            assert "USER recon" in dockerfile
