from __future__ import annotations

from src.proxy_health.constants import (
    DNS_MODE_OK,
    DNS_MODE_PROXY_RESOLUTION_FAIL,
    DNS_MODE_PROXY_UNSTABLE,
    DNS_MODE_ROUTE_BLOCKED,
    DNS_MODE_TARGET_DOWN,
)
from src.proxy_health.runner import _derive_dns_mode


def test_dns_mode_target_down() -> None:
    mode, _note = _derive_dns_mode(c0_ok=False, d1_ok=False, d2_ok=False, m2_ok=False, d3_ok=False)
    assert mode == DNS_MODE_TARGET_DOWN


def test_dns_mode_ok() -> None:
    mode, _note = _derive_dns_mode(c0_ok=True, d1_ok=True, d2_ok=True, m2_ok=True, d3_ok=True)
    assert mode == DNS_MODE_OK


def test_dns_mode_proxy_resolution_fail() -> None:
    mode, _note = _derive_dns_mode(c0_ok=True, d1_ok=False, d2_ok=True, m2_ok=True, d3_ok=False)
    assert mode == DNS_MODE_PROXY_RESOLUTION_FAIL


def test_dns_mode_route_blocked() -> None:
    mode, _note = _derive_dns_mode(c0_ok=True, d1_ok=False, d2_ok=False, m2_ok=True, d3_ok=False)
    assert mode == DNS_MODE_ROUTE_BLOCKED


def test_dns_mode_proxy_unstable() -> None:
    mode, _note = _derive_dns_mode(c0_ok=True, d1_ok=False, d2_ok=False, m2_ok=False, d3_ok=False)
    assert mode == DNS_MODE_PROXY_UNSTABLE
