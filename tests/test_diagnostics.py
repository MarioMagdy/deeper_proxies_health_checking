from __future__ import annotations

from src.proxy_health.constants import DNS_MODE_OK, DNS_MODE_PROXY_RESOLUTION_FAIL
from src.proxy_health.models import ProxyCheckResult, RunConfig
from src.proxy_health.runner import _compute_score_and_status


def test_scoring_pass_path() -> None:
    result = ProxyCheckResult(
        proxy="1.2.3.4:8080",
        m1_tcp_ok=True,
        m2_http_ipify_ok=True,
        m3_connect_ok=True,
        m4_https_ipify_ok=True,
        m5_portal_204_ok=True,
        risk_portal=False,
        dns_mode=DNS_MODE_OK,
    )
    _compute_score_and_status(result, RunConfig())
    assert result.final_status == "PASS"
    assert result.proxy_quality_score_0_100 == 100


def test_scoring_partial_and_dns_penalty() -> None:
    result = ProxyCheckResult(
        proxy="1.2.3.4:8080",
        m1_tcp_ok=True,
        m2_http_ipify_ok=True,
        m3_connect_ok=False,
        m4_https_ipify_ok=False,
        m5_portal_204_ok=False,
        risk_portal=False,
        dns_mode=DNS_MODE_PROXY_RESOLUTION_FAIL,
    )
    _compute_score_and_status(result, RunConfig())
    assert result.final_status == "PARTIAL"
    assert result.proxy_quality_score_0_100 == 20
