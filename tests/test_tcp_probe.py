from __future__ import annotations

from src.proxy_health.constants import DNS_MODE_PROXY_UNSTABLE
from src.proxy_health.models import ProxyCheckResult


def test_proxy_result_defaults_are_deterministic() -> None:
    result = ProxyCheckResult(proxy="1.2.3.4:8080")
    assert result.dns_mode == DNS_MODE_PROXY_UNSTABLE
    assert result.final_status == "FAIL"
