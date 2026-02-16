from __future__ import annotations

from src.proxy_health.constants import ERROR_CONNECT_407, ERROR_CONNECT_REJECTED, STAGE_M3_CONNECT
from src.proxy_health.runner import _map_status_error


def test_connect_status_classification_407() -> None:
    error_class, retryable = _map_status_error(STAGE_M3_CONNECT, 407)
    assert error_class == ERROR_CONNECT_407
    assert retryable is False


def test_connect_status_classification_rejected() -> None:
    error_class, retryable = _map_status_error(STAGE_M3_CONNECT, 403)
    assert error_class == ERROR_CONNECT_REJECTED
    assert retryable is False
