from __future__ import annotations

import asyncio

from src.proxy_health import runner
from src.proxy_health.models import ProxyCheckResult, ProxyTarget, RunConfig


def test_async_concurrency_respects_proxy_limit(monkeypatch) -> None:
    active = 0
    peak = 0

    async def fake_eval(_ctx, proxy):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.05)
        active -= 1
        return ProxyCheckResult(proxy=proxy.display_name, tested_at="x")

    monkeypatch.setattr(runner, "_evaluate_proxy", fake_eval)

    config = RunConfig(
        max_concurrent_proxies=2,
        max_inflight_requests=10,
        show_progress=False,
        output_runlog_path="run.log.jsonl",
    )
    proxies = [ProxyTarget("http", f"10.0.0.{i}", 8080) for i in range(1, 6)]

    results = asyncio.run(runner.run_proxy_checks_async(proxies, config))

    assert len(results) == 5
    assert peak <= 2


def test_worker_cancelled_error_is_contained(monkeypatch, tmp_path) -> None:
    async def fake_eval(_ctx, _proxy):
        raise asyncio.CancelledError()

    monkeypatch.setattr(runner, "_evaluate_proxy", fake_eval)

    config = RunConfig(
        max_concurrent_proxies=2,
        max_inflight_requests=10,
        show_progress=False,
        output_runlog_path=str(tmp_path / "run.log.jsonl"),
    )
    proxies = [ProxyTarget("http", "10.0.0.1", 8080), ProxyTarget("http", "10.0.0.2", 8080)]

    results = asyncio.run(runner.run_proxy_checks_async(proxies, config))

    assert len(results) == 2
    assert all(item.stop_stage == "INTERNAL_ERROR" for item in results)
    assert all(item.final_status == "FAIL" for item in results)
