from __future__ import annotations

import csv
import json

from src.proxy_health.constants import CSV_COLUMNS
from src.proxy_health.models import ProxyCheckResult, RunConfig
from src.proxy_health.output import write_results


def test_csv_and_jsonl_outputs_are_written(tmp_path) -> None:
    config = RunConfig(
        output_csv_path=str(tmp_path / "results.csv"),
        output_jsonl_path=str(tmp_path / "results.jsonl"),
        output_runlog_path=str(tmp_path / "run.log.jsonl"),
        output_columns_path=str(tmp_path / "columns.md"),
    )
    results = [
        ProxyCheckResult(
            proxy="1.1.1.1:8080",
            proxy_protocol="http",
            tested_at="2026-02-16T00:00:00Z",
            m1_tcp_ok=True,
            m2_http_ipify_ok=True,
            m3_connect_ok=True,
            m4_https_ipify_ok=True,
            m5_portal_204_ok=True,
            dns_mode="DNS_OK",
            final_status="PASS",
            proxy_quality_score_0_100=100,
            final_reason="ok",
        )
    ]

    write_results(results, config)

    with (tmp_path / "results.csv").open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == CSV_COLUMNS
        rows = list(reader)
        assert len(rows) == 1
        assert rows[0]["proxy"] == "1.1.1.1:8080"

    payload = [
        json.loads(line)
        for line in (tmp_path / "results.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(payload) == 1
    assert payload[0]["proxy"] == "1.1.1.1:8080"

    assert (tmp_path / "columns.md").exists()
