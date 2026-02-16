from __future__ import annotations

import json

import pytest

from src.proxy_health.proxy_parser import ProxyParseError, load_proxies, parse_proxy


def test_parse_proxy_wraps_invalid_ipv6_url_error() -> None:
    with pytest.raises(ProxyParseError):
        parse_proxy("{")


def test_load_proxies_from_json_array_file(tmp_path) -> None:
    payload = [
        {"ip": "50.203.147.155", "port": 80, "protocol": "http"},
        {"ip": "180.191.14.144", "port": 8081, "protocol": "http"},
    ]
    proxy_file = tmp_path / "proxies.json"
    proxy_file.write_text(json.dumps(payload), encoding="utf-8")

    proxies = load_proxies([], str(proxy_file))

    assert len(proxies) == 2
    assert proxies[0].host == "50.203.147.155"
    assert proxies[0].port == 80
    assert proxies[1].host == "180.191.14.144"
    assert proxies[1].port == 8081


def test_load_proxies_from_json_object_with_proxies_key(tmp_path) -> None:
    payload = {
        "success": True,
        "count": 1,
        "proxies": [
            {"ip": "123.30.154.171", "port": 7777, "protocol": "http"}
        ],
    }
    proxy_file = tmp_path / "input.json"
    proxy_file.write_text(json.dumps(payload), encoding="utf-8")

    proxies = load_proxies([], str(proxy_file))

    assert len(proxies) == 1
    assert proxies[0].host == "123.30.154.171"
    assert proxies[0].port == 7777


def test_json_missing_proxies_key_fails_cleanly(tmp_path) -> None:
    proxy_file = tmp_path / "bad.json"
    proxy_file.write_text(json.dumps({"foo": []}), encoding="utf-8")

    with pytest.raises(ProxyParseError):
        load_proxies([], str(proxy_file))
