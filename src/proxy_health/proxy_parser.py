from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

from .models import ProxyTarget


class ProxyParseError(ValueError):
    """Raised when a proxy string cannot be parsed."""


def parse_proxy(proxy_text: str) -> ProxyTarget:
    candidate = proxy_text.strip()
    if not candidate:
        raise ProxyParseError("Empty proxy string")

    if "://" not in candidate:
        candidate = f"http://{candidate}"

    try:
        parsed = urlsplit(candidate)
        parsed_port = parsed.port
    except ValueError as exc:
        raise ProxyParseError(f"Invalid proxy format: {proxy_text!r}") from exc

    if not parsed.hostname or not parsed_port:
        raise ProxyParseError(f"Invalid proxy format: {proxy_text!r}")

    return ProxyTarget(
        scheme=parsed.scheme or "http",
        host=parsed.hostname,
        port=parsed_port,
        username=parsed.username,
        password=parsed.password,
        raw=proxy_text,
    )


def _parse_json_proxy_item(item: object, position: int) -> ProxyTarget:
    if isinstance(item, str):
        return parse_proxy(item)

    if not isinstance(item, dict):
        raise ProxyParseError(
            f"Invalid proxy entry at index {position}: expected object or string."
        )

    host = item.get("ip") or item.get("host")
    port = item.get("port")
    scheme = item.get("protocol") or item.get("scheme") or "http"
    username = item.get("username")
    password = item.get("password")

    if not isinstance(host, str) or not host.strip():
        raise ProxyParseError(
            f"Invalid proxy entry at index {position}: missing non-empty 'ip'/'host'."
        )

    try:
        parsed_port = int(port)
    except (TypeError, ValueError) as exc:
        raise ProxyParseError(
            f"Invalid proxy entry at index {position}: invalid 'port' value."
        ) from exc

    if parsed_port < 1 or parsed_port > 65535:
        raise ProxyParseError(
            f"Invalid proxy entry at index {position}: port out of range."
        )

    if username is not None and not isinstance(username, str):
        raise ProxyParseError(
            f"Invalid proxy entry at index {position}: 'username' must be a string."
        )
    if password is not None and not isinstance(password, str):
        raise ProxyParseError(
            f"Invalid proxy entry at index {position}: 'password' must be a string."
        )

    if not isinstance(scheme, str) or not scheme.strip():
        scheme = "http"

    return ProxyTarget(
        scheme=scheme,
        host=host.strip(),
        port=parsed_port,
        username=username,
        password=password,
        raw=json.dumps(item, separators=(",", ":")),
    )


def _load_json_proxies(file_text: str, source_name: str) -> list[ProxyTarget]:
    try:
        payload = json.loads(file_text)
    except json.JSONDecodeError as exc:
        raise ProxyParseError(
            f"Invalid JSON in proxy file: {source_name}"
        ) from exc

    entries: object
    if isinstance(payload, list):
        entries = payload
    elif isinstance(payload, dict):
        entries = payload.get("proxies")
        if entries is None:
            raise ProxyParseError(
                f"Invalid JSON proxy file: {source_name}. Missing 'proxies' key."
            )
    else:
        raise ProxyParseError(
            f"Invalid JSON proxy file: {source_name}. Expected array or object."
        )

    if not isinstance(entries, list):
        raise ProxyParseError(
            f"Invalid JSON proxy file: {source_name}. 'proxies' must be a list."
        )

    return [_parse_json_proxy_item(item, idx) for idx, item in enumerate(entries, start=1)]


def load_proxies(proxy_values: list[str], proxy_file: str | None) -> list[ProxyTarget]:
    proxies: list[ProxyTarget] = []

    for value in proxy_values:
        proxies.append(parse_proxy(value))

    if proxy_file:
        file_path = Path(proxy_file)
        if not file_path.exists():
            raise FileNotFoundError(f"Proxy file not found: {proxy_file}")

        file_text = file_path.read_text(encoding="utf-8")
        trimmed = file_text.lstrip()
        is_json_like = file_path.suffix.lower() == ".json" or trimmed.startswith("[") or trimmed.startswith("{")

        if is_json_like:
            proxies.extend(_load_json_proxies(file_text, proxy_file))
        else:
            for line in file_text.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                proxies.append(parse_proxy(stripped))

    if not proxies:
        raise ProxyParseError("No proxies provided. Use --proxy or --proxies-file.")

    return proxies
