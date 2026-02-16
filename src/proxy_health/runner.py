from __future__ import annotations

import asyncio
import base64
import json
import logging
import socket
import ssl
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlsplit

import httpx

from .constants import (
    DNS_DIRECT_IP_HOST_HEADER,
    DNS_DIRECT_IP_URL,
    DNS_HOSTNAME_URL,
    DNS_MODE_OK,
    DNS_MODE_PROXY_RESOLUTION_FAIL,
    DNS_MODE_PROXY_UNSTABLE,
    DNS_MODE_ROUTE_BLOCKED,
    DNS_MODE_TARGET_DOWN,
    ERROR_BAD_STATUS,
    ERROR_BODY_MISMATCH,
    ERROR_CAPTIVE_PORTAL,
    ERROR_CONNECT_407,
    ERROR_CONNECT_REJECTED,
    ERROR_DNS_FAIL,
    ERROR_PROXY_UNSTABLE,
    ERROR_REFUSED,
    ERROR_RESET,
    ERROR_TARGET_BLOCKED,
    ERROR_TIMEOUT,
    ERROR_TLS_FAIL,
    STAGE_M1_TCP,
    STAGE_M2_HTTP,
    STAGE_M3_CONNECT,
    STAGE_M4_HTTPS,
    STAGE_M5_PORTAL,
    STAGE_M6_DNS,
    STAGE_M7_FACEBOOK,
    STAGE_M8_INSTAGRAM,
    STAGE_M9_LINKEDIN,
)
from .models import ProxyCheckResult, ProxyTarget, RunConfig

logger = logging.getLogger("proxy_health.runner")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _short_text(value: str, limit: int = 160) -> str:
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."


def _safe_snippet(body: bytes, limit: int = 80) -> str:
    if not body:
        return ""
    try:
        text = body.decode("utf-8", errors="replace")
    except Exception:
        return ""
    return _short_text(text.replace("\n", " ").replace("\r", " "), limit)


def _parse_json_ip(body: bytes) -> str | None:
    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception:
        return None
    ip_value = payload.get("ip")
    if isinstance(ip_value, str) and ip_value:
        return ip_value
    return None


def _proxy_url(proxy: ProxyTarget) -> str:
    if proxy.username:
        username = quote(proxy.username, safe="")
        password = quote(proxy.password or "", safe="")
        return f"{proxy.scheme}://{username}:{password}@{proxy.host}:{proxy.port}"
    return f"{proxy.scheme}://{proxy.host}:{proxy.port}"


def _map_exception(exc: Exception) -> tuple[str, bool, str]:
    message = _short_text(str(exc))
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError, httpx.TimeoutException)):
        return ERROR_TIMEOUT, True, message
    if isinstance(exc, ConnectionRefusedError):
        return ERROR_REFUSED, False, message
    if isinstance(exc, ConnectionResetError):
        return ERROR_RESET, True, message
    if isinstance(exc, socket.gaierror):
        return ERROR_DNS_FAIL, True, message
    if isinstance(exc, ssl.SSLError):
        return ERROR_TLS_FAIL, False, message
    if isinstance(exc, httpx.ConnectError):
        lower = str(exc).lower()
        if "refused" in lower:
            return ERROR_REFUSED, False, message
        if "reset" in lower:
            return ERROR_RESET, True, message
        if "name or service not known" in lower or "gaierror" in lower:
            return ERROR_DNS_FAIL, True, message
        return ERROR_PROXY_UNSTABLE, True, message
    return ERROR_PROXY_UNSTABLE, True, message


def _map_status_error(
    stage: str,
    status_code: int | None,
    content_type: str = "",
) -> tuple[str, bool]:
    if status_code is None:
        return ERROR_BAD_STATUS, True
    if stage == STAGE_M3_CONNECT:
        if status_code == 407:
            return ERROR_CONNECT_407, False
        if status_code in (403, 405) or status_code >= 500:
            return ERROR_CONNECT_REJECTED, False
        return ERROR_BAD_STATUS, False
    if stage == STAGE_M4_HTTPS and status_code in (403, 429):
        return ERROR_TARGET_BLOCKED, status_code == 429
    if stage == STAGE_M5_PORTAL and status_code != 204:
        if "text/html" in content_type.lower():
            return ERROR_CAPTIVE_PORTAL, False
        return ERROR_BAD_STATUS, False
    return ERROR_BAD_STATUS, False


def _note_for_error(stage: str, error_class: str) -> str:
    notes = {
        (STAGE_M1_TCP, ERROR_TIMEOUT): "timeout connecting to proxy socket",
        (STAGE_M1_TCP, ERROR_REFUSED): "proxy port refused connection",
        (STAGE_M1_TCP, ERROR_RESET): "connection reset during tcp connect",
        (STAGE_M2_HTTP, ERROR_BODY_MISMATCH): "status 200 but body did not contain valid ip JSON",
        (STAGE_M3_CONNECT, ERROR_CONNECT_407): "proxy requires authentication for CONNECT",
        (STAGE_M3_CONNECT, ERROR_CONNECT_REJECTED): "CONNECT request rejected by proxy/target policy",
        (STAGE_M4_HTTPS, ERROR_TARGET_BLOCKED): "target returned blocked/rate-limit status",
        (STAGE_M5_PORTAL, ERROR_CAPTIVE_PORTAL): "portal/intercept content detected instead of 204",
    }
    return notes.get((stage, error_class), error_class.lower().replace("_", " "))


class HostRateLimiter:
    def __init__(self, rps: float) -> None:
        self.base_rps = max(rps, 0.1)
        self.tokens = self.base_rps
        self.updated_at = time.monotonic()
        self.reduced_until = 0.0
        self.lock = asyncio.Lock()

    def _current_rps(self, now: float) -> float:
        if now < self.reduced_until:
            return max(self.base_rps * 0.5, 0.1)
        return self.base_rps

    async def acquire(self) -> None:
        while True:
            async with self.lock:
                now = time.monotonic()
                current_rps = self._current_rps(now)
                elapsed = now - self.updated_at
                self.tokens = min(current_rps, self.tokens + elapsed * current_rps)
                self.updated_at = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                wait_seconds = (1 - self.tokens) / current_rps
            await asyncio.sleep(max(wait_seconds, 0.01))

    async def reduce_for_60s(self) -> None:
        async with self.lock:
            self.reduced_until = max(self.reduced_until, time.monotonic() + 60.0)


class RunEventWriter:
    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.path.open("w", encoding="utf-8")
        self._lock = asyncio.Lock()
        self._closed = False

    async def write(self, event: dict[str, Any]) -> None:
        async with self._lock:
            if self._closed:
                return
            try:
                self._handle.write(json.dumps(event, ensure_ascii=True) + "\n")
            except (ValueError, OSError):
                # Event logging should never abort proxy evaluation.
                self._closed = True

    async def close(self) -> None:
        async with self._lock:
            if self._closed:
                return
            try:
                self._handle.flush()
                self._handle.close()
            finally:
                self._closed = True


@dataclass(slots=True)
class StageOutcome:
    ok: bool
    latency_ms: float | None
    status_code: int | None = None
    error_class: str = ""
    error_detail: str = ""
    retryable: bool = False
    status_line: str = ""
    out_ip: str = ""
    content_type: str = ""
    response_snippet_80: str = ""
    exception_type: str = ""
    exception_msg_short: str = ""
    resolved_ip: str = ""
    note: str = ""
    tls_handshake_ms: float | None = None
    header_leak_signals: dict[str, bool] | None = None

    def to_detail(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "latency_ms": self.latency_ms,
            "status_code": self.status_code,
            "error_class": self.error_class,
            "error_detail": self.error_detail,
            "retryable": self.retryable,
            "status_line": self.status_line,
            "out_ip": self.out_ip,
            "content_type": self.content_type,
            "response_snippet_80": self.response_snippet_80,
            "exception_type": self.exception_type,
            "exception_msg_short": self.exception_msg_short,
            "resolved_ip": self.resolved_ip,
            "note": self.note,
            "tls_handshake_ms": self.tls_handshake_ms,
            "header_leak_signals": self.header_leak_signals or {},
        }


class RuntimeContext:
    def __init__(self, config: RunConfig) -> None:
        self.config = config
        self.request_sem = asyncio.Semaphore(config.max_inflight_requests)
        self.rate_limiters: dict[str, HostRateLimiter] = {}
        self.timeout_events: dict[str, deque[float]] = {}
        self.rate_default = 5.0
        for host, rps in config.host_rps.items():
            self.rate_limiters[host.lower()] = HostRateLimiter(rps)
        self.events = RunEventWriter(config.output_runlog_path)
        self.direct_client = httpx.AsyncClient(
            timeout=httpx.Timeout(config.request_timeout_s),
            follow_redirects=False,
            trust_env=False,
        )

    def limiter_for_host(self, host: str) -> HostRateLimiter:
        key = host.lower()
        limiter = self.rate_limiters.get(key)
        if limiter is None:
            limiter = HostRateLimiter(self.rate_default)
            self.rate_limiters[key] = limiter
        return limiter

    async def acquire_host(self, host: str) -> None:
        if host:
            await self.limiter_for_host(host).acquire()

    async def adaptive_backoff(self, host: str) -> None:
        if host:
            await self.limiter_for_host(host).reduce_for_60s()

    async def note_timeout(self, host: str) -> None:
        if not host:
            return
        key = host.lower()
        now = time.monotonic()
        bucket = self.timeout_events.setdefault(key, deque())
        bucket.append(now)
        while bucket and (now - bucket[0]) > 30.0:
            bucket.popleft()
        if len(bucket) >= 3:
            bucket.clear()
            await self.limiter_for_host(key).reduce_for_60s()

    async def close(self) -> None:
        await self.direct_client.aclose()
        await self.events.close()


def _resolve_host(hostname: str) -> str:
    try:
        return socket.gethostbyname(hostname)
    except Exception:
        return ""


async def _log_stage_event(
    ctx: RuntimeContext,
    proxy_name: str,
    stage: str,
    start_ts: str,
    end_ts: str,
    outcome: StageOutcome,
    step: str = "",
) -> None:
    detail = outcome.error_detail or outcome.status_line or outcome.exception_msg_short
    event = {
        "proxy": proxy_name,
        "stage": stage,
        "step": step,
        "start_ts": start_ts,
        "end_ts": end_ts,
        "ok": outcome.ok,
        "latency_ms": outcome.latency_ms,
        "status_code": outcome.status_code,
        "error_class": outcome.error_class,
        "error_detail_short": _short_text(detail),
        "retryable": outcome.retryable,
    }
    await ctx.events.write(event)


async def _stage_m1_tcp(ctx: RuntimeContext, proxy: ProxyTarget) -> StageOutcome:
    start_ts = _utc_now_iso()
    started = time.perf_counter()
    try:
        async with ctx.request_sem:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(proxy.host, proxy.port),
                timeout=ctx.config.tcp_connect_timeout_s,
            )
            await _safe_close_writer(writer)
            _ = reader
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        outcome = StageOutcome(ok=True, latency_ms=latency_ms, note="tcp socket reachable")
    except Exception as exc:
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        error_class, retryable, detail = _map_exception(exc)
        outcome = StageOutcome(
            ok=False,
            latency_ms=latency_ms,
            error_class=error_class,
            error_detail=detail,
            retryable=retryable,
            exception_type=type(exc).__name__,
            exception_msg_short=detail,
            note=_note_for_error(STAGE_M1_TCP, error_class),
        )
        if error_class == ERROR_TIMEOUT:
            await ctx.note_timeout(proxy.host)
    await _log_stage_event(ctx, proxy.display_name, STAGE_M1_TCP, start_ts, _utc_now_iso(), outcome)
    return outcome


async def _stage_http_request(
    ctx: RuntimeContext,
    client: httpx.AsyncClient,
    proxy: ProxyTarget,
    stage: str,
    url: str,
    pass_status: int,
    parse_ip: bool,
    extra_headers: dict[str, str] | None = None,
    step: str = "",
    success_predicate: Callable[[int], bool] | None = None,
) -> StageOutcome:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    await ctx.acquire_host(host)
    start_ts = _utc_now_iso()
    started = time.perf_counter()

    try:
        async with ctx.request_sem:
            response = await client.get(url, headers=extra_headers or {})
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        content_type = (response.headers.get("content-type") or "").split(";")[0].strip()
        snippet = _safe_snippet(response.content)
        status_code = response.status_code
        resolved_ip = _resolve_host(host) if host else ""
        header_leak_signals = {
            "via": "via" in response.headers,
            "forwarded": "forwarded" in response.headers,
            "x_forwarded_for": "x-forwarded-for" in response.headers,
        }

        if status_code in (429, 503):
            await ctx.adaptive_backoff(host)

        out_ip = _parse_json_ip(response.content) if parse_ip else ""
        outcome = StageOutcome(
            ok=(success_predicate(status_code) if success_predicate else status_code == pass_status),
            latency_ms=latency_ms,
            status_code=status_code,
            out_ip=out_ip or "",
            content_type=content_type,
            response_snippet_80=snippet,
            resolved_ip=resolved_ip,
            header_leak_signals=header_leak_signals,
        )

        if parse_ip and status_code == pass_status and not out_ip:
            outcome.ok = False
            outcome.error_class = ERROR_BODY_MISMATCH
            outcome.retryable = False
            outcome.note = _note_for_error(stage, ERROR_BODY_MISMATCH)
        elif not outcome.ok:
            err_class, retryable = _map_status_error(stage, status_code, content_type)
            outcome.error_class = err_class
            outcome.retryable = retryable
            outcome.note = _note_for_error(stage, err_class)
        else:
            outcome.note = f"status {status_code} matched expected"
    except Exception as exc:
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        err_class, retryable, detail = _map_exception(exc)
        if err_class == ERROR_TIMEOUT:
            await ctx.note_timeout(host)
        outcome = StageOutcome(
            ok=False,
            latency_ms=latency_ms,
            error_class=err_class,
            error_detail=detail,
            retryable=retryable,
            exception_type=type(exc).__name__,
            exception_msg_short=detail,
            note=_note_for_error(stage, err_class),
        )

    await _log_stage_event(ctx, proxy.display_name, stage, start_ts, _utc_now_iso(), outcome, step=step)
    return outcome


def _proxy_auth_header(proxy: ProxyTarget) -> str:
    if not proxy.username:
        return ""
    raw = f"{proxy.username}:{proxy.password or ''}".encode("utf-8")
    encoded = base64.b64encode(raw).decode("ascii")
    return f"Proxy-Authorization: Basic {encoded}\r\n"


def _parse_connect_status_line(status_line: str) -> int | None:
    parts = status_line.split()
    if len(parts) < 2:
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


async def _stage_connect(
    ctx: RuntimeContext,
    proxy: ProxyTarget,
    target_host: str,
    target_port: int,
    stage: str,
    step: str = "",
) -> StageOutcome:
    await ctx.acquire_host(target_host)
    start_ts = _utc_now_iso()
    started = time.perf_counter()
    writer: asyncio.StreamWriter | None = None
    try:
        async with ctx.request_sem:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(proxy.host, proxy.port),
                timeout=ctx.config.connect_tunnel_timeout_s,
            )
            auth_header = _proxy_auth_header(proxy)
            request = (
                f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
                f"Host: {target_host}:{target_port}\r\n"
                "Proxy-Connection: keep-alive\r\n"
                "Connection: keep-alive\r\n"
                f"{auth_header}"
                "\r\n"
            ).encode("ascii", errors="ignore")
            writer.write(request)
            await writer.drain()

            line = await asyncio.wait_for(
                reader.readline(),
                timeout=ctx.config.connect_tunnel_timeout_s,
            )
            status_line = line.decode("iso-8859-1", errors="replace").strip()
            # consume remaining headers
            while True:
                header_line = await asyncio.wait_for(
                    reader.readline(),
                    timeout=ctx.config.connect_tunnel_timeout_s,
                )
                if header_line in (b"\r\n", b"\n", b""):
                    break

            status_code = _parse_connect_status_line(status_line)
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            outcome = StageOutcome(
                ok=status_code == 200,
                latency_ms=latency_ms,
                status_code=status_code,
                status_line=status_line,
                note="CONNECT tunnel established" if status_code == 200 else "",
            )
            if not outcome.ok:
                err_class, retryable = _map_status_error(stage, status_code)
                outcome.error_class = err_class
                outcome.retryable = retryable
                outcome.note = _note_for_error(stage, err_class)
    except Exception as exc:
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        err_class, retryable, detail = _map_exception(exc)
        if err_class == ERROR_TIMEOUT:
            await ctx.note_timeout(target_host)
        outcome = StageOutcome(
            ok=False,
            latency_ms=latency_ms,
            error_class=err_class,
            error_detail=detail,
            retryable=retryable,
            exception_type=type(exc).__name__,
            exception_msg_short=detail,
            note=_note_for_error(stage, err_class),
        )
    finally:
        await _safe_close_writer(writer)

    await _log_stage_event(ctx, proxy.display_name, stage, start_ts, _utc_now_iso(), outcome, step=step)
    return outcome


def _tough_class_from_outcome(outcome: StageOutcome, enabled: bool, cap_https_fetch: bool) -> str:
    if not enabled:
        return "DISABLED"
    if not cap_https_fetch:
        return "SKIPPED"
    if outcome.ok:
        return "OK"
    if outcome.status_code == 403:
        return "BLOCKED"
    if outcome.status_code == 429:
        return "RATE_LIMITED"
    if outcome.error_class == ERROR_TIMEOUT:
        return "TIMEOUT"
    if outcome.error_class == ERROR_RESET:
        return "RESET"
    return "BAD_STATUS"


async def _stage_tough_head(
    ctx: RuntimeContext,
    client: httpx.AsyncClient,
    proxy: ProxyTarget,
    stage: str,
    url: str,
    enabled: bool,
    cap_https_fetch: bool,
    step: str,
) -> StageOutcome:
    if not enabled:
        outcome = StageOutcome(ok=False, latency_ms=None, note="disabled by config")
        await _log_stage_event(ctx, proxy.display_name, stage, _utc_now_iso(), _utc_now_iso(), outcome, step=step)
        return outcome
    if not cap_https_fetch:
        outcome = StageOutcome(
            ok=False,
            latency_ms=None,
            note="skipped because cap_https_fetch is false",
        )
        await _log_stage_event(ctx, proxy.display_name, stage, _utc_now_iso(), _utc_now_iso(), outcome, step=step)
        return outcome

    parsed = urlsplit(url)
    host = parsed.hostname or ""
    await ctx.acquire_host(host)
    start_ts = _utc_now_iso()
    started = time.perf_counter()
    try:
        async with ctx.request_sem:
            response = await client.head(url)
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        status = response.status_code
        if status in (429, 503):
            await ctx.adaptive_backoff(host)
        outcome = StageOutcome(
            ok=status in (200, 301, 302),
            latency_ms=latency_ms,
            status_code=status,
            content_type=(response.headers.get("content-type") or "").split(";")[0].strip(),
            note="tough target reachable" if status in (200, 301, 302) else "",
        )
        if not outcome.ok:
            if status in (403, 429):
                outcome.error_class = ERROR_TARGET_BLOCKED
                outcome.retryable = status == 429
            else:
                outcome.error_class = ERROR_BAD_STATUS
                outcome.retryable = False
            outcome.note = f"unexpected status {status} from tough target"
    except Exception as exc:
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        err_class, retryable, detail = _map_exception(exc)
        if err_class == ERROR_TIMEOUT:
            await ctx.note_timeout(host)
        outcome = StageOutcome(
            ok=False,
            latency_ms=latency_ms,
            error_class=err_class,
            error_detail=detail,
            retryable=retryable,
            exception_type=type(exc).__name__,
            exception_msg_short=detail,
            note=f"tough target request failed ({err_class})",
        )

    await _log_stage_event(ctx, proxy.display_name, stage, start_ts, _utc_now_iso(), outcome, step=step)
    return outcome


def _derive_dns_mode(
    c0_ok: bool,
    d1_ok: bool,
    d2_ok: bool,
    m2_ok: bool,
    d3_ok: bool,
) -> tuple[str, str]:
    if not c0_ok:
        mode = DNS_MODE_TARGET_DOWN
        note = "Direct control to example.com failed; cannot attribute to proxy"
    elif d1_ok:
        mode = DNS_MODE_OK
        note = "Hostname fetch via proxy succeeded"
    elif (not d1_ok) and d2_ok:
        mode = DNS_MODE_PROXY_RESOLUTION_FAIL
        note = (
            "Hostname failed but direct-IP+Host succeeded; "
            "proxy-side hostname resolution likely failing/blocked"
        )
    elif (not d1_ok) and (not d2_ok) and m2_ok:
        mode = DNS_MODE_ROUTE_BLOCKED
        note = "Proxy can reach ipify but cannot reach example.com even by IP; likely routing/ACL blocking"
    else:
        mode = DNS_MODE_PROXY_UNSTABLE
        note = "Proxy failing across targets; DNS inference not needed"

    if d3_ok and (not d1_ok):
        note += " CONNECT resolves hostnames but HTTP hostname fetch failed; may be HTTP-only filtering."
    return mode, note


def _compute_score_and_status(result: ProxyCheckResult, config: RunConfig) -> None:
    if not result.m1_tcp_ok:
        result.proxy_quality_score_0_100 = 0
        result.final_status = "FAIL"
        result.final_reason = "TCP socket to proxy failed"
        return

    score = 10
    if result.m2_http_ipify_ok:
        score += 20
    if result.m3_connect_ok:
        score += 30
    if result.m4_https_ipify_ok:
        score += 20
    if result.m5_portal_204_ok:
        score += 10
    elif result.risk_portal:
        score -= 30

    if result.dns_mode == DNS_MODE_OK:
        score += 10
    elif result.dns_mode == DNS_MODE_PROXY_RESOLUTION_FAIL:
        score -= 10
    elif result.dns_mode == DNS_MODE_ROUTE_BLOCKED:
        score -= 15
    elif result.dns_mode == DNS_MODE_PROXY_UNSTABLE:
        score -= 20

    if config.enable_tough_targets:
        if config.enable_facebook_test and result.m7_fb_ok:
            score += 10
        if config.enable_instagram_test and result.m8_ig_ok:
            score += 5
        if config.enable_linkedin_test and result.m9_li_ok:
            score += 5

    result.proxy_quality_score_0_100 = max(0, min(100, score))

    if result.m4_https_ipify_ok and not result.risk_portal:
        result.final_status = "PASS"
        result.final_reason = "HTTPS over tunnel succeeded with no portal risk"
    elif result.m2_http_ipify_ok and not result.m4_https_ipify_ok:
        result.final_status = "PARTIAL"
        result.final_reason = "HTTP works but HTTPS capability is incomplete"
    else:
        result.final_status = "FAIL"
        if result.risk_portal:
            result.final_reason = "Captive portal/intercept risk detected"
        elif not result.m2_http_ipify_ok:
            result.final_reason = "Proxy failed baseline HTTP capability"
        else:
            result.final_reason = "Proxy failed required HTTPS capability"


def _render_progress(current: int, total: int) -> None:
    if total <= 0:
        return
    width = 28
    ratio = current / total
    filled = int(width * ratio)
    bar = "#" * filled + "-" * (width - filled)
    print(f"\rProgress [{bar}] {current}/{total}", end="", flush=True)
    if current == total:
        print("")


async def _safe_close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    try:
        writer.close()
    except Exception:
        return
    try:
        await writer.wait_closed()
    except Exception:
        # Some proxies reset aggressively during teardown (not a probe failure).
        return


async def _evaluate_proxy(ctx: RuntimeContext, proxy: ProxyTarget) -> ProxyCheckResult:
    tested_at = _utc_now_iso()
    result = ProxyCheckResult(
        proxy=proxy.display_name,
        proxy_protocol=proxy.scheme,
        tested_at=tested_at,
        stop_stage="DONE",
    )
    result.details["timeouts"] = {
        "tcp_connect_timeout_s": ctx.config.tcp_connect_timeout_s,
        "request_timeout_s": ctx.config.request_timeout_s,
        "connect_tunnel_timeout_s": ctx.config.connect_tunnel_timeout_s,
        "tls_handshake_timeout_s": ctx.config.tls_handshake_timeout_s,
    }

    m1 = await _stage_m1_tcp(ctx, proxy)
    result.m1_tcp_ok = m1.ok
    result.m1_tcp_ms = m1.latency_ms
    result.m1_tcp_err_class = m1.error_class
    result.m1_tcp_note = m1.note
    result.details[STAGE_M1_TCP] = m1.to_detail()

    if not m1.ok:
        result.stop_stage = STAGE_M1_TCP
        result.dns_mode = DNS_MODE_PROXY_UNSTABLE
        result.dns_note = "Proxy socket unreachable; DNS classification not applicable"
        _compute_score_and_status(result, ctx.config)
        return result

    proxy_client = httpx.AsyncClient(
        proxy=_proxy_url(proxy),
        timeout=httpx.Timeout(ctx.config.request_timeout_s),
        follow_redirects=False,
        trust_env=False,
    )
    try:
        m2 = await _stage_http_request(
            ctx=ctx,
            client=proxy_client,
            proxy=proxy,
            stage=STAGE_M2_HTTP,
            url=ctx.config.ip_echo_http_url,
            pass_status=200,
            parse_ip=True,
        )
        result.m2_http_ipify_ok = m2.ok
        result.m2_http_ipify_ms = m2.latency_ms
        result.m2_http_ipify_status = m2.status_code
        result.m2_http_ipify_out_ip = m2.out_ip
        result.m2_http_ipify_err_class = m2.error_class
        result.m2_http_ipify_note = m2.note
        result.details[STAGE_M2_HTTP] = m2.to_detail()
        result.details["header_leak_signals"] = m2.header_leak_signals or {}

        m3 = await _stage_connect(
            ctx=ctx,
            proxy=proxy,
            target_host=ctx.config.connect_host,
            target_port=ctx.config.connect_port,
            stage=STAGE_M3_CONNECT,
        )
        result.m3_connect_ok = m3.ok
        result.m3_connect_ms = m3.latency_ms
        result.m3_connect_status_line = m3.status_line
        result.m3_connect_err_class = m3.error_class
        result.m3_connect_note = m3.note
        result.details[STAGE_M3_CONNECT] = m3.to_detail()

        if m3.ok:
            m4 = await _stage_http_request(
                ctx=ctx,
                client=proxy_client,
                proxy=proxy,
                stage=STAGE_M4_HTTPS,
                url=ctx.config.ip_echo_https_url,
                pass_status=200,
                parse_ip=True,
            )
        else:
            m4 = StageOutcome(
                ok=False,
                latency_ms=None,
                error_class=ERROR_CONNECT_REJECTED,
                retryable=False,
                note="HTTPS fetch skipped because CONNECT failed",
            )
            await _log_stage_event(
                ctx,
                proxy.display_name,
                STAGE_M4_HTTPS,
                _utc_now_iso(),
                _utc_now_iso(),
                m4,
            )
        result.m4_https_ipify_ok = m4.ok
        result.m4_https_ipify_ms = m4.latency_ms
        result.m4_https_ipify_status = m4.status_code
        result.m4_tls_ms = m4.tls_handshake_ms
        result.m4_https_ipify_out_ip = m4.out_ip
        result.m4_https_ipify_err_class = m4.error_class
        result.m4_https_ipify_note = m4.note
        result.details[STAGE_M4_HTTPS] = m4.to_detail()

        m5 = await _stage_http_request(
            ctx=ctx,
            client=proxy_client,
            proxy=proxy,
            stage=STAGE_M5_PORTAL,
            url=ctx.config.portal_url,
            pass_status=204,
            parse_ip=False,
        )
        result.m5_portal_204_ok = m5.ok
        result.m5_portal_ms = m5.latency_ms
        result.m5_portal_status = m5.status_code
        result.m5_portal_content_type = m5.content_type
        result.m5_portal_note = m5.note
        result.risk_portal = bool(
            (m5.status_code == 200)
            and ("text/html" in (m5.content_type or "").lower() or "<html" in m5.response_snippet_80.lower())
        )
        result.details[STAGE_M5_PORTAL] = m5.to_detail()

        c0 = await _stage_http_request(
            ctx=ctx,
            client=ctx.direct_client,
            proxy=proxy,
            stage=STAGE_M6_DNS,
            url=DNS_HOSTNAME_URL,
            pass_status=200,
            parse_ip=False,
            step="C0_DIRECT",
            success_predicate=lambda status: status < 500 and status != 407,
        )
        d1 = await _stage_http_request(
            ctx=ctx,
            client=proxy_client,
            proxy=proxy,
            stage=STAGE_M6_DNS,
            url=DNS_HOSTNAME_URL,
            pass_status=200,
            parse_ip=False,
            step="D1_HOSTNAME",
            success_predicate=lambda status: status < 500 and status != 407,
        )
        d2 = await _stage_http_request(
            ctx=ctx,
            client=proxy_client,
            proxy=proxy,
            stage=STAGE_M6_DNS,
            url=DNS_DIRECT_IP_URL,
            pass_status=200,
            parse_ip=False,
            extra_headers={"Host": DNS_DIRECT_IP_HOST_HEADER},
            step="D2_IP_HOST",
            success_predicate=lambda status: status < 500 and status != 407,
        )
        d3_ok = result.m3_connect_ok
        d3 = StageOutcome(
            ok=d3_ok,
            latency_ms=result.m3_connect_ms,
            status_line=result.m3_connect_status_line,
            note="Derived from M3 CONNECT hostname capability"
            if d3_ok
            else "CONNECT hostname capability unavailable",
        )
        await _log_stage_event(
            ctx,
            proxy.display_name,
            STAGE_M6_DNS,
            _utc_now_iso(),
            _utc_now_iso(),
            d3,
            step="D3_CONNECT_HOST",
        )

        result.c0_direct_ok = c0.ok
        result.d1_host_ok = d1.ok
        result.d2_ip_hostheader_ok = d2.ok
        result.d3_connect_host_ok = d3_ok
        result.dns_mode, result.dns_note = _derive_dns_mode(
            c0_ok=c0.ok,
            d1_ok=d1.ok,
            d2_ok=d2.ok,
            m2_ok=result.m2_http_ipify_ok,
            d3_ok=d3_ok,
        )
        result.details[STAGE_M6_DNS] = {
            "C0_DIRECT": c0.to_detail(),
            "D1_HOSTNAME": d1.to_detail(),
            "D2_IP_HOST": d2.to_detail(),
            "D3_CONNECT_HOST": d3.to_detail(),
            "dns_mode": result.dns_mode,
            "dns_note": result.dns_note,
        }
    finally:
        await proxy_client.aclose()

    result.cap_http = result.m2_http_ipify_ok
    result.cap_https_tunnel = result.m3_connect_ok
    result.cap_https_fetch = result.m4_https_ipify_ok

    fb_enabled = ctx.config.enable_tough_targets and ctx.config.enable_facebook_test
    ig_enabled = ctx.config.enable_tough_targets and ctx.config.enable_instagram_test
    li_enabled = ctx.config.enable_tough_targets and ctx.config.enable_linkedin_test

    tough_client = httpx.AsyncClient(
        proxy=_proxy_url(proxy),
        timeout=httpx.Timeout(ctx.config.request_timeout_s),
        follow_redirects=False,
        trust_env=False,
    )
    try:
        m7 = await _stage_tough_head(
            ctx=ctx,
            client=tough_client,
            proxy=proxy,
            stage=STAGE_M7_FACEBOOK,
            url="https://www.facebook.com/",
            enabled=fb_enabled,
            cap_https_fetch=result.cap_https_fetch,
            step="HEAD",
        )
        result.m7_fb_ok = m7.ok
        result.m7_fb_status = m7.status_code
        result.m7_fb_ms = m7.latency_ms
        result.m7_fb_class = _tough_class_from_outcome(m7, fb_enabled, result.cap_https_fetch)
        result.m7_fb_note = m7.note or result.m7_fb_class
        result.details[STAGE_M7_FACEBOOK] = m7.to_detail()

        m8 = await _stage_tough_head(
            ctx=ctx,
            client=tough_client,
            proxy=proxy,
            stage=STAGE_M8_INSTAGRAM,
            url="https://www.instagram.com/",
            enabled=ig_enabled,
            cap_https_fetch=result.cap_https_fetch,
            step="HEAD",
        )
        result.m8_ig_ok = m8.ok
        result.m8_ig_status = m8.status_code
        result.m8_ig_ms = m8.latency_ms
        result.m8_ig_class = _tough_class_from_outcome(m8, ig_enabled, result.cap_https_fetch)
        result.m8_ig_note = m8.note or result.m8_ig_class
        result.details[STAGE_M8_INSTAGRAM] = m8.to_detail()

        m9 = await _stage_tough_head(
            ctx=ctx,
            client=tough_client,
            proxy=proxy,
            stage=STAGE_M9_LINKEDIN,
            url="https://www.linkedin.com/",
            enabled=li_enabled,
            cap_https_fetch=result.cap_https_fetch,
            step="HEAD",
        )
        result.m9_li_ok = m9.ok
        result.m9_li_status = m9.status_code
        result.m9_li_ms = m9.latency_ms
        result.m9_li_class = _tough_class_from_outcome(m9, li_enabled, result.cap_https_fetch)
        result.m9_li_note = m9.note or result.m9_li_class
        result.details[STAGE_M9_LINKEDIN] = m9.to_detail()
    finally:
        await tough_client.aclose()

    _compute_score_and_status(result, ctx.config)
    return result


async def run_proxy_checks_async(proxies: list[ProxyTarget], config: RunConfig) -> list[ProxyCheckResult]:
    loop = asyncio.get_running_loop()
    previous_exception_handler = loop.get_exception_handler()

    def _loop_exception_handler(current_loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
        exc = context.get("exception")
        message = str(context.get("message", ""))
        if isinstance(exc, ConnectionResetError):
            winerror = getattr(exc, "winerror", None)
            if winerror in (64, 10054) and "_call_connection_lost" in message:
                logger.debug("Suppressed benign Windows transport close error: %s", exc)
                return
        if previous_exception_handler is not None:
            previous_exception_handler(current_loop, context)
            return
        current_loop.default_exception_handler(context)

    loop.set_exception_handler(_loop_exception_handler)
    ctx = RuntimeContext(config)
    try:
        await ctx.events.write(
            {
                "proxy": "",
                "stage": "RUN_META",
                "step": "",
                "start_ts": _utc_now_iso(),
                "end_ts": _utc_now_iso(),
                "ok": True,
                "latency_ms": 0,
                "status_code": None,
                "error_class": "",
                "error_detail_short": "",
                "retryable": False,
                "timeouts": {
                    "tcp_connect_timeout_s": config.tcp_connect_timeout_s,
                    "request_timeout_s": config.request_timeout_s,
                    "connect_tunnel_timeout_s": config.connect_tunnel_timeout_s,
                    "tls_handshake_timeout_s": config.tls_handshake_timeout_s,
                },
                "concurrency": {
                    "max_concurrent_proxies": config.max_concurrent_proxies,
                    "max_inflight_requests": config.max_inflight_requests,
                },
            },
        )

        results: list[ProxyCheckResult | None] = [None] * len(proxies)
        proxy_sem = asyncio.Semaphore(config.max_concurrent_proxies)
        completed = 0

        async def worker(index: int, proxy: ProxyTarget) -> None:
            async with proxy_sem:
                logger.debug("Checking proxy %s/%s: %s", index + 1, len(proxies), proxy.display_name)
                try:
                    results[index] = await _evaluate_proxy(ctx, proxy)
                except asyncio.CancelledError as exc:  # pragma: no cover - defensive safety net
                    detail = _short_text(str(exc) or "operation cancelled")
                    await ctx.events.write(
                        {
                            "proxy": proxy.display_name,
                            "stage": "INTERNAL_ERROR",
                            "step": "",
                            "start_ts": _utc_now_iso(),
                            "end_ts": _utc_now_iso(),
                            "ok": False,
                            "latency_ms": None,
                            "status_code": None,
                            "error_class": ERROR_TIMEOUT,
                            "error_detail_short": detail,
                            "retryable": True,
                        }
                    )
                    results[index] = ProxyCheckResult(
                        proxy=proxy.display_name,
                        proxy_protocol=proxy.scheme,
                        tested_at=_utc_now_iso(),
                        stop_stage="INTERNAL_ERROR",
                        final_status="FAIL",
                        proxy_quality_score_0_100=0,
                        final_reason="Internal cancellation while evaluating proxy",
                        m1_tcp_ok=False,
                        m1_tcp_err_class=ERROR_TIMEOUT,
                        m1_tcp_note="internal async operation cancelled",
                        dns_mode=DNS_MODE_PROXY_UNSTABLE,
                        dns_note="Internal cancellation while evaluating proxy",
                        details={
                            "internal_error": {
                                "exception_type": type(exc).__name__,
                                "exception_msg_short": detail,
                            }
                        },
                    )
                    logger.warning("Worker cancelled for proxy %s", proxy.display_name)
                except Exception as exc:  # pragma: no cover - defensive safety net
                    error_class, retryable, detail = _map_exception(exc)
                    await ctx.events.write(
                        {
                            "proxy": proxy.display_name,
                            "stage": "INTERNAL_ERROR",
                            "step": "",
                            "start_ts": _utc_now_iso(),
                            "end_ts": _utc_now_iso(),
                            "ok": False,
                            "latency_ms": None,
                            "status_code": None,
                            "error_class": error_class,
                            "error_detail_short": _short_text(detail),
                            "retryable": retryable,
                        }
                    )
                    results[index] = ProxyCheckResult(
                        proxy=proxy.display_name,
                        proxy_protocol=proxy.scheme,
                        tested_at=_utc_now_iso(),
                        stop_stage="INTERNAL_ERROR",
                        final_status="FAIL",
                        proxy_quality_score_0_100=0,
                        final_reason="Internal error while evaluating proxy",
                        m1_tcp_ok=False,
                        m1_tcp_err_class=error_class,
                        m1_tcp_note="internal runner error",
                        dns_mode=DNS_MODE_PROXY_UNSTABLE,
                        dns_note="Internal error while evaluating proxy",
                        details={
                            "internal_error": {
                                "exception_type": type(exc).__name__,
                                "exception_msg_short": detail,
                            }
                        },
                    )
                    logger.exception("Worker crashed for proxy %s", proxy.display_name)

        tasks = [asyncio.create_task(worker(i, proxy)) for i, proxy in enumerate(proxies)]
        try:
            for task in asyncio.as_completed(tasks):
                try:
                    await task
                except asyncio.CancelledError:
                    logger.warning("A worker task was cancelled before completion")
                except Exception:
                    logger.exception("A worker task raised outside worker safeguards")
                completed += 1
                if config.show_progress:
                    _render_progress(completed, len(proxies))
        finally:
            # Ensure every worker has settled before shared resources are closed.
            await asyncio.gather(*tasks, return_exceptions=True)
            await ctx.close()

        return [item for item in results if item is not None]
    finally:
        loop.set_exception_handler(previous_exception_handler)


def run_proxy_checks(proxies: list[ProxyTarget], config: RunConfig) -> list[ProxyCheckResult]:
    return asyncio.run(run_proxy_checks_async(proxies, config))
