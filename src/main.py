from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from src.proxy_health.constants import (
    DEFAULT_CONNECT_HOST,
    DEFAULT_CONNECT_PORT,
    DEFAULT_PORTAL_URL,
    DNS_DIRECT_IP_URL,
    DNS_HOSTNAME_URL,
    IPIFY_HTTP_URL,
    IPIFY_HTTPS_URL,
)
from src.proxy_health.models import RunConfig
from src.proxy_health.output import write_results
from src.proxy_health.proxy_parser import ProxyParseError, load_proxies
from src.proxy_health.runner import run_proxy_checks


def _configure_logging(level: str, log_file: str | None) -> None:
    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if log_file:
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))

    for handler in handlers:
        handler.setFormatter(formatter)

    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(getattr(logging, level))
    for handler in handlers:
        root.addHandler(handler)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def _load_dotenv_file(path: str = ".env") -> None:
    dotenv_path = Path(path)
    if not dotenv_path.exists():
        return
    for raw in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("'").strip('"')
        if key and key not in os.environ:
            os.environ[key] = value


def _bool_from_text(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _resolve_str(cli_value: str | None, env_name: str, default: str) -> str:
    if cli_value is not None:
        return cli_value
    env_val = os.getenv(env_name)
    if env_val is not None and env_val != "":
        return env_val
    return default


def _resolve_int(cli_value: int | None, env_name: str, default: int) -> int:
    if cli_value is not None:
        return cli_value
    env_val = os.getenv(env_name)
    if env_val is not None and env_val != "":
        return int(env_val)
    return default


def _resolve_float(cli_value: float | None, env_name: str, default: float) -> float:
    if cli_value is not None:
        return cli_value
    env_val = os.getenv(env_name)
    if env_val is not None and env_val != "":
        return float(env_val)
    return default


def _resolve_bool(cli_value: bool | None, env_name: str, default: bool) -> bool:
    if cli_value is not None:
        return cli_value
    env_val = os.getenv(env_name)
    if env_val is not None and env_val != "":
        return _bool_from_text(env_val)
    return default


def _derive_output_paths(output_csv: str, output_root: str = "output") -> tuple[str, str, str, str, str]:
    csv_name = Path(output_csv).name
    if not csv_name:
        csv_name = "results.csv"
    csv_path_obj = Path(csv_name)
    if csv_path_obj.suffix.lower() != ".csv":
        csv_path_obj = csv_path_obj.with_suffix(".csv")

    run_stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    run_dir = Path(output_root) / f"run_{run_stamp}"
    run_dir.mkdir(parents=True, exist_ok=True)

    csv_path = run_dir / csv_path_obj.name
    jsonl_path = run_dir / csv_path_obj.with_suffix(".jsonl").name
    runlog_path = run_dir / "run.log.jsonl"
    columns_path = run_dir / "columns.md"
    return str(csv_path), str(jsonl_path), str(runlog_path), str(columns_path), str(run_dir)


def _parse_connect_host_port(args: argparse.Namespace) -> tuple[str, int]:
    explicit = args.connect_test_host
    if explicit is None and args.connect_host is not None:
        if args.connect_port is not None:
            host = args.connect_host.strip()
            port = args.connect_port
        else:
            host = args.connect_host.strip()
            port = DEFAULT_CONNECT_PORT
        if not host:
            raise ProxyParseError("CONNECT host cannot be empty.")
        if port < 1 or port > 65535:
            raise ProxyParseError("CONNECT port must be in 1..65535.")
        return host, port

    connect_value = _resolve_str(
        explicit,
        "CONNECT_TEST_HOST",
        f"{DEFAULT_CONNECT_HOST}:{DEFAULT_CONNECT_PORT}",
    )
    if ":" in connect_value:
        host, port_text = connect_value.rsplit(":", 1)
        host = host.strip()
        if not host:
            raise ProxyParseError("CONNECT_TEST_HOST host cannot be empty.")
        try:
            port = int(port_text)
        except ValueError as exc:
            raise ProxyParseError("CONNECT_TEST_HOST must be in host:port format.") from exc
        if port < 1 or port > 65535:
            raise ProxyParseError("CONNECT_TEST_HOST port must be in 1..65535.")
        return host, port
    host = connect_value.strip()
    if not host:
        raise ProxyParseError("CONNECT_TEST_HOST host cannot be empty.")
    return host, DEFAULT_CONNECT_PORT


def _parse_host_rps_overrides(overrides: list[str] | None) -> dict[str, float]:
    parsed: dict[str, float] = {}
    for item in overrides or []:
        if "=" not in item:
            raise ProxyParseError(f"Invalid --host-rps value: {item!r}. Use host=rps.")
        host, value = item.split("=", 1)
        host = host.strip().lower()
        rps = float(value)
        if not host or rps <= 0:
            raise ProxyParseError(f"Invalid --host-rps value: {item!r}.")
        parsed[host] = rps
    return parsed


def _build_host_rps(
    ip_http_url: str,
    portal_url: str,
    connect_host: str,
    rps_ipify: float,
    rps_portal: float,
    rps_cloudflare: float,
    rps_facebook: float,
    rps_instagram: float,
    rps_linkedin: float,
    host_overrides: dict[str, float],
) -> dict[str, float]:
    host_rps: dict[str, float] = {}

    ip_host = (urlsplit(ip_http_url).hostname or "api.ipify.org").lower()
    portal_host = (urlsplit(portal_url).hostname or "clients3.google.com").lower()
    connect_host_l = connect_host.lower()
    host_rps[ip_host] = rps_ipify
    host_rps[portal_host] = rps_portal
    host_rps[connect_host_l] = rps_cloudflare
    host_rps["example.com"] = rps_ipify
    host_rps["93.184.216.34"] = rps_ipify
    host_rps["www.facebook.com"] = rps_facebook
    host_rps["www.instagram.com"] = rps_instagram
    host_rps["www.linkedin.com"] = rps_linkedin
    host_rps.update(host_overrides)
    return host_rps


def _print_run_summary(results_count: int, config: RunConfig, results: list, run_dir: str) -> None:
    tcp_ok = sum(1 for item in results if item.m1_tcp_ok)
    http_ok = sum(1 for item in results if item.m2_http_ipify_ok)
    connect_ok = sum(1 for item in results if item.m3_connect_ok)
    https_ok = sum(1 for item in results if item.m4_https_ipify_ok)
    portal_risk = sum(1 for item in results if item.risk_portal)
    pass_count = sum(1 for item in results if item.final_status == "PASS")
    partial_count = sum(1 for item in results if item.final_status == "PARTIAL")
    fail_count = sum(1 for item in results if item.final_status == "FAIL")

    print("")
    print("Run Summary")
    print(f"  Proxies processed: {results_count}")
    print(f"  M1 TCP ok:         {tcp_ok}")
    print(f"  M2 HTTP ok:        {http_ok}")
    print(f"  M3 CONNECT ok:     {connect_ok}")
    print(f"  M4 HTTPS ok:       {https_ok}")
    print(f"  Portal risk:       {portal_risk}")
    print(f"  Final PASS:        {pass_count}")
    print(f"  Final PARTIAL:     {partial_count}")
    print(f"  Final FAIL:        {fail_count}")
    print("")
    print(f"  Run folder:        {run_dir}")
    print(f"  CSV:               {config.output_csv_path}")
    print(f"  JSONL:             {config.output_jsonl_path}")
    print(f"  Run Trace JSONL:   {config.output_runlog_path}")
    print(f"  Columns Doc:       {config.output_columns_path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Async proxy capability harness with deterministic DNS classification and tough-target checks.",
    )
    parser.add_argument("--proxy", action="append", default=[], help="Single proxy endpoint (host:port or URI).")
    parser.add_argument("--proxies-file", help="Proxy file (JSON array/object with 'proxies', or text lines).")
    parser.add_argument("--output", default=None, help="CSV filename stored under output/run_<timestamp>/.")
    parser.add_argument("--output-root", default=None, help="Root directory for run folders.")
    parser.add_argument(
        "--format",
        choices=["csv", "json"],
        default=None,
        help="Backward-compatible flag; output always writes both CSV and JSONL.",
    )

    parser.add_argument("--max-concurrent-proxies", type=int, default=None)
    parser.add_argument("--max-inflight-requests", type=int, default=None)
    parser.add_argument("--tcp-connect-timeout", type=float, default=None)
    parser.add_argument("--request-timeout", type=float, default=None)
    parser.add_argument("--timeout", type=float, default=None, help="Backward-compatible alias for --request-timeout.")
    parser.add_argument("--connect-timeout", type=float, default=None)
    parser.add_argument("--tls-timeout", type=float, default=None)

    parser.add_argument("--ip-http-url", default=None)
    parser.add_argument("--ip-https-url", default=None)
    parser.add_argument("--portal-url", default=None)
    parser.add_argument("--connect-test-host", default=None, help="host:port format")
    parser.add_argument("--connect-host", default=None, help="Backward-compatible override for host only.")
    parser.add_argument("--connect-port", type=int, default=None, help="Backward-compatible override for port.")

    parser.add_argument("--rps-ipify", type=float, default=None)
    parser.add_argument("--rps-portal", type=float, default=None)
    parser.add_argument("--rps-cloudflare", type=float, default=None)
    parser.add_argument("--rps-facebook", type=float, default=None)
    parser.add_argument("--rps-instagram", type=float, default=None)
    parser.add_argument("--rps-linkedin", type=float, default=None)
    parser.add_argument("--host-rps", action="append", default=[], help="Extra host=rps overrides (repeatable).")

    parser.add_argument("--enable-tough-targets", dest="enable_tough_targets", action="store_true")
    parser.add_argument("--disable-tough-targets", dest="enable_tough_targets", action="store_false")
    parser.set_defaults(enable_tough_targets=None)

    parser.add_argument("--enable-facebook-test", dest="enable_facebook_test", action="store_true")
    parser.add_argument("--disable-facebook-test", dest="enable_facebook_test", action="store_false")
    parser.set_defaults(enable_facebook_test=None)

    parser.add_argument("--enable-instagram-test", dest="enable_instagram_test", action="store_true")
    parser.add_argument("--disable-instagram-test", dest="enable_instagram_test", action="store_false")
    parser.set_defaults(enable_instagram_test=None)

    parser.add_argument("--enable-linkedin-test", dest="enable_linkedin_test", action="store_true")
    parser.add_argument("--disable-linkedin-test", dest="enable_linkedin_test", action="store_false")
    parser.set_defaults(enable_linkedin_test=None)

    parser.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"], default=None)
    parser.add_argument("--log-file", default=None)
    parser.add_argument("--pretty", action="store_true", help="Backward-compatible no-op option.")
    parser.add_argument("--no-progress", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    _load_dotenv_file(".env")
    parser = build_parser()
    args = parser.parse_args(argv)

    log_level = _resolve_str(args.log_level, "LOG_LEVEL", "INFO")
    log_file = _resolve_str(args.log_file, "LOG_FILE", "") or None
    _configure_logging(log_level, log_file)
    log = logging.getLogger("proxy_health.main")

    try:
        max_concurrent_proxies = _resolve_int(args.max_concurrent_proxies, "MAX_CONCURRENT_PROXIES", 50)
        max_inflight_requests = _resolve_int(args.max_inflight_requests, "MAX_INFLIGHT_REQUESTS", 200)
        tcp_connect_timeout_s = _resolve_float(args.tcp_connect_timeout, "TCP_CONNECT_TIMEOUT_S", 5.0)
        request_timeout_cli = args.request_timeout if args.request_timeout is not None else args.timeout
        request_timeout_s = _resolve_float(request_timeout_cli, "REQUEST_TIMEOUT_S", 12.0)
        connect_tunnel_timeout_s = _resolve_float(args.connect_timeout, "CONNECT_TUNNEL_TIMEOUT_S", 10.0)
        tls_handshake_timeout_s = _resolve_float(args.tls_timeout, "TLS_HANDSHAKE_TIMEOUT_S", 10.0)

        ip_http_url = _resolve_str(args.ip_http_url, "OWN_IP_ECHO_HTTP_URL", IPIFY_HTTP_URL)
        ip_https_url = _resolve_str(args.ip_https_url, "OWN_IP_ECHO_HTTPS_URL", IPIFY_HTTPS_URL)
        portal_url = _resolve_str(args.portal_url, "OWN_204_URL", DEFAULT_PORTAL_URL)
        connect_host, connect_port = _parse_connect_host_port(args)

        enable_tough_targets = _resolve_bool(args.enable_tough_targets, "ENABLE_TOUGH_TARGETS", False)
        enable_facebook_test = _resolve_bool(args.enable_facebook_test, "ENABLE_FACEBOOK_TEST", False)
        enable_instagram_test = _resolve_bool(args.enable_instagram_test, "ENABLE_INSTAGRAM_TEST", False)
        enable_linkedin_test = _resolve_bool(args.enable_linkedin_test, "ENABLE_LINKEDIN_TEST", False)

        default_ipify_rps = 50.0 if urlsplit(ip_http_url).hostname not in {"api.ipify.org", None} else 5.0
        default_portal_rps = 50.0 if urlsplit(portal_url).hostname not in {"clients3.google.com", None} else 2.0
        rps_ipify = _resolve_float(args.rps_ipify, "RPS_IPIFY", default_ipify_rps)
        rps_portal = _resolve_float(args.rps_portal, "RPS_PORTAL", default_portal_rps)
        rps_cloudflare = _resolve_float(args.rps_cloudflare, "RPS_CLOUDFLARE", 2.0)
        rps_facebook = _resolve_float(args.rps_facebook, "RPS_FACEBOOK", 1.0)
        rps_instagram = _resolve_float(args.rps_instagram, "RPS_INSTAGRAM", 1.0)
        rps_linkedin = _resolve_float(args.rps_linkedin, "RPS_LINKEDIN", 1.0)
    except (ValueError, ProxyParseError) as exc:
        parser.error(f"Invalid configuration value: {exc}")
        return 2

    try:
        host_overrides = _parse_host_rps_overrides(args.host_rps)
    except (ProxyParseError, ValueError) as exc:
        parser.error(str(exc))
        return 2

    output_name = _resolve_str(args.output, "OUTPUT_FILE", "results.csv")
    output_root = _resolve_str(args.output_root, "OUTPUT_ROOT", "output")
    output_csv_path, output_jsonl_path, output_runlog_path, output_columns_path, run_dir = _derive_output_paths(
        output_name, output_root
    )

    host_rps = _build_host_rps(
        ip_http_url=ip_http_url,
        portal_url=portal_url,
        connect_host=connect_host,
        rps_ipify=rps_ipify,
        rps_portal=rps_portal,
        rps_cloudflare=rps_cloudflare,
        rps_facebook=rps_facebook,
        rps_instagram=rps_instagram,
        rps_linkedin=rps_linkedin,
        host_overrides=host_overrides,
    )

    resolved_config = {
        "MAX_CONCURRENT_PROXIES": max_concurrent_proxies,
        "MAX_INFLIGHT_REQUESTS": max_inflight_requests,
        "TCP_CONNECT_TIMEOUT_S": tcp_connect_timeout_s,
        "REQUEST_TIMEOUT_S": request_timeout_s,
        "CONNECT_TUNNEL_TIMEOUT_S": connect_tunnel_timeout_s,
        "TLS_HANDSHAKE_TIMEOUT_S": tls_handshake_timeout_s,
        "ENABLE_TOUGH_TARGETS": enable_tough_targets,
        "ENABLE_FACEBOOK_TEST": enable_facebook_test,
        "ENABLE_INSTAGRAM_TEST": enable_instagram_test,
        "ENABLE_LINKEDIN_TEST": enable_linkedin_test,
        "OWN_IP_ECHO_HTTP_URL": ip_http_url,
        "OWN_IP_ECHO_HTTPS_URL": ip_https_url,
        "OWN_204_URL": portal_url,
        "CONNECT_TEST_HOST": f"{connect_host}:{connect_port}",
        "RPS_IPIFY": rps_ipify,
        "RPS_PORTAL": rps_portal,
        "RPS_CLOUDFLARE": rps_cloudflare,
        "RPS_FACEBOOK": rps_facebook,
        "RPS_INSTAGRAM": rps_instagram,
        "RPS_LINKEDIN": rps_linkedin,
        "OUTPUT_ROOT": output_root,
        "OUTPUT_FILE": output_name,
    }
    log.info("Resolved config: %s", json.dumps(resolved_config, sort_keys=True))
    if args.format is not None:
        log.info("Ignoring --format=%s (runner always writes both CSV and JSONL artifacts).", args.format)

    log.info("Loading proxy targets")
    try:
        proxies = load_proxies(args.proxy, args.proxies_file)
    except (ProxyParseError, FileNotFoundError) as exc:
        parser.error(str(exc))
        return 2
    log.info("Loaded %s proxies", len(proxies))

    config = RunConfig(
        tcp_connect_timeout_s=tcp_connect_timeout_s,
        request_timeout_s=request_timeout_s,
        connect_tunnel_timeout_s=connect_tunnel_timeout_s,
        tls_handshake_timeout_s=tls_handshake_timeout_s,
        max_concurrent_proxies=max_concurrent_proxies,
        max_inflight_requests=max_inflight_requests,
        output_csv_path=output_csv_path,
        output_jsonl_path=output_jsonl_path,
        output_runlog_path=output_runlog_path,
        output_columns_path=output_columns_path,
        ip_echo_http_url=ip_http_url,
        ip_echo_https_url=ip_https_url,
        portal_url=portal_url,
        connect_host=connect_host,
        connect_port=connect_port,
        enable_tough_targets=enable_tough_targets,
        enable_facebook_test=enable_facebook_test,
        enable_instagram_test=enable_instagram_test,
        enable_linkedin_test=enable_linkedin_test,
        show_progress=not args.no_progress,
        log_level=log_level,
        log_file=log_file,
        host_rps=host_rps,
    )

    log.info(
        "Starting checks: proxies=%s concurrency=%s inflight=%s",
        len(proxies),
        config.max_concurrent_proxies,
        config.max_inflight_requests,
    )
    results = run_proxy_checks(proxies, config)
    write_results(results, config)
    _print_run_summary(len(results), config, results, run_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
