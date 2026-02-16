from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

DnsMode = Literal[
    "TARGET_DOWN",
    "DNS_OK",
    "DNS_FAIL_PROXY_RESOLUTION",
    "ROUTE_BLOCKED",
    "PROXY_UNSTABLE",
]


@dataclass(slots=True)
class ProxyTarget:
    scheme: str
    host: str
    port: int
    username: str | None = None
    password: str | None = None
    raw: str | None = None

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def display_name(self) -> str:
        if self.username:
            return f"{self.username}:***@{self.host}:{self.port}"
        return self.endpoint


@dataclass(slots=True)
class ProxyCheckResult:
    proxy: str
    proxy_protocol: str = "http"
    tested_at: str = ""
    stop_stage: str = ""
    final_status: Literal["PASS", "PARTIAL", "FAIL"] = "FAIL"
    proxy_quality_score_0_100: int = 0
    score_note: str = "Capability+stability score; not reputation"
    final_reason: str = ""
    m1_tcp_ok: bool = False
    m1_tcp_ms: float | None = None
    m1_tcp_err_class: str = ""
    m1_tcp_note: str = ""
    m2_http_ipify_ok: bool = False
    m2_http_ipify_ms: float | None = None
    m2_http_ipify_status: int | None = None
    m2_http_ipify_out_ip: str = ""
    m2_http_ipify_err_class: str = ""
    m2_http_ipify_note: str = ""
    m3_connect_ok: bool = False
    m3_connect_ms: float | None = None
    m3_connect_status_line: str = ""
    m3_connect_err_class: str = ""
    m3_connect_note: str = ""
    m4_https_ipify_ok: bool = False
    m4_https_ipify_ms: float | None = None
    m4_https_ipify_status: int | None = None
    m4_tls_ms: float | None = None
    m4_https_ipify_out_ip: str = ""
    m4_https_ipify_err_class: str = ""
    m4_https_ipify_note: str = ""
    m5_portal_204_ok: bool = False
    m5_portal_ms: float | None = None
    m5_portal_status: int | None = None
    m5_portal_content_type: str = ""
    m5_portal_note: str = ""
    risk_portal: bool = False
    dns_mode: DnsMode = "PROXY_UNSTABLE"
    dns_note: str = ""
    c0_direct_ok: bool = False
    d1_host_ok: bool = False
    d2_ip_hostheader_ok: bool = False
    d3_connect_host_ok: bool = False
    cap_http: bool = False
    cap_https_tunnel: bool = False
    cap_https_fetch: bool = False
    m7_fb_ok: bool = False
    m7_fb_status: int | None = None
    m7_fb_ms: float | None = None
    m7_fb_class: str = ""
    m7_fb_note: str = ""
    m8_ig_ok: bool = False
    m8_ig_status: int | None = None
    m8_ig_ms: float | None = None
    m8_ig_class: str = ""
    m8_ig_note: str = ""
    m9_li_ok: bool = False
    m9_li_status: int | None = None
    m9_li_ms: float | None = None
    m9_li_class: str = ""
    m9_li_note: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class RunConfig:
    tcp_connect_timeout_s: float = 5.0
    request_timeout_s: float = 12.0
    connect_tunnel_timeout_s: float = 10.0
    tls_handshake_timeout_s: float = 10.0
    max_concurrent_proxies: int = 50
    max_inflight_requests: int = 200
    output_csv_path: str = "results.csv"
    output_jsonl_path: str = "results.jsonl"
    output_runlog_path: str = "run.log.jsonl"
    output_columns_path: str = "columns.md"
    ip_echo_http_url: str = "http://api.ipify.org?format=json"
    ip_echo_https_url: str = "https://api.ipify.org?format=json"
    portal_url: str = "http://clients3.google.com/generate_204"
    connect_host: str = "www.cloudflare.com"
    connect_port: int = 443
    enable_tough_targets: bool = False
    enable_facebook_test: bool = False
    enable_instagram_test: bool = False
    enable_linkedin_test: bool = False
    show_progress: bool = True
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_file: str | None = None
    host_rps: dict[str, float] = field(default_factory=dict)
