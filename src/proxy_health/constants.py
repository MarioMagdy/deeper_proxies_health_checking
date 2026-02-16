from __future__ import annotations

from typing import Final

STAGE_M1_TCP: Final = "M1_TCP"
STAGE_M2_HTTP: Final = "M2_HTTP"
STAGE_M3_CONNECT: Final = "M3_CONNECT"
STAGE_M4_HTTPS: Final = "M4_HTTPS"
STAGE_M5_PORTAL: Final = "M5_PORTAL"
STAGE_M6_DNS: Final = "M6_DNS"
STAGE_M7_FACEBOOK: Final = "M7_FACEBOOK"
STAGE_M8_INSTAGRAM: Final = "M8_INSTAGRAM"
STAGE_M9_LINKEDIN: Final = "M9_LINKEDIN"

IPIFY_HTTP_URL: Final = "http://api.ipify.org?format=json"
IPIFY_HTTPS_URL: Final = "https://api.ipify.org?format=json"
DEFAULT_CONNECT_HOST: Final = "www.cloudflare.com"
DEFAULT_CONNECT_PORT: Final = 443
DEFAULT_PORTAL_URL: Final = "http://clients3.google.com/generate_204"
DNS_HOSTNAME_URL: Final = "http://example.com/"
DNS_DIRECT_IP_URL: Final = "http://93.184.216.34/"
DNS_DIRECT_IP_HOST_HEADER: Final = "example.com"
DNS_CONNECT_HOST: Final = "example.com"

DNS_MODE_TARGET_DOWN: Final = "TARGET_DOWN"
DNS_MODE_OK: Final = "DNS_OK"
DNS_MODE_PROXY_RESOLUTION_FAIL: Final = "DNS_FAIL_PROXY_RESOLUTION"
DNS_MODE_ROUTE_BLOCKED: Final = "ROUTE_BLOCKED"
DNS_MODE_PROXY_UNSTABLE: Final = "PROXY_UNSTABLE"

DEFAULT_HOST_RPS: Final[dict[str, float]] = {
    "api.ipify.org": 5.0,
    "clients3.google.com": 2.0,
    "www.cloudflare.com": 2.0,
    "www.facebook.com": 1.0,
    "www.instagram.com": 1.0,
    "www.linkedin.com": 1.0,
    "example.com": 5.0,
    "93.184.216.34": 5.0,
}

ERROR_TIMEOUT: Final = "TIMEOUT"
ERROR_REFUSED: Final = "REFUSED"
ERROR_RESET: Final = "RESET"
ERROR_DNS_FAIL: Final = "DNS_FAIL"
ERROR_CONNECT_407: Final = "CONNECT_407"
ERROR_CONNECT_REJECTED: Final = "CONNECT_REJECTED"
ERROR_TLS_FAIL: Final = "TLS_FAIL"
ERROR_BAD_STATUS: Final = "BAD_STATUS"
ERROR_CAPTIVE_PORTAL: Final = "CAPTIVE_PORTAL"
ERROR_BODY_MISMATCH: Final = "BODY_MISMATCH"
ERROR_TARGET_BLOCKED: Final = "TARGET_BLOCKED"
ERROR_PROXY_UNSTABLE: Final = "PROXY_UNSTABLE"

CSV_COLUMNS: Final[list[str]] = [
    "proxy",
    "proxy_protocol",
    "tested_at",
    "stop_stage",
    "final_status",
    "proxy_quality_score_0_100",
    "score_note",
    "final_reason",
    "m1_tcp_ok",
    "m1_tcp_ms",
    "m1_tcp_err_class",
    "m1_tcp_note",
    "m2_http_ipify_ok",
    "m2_http_ipify_ms",
    "m2_http_ipify_status",
    "m2_http_ipify_out_ip",
    "m2_http_ipify_err_class",
    "m2_http_ipify_note",
    "m3_connect_ok",
    "m3_connect_ms",
    "m3_connect_status_line",
    "m3_connect_err_class",
    "m3_connect_note",
    "m4_https_ipify_ok",
    "m4_https_ipify_ms",
    "m4_https_ipify_status",
    "m4_tls_ms",
    "m4_https_ipify_out_ip",
    "m4_https_ipify_err_class",
    "m4_https_ipify_note",
    "m5_portal_204_ok",
    "m5_portal_ms",
    "m5_portal_status",
    "m5_portal_content_type",
    "m5_portal_note",
    "risk_portal",
    "dns_mode",
    "dns_note",
    "c0_direct_ok",
    "d1_host_ok",
    "d2_ip_hostheader_ok",
    "d3_connect_host_ok",
    "cap_http",
    "cap_https_tunnel",
    "cap_https_fetch",
    "m7_fb_ok",
    "m7_fb_status",
    "m7_fb_ms",
    "m7_fb_class",
    "m7_fb_note",
    "m8_ig_ok",
    "m8_ig_status",
    "m8_ig_ms",
    "m8_ig_class",
    "m8_ig_note",
    "m9_li_ok",
    "m9_li_status",
    "m9_li_ms",
    "m9_li_class",
    "m9_li_note",
]
