# Column Reference

| column_name | meaning | pass criteria | common failure causes |
|---|---|---|---|
| proxy | Proxy endpoint under test. | Non-empty endpoint string. | Invalid input row. |
| proxy_protocol | Proxy scheme used (http/socks5). | Recognized scheme. | Bad source data. |
| tested_at | UTC timestamp of proxy test start. | ISO timestamp present. | Clock/config issues. |
| stop_stage | Stage where orchestration stopped early. | `DONE` or stage id. | M1 socket failure. |
| final_status | Overall status PASS/PARTIAL/FAIL. | Derived by scoring rules. | HTTPS failure or portal risk. |
| score_0_100 | Deterministic quality score. | 0..100 integer. | Missing capabilities, portal risk. |
| final_reason | Human-readable primary reason. | Non-empty message. | Stage failures. |
| m1_tcp_ok | TCP connect to proxy host:port succeeded. | True if connect opens before timeout. | Timeout/refused/reset. |
| m1_tcp_ms | TCP connect latency in ms. | Numeric when attempted. | Stage failed before timing capture. |
| m1_tcp_err_class | Taxonomy class for M1 failure. | Empty on pass. | TIMEOUT/REFUSED/RESET. |
| m1_tcp_note | Human explanation for M1 result. | Non-empty on failure. | Socket-level network issues. |
| m2_http_ipify_ok | HTTP ipify via proxy worked. | 200 + JSON with `ip`. | Bad status/body mismatch. |
| m2_http_ipify_ms | Latency for M2 request. | Numeric when attempted. | Transport timeout. |
| m2_http_ipify_status | HTTP status from M2 target. | 200 expected. | Target blocked / proxy errors. |
| m2_http_ipify_out_ip | IP returned by ipify. | Non-empty when M2 passes. | Body mismatch/non-JSON. |
| m2_http_ipify_err_class | Taxonomy class for M2 failure. | Empty on pass. | TIMEOUT/BAD_STATUS/BODY_MISMATCH. |
| m2_http_ipify_note | Human explanation for M2 result. | Non-empty on failure. | Proxy routing/payload issues. |
| m3_connect_ok | CONNECT tunnel support through proxy. | CONNECT returns HTTP 200. | CONNECT_407/CONNECT_REJECTED. |
| m3_connect_ms | CONNECT latency in ms. | Numeric when attempted. | Connect timeout/failure. |
| m3_connect_status_line | Raw CONNECT response status line. | Includes `200` on success. | 403/405/407/5xx replies. |
| m3_connect_err_class | Taxonomy class for M3 failure. | Empty on pass. | CONNECT_407/CONNECT_REJECTED/TIMEOUT. |
| m3_connect_note | Human explanation for M3 result. | Non-empty on failure. | Proxy policy/auth restrictions. |
| m4_https_ipify_ok | HTTPS ipify via tunnel worked. | 200 + JSON with `ip`. | Target blocked/TLS/body mismatch. |
| m4_https_ipify_ms | Total HTTPS request latency in ms. | Numeric when attempted. | CONNECT failure/timeout. |
| m4_https_ipify_status | HTTP status for M4 response. | 200 expected. | 403/429 or other bad status. |
| m4_tls_ms | TLS handshake latency if available. | Numeric or blank. | Transport does not expose TLS timing. |
| m4_https_ipify_out_ip | IP returned by HTTPS ipify. | Non-empty on M4 pass. | Invalid JSON payload. |
| m4_https_ipify_err_class | Taxonomy class for M4 failure. | Empty on pass. | TARGET_BLOCKED/TLS_FAIL/BODY_MISMATCH. |
| m4_https_ipify_note | Human explanation for M4 result. | Non-empty on failure. | CONNECT/tunnel or target issues. |
| m5_portal_204_ok | Captive portal endpoint returned 204. | Status exactly 204. | Intercept/portal/bad status. |
| m5_portal_ms | Portal check latency in ms. | Numeric when attempted. | Request timeout. |
| m5_portal_status | HTTP status from portal check. | 204 expected. | 200 html portal, proxy rewrites. |
| m5_portal_content_type | Portal response content type. | Often blank for true 204. | text/html suggests portal. |
| m5_portal_note | Human explanation for M5 result. | Non-empty on failure. | Captive portal/interception. |
| risk_portal | Proxy likely intercepted by portal. | True when non-204 + html signature. | Captive/login pages. |
| dns_mode | Deterministic DNS classification. | One of TARGET_DOWN/DNS_OK/DNS_FAIL_PROXY_RESOLUTION/ROUTE_BLOCKED/PROXY_UNSTABLE. | Control/D1/D2 outcomes. |
| dns_note | Explanation for dns_mode decision. | Non-empty. | Upstream/control or proxy instability. |
| c0_direct_ok | Direct control (no proxy) to example.com. | True when control request succeeds. | Local egress/target outage. |
| d1_host_ok | Hostname request via proxy succeeded. | True when D1 succeeds. | Proxy DNS/HTTP filtering. |
| d2_ip_hostheader_ok | Direct-IP+Host request via proxy succeeded. | True when D2 succeeds. | Route/ACL/network failure. |
| d3_connect_host_ok | CONNECT hostname capability signal. | True when CONNECT hostname path works. | CONNECT unsupported/auth blocked. |
| cap_http | Capability tier: HTTP alive. | True if M2 passed. | HTTP routing failure. |
| cap_https_tunnel | Capability tier: CONNECT tunnel alive. | True if M3 passed. | CONNECT rejected or blocked. |
| cap_https_fetch | Capability tier: HTTPS fetch alive. | True if M4 passed. | HTTPS target/tunnel failures. |
