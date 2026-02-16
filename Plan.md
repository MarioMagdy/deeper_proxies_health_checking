## Tight default host list (use these as your “test places”)

### 1) IP echo (proves the proxy actually routes traffic)

* **HTTP:** `http://api.ipify.org?format=json` ([ipify.org][1])
* **HTTPS (through CONNECT):** `https://api.ipify.org?format=json` ([ipify.org][1])

**Why it’s in the tight list**

* Simple, stable, tiny payload.
* Lets you verify “proxy is being used” by comparing returned IP to your server’s public IP.

---

### 2) HTTPS tunnel / CONNECT proof (proves HTTPS browsing is possible)

* **CONNECT target host:** `www.cloudflare.com:443`
* After CONNECT, do **GET**: `https://www.cloudflare.com/`

**Why**

* This explicitly tests that the proxy supports **HTTP CONNECT tunneling**, which is how HTTPS works over an HTTP proxy. CONNECT is defined in the HTTP spec as the mechanism to establish a tunnel through a proxy. ([Cloudflare Docs][2]) (Cloudflare’s docs aren’t about CONNECT, but Cloudflare is used here as a stable HTTPS target; CONNECT itself is standardized in HTTP semantics.)

---

### 3) Captive-portal / “does this proxy return garbage pages?” quick check

* **HTTP:** `http://clients3.google.com/generate_204` ([Stack Overflow][3])

**Expected**

* HTTP **204 No Content** (very small response).

**Why**

* If you get HTML instead of 204, you likely hit:

  * a captive portal
  * an intercepting proxy
  * a “fake alive” proxy returning an ad/landing page

---

### 4) DNS isolation target (bypass DNS completely)

* **Direct IP:** `http://93.184.216.34/` with header `Host: example.com`

**Why**

* This isolates **DNS problems** (local resolver vs proxy-side resolution).
* `example.com` is the canonical “example domain” and commonly maps to **93.184.216.34** (widely referenced, used in many network examples). ([Stack Overflow][4])

---

## Tight default testing methods (in order)

### Method M1 — TCP reachability (L1)

**Target:** proxy `ip:port`
**Pass:** TCP connect succeeds within 3–5s
**Fail:** timeout/refused/reset → stop early

---

### Method M2 — HTTP proxy GET (L2)

**Request through proxy →** `http://api.ipify.org?format=json` ([ipify.org][1])
**Pass conditions**

* HTTP status 200
* response parses JSON and includes an IP
* (optional) IP != your server IP → confirms routing

**Outputs**

* `http_get_ok`, latency, returned_ip

---

### Method M3 — CONNECT tunnel support (L3)

**Through proxy:**

1. Send `CONNECT www.cloudflare.com:443`
2. Require `200 Connection established` (some reply HTTP/1.0 style)

**Pass:** CONNECT returns 200 within timeout
**Fail:** 403/407/5xx/timeout → mark `supports_connect=false`

**Outputs**

* `https_connect_ok`, connect_latency, connect_status_line

---

### Method M4 — HTTPS GET through tunnel (L4)

**After successful CONNECT:** do TLS handshake and `GET https://api.ipify.org?format=json` ([ipify.org][1])
**Pass**

* HTTP 200
* valid JSON IP

**Outputs**

* `https_get_ok`, tls_handshake_ms, returned_ip

> This is the single most important differentiator for “works on Facebook” vs “alive only on HTTP”.

---

### Method M5 — Captive portal / fake-proxy detection

**HTTP through proxy →** `http://clients3.google.com/generate_204` ([Stack Overflow][3])
**Expected:** 204
**If not 204 (especially HTML):**

* flag `intercept_suspected=true`
* downgrade score hard

---

### Method M6 — DNS mode detection (best-effort, clear result)

Run these two back-to-back:

**M6-A (hostname requires DNS somewhere):**

* `http://example.com/` through proxy

**M6-B (no DNS needed):**

* `http://93.184.216.34/` through proxy with `Host: example.com` ([Stack Overflow][4])

Interpretation:

* A fails, B passes → **DNS resolution is the problem** (either your client resolver path or proxy-side hostname handling)
* A passes, B passes → DNS is fine for that host
* both fail → not a DNS issue; proxy/route is broken

**Important limit (so expectations stay correct):**

* With HTTP proxies, you generally can’t force “which DNS server” they use; you can only infer **whether hostname resolution works** and whether you can bypass it. ([Fortinet Documentation][5])

---

## Minimal “tight” result fields to output

Per proxy output these booleans + one DNS classification:

* `tcp_connect_ok`
* `http_get_ok` (ipify http)
* `supports_connect` (CONNECT to cloudflare 443)
* `https_get_ok` (ipify https over tunnel)
* `portal_or_intercept_suspected` (generate_204 not 204)
* `dns_mode` (derived from M6): `OK|DNS_FAIL|UNKNOWN`

---

## How this answers your “DNS works / doesn’t work” requirement

With this tight suite you can truthfully say:

* “Hostname resolution worked for example.com (yes/no)”
* “Even when DNS fails, the proxy can still reach the site by direct IP + Host header (yes/no)”
* “Likely DNS-related failure vs proxy failure”

But you **cannot** reliably say “this proxy uses 1.1.1.1 vs 8.8.8.8” without controlling the proxy—so don’t promise that in the product.

---

