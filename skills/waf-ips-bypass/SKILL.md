---
name: waf-ips-bypass
description: "Use when a WAF/IPS is fingerprinted or blocks harmless signature probes during an authorized test: bounded non-destructive encoding/header bypass testing with deterministic blocked-vs-allowed proof."
---

# WAF/IPS fingerprinting and bypass testing

## Fingerprint

Check response headers/cookies/body/block pages for Cloudflare, Akamai, AWS WAF/CloudFront, F5 BIG-IP, Imperva/Incapsula, Sucuri, ModSecurity/CRS, Wordfence, FortiWeb, Barracuda, NetScaler, Azure FD, Fastly, Radware, SafeLine, DDoS-Guard, DataDome, Wallarm/OpenResty, Aliyun and generic WAF blocks.

## Bounded bypass probes

1. Send a benign baseline value to a parameter (`ohbenign...`).
2. Send harmless signature probes (XSS/SQLi/LFI markers) one at a time.
3. If blocked (403/406/429/503 + block markers), try bounded variants:
   - URL-encode / double URL-encode
   - mixed case / tab / newline / HTML entity
   - SQL comment/whitespace/case mutations
   - path/dot encoding variants
   - trusted proxy header spoof (`X-Forwarded-For`, `X-Real-IP`, `X-Originating-IP`, `X-Client-IP`, `CF-Connecting-IP`, `True-Client-IP`)
4. A bypass finding is emitted only when the original probe was blocked and the variant reaches the application (status/body matches baseline-like behavior). Mark `uncertain` if only a weak signal, `validated` on deterministic differential.
5. Keep requests bounded, rate-limited and non-destructive; never attempt destructive payloads.

## Evaluation

- Reconcile WAF logs/exports against sent probes when available (request-id, origin, timestamp, action) to measure rule effectiveness.
- Report effective blocking as a negative/hardening note; do not manufacture bypass findings.
