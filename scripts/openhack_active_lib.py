#!/usr/bin/env python3
"""Shared helpers for OpenHack active-scan enhancements (stdlib only)."""
import collections
import hashlib
import http.cookiejar
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HOME = os.path.expanduser("~")
OH_HOME = os.environ.get("OPENHACK_HOME", os.path.join(HOME, ".openhack"))
ACTIVE_DIR = os.path.join(OH_HOME, "active-scans")
EXPORT_DIR = os.path.join(OH_HOME, "active-exports")
PENTEST_DIR = os.path.join(OH_HOME, "pentests")
UA = "OpenHack-Active-Enhancer/2.1.1"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key", "x-auth-token", "x-access-token"}
SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1\2 [REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{16,}"), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "eyJ[REDACTED]"),
    (re.compile(r"(?i)((?:password|passwd|secret|token|api[_-]?key|authorization)\s*[\"']?\s*[:=]\s*[\"']?)([^\s\"'&,;]{4,})"), r"\1[REDACTED]"),
]


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + str(msg)
    print(line, flush=True)


def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, obj, mode=0o600):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, path)


def safe_name(s):
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", str(s or "")).strip("-")[:80] or "scan"


def which(name, extra=()):
    p = shutil.which(name)
    if p:
        return p
    for x in extra:
        x = os.path.expanduser(x)
        if os.path.isfile(x) and os.access(x, os.X_OK):
            return x
    return ""


def sanitize_text(s, limit=200000):
    if s is None:
        return ""
    if isinstance(s, bytes):
        s = s.decode("utf-8", "replace")
    s = str(s)
    for rx, repl in SECRET_PATTERNS:
        s = rx.sub(repl, s)
    return s[:limit]


def redact_headers(headers):
    out = {}
    for k, v in (headers or {}).items():
        if str(k).lower() in SENSITIVE_HEADERS:
            if str(k).lower() == "set-cookie":
                out[k] = "[REDACTED-COOKIE]"
            else:
                out[k] = "[REDACTED]"
        else:
            out[k] = sanitize_text(v, 500)
    return out


def sanitize_headers(headers):
    """Keep names; redact sensitive values. Returns list of [name, value]."""
    out = []
    for k, v in (headers or {}).items():
        kl = str(k).lower()
        if kl == "set-cookie":
            out.append([k, "[REDACTED]"])
        elif kl in SENSITIVE_HEADERS:
            out.append([k, "[REDACTED]"])
        elif kl in ("content-length", "content-encoding", "transfer-encoding", "connection"):
            out.append([k, sanitize_text(v, 80)])
        else:
            out.append([k, sanitize_text(v, 300)])
    return out


class Scope:
    def __init__(self, entries):
        self.entries = []
        for e in entries or []:
            s = str(e or "").strip().lower()
            if not s:
                continue
            s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s).strip("/")
            if "/" in s:
                s = s.split("/", 1)[0]
            self.entries.append(s)

    def allow_host(self, host, port=None):
        h = (host or "").strip().lower().strip(".")
        if not h:
            return False
        if not self.entries:
            return False
        candidates = {h}
        if port:
            candidates.add("%s:%s" % (h, port))
        for e in self.entries:
            if e.startswith("*."):
                base = e[2:]
                if h == base or h.endswith("." + base):
                    return True
            if e in candidates:
                return True
            if ":" in e:
                eh, ep = e.rsplit(":", 1)
                if eh == h and str(port or "") == ep:
                    return True
        return False

    def allow_url(self, url):
        try:
            u = urllib.parse.urlsplit(url)
        except Exception:
            return False
        if u.scheme not in ("http", "https"):
            return False
        port = u.port or (443 if u.scheme == "https" else 80)
        return self.allow_host(u.hostname or "", port)


class RateLimiter:
    def __init__(self, rps):
        self.rps = max(0.1, min(float(rps or 5), 100.0))
        self.interval = 1.0 / self.rps
        self.last = 0.0

    def wait(self):
        now = time.monotonic()
        delta = now - self.last
        if delta < self.interval:
            time.sleep(self.interval - delta)
        self.last = time.monotonic()


class OutOfScope(Exception):
    pass


class HttpClient:
    def __init__(self, target_url, scope_entries, headers=None, max_rps=5.0, timeout=12.0,
                 verify_tls=True, engagement_id="", allow_unsafe_methods=False, max_body=300000, max_requests=0):
        self.target_url = target_url
        self.scope = Scope(scope_entries)
        self.base_headers = {}
        for h in headers or []:
            if isinstance(h, dict):
                n, v = h.get("name"), h.get("value")
                if n and v is not None:
                    self.base_headers[str(n)] = str(v)
            elif isinstance(h, (list, tuple)) and len(h) >= 2:
                self.base_headers[str(h[0])] = str(h[1])
        self.timeout = float(timeout)
        self.verify_tls = bool(verify_tls)
        self.allow_unsafe_methods = bool(allow_unsafe_methods)
        self.max_body = int(max_body)
        self.max_requests = int(max_requests or 0)
        self.engagement_id = engagement_id or ""
        self.limiter = RateLimiter(max_rps)
        self.jar = http.cookiejar.CookieJar()
        ctx = ssl.create_default_context()
        if not self.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(self.jar),
        )
        self.cache = {}
        self.cache_hits = 0
        self.requests_made = 0
        self.blocked_out_of_scope = 0
        self.errors = 0

    def headers_for(self, extra=None):
        h = {"User-Agent": UA, "Accept": "*/*"}
        h.update(self.base_headers)
        if self.engagement_id:
            h.setdefault("X-OpenHack-Engagement", self.engagement_id)
        if extra:
            h.update(extra)
        return h

    def _request_raw(self, method, url, headers=None, data=None, timeout=None, use_cache=True):
        if not self.scope.allow_url(url):
            self.blocked_out_of_scope += 1
            raise OutOfScope(url)
        method = method.upper()
        if self.max_requests and self.requests_made >= self.max_requests:
            return {"ok": False, "status": 0, "headers": {}, "body": "", "raw_len": 0, "url": url, "final_url": url,
                    "method": method, "elapsed_ms": 0, "request_headers": self.headers_for(headers),
                    "request_body": "", "error": "request budget reached"}
        if method not in ("GET", "HEAD", "OPTIONS") and not self.allow_unsafe_methods:
            raise ValueError("Method not allowed in read-only mode: " + method)
        body = b""
        if data is not None:
            if isinstance(data, str):
                body = data.encode("utf-8")
            elif isinstance(data, bytes):
                body = data
            else:
                body = json.dumps(data).encode("utf-8")
        cache_key = (method, url, tuple(sorted((headers or {}).items())), hashlib.sha256(body).hexdigest())
        if use_cache and cache_key in self.cache:
            self.cache_hits += 1
            return self.cache[cache_key]
        hdrs = self.headers_for(headers)
        if data is not None and "Content-Type" not in hdrs and "content-type" not in {k.lower() for k in hdrs}:
            hdrs["Content-Type"] = "application/json"
        attempts = 0
        last_err = None
        while attempts < 3:
            attempts += 1
            self.limiter.wait()
            req = urllib.request.Request(url, data=body if body else (b"" if method in ("POST", "PUT", "PATCH") else None),
                                         headers=hdrs, method=method)
            t0 = time.monotonic()
            try:
                self.requests_made += 1
                resp = self.opener.open(req, timeout=timeout or self.timeout)
                raw = resp.read(self.max_body) if method != "HEAD" else b""
                status = resp.status
                resp_headers = dict(resp.headers.items())
                final_url = resp.geturl()
                rec = {
                    "ok": True, "status": status, "headers": resp_headers, "body": raw.decode("utf-8", "replace"),
                    "raw_len": len(raw), "url": url, "final_url": final_url, "method": method,
                    "elapsed_ms": round((time.monotonic() - t0) * 1000, 1), "request_headers": hdrs,
                    "request_body": sanitize_text(body.decode("utf-8", "replace"), 4000), "error": "",
                }
                if use_cache:
                    self.cache[cache_key] = rec
                return rec
            except urllib.error.HTTPError as e:
                try:
                    raw = e.read(self.max_body)
                except Exception:
                    raw = b""
                rec = {
                    "ok": True, "status": e.code, "headers": dict(e.headers.items()) if e.headers else {},
                    "body": raw.decode("utf-8", "replace"), "raw_len": len(raw), "url": url,
                    "final_url": url, "method": method, "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
                    "request_headers": hdrs, "request_body": sanitize_text(body.decode("utf-8", "replace"), 4000), "error": "",
                }
                if use_cache:
                    self.cache[cache_key] = rec
                return rec
            except Exception as e:
                last_err = e
                self.errors += 1
                if attempts < 3:
                    time.sleep(0.5 * attempts)
        return {
            "ok": False, "status": 0, "headers": {}, "body": "", "raw_len": 0, "url": url, "final_url": url,
            "method": method, "elapsed_ms": 0, "request_headers": hdrs,
            "request_body": sanitize_text(body.decode("utf-8", "replace"), 4000), "error": str(last_err),
        }

    def request(self, method, url, headers=None, data=None, timeout=None, use_cache=True):
        return self._request_raw(method, url, headers=headers, data=data, timeout=timeout, use_cache=use_cache)

    def get(self, url, headers=None, **kw):
        return self._request_raw("GET", url, headers=headers, **kw)

    def head(self, url, headers=None, **kw):
        return self._request_raw("HEAD", url, headers=headers, **kw)

    def options(self, url, headers=None, **kw):
        return self._request_raw("OPTIONS", url, headers=headers, **kw)

    def post(self, url, headers=None, data=None, **kw):
        if not self.allow_unsafe_methods:
            raise ValueError("POST is disabled in read-only mode")
        return self._request_raw("POST", url, headers=headers, data=data, **kw)

    def session_headers(self):
        cookies = "; ".join("%s=%s" % (c.name, c.value) for c in self.jar)
        return {"Cookie": cookies} if cookies else {}


def curl_command(method, url, headers=None, body=""):
    parts = ["curl", "-sk" if False else "-sS", "-X", method.upper()]
    for k, v in (headers or {}).items():
        if str(k).lower() in ("user-agent", "accept"):
            continue
        val = "[REDACTED]" if str(k).lower() in SENSITIVE_HEADERS else sanitize_text(v, 200)
        parts += ["-H", "%s: %s" % (k, val)]
    if body:
        parts += ["--data", sanitize_text(body, 500)]
    parts.append(url)
    return " ".join(shlex.quote(x) for x in parts)


def app_evidence_request(resp):
    return {"method": resp.get("method"), "url": resp.get("url"), "headers": redact_headers(resp.get("request_headers")),
            "body": sanitize_text(resp.get("request_body"), 2000)}


def app_evidence_response(resp, body_limit=5000):
    return {"status": resp.get("status"), "headers": {k: v for k, v in list((resp.get("headers") or {}).items())[:40]},
            "body": sanitize_text(resp.get("body"), body_limit), "raw_len": resp.get("raw_len", 0),
            "elapsed_ms": resp.get("elapsed_ms", 0), "error": resp.get("error", "")}


def make_finding(findings, title, severity, cwe, url, method="GET", parameter="", evidence="",
                 request=None, response=None, impact="", remediation="", validation="uncertain",
                 validation_reason="", source="active-scanner", tags=None, confidence=None, extra=None):
    severity = str(severity or "medium").lower()
    if severity not in ("critical", "high", "medium", "low", "info"):
        severity = "medium"
    key_src = "|".join([str(url), str(cwe), str(parameter), re.sub(r"\s+", " ", str(title).lower())[:120]])
    fid = hashlib.sha256(key_src.encode("utf-8", "replace")).hexdigest()[:12]
    rec = {
        "id": fid,
        "title": str(title)[:200],
        "severity": severity,
        "cwe": cwe or "CWE-000",
        "url": url,
        "method": method.upper(),
        "parameter": parameter or "",
        "evidence": sanitize_text(evidence, 6000),
        "request": request or {},
        "response": response or {},
        "impact": sanitize_text(impact, 2500),
        "remediation": sanitize_text(remediation, 2500),
        "validation": validation if validation in ("validated", "uncertain", "rejected", "unproven") else "uncertain",
        "validationReason": sanitize_text(validation_reason, 1000),
        "confidence": confidence if confidence is not None else (0.95 if validation == "validated" else 0.55),
        "source": source,
        "tags": list(tags or []),
        "detected_at": now_iso(),
    }
    if extra:
        rec.update(extra)
    rec["replay"] = curl_command(rec["method"], url, (rec.get("request") or {}).get("headers"),
                                 (rec.get("request") or {}).get("body", ""))
    findings.append(rec)
    return rec


def dedupe_findings(findings):
    seen = set()
    out = []
    for f in sorted(findings, key=lambda x: (SEV_ORDER.get(x.get("severity", "info"), 9), x.get("url", ""), x.get("title", ""))):
        norm_url = re.sub(r"([?&])[A-Za-z0-9_.-]+=[^&]*", r"\1*", f.get("url", ""))
        key = (norm_url, f.get("cwe"), f.get("parameter"), re.sub(r"\W+", "", f.get("title", "").lower())[:60])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


# --- WAF / IPS fingerprinting -------------------------------------------------
WAF_SIGNATURES = {
    "Cloudflare": ["cf-ray", "cf-cache-status", "__cfduid", "cloudflare"],
    "Akamai": ["akamai", "ak-bmsc", "x-akamai", "akamai-grn"],
    "AWS WAF / CloudFront": ["x-amzn-requestid", "x-amz-cf-id", "awswaf", "x-amzn-errortype"],
    "F5 BIG-IP ASM": ["bigipserver", "f5", "x-wa-info", "ts01"],
    "Imperva / Incapsula": ["x-iinfo", "incap_ses", "visid_incap", "incapsula", "imperva"],
    "Sucuri": ["x-sucuri-id", "x-sucuri-cache", "sucuri"],
    "ModSecurity / CRS": ["mod_security", "modsecurity", "owasp_crs", "coraza"],
    "Wordfence": ["wordfence", "wf-"],
    "FortiWeb": ["fortiweb", "fortiweb-"],
    "Barracuda": ["barracuda", "barra_counter_session"],
    "Citrix NetScaler": ["netscaler", "citrix_ns_id", "ns_af"],
    "Azure Front Door / App Gateway": ["x-azure-ref", "azure fd", "x-fd-healthprobe"],
    "Fastly": ["x-fastly", "fastly"],
    "Radware": ["radware", "x-rdwr"],
    "SafeLine": ["safeline", "sl-session"],
    "DDoS-Guard": ["ddos-guard", "x-ddos-guard"],
    "DataDome": ["x-datadome", "datadome"],
    "OpenResty / Nginx WAF": ["openresty", "nginx-wallarm", "wallarm"],
    "Aliyun / Alibaba WAF": ["aliyungf", "x-waf-", "aliyun"],
    "Generic WAF block page": ["request blocked", "access denied", "web application firewall", "security policy", "attack detected", "not acceptable", "attention required"],
}
BLOCK_STATUSES = {403, 406, 429, 503}


def detect_waf(resp):
    headers = {str(k).lower(): str(v).lower() for k, v in (resp.get("headers") or {}).items()}
    body = (resp.get("body") or "")[:30000].lower()
    hay = " ".join(["%s: %s" % (k, v) for k, v in headers.items()]) + " " + body
    matched = []
    evidence = []
    for name, sigs in WAF_SIGNATURES.items():
        for sig in sigs:
            if sig in hay:
                matched.append(name)
                if sig in body:
                    evidence.append("body contains %r" % sig)
                else:
                    hname = next((k for k, v in headers.items() if sig in k or sig in v), "header")
                    evidence.append("header %s" % hname)
                break
    # Deduplicate preserving order
    matched = list(dict.fromkeys(matched))
    status = int(resp.get("status") or 0)
    blocked = bool(status in BLOCK_STATUSES and (matched or re.search(r"blocked|denied|firewall|captcha|challenge|forbidden|attack", body)))
    return {
        "detected": bool(matched),
        "names": matched,
        "blocked": blocked,
        "status": status,
        "evidence": evidence[:6],
    }


def is_blocked_response(resp, waf_names=None):
    status = int(resp.get("status") or 0)
    body = (resp.get("body") or "")[:20000].lower()
    hdrs = {str(k).lower(): str(v).lower() for k, v in (resp.get("headers") or {}).items()}
    if status in (406, 429):
        return True
    if status == 403 and re.search(r"(?i)(blocked|firewall|security|attack|forbidden|denied|waf|captcha|challenge|sucuri|cloudflare|incapsula|akamai|mod_security|request rejected)", body):
        return True
    if any(h in hdrs for h in ("cf-ray", "x-sucuri-id", "x-iinfo", "x-datadome", "x-amzn-requestid")):
        if re.search(r"(?i)(blocked|denied|challenge|attention required|access denied)", body):
            return True
    if status == 503 and re.search(r"(?i)(waf|firewall|blocked|security|challenge)", body):
        return True
    return False


def looks_like_same_page(baseline, variant, tol=0.35):
    """Rough similarity check to avoid treating a random 200 error page as WAF bypass."""
    if not baseline or not variant:
        return False
    if int(baseline.get("status") or 0) >= 400 or int(variant.get("status") or 0) >= 400:
        return False
    bl, vl = baseline.get("raw_len") or 0, variant.get("raw_len") or 0
    if bl == 0 or vl == 0:
        return True
    ratio = abs(bl - vl) / float(max(bl, vl))
    return ratio <= tol


def summarize_response(resp):
    return {"status": resp.get("status"), "raw_len": resp.get("raw_len"), "elapsed_ms": resp.get("elapsed_ms"),
            "error": resp.get("error", "")}


def check_tcp(host, port, timeout=3.0):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True, ""
    except Exception as e:
        return False, str(e)


def check_tls(host, port=443, timeout=4.0):
    info = {"ok": False, "error": "", "protocol": "", "not_after": "", "days_left": None, "subject": ""}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, int(port)), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                info["protocol"] = ssock.version() or ""
                cert = ssock.getpeercert()
                info["not_after"] = cert.get("notAfter", "")
                info["subject"] = str(cert.get("subject", ""))
                try:
                    import datetime
                    exp = ssl.cert_time_to_seconds(cert["notAfter"])
                    info["days_left"] = int((exp - time.time()) / 86400)
                except Exception:
                    pass
                info["ok"] = True
    except Exception as e:
        info["error"] = str(e)
    return info
