#!/usr/bin/env python3
"""Black-box web crawling, fuzzing and deterministic verification helpers (stdlib only).

Designed for stable, low-false-positive active scans:
- soft-404 calibration before fuzzing
- same-origin crawl + JS/OpenAPI/sitemap discovery
- curated high-value path/config/backup fuzzing with extension mutations
- strict-marker sensitive data / exposure checks
- bounded SQL injection error oracle and reflection checks
"""
import base64
import hashlib
import html
import json
import math
import os
import re
import urllib.parse
from collections import deque

from openhack_active_lib import (HttpClient, OutOfScope, app_evidence_request, app_evidence_response,
                                 detect_waf, is_blocked_response, make_finding, now_iso, sanitize_text, save_json)

STATIC_EXT_RE = re.compile(r"(?i)\.(css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|mp4|mp3|avi|mov|pdf|zip|gz|tar|rar|7z|exe|dll|so|bin|iso|img|apk|ipa)$")
SAFE_SKIP_RE = re.compile(r"(?i)(logout|signout|sign-out|delete|remove|destroy|unsubscribe|deactivate|revoke|reset[-_]?password|change[-_]?password)")
HIGH_VALUE_PATH_RE = re.compile(r"(?i)(admin|administrator|manage|manager|panel|cpanel|controlpanel|console|dashboard|config|setting|debug|actuator|metrics|phpinfo|server-status|server-info|jolokia|jmx-console|graphql|graphiql|swagger|openapi|api-docs|redoc|docs|export|backup|dump|upload|users?|accounts?|auth|login|signin|oauth|internal|private|secret|token|billing|invoice|tenant|tenant[s]?|health|status|wp-admin|wp-login|adminer|phpmyadmin|pma)")
API_PATH_RE = re.compile(r"(?i)(/api(?:/|$)|/v[0-9]+(?:/|$)|/graphql(?:/|$)|/rest(?:/|$)|/rpc(?:/|$)|\.json(?:$|\?)|/swagger|/openapi)")
SENSITIVE_FILE_RULES = [
    (re.compile(r"(?i)(^|/)\.env(\.|$)|/\.env$"), "environment file", "critical",
     re.compile(r"(?im)^\s*[A-Z0-9_]{3,}\s*=\s*[^\s#;]{2,}")),
    (re.compile(r"(?i)/\.git/HEAD$"), ".git metadata", "high", re.compile(r"(?m)^ref:\s+refs/|^[0-9a-f]{40}\s*$")),
    (re.compile(r"(?i)(^|/)\.svn/entries$"), ".svn metadata", "medium", re.compile(r"(?m)^dir$|^12$")),
    (re.compile(r"(?i)(backup|dump|db|database|site|www|data).*\.(sql|tar|tar\.gz|tgz|zip|rar|7z)$"), "backup/archive file", "high",
     re.compile(r"(?is)(create\s+table|insert\s+into|drop\s+table)|^\s*PK\x03\x04|^\s*\x1f\x8b")),
    (re.compile(r"(?i)(config|settings|appsettings|web\.config|credentials|secrets|vault|local\.settings)(\.json|\.ya?ml|\.xml|\.php|\.ini|\.conf)?$"), "configuration file", "high",
     re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|connectionstring|db_|mysql|postgres|redis|aws_)")),
    (re.compile(r"(?i)(^|/)(id_rsa|id_ed25519|key\.pem|privkey\.pem|server\.key|private\.key)$"), "private key file", "critical",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    (re.compile(r"(?i)terraform\.(tfstate|tfvars)$"), "terraform state/config", "high",
     re.compile(r'(?i)"terraform_version"|"resources"|aws_access_key|aws_secret')), 
    (re.compile(r"(?i)phpinfo\.php$|/info\.php$"), "phpinfo page", "medium",
     re.compile(r"(?i)phpinfo\(\)|PHP Version|php\.ini")),
    (re.compile(r"(?i)server-status|server-info$"), "server status page", "medium",
     re.compile(r"(?i)Apache Server Status|Server Version|Total Accesses")),
    (re.compile(r"(?i)(^|/)graphql$|/api/graphql$"), "GraphQL endpoint", "low",
     re.compile(r'"__schema"|"queryType"|GraphQL')),
]
SENSITIVE_DATA_PATTERNS = [
    ("Private key material", "critical", "CWE-321", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("AWS access key exposed", "high", "CWE-798", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Database connection string with credentials", "high", "CWE-798",
     re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^\s/:@\"'<>]{2,}:[^\s/@\"'<>]{2,}@[^\s\"'<>]+")),
    ("JWT token exposed in response", "medium", "CWE-798", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("API key or secret in page/config", "high", "CWE-798",
     re.compile(r"""(?i)\b(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|db[_-]?pass(?:word)?|password)\b\s*[:=]\s*(["'])([^\s"'<>]{12,})\1""")),
]
DB_ERROR_RE = re.compile(r"(?is)(SQL syntax.*?(?:MySQL|MariaDB)|Warning.*?\bmysqli|PostgreSQL.*?ERROR|ORA-[0-9]{5}|SQLite/JDBCDriver|Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|quoted string not properly terminated|syntax error at or near|SQLSTATE\[[0-9A-Z]+\]|pg_query\(\)|mysql_fetch|You have an error in your SQL syntax|Conversion failed when converting|unterminated quoted string|unexpected end of SQL command)")
SOFT404_PLACEHOLDER = {"password", "secret", "token", "changeme", "change_me", "example", "placeholder", "dummy", "sample", "test", "mock", "your", "xxxx", "null", "none", "true", "false"}


def _norm_len(s):
    return re.sub(r"\s+", " ", (s or "").lower()).strip()


def _shingles(text, n=5):
    words = re.findall(r"[a-z0-9_]+", (text or "").lower())[:4000]
    if len(words) < n:
        return set(words)
    return set(" ".join(words[i:i + n]) for i in range(len(words) - n + 1))


def body_similarity(a, b):
    sa, sb = _shingles(a), _shingles(b)
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / float(len(sa | sb))


def response_title(body):
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", body or "")
    if m:
        return html.unescape(re.sub(r"\s+", " ", m.group(1))).strip()[:200]
    return ""


def calibrate_soft404(client, target, count=2):
    """Fetch random nonexistent paths to build soft-404 signatures."""
    baselines = []
    u = urllib.parse.urlsplit(target)
    origin = "%s://%s" % (u.scheme, u.netloc)
    rand = hashlib.sha256((target + now_iso()).encode()).hexdigest()[:12]
    for i in range(max(1, count)):
        p = "/oh404-%s-%d" % (rand, i)
        r = client.get(urllib.parse.urljoin(origin + "/", p))
        if r.get("ok"):
            baselines.append({"status": r.get("status"), "len": r.get("raw_len", 0), "title": response_title(r.get("body")),
                              "body": (r.get("body") or "")[:50000], "url": r.get("url")})
    return baselines


def is_soft404(resp, baselines):
    if not resp or not resp.get("ok"):
        return True
    status = resp.get("status")
    body = resp.get("body") or ""
    ln = resp.get("raw_len") or 0
    title = response_title(body)
    for b in baselines or []:
        if status == b.get("status"):
            if b.get("len", 0) and ln:
                ratio = abs(ln - b["len"]) / float(max(ln, b["len"]))
            else:
                ratio = 0.0
            sim = body_similarity(body[:50000], b.get("body", ""))
            if sim >= 0.72 or (ratio <= 0.12 and title and title == b.get("title")):
                return True
    return False


def extract_links_and_scripts(body, base_url):
    links, scripts, forms = set(), set(), []
    if not body:
        return links, scripts, forms
    for m in re.finditer(r'''(?is)<a\b[^>]*?\bhref\s*=\s*["']([^"'#]+)["']''', body):
        links.add(urllib.parse.urljoin(base_url, html.unescape(m.group(1).strip())))
    for m in re.finditer(r'''(?is)<script\b[^>]*?\bsrc\s*=\s*["']([^"'#]+)["']''', body):
        scripts.add(urllib.parse.urljoin(base_url, html.unescape(m.group(1).strip())))
    for m in re.finditer(r'''(?is)<form\b[^>]*>.*?</form>''', body):
        form_html = m.group(0)
        action_m = re.search(r'''(?i)\baction\s*=\s*["']([^"']*)["']''', form_html)
        action = urllib.parse.urljoin(base_url, html.unescape((action_m.group(1) if action_m else "").strip() or base_url))
        method_m = re.search(r'''(?i)\bmethod\s*=\s*["']?([a-zA-Z]+)''', form_html)
        method = (method_m.group(1) if method_m else "GET").upper()
        names = re.findall(r'''(?i)\bname\s*=\s*["']([^"']+)["']''', form_html)
        has_password = bool(re.search(r'''(?i)<input[^>]+type\s*=\s*["']?password''', form_html))
        forms.append({"action": action, "method": method, "fields": sorted(set(names))[:30], "has_password": has_password})
        links.add(action)
    # meta refresh / sitemap-style links
    for m in re.finditer(r'''(?i)url\s*=\s*["']?([^"'>\s]+)''', body):
        val = m.group(1)
        if val.startswith(("/", "http://", "https://")):
            links.add(urllib.parse.urljoin(base_url, val))
    return links, scripts, forms


def extract_js_endpoints(js, base_url):
    """Extract candidate paths/endpoints and query parameter names from JavaScript."""
    paths, params = set(), set()
    if not js:
        return paths, params
    # Strip obvious data URIs / huge whitespace
    js = js[:1200000]
    for m in re.finditer(r'''["'`]((?:https?://[^"'`\s<>]+|/[A-Za-z0-9._~!$&'()*+,;=:@%{}/?-]{1,180}))["'`]''', js):
        raw = m.group(1).strip()
        if raw.startswith(("http://", "https://")):
            u = raw
        else:
            u = urllib.parse.urljoin(base_url, raw)
        pu = urllib.parse.urlsplit(u)
        if pu.scheme in ("http", "https"):
            paths.add(urllib.parse.urlunsplit((pu.scheme, pu.netloc, pu.path or "/", pu.query, "")))
        for k in urllib.parse.parse_qs(pu.query):
            if re.match(r"^[A-Za-z_][A-Za-z0-9_-]{1,30}$", k):
                params.add(k)
    for m in re.finditer(r'''[?&]([A-Za-z_][A-Za-z0-9_-]{1,30})=?''', js):
        params.add(m.group(1))
    for m in re.finditer(r'''(?i)(?:params|query|searchParams)\s*[:=.{]\s*\{?([^}\n]{1,300})''', js):
        for k in re.findall(r'''["']?([A-Za-z_][A-Za-z0-9_-]{1,30})["']?\s*:''', m.group(1)):
            params.add(k)
    return paths, params


def is_in_scope_url(client, url):
    try:
        return client.scope.allow_url(url)
    except Exception:
        return False


def safe_route(url):
    pu = urllib.parse.urlsplit(url)
    if pu.scheme not in ("http", "https"):
        return False
    if SAFE_SKIP_RE.search(pu.path or ""):
        return False
    if STATIC_EXT_RE.search(pu.path or ""):
        return False
    return True


def categorize_path(path, body="", headers=None):
    low = (path or "").lower()
    cats = set()
    if re.search(r"(?i)(admin|administrator|manage|manager|panel|cpanel|console|wp-admin|wp-login|adminer|phpmyadmin)", low):
        cats.add("admin")
    if re.search(r"(?i)(config|setting|appsettings|web\.config|env|actuator|server-status|phpinfo)", low):
        cats.add("config")
    if re.search(r"(?i)(debug|metrics|actuator|jolokia|jmx-console|server-info|error\.log|debug\.log)", low):
        cats.add("debug")
    if API_PATH_RE.search(low):
        cats.add("api")
    if re.search(r"(?i)(login|signin|auth|oauth|sso|register|signup|forgot|password)", low):
        cats.add("auth")
    if re.search(r"(?i)(upload|export|backup|dump|download|files?|media)", low):
        cats.add("data-io")
    if re.search(r"(?i)(dashboard|home|portal|overview|settings|profile|account|billing|invoice|users?|tenant)", low):
        cats.add("ui")
    ct = ""
    for k, v in (headers or {}).items():
        if str(k).lower() == "content-type":
            ct = str(v).lower()
    title = response_title(body)
    if "admin" in title.lower() or "dashboard" in title.lower():
        cats.add("admin" if "admin" in title.lower() else "ui")
    if "index of /" in body[:5000].lower() or "directory listing for" in body[:5000].lower():
        cats.add("directory-listing")
    if "application/json" in ct:
        cats.add("api")
    return sorted(cats)


def crawl_site(client, target, cfg, limits=None):
    """Same-origin black-box crawl with JS endpoint extraction.

    Returns routes: dict url -> metadata.
    """
    limits = limits or {}
    max_pages = int(limits.get("max_pages", 120))
    max_depth = int(limits.get("max_depth", 2))
    max_js = int(limits.get("max_js", 25))
    target = target.split("#")[0]
    origin = urllib.parse.urlsplit(target)
    origin_url = "%s://%s" % (origin.scheme, origin.netloc)
    routes = {}
    queue = deque()
    seen = set()
    forms = []

    def add_route(url, depth, source, parent="", method="GET"):
        url = url.split("#")[0]
        if not client.scope.allow_url(url):
            return
        pu = urllib.parse.urlsplit(url)
        if pu.scheme not in ("http", "https"):
            return
        norm = urllib.parse.urlunsplit((pu.scheme, pu.netloc, pu.path or "/", pu.query, ""))
        if norm in routes:
            return
        meta = {"url": norm, "source": source, "depth": depth, "parent": parent, "method": method,
                "params": sorted(urllib.parse.parse_qs(pu.query, keep_blank_values=True).keys()),
                "type": "", "status": None, "len": 0, "content_type": "", "title": "", "category": [],
                "soft404": False, "tested": False, "blocked": False}
        routes[norm] = meta
        if norm not in seen and safe_route(norm):
            seen.add(norm)
            queue.append((norm, depth))

    add_route(target, 0, "target")
    # robots / sitemap
    rand = hashlib.sha256((target + now_iso()).encode()).hexdigest()[:8]
    for p in ("/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/.well-known/security.txt"):
        u = urllib.parse.urljoin(origin_url + "/", p)
        if is_in_scope_url(client, u):
            r = client.get(u)
            if r.get("ok") and r.get("status") == 200:
                body = r.get("body") or ""
                if p.endswith(".xml"):
                    for m in re.finditer(r"<loc>\s*([^<]+?)\s*</loc>", body, re.I):
                        add_route(m.group(1).strip(), 1, "sitemap", u)
                elif p == "/robots.txt":
                    for line in body.splitlines():
                        if ":" in line:
                            key, val = line.split(":", 1)
                            val = val.strip()
                            if key.lower() in ("allow", "disallow") and val.startswith("/") and "*" not in val and "$" not in val:
                                add_route(urllib.parse.urljoin(origin_url + "/", val), 1, "robots", u)
                routes[u] = {"url": u, "source": "builtin", "depth": 1, "parent": "", "method": "GET", "params": [],
                             "type": "text", "status": 200, "len": len(body), "content_type": "text/plain", "title": "",
                             "category": [], "soft404": False, "tested": True, "blocked": False}
                seen.add(u)
                if u in [x[0] for x in queue]:
                    pass

    js_urls = []
    fetched = 0
    while queue and fetched < max_pages:
        url, depth = queue.popleft()
        if url in js_urls:
            continue
        r = client.get(url)
        fetched += 1
        meta = routes.get(url)
        if meta is None:
            continue
        meta["tested"] = True
        if not r.get("ok"):
            meta["type"] = "error"
            continue
        meta["status"] = r.get("status")
        meta["len"] = r.get("raw_len") or len(r.get("body") or "")
        hdrs = r.get("headers") or {}
        ct = ""
        for k, v in hdrs.items():
            if str(k).lower() == "content-type":
                ct = str(v).split(";")[0].strip().lower()
        meta["content_type"] = ct
        meta["title"] = response_title(r.get("body"))
        meta["category"] = categorize_path(urllib.parse.urlsplit(url).path, r.get("body") or "", hdrs)
        if is_blocked_response(r):
            meta["blocked"] = True
        body = r.get("body") or ""
        is_html = ("html" in ct) or ("<html" in body[:3000].lower()) or ("<!doctype html" in body[:3000].lower())
        is_js = ("javascript" in ct) or urllib.parse.urlsplit(url).path.lower().endswith(".js")
        if is_js:
            meta["type"] = "javascript"
            if len(js_urls) < max_js and url not in js_urls:
                js_urls.append(url)
            continue
        if "json" in ct or body.lstrip().startswith(("{", "[")):
            meta["type"] = "json"
        elif "xml" in ct:
            meta["type"] = "xml"
        elif is_html:
            meta["type"] = "html"
            links, scripts, page_forms = extract_links_and_scripts(body, r.get("final_url") or url)
            for f in page_forms:
                f["source_url"] = url
                forms.append(f)
                if f.get("method") == "GET":
                    add_route(f["action"], min(depth + 1, max_depth), "form", url)
                    for fn in f.get("fields") or []:
                        if fn and not re.search(r"(?i)password|token|csrf|secret", fn) and "?" not in (f["action"] or ""):
                            pass
            if depth < max_depth:
                for l in links:
                    if len(routes) >= max_pages * 2:
                        break
                    add_route(l, depth + 1, "html-link", url)
            for s in scripts:
                if is_in_scope_url(client, s):
                    js_urls.append(s)
                    if s not in routes:
                        routes[s] = {"url": s, "source": "script", "depth": depth + 1, "parent": url, "method": "GET", "params": [],
                                     "type": "javascript", "status": None, "len": 0, "content_type": "", "title": "",
                                     "category": ["js"], "soft404": False, "tested": False, "blocked": False}
        else:
            meta["type"] = "text"
        # avoid re-fetching script URLs later
        if url not in seen:
            seen.add(url)

    # Fetch JS bundles and extract endpoints/params
    js_endpoints = 0
    for ju in js_urls[:max_js]:
        if not is_in_scope_url(client, ju):
            continue
        r = client.get(ju)
        if not r.get("ok") or r.get("status") != 200:
            continue
        paths, params = extract_js_endpoints(r.get("body") or "", r.get("final_url") or ju)
        if ju in routes:
            routes[ju]["status"] = r.get("status")
            routes[ju]["len"] = r.get("raw_len") or 0
            routes[ju]["tested"] = True
        for p in paths:
            if not is_in_scope_url(client, p):
                continue
            pu = urllib.parse.urlsplit(p)
            if STATIC_EXT_RE.search(pu.path or ""):
                continue
            if len(routes) >= max_pages * 3:
                break
            if p not in routes:
                routes[p] = {"url": p, "source": "js", "depth": 1, "parent": ju, "method": "GET",
                             "params": sorted(urllib.parse.parse_qs(pu.query, keep_blank_values=True).keys()),
                             "type": "", "status": None, "len": 0, "content_type": "", "title": "",
                             "category": categorize_path(pu.path), "soft404": False, "tested": False, "blocked": False}
                js_endpoints += 1
            else:
                routes[p]["source"] = routes[p].get("source") or "js"
    return routes, forms, {"pages": fetched, "js": len(js_urls[:max_js]), "routes": len(routes), "js_endpoints": js_endpoints}


def load_wordlist(extra_path=""):
    paths = []
    candidates = []
    if extra_path:
        candidates.append(extra_path)
    if os.environ.get("OH_BLACKBOX_WORDLIST"):
        candidates.append(os.environ["OH_BLACKBOX_WORDLIST"])
    candidates.append(os.path.join(os.path.expanduser("~"), ".openhack", "wordlists", "openhack-blackbox.txt"))
    candidates.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "config", "blackbox-paths.txt"))
    for cp in candidates:
        try:
            cp = os.path.expanduser(cp)
            if os.path.isfile(cp):
                for line in open(cp, "r", encoding="utf-8", errors="replace"):
                    line = line.strip()
                    if line and not line.startswith("#"):
                        paths.append(line if line.startswith("/") else "/" + line)
                break
        except OSError:
            continue
    if not paths:
        paths = ["/robots.txt", "/.env", "/.git/HEAD", "/openapi.json", "/swagger.json", "/admin", "/config.json", "/actuator", "/graphql"]
    out = []
    seen = set()
    for p in paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _is_placeholder_val(v):
    s = (v or "").strip().strip("\"'").lower()
    if len(s) < 6:
        return True
    if s in SOFT404_PLACEHOLDER:
        return True
    if re.search(r"(?i)(example|placeholder|changeme|change_me|your[_-]|dummy|sample|mock|fake|redacted|\*\*\*|xxx|<[^>]+>|\$\{|%\(|env\.|process\.env|os\.environ)", s):
        return True
    return False


def _shannon_entropy(s):
    import collections, math as _math
    if not s:
        return 0.0
    c = collections.Counter(s)
    n = float(len(s))
    return -sum((v / n) * _math.log2(v / n) for v in c.values())


def detect_api_documentation(url, resp):
    """Return (title, severity, reason) when URL/response exposes OpenAPI/Swagger/ReDoc docs."""
    if not resp or not resp.get("ok") or resp.get("status") != 200:
        return None
    body = resp.get("body") or ""
    low = body[:200000].lower()
    path = (urllib.parse.urlsplit(url).path or "").lower()
    ct = ""
    for k, v in (resp.get("headers") or {}).items():
        if str(k).lower() == "content-type":
            ct = str(v).lower()
    stripped = body.lstrip()
    # OpenAPI / Swagger JSON or YAML document
    jsonish = ("json" in ct) or stripped.startswith(("{", "[")) or path.endswith((".json", ".yaml", ".yml"))
    if jsonish:
        m = re.search(r'"(?:openapi|swagger)"\s*:\s*"[^"]+"', body[:20000]) or re.search(r"(?m)^\s*(?:openapi|swagger)\s*:\s*[\"']?[0-9]", body[:20000])
        if m and ('"paths"' in body[:200000] or re.search(r"(?m)^\s*paths\s*:", body[:200000])):
            return ("API documentation exposed (OpenAPI/Swagger specification)", "high",
                    "OpenAPI/Swagger document with paths confirmed at %s" % path)
    if "swagger-config" in path and ("configurl" in low or '"urls"' in low):
        return ("API documentation exposed (Swagger configuration)", "high", "Swagger config JSON confirmed")
    # Swagger UI / ReDoc HTML frontend
    if ("html" in ct or "<html" in low[:3000] or "<!doctype html" in low[:3000] or path.endswith(".html")):
        if re.search(r"(?is)swagger[-_ ]?ui|SwaggerUIBundle|swagger-ui-bundle|swagger-initializer\.js|url:\s*[\"'][^\"']*(?:api-docs|openapi|swagger)", body[:120000]) and re.search(r"(?i)(swagger|openapi)", path + " " + body[:10000]):
            return ("Swagger UI / API documentation interface exposed", "high", "Swagger UI frontend page confirmed")
        if re.search(r"(?is)redoc|redoc\.standalone\.js", body[:120000]) and re.search(r"(?i)redoc|spec-url", path + " " + body[:10000]):
            return ("ReDoc / API documentation interface exposed", "high", "ReDoc frontend page confirmed")
    return None


def add_api_doc_finding(findings, url, resp):
    det = detect_api_documentation(url, resp)
    if not det:
        return None
    title, severity, reason = det
    if any(f.get("url") == url and f.get("title") == title for f in findings):
        return None
    rec = make_finding(findings, title=title, severity=severity, cwe="CWE-200", url=url, method="GET",
                       evidence=sanitize_text("API documentation exposed at %s (HTTP %s, %d bytes)" % (url, resp.get("status"), resp.get("raw_len") or len(resp.get("body") or "")), 1200),
                       request=app_evidence_request(resp), response=app_evidence_response(resp, 1000),
                       impact="Unauthenticated API documentation exposes endpoints, parameters, object models and administrative operations, significantly reducing attacker effort.",
                       remediation="Require authentication/authorization for API docs or disable Swagger/OpenAPI/ReDoc in production; restrict docs to internal networks.",
                       validation="validated", validation_reason=reason, tags=["api-docs", "discovery", "exposure"], confidence=0.95)
    return rec


def scan_sensitive_content(findings, url, resp, category_hint=""):
    """Strict-marker sensitive data scan. Returns list of added finding ids."""
    body = resp.get("body") or ""
    if len(body) > 400000:
        body = body[:400000]
    added = []
    for name, severity, cwe, rx in SENSITIVE_DATA_PATTERNS:
        m = rx.search(body)
        if not m:
            continue
        matched = m.group(0)
        if name.startswith("API key"):
            val = m.group(2) if (m.groups() and len(m.groups()) >= 2) else matched
            if _is_placeholder_val(val) or _shannon_entropy(val) < 3.0:
                continue
            if val.lower() in ("application/json", "text/html", "text/plain", "application/x-www-form-urlencoded", "bearer", "undefined", "null", "true", "false"):
                continue
        if name.startswith("AWS") and re.search(r"AKIAIOSFODNN7EXAMPLE|EXAMPLE", matched):
            continue
        # avoid duplicating the same strong pattern on same URL already reported
        title = name
        if any(f.get("url") == url and f.get("title") == title for f in findings):
            continue
        snippet = body[max(0, m.start() - 120):m.end() + 120]
        rec = make_finding(findings, title=title, severity=severity, cwe=cwe, url=url, method=resp.get("method") or "GET",
                           evidence=sanitize_text(snippet, 1200),
                           request=None, response=app_evidence_response(resp, 1500),
                           impact="Sensitive data or credentials are exposed in an HTTP response, enabling unauthorized access or data leakage.",
                           remediation="Remove secrets/PII from responses, restrict access to the page/API, rotate exposed credentials and add response redaction.",
                           validation="validated", validation_reason="Strict secret/data pattern matched response body (%s)" % name,
                           tags=["sensitive-data", "exposure"], confidence=0.9)
        rec["request"] = app_evidence_request(resp)
        added.append(rec["id"])
    return added


def sensitive_file_check(route_url, resp):
    """Return (title, severity, reason) if path/content matches strict sensitive file rule."""
    path = urllib.parse.urlsplit(route_url).path or ""
    body = resp.get("body") or ""
    if not resp.get("ok") or resp.get("status") != 200:
        return None
    # binary magic support (body decoded replace may lose PK bytes; check raw first bytes)
    head = body[:8]
    for path_rx, label, severity, content_rx in SENSITIVE_FILE_RULES:
        if path_rx.search(path):
            if content_rx.search(body[:200000]) or content_rx.search(head):
                return ("Exposed %s: %s" % (label, path), severity, "Strict content marker matched %s" % label)
    return None


def detect_directory_listing(resp):
    body = (resp.get("body") or "")[:10000].lower()
    if "<title>index of /" in body or "directory listing for" in body or "parent directory</a>" in body:
        return True
    return False


def fuzz_paths(client, target, cfg, routes, findings, limits=None, log=print, baselines=None):
    limits = limits or {}
    max_paths = int(limits.get("max_fuzz_paths", 320))
    max_ext = int(limits.get("max_ext_checks", 120))
    baselines = baselines if baselines is not None else calibrate_soft404(client, target, count=2)
    stats = {"tested": 0, "soft404_skipped": 0, "blocked": 0, "discovered": 0, "errors": 0, "sensitive_files": 0,
             "sensitive_data": 0, "high_value": 0, "ext_tested": 0}
    origin = "%s://%s" % (urllib.parse.urlsplit(target).scheme, urllib.parse.urlsplit(target).netloc)
    wordlist = load_wordlist(cfg.get("wordlist_path") or "")
    paths = wordlist[:max_paths]
    tested_urls = set(routes.keys())
    started = time_marker()

    def process(url, source, category_hint=""):
        if not is_in_scope_url(client, url):
            return None
        if url in tested_urls:
            return routes.get(url)
        tested_urls.add(url)
        r = client.get(url)
        stats["tested"] += 1
        if not r.get("ok"):
            stats["errors"] += 1
            return None
        status = r.get("status")
        if status in (404, 410):
            return None
        if is_blocked_response(r):
            stats["blocked"] += 1
            routes[url] = {"url": url, "source": source, "depth": 1, "parent": "", "method": "GET", "params": [],
                           "type": "", "status": status, "len": r.get("raw_len") or 0, "content_type": "", "title": "",
                           "category": ["blocked"], "soft404": False, "tested": True, "blocked": True}
            return None
        if is_soft404(r, baselines):
            stats["soft404_skipped"] += 1
            return None
        hdrs = r.get("headers") or {}
        ct = ""
        for k, v in hdrs.items():
            if str(k).lower() == "content-type":
                ct = str(v).split(";")[0].strip().lower()
        path = urllib.parse.urlsplit(url).path or "/"
        cats = categorize_path(path, r.get("body") or "", hdrs)
        meta = {"url": url, "source": source, "depth": 1, "parent": "", "method": "GET",
                "params": sorted(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query, keep_blank_values=True).keys()),
                "type": ("json" if "json" in ct else "html" if ("html" in ct or "<html" in (r.get("body") or "")[:1000].lower()) else "text"),
                "status": status, "len": r.get("raw_len") or 0, "content_type": ct, "title": response_title(r.get("body")),
                "category": cats, "soft404": False, "tested": True, "blocked": False}
        routes[url] = meta
        stats["discovered"] += 1
        # exposed API documentation (Swagger/OpenAPI/ReDoc) = high
        before_doc = len(findings)
        add_api_doc_finding(findings, url, r)
        if len(findings) > before_doc:
            stats["sensitive_files"] = stats.get("sensitive_files", 0)
        # sensitive file path/content
        sf = sensitive_file_check(url, r)
        if sf:
            title, sev, reason = sf
            if not any(f.get("url") == url and f.get("title") == title for f in findings):
                make_finding(findings, title=title, severity=sev, cwe="CWE-538", url=url, method="GET",
                             evidence=sanitize_text(r.get("body") or "", 1500),
                             request=app_evidence_request(r), response=app_evidence_response(r, 1500),
                             impact="Exposed configuration, backup or metadata can reveal secrets and enable further compromise.",
                             remediation="Remove the file from the web root, block dotfiles/backup extensions at the proxy, rotate disclosed secrets.",
                             validation="validated", validation_reason=reason, tags=["exposure", "sensitive-file"], confidence=0.95)
                stats["sensitive_files"] += 1
        # sensitive data content
        before = len(findings)
        scan_sensitive_content(findings, url, r, category_hint)
        if len(findings) > before:
            stats["sensitive_data"] += len(findings) - before
        if detect_directory_listing(r):
            if not any(f.get("url") == url and "Directory listing" in f.get("title", "") for f in findings):
                make_finding(findings, title="Directory listing enabled", severity="medium", cwe="CWE-548", url=url, method="GET",
                             evidence=sanitize_text(r.get("body") or "", 1000),
                             request=app_evidence_request(r), response=app_evidence_response(r, 1500),
                             impact="Directory listing exposes files and backups that are not intended to be browsable.",
                             remediation="Disable autoindex/directory listing on the web server or restrict to authenticated users.",
                             validation="validated", validation_reason="Directory index markers found in HTML", tags=["exposure", "directory-listing"], confidence=0.9)
                stats["high_value"] += 1
        # high-value interface classification: informational finding only when reachable and meaningful markers
        is_high = bool(set(cats) & {"admin", "config", "debug"}) or bool(re.search(r"(?i)(swagger|openapi|api-docs|graphql|actuator|server-status|phpinfo|adminer|phpmyadmin|wp-admin|wp-login|dashboard|admin|config|settings)", path))
        if is_high and status in (200, 201):
            # avoid reporting every SPA catch-all; soft404 already filtered
            title = "High-value web interface discovered (%s)" % (", ".join(sorted(set(cats) & {"admin", "config", "debug"})) or "config/admin")
            if not any(f.get("url") == url and f.get("title") == title for f in findings) and not any(f.get("url") == url and f.get("severity") != "info" for f in findings):
                make_finding(findings, title=title, severity="info", cwe="CWE-200", url=url, method="GET",
                             evidence="HTTP %s | title=%r | categories=%s | len=%s" % (status, meta["title"], ",".join(cats), meta["len"]),
                             request=app_evidence_request(r), response=app_evidence_response(r, 600),
                             impact="Administrative/configuration/debug surface is reachable; verify whether authentication and least privilege are enforced.",
                             remediation="Require authentication, restrict by network/role and disable debug/config endpoints in production.",
                             validation="validated", validation_reason="Reachable high-value path (not soft-404); review exposure",
                             tags=["high-value", "surface"] + cats, confidence=0.75)
                stats["high_value"] += 1
        return meta

    origin_url = origin + "/"
    for p in paths:
        u = urllib.parse.urljoin(origin_url, p.lstrip("/"))
        process(u, "fuzz-wordlist")
    # extension fuzz on discovered non-fuzz paths (backup/config backups)
    ext_list = [".bak", ".old", ".orig", ".save", ".swp", "~", ".zip", ".tar.gz", ".sql", ".json", ".xml", ".yml", ".conf", ".txt"]
    bases = []
    for u, meta in list(routes.items()):
        if meta.get("source") in ("fuzz-wordlist", "ext-fuzz"):
            continue
        pu = urllib.parse.urlsplit(u)
        path = pu.path or "/"
        if path == "/" or path.endswith("/"):
            continue
        if re.search(r"(?i)(\.js|\.css|\.png|\.jpg|\.jpeg|\.gif|\.svg|\.ico|\.woff2?|\.ttf|\.map|\.mp4|\.mp3)$", path):
            continue
        if re.search(r"(?i)(config|setting|env|backup|dump|db|database|admin|login|api|index|main|app|user|account|upload|export|data)", path):
            bases.append(urllib.parse.urlunsplit((pu.scheme, pu.netloc, path, "", "")))
        if len(bases) >= 30:
            break
    for base in bases:
        for ext in ext_list:
            if stats["ext_tested"] >= max_ext:
                break
            u = base + ext
            # avoid double extensions for files already ending in .php etc? keep (index.php.bak)
            if process(u, "ext-fuzz"):
                stats["ext_tested"] += 1
            else:
                stats["ext_tested"] += 1
        if stats["ext_tested"] >= max_ext:
            break
    stats["elapsed_s"] = round(time_marker() - started, 2)
    return stats


def time_marker():
    import time
    return time.monotonic()


def get_param_targets(routes, client, limit=25):
    """Return unique (url, param) GET targets from crawled URLs/JS/forms."""
    out = []
    seen = set()
    for u, meta in routes.items():
        if not is_in_scope_url(client, u):
            continue
        pu = urllib.parse.urlsplit(u)
        if pu.scheme not in ("http", "https"):
            continue
        if STATIC_EXT_RE.search(pu.path or ""):
            continue
        if SAFE_SKIP_RE.search(pu.path or ""):
            continue
        q = urllib.parse.parse_qs(pu.query, keep_blank_values=True)
        for k in q:
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_.-]{0,40}$", k):
                continue
            key = (pu.scheme + "://" + pu.netloc + (pu.path or "/"), k)
            if key in seen:
                continue
            seen.add(key)
            out.append((urllib.parse.urlunsplit((pu.scheme, pu.netloc, pu.path or "/", pu.query, "")), k))
            if len(out) >= limit:
                return out
    return out


def _replace_query_param(url, param, value):
    pu = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(pu.query, keep_blank_values=True)
    new_pairs = [(k, v) for k, v in pairs if k != param]
    new_pairs.append((param, value))
    return urllib.parse.urlunsplit((pu.scheme, pu.netloc, pu.path or "/", urllib.parse.urlencode(new_pairs, doseq=True), ""))


def sqli_verify(client, url, param, findings, max_params_budget=None):
    """Bounded error-based SQLi oracle. Returns dict result."""
    rand = hashlib.sha256((url + param + now_iso()).encode()).hexdigest()[:8]
    benign = "ohb" + rand
    base_url = _replace_query_param(url, param, benign)
    base = client.get(base_url)
    if not base.get("ok") or is_blocked_response(base):
        return {"param": param, "verdict": "filtered_or_error"}
    if sqli_error(base.get("body")):
        return {"param": param, "verdict": "baseline_has_db_error"}
    quote_val = benign + "'"
    bal_val = benign + "''"
    r_quote = client.get(_replace_query_param(url, param, quote_val), use_cache=False)
    if not r_quote.get("ok") or is_blocked_response(r_quote):
        return {"param": param, "verdict": "filtered"}
    err_quote = sqli_error(r_quote.get("body"))
    if not err_quote:
        return {"param": param, "verdict": "not_detected"}
    r_bal = client.get(_replace_query_param(url, param, bal_val), use_cache=False)
    if not r_bal.get("ok") or is_blocked_response(r_bal):
        return {"param": param, "verdict": "inconclusive_balanced_filtered"}
    if sqli_error(r_bal.get("body")):
        return {"param": param, "verdict": "inconclusive_error_always"}
    # confirm quote error twice more (repeatability)
    r_quote2 = client.get(_replace_query_param(url, param, quote_val), use_cache=False)
    if not r_quote2.get("ok") or is_blocked_response(r_quote2) or not sqli_error(r_quote2.get("body")):
        return {"param": param, "verdict": "inconclusive_not_repeatable"}
    test_url = _replace_query_param(url, param, quote_val)
    snippet = r_quote.get("body") or ""
    m = DB_ERROR_RE.search(snippet)
    ev = snippet[max(0, (m.start() if m else 0) - 120):(m.end() if m else 300) + 120]
    if not any(f.get("url") == url and f.get("parameter") == param and f.get("cwe") == "CWE-89" for f in findings):
        make_finding(findings, title="SQL injection via error-based differential oracle (%s)" % param, severity="high", cwe="CWE-89",
                     url=test_url, method="GET", parameter=param, evidence=sanitize_text(ev, 1200),
                     request=app_evidence_request(r_quote), response=app_evidence_response(r_quote, 1500),
                     impact="Attacker-controlled input reaches a SQL query and produces a database error; this can lead to data disclosure or modification.",
                     remediation="Use parameterized queries/ORM bindings, validate input types and suppress database errors in responses.",
                     validation="validated", validation_reason="Deterministic SQL error on unbalanced quote, absent on baseline/balanced, repeated twice",
                     tags=["sqli", "injection"], confidence=0.9)
    return {"param": param, "verdict": "confirmed"}


def sqli_error(body):
    return bool(DB_ERROR_RE.search((body or "")[:200000]))


def reflection_verify(client, url, param, findings, max_params_budget=None):
    """Detect raw unescaped HTML reflection (lead, not a validated XSS claim)."""
    rand = hashlib.sha256((url + param + now_iso()).encode()).hexdigest()[:8]
    marker = "ohref" + rand
    payload = 'ohref%s"><ohx%s>' % (rand, rand[:4])
    base = client.get(_replace_query_param(url, param, marker))
    if not base.get("ok") or is_blocked_response(base):
        return {"param": param, "verdict": "filtered_or_error"}
    r = client.get(_replace_query_param(url, param, payload), use_cache=False)
    if not r.get("ok") or is_blocked_response(r):
        return {"param": param, "verdict": "filtered"}
    ct = ""
    for k, v in (r.get("headers") or {}).items():
        if str(k).lower() == "content-type":
            ct = str(v).lower()
    body = r.get("body") or ""
    if payload in body and ("html" in ct or "<html" in body[:2000].lower()):
        if not any(f.get("url") == url and f.get("parameter") == param and f.get("cwe") == "CWE-79" for f in findings):
            make_finding(findings, title="Reflected HTML injection candidate (%s)" % param, severity="low", cwe="CWE-79",
                         url=_replace_query_param(url, param, payload), method="GET", parameter=param,
                         evidence=sanitize_text(body[max(0, body.find(payload) - 120):body.find(payload) + len(payload) + 120], 1000),
                         request=app_evidence_request(r), response=app_evidence_response(r, 1000),
                         impact="User input is reflected unescaped into an HTML response; this may enable HTML/script injection depending on context and browser handling.",
                         remediation="Apply context-aware output encoding and a restrictive CSP; validate input.",
                         validation="uncertain", validation_reason="Raw reflection observed; XSS execution requires browser/context confirmation",
                         tags=["reflection", "xss-candidate"], confidence=0.45)
        return {"param": param, "verdict": "raw_reflection"}
    return {"param": param, "verdict": "not_reflected"}


def run_blackbox_phase(client, target, cfg, routes, findings, limits=None, log=print):
    """Run extended crawl, fuzzing, sensitive checks and parameter oracles."""
    limits = limits or {}
    started = time_marker()
    # 1) extended crawl + JS
    log("  blackbox: crawl + JS endpoint extraction...")
    crawl_routes, forms, crawl_stats = crawl_site(client, target, cfg, limits=limits)
    for u, meta in crawl_routes.items():
        if u not in routes:
            routes[u] = meta
    # also merge existing active-scan route strings (set) into routes dict shape
    existing = list(routes.keys())
    for u in existing:
        if u not in crawl_routes:
            try:
                r = client.get(u)
                if r.get("ok"):
                    hdrs = r.get("headers") or {}
                    ct = ""
                    for k, v in hdrs.items():
                        if str(k).lower() == "content-type":
                            ct = str(v).split(";")[0].strip().lower()
                    crawl_routes[u] = {"url": u, "source": "initial", "depth": 0, "parent": "", "method": "GET",
                                       "params": sorted(urllib.parse.parse_qs(urllib.parse.urlsplit(u).query, keep_blank_values=True).keys()),
                                       "type": ("html" if "html" in ct else "json" if "json" in ct else "text"),
                                       "status": r.get("status"), "len": r.get("raw_len") or 0, "content_type": ct,
                                       "title": response_title(r.get("body")), "category": categorize_path(urllib.parse.urlsplit(u).path, r.get("body") or "", hdrs),
                                       "soft404": False, "tested": True, "blocked": is_blocked_response(r)}
            except Exception:
                pass
    routes.clear()
    routes.update(crawl_routes)
    # Fetch JS-discovered / queued endpoints that were not fetched yet (bounded)
    fetched_untested = 0
    for u, meta in list(routes.items()):
        if fetched_untested >= int(limits.get("max_untested_fetch", 100)):
            break
        if meta.get("tested") or meta.get("status") is not None:
            continue
        if not is_in_scope_url(client, u) or not safe_route(u):
            continue
        r = client.get(u)
        fetched_untested += 1
        meta["tested"] = True
        if not r.get("ok"):
            meta["type"] = "error"
            continue
        hdrs = r.get("headers") or {}
        ct = ""
        for k, v in hdrs.items():
            if str(k).lower() == "content-type":
                ct = str(v).split(";")[0].strip().lower()
        meta["status"] = r.get("status")
        meta["len"] = r.get("raw_len") or len(r.get("body") or "")
        meta["content_type"] = ct
        meta["title"] = response_title(r.get("body"))
        meta["category"] = categorize_path(urllib.parse.urlsplit(u).path, r.get("body") or "", hdrs)
        meta["blocked"] = is_blocked_response(r)
        meta["type"] = "json" if "json" in ct else "html" if ("html" in ct or "<html" in (r.get("body") or "")[:1500].lower()) else "text"
    # 2) soft-404 calibration + fuzz
    baselines = calibrate_soft404(client, target, count=2)
    if cfg.get("no_fuzz"):
        fuzz_stats = {"skipped": True}
        log("  blackbox: fuzzing skipped (--no-fuzz)")
    else:
        log("  blackbox: soft-404 calibrated; fuzzing high-value paths/extensions...")
        fuzz_stats = fuzz_paths(client, target, cfg, routes, findings, limits=limits, log=log, baselines=baselines)
    # Mark crawled/initial routes that are actually soft-404 shell responses
    soft_marked = 0
    for u, meta in routes.items():
        if meta.get("soft404") or meta.get("blocked"):
            continue
        if meta.get("status") not in (200, 201, 202, 203, 204, 205, 206, 300, 301, 302, 307, 308):
            continue
        r = client.get(u)
        if r.get("ok") and is_soft404(r, baselines):
            meta["soft404"] = True
            soft_marked += 1
    if isinstance(fuzz_stats, dict):
        fuzz_stats["crawled_soft404_marked"] = soft_marked
    # Detect per-prefix catch-all/soft-404 shells: 3+ fuzzed paths under the same parent
    # returning byte-identical/shape-identical bodies are treated as a generic fallback.
    groups = {}
    for u, meta in routes.items():
        if meta.get("soft404") or meta.get("blocked"):
            continue
        if meta.get("status") not in (200, 201):
            continue
        if "fuzz" not in (meta.get("source") or ""):
            continue
        r = client.get(u)
        if not r.get("ok"):
            continue
        body = (r.get("body") or "")[:50000]
        parent = os.path.dirname(urllib.parse.urlsplit(u).path.rstrip("/")) or "/"
        h = hashlib.sha256(("%s|%s|%s" % (r.get("status"), r.get("raw_len"), _norm_len(body)[:2000])).encode()).hexdigest()
        groups.setdefault((parent, h), []).append(u)
    catchall_urls = set()
    for (parent, h), urls in groups.items():
        if len(urls) >= 3:
            for u in urls:
                routes[u]["soft404"] = True
                catchall_urls.add(u)
    if catchall_urls:
        # Drop informational high-value findings for catch-all shell URLs
        findings[:] = [f for f in findings if not (f.get("url") in catchall_urls and f.get("severity") == "info" and "High-value web interface discovered" in (f.get("title") or ""))]
    if isinstance(fuzz_stats, dict):
        fuzz_stats["prefix_catchall_marked"] = len(catchall_urls)
    # 3) sensitive data scan over all tested routes
    sensitive_added = 0
    for u, meta in list(routes.items()):
        if meta.get("blocked") or meta.get("soft404"):
            continue
        if meta.get("status") not in (200, 201, 206):
            continue
        r = client.get(u)
        if not r.get("ok") or is_blocked_response(r):
            continue
        before = len(findings)
        add_api_doc_finding(findings, u, r)
        scan_sensitive_content(findings, u, r, "")
        sensitive_added += max(0, len(findings) - before)
    # 4) parameter checks (SQLi error oracle + reflection) bounded
    params = get_param_targets(routes, client, limit=int(limits.get("max_param_checks", 25)))
    param_results = []
    log("  blackbox: probing %d query parameters deterministically..." % len(params))
    for u, p in params:
        if client.max_requests and client.requests_made >= client.max_requests:
            break
        try:
            res = sqli_verify(client, u, p, findings)
        except Exception as e:
            res = {"param": p, "verdict": "error", "error": str(e)}
        if res.get("verdict") in ("confirmed", "filtered", "not_detected"):
            param_results.append({"url": u, "param": p, "sqli": res.get("verdict")})
        if client.max_requests and client.requests_made >= client.max_requests:
            break
        try:
            res2 = reflection_verify(client, u, p, findings)
            param_results.append({"url": u, "param": p, "reflection": res2.get("verdict")})
        except Exception as e:
            pass
    # 5) high-value / API index
    high_value = []
    api_endpoints = []
    for u, meta in routes.items():
        if meta.get("blocked") or meta.get("soft404"):
            continue
        if meta.get("status") in (200, 201, 204, 301, 302, 307, 401, 403, 405):
            if API_PATH_RE.search(urllib.parse.urlsplit(u).path or "") or "api" in (meta.get("category") or []):
                api_endpoints.append({"url": u, "method": meta.get("method") or "GET", "status": meta.get("status"), "type": meta.get("type"), "source": meta.get("source")})
            cats = set(meta.get("category") or [])
            path = urllib.parse.urlsplit(u).path or ""
            if cats & {"admin", "config", "debug", "auth", "ui", "data-io"} or HIGH_VALUE_PATH_RE.search(path):
                high_value.append({"url": u, "status": meta.get("status"), "title": meta.get("title"), "categories": sorted(cats), "source": meta.get("source"), "type": meta.get("type")})
            if len([f for f in findings if "High-value web interface discovered" in (f.get("title") or "")]) < 35 and meta.get("status") in (200, 201):
                if (cats & {"admin", "config", "debug"}) or re.search(r"(?i)(admin|config|setting|debug|actuator|metrics|phpinfo|server-status|graphql|swagger|openapi|api-docs|dashboard|console|panel|adminer|phpmyadmin|wp-admin|wp-login|backup|export|logs)", path):
                    r = client.get(u)
                    if r.get("ok") and not is_blocked_response(r):
                        label = ", ".join(sorted(cats & {"admin", "config", "debug"})) or "config/admin"
                        title = "High-value web interface discovered (%s)" % label
                        if not any(f.get("url") == u and f.get("title") == title for f in findings) and not any(f.get("url") == u and f.get("severity") != "info" for f in findings):
                            make_finding(findings, title=title, severity="info", cwe="CWE-200", url=u, method=meta.get("method") or "GET",
                                         evidence="HTTP %s | title=%r | categories=%s | len=%s" % (meta.get("status"), meta.get("title"), ",".join(sorted(cats)), meta.get("len")),
                                         request=app_evidence_request(r), response=app_evidence_response(r, 600),
                                         impact="Administrative/configuration/debug surface is reachable; verify authentication and least privilege.",
                                         remediation="Require authentication, restrict by network/role and disable debug/config endpoints in production.",
                                         validation="validated", validation_reason="Reachable high-value path (not soft-404); exposure requires review",
                                         tags=["high-value", "surface"] + sorted(cats), confidence=0.75)
    # forms summary
    return {
        "crawl": crawl_stats,
        "fuzz": fuzz_stats,
        "forms": forms[:50],
        "params_tested": len(params),
        "param_results": param_results,
        "sensitive_data_findings": sensitive_added,
        "high_value_pages": high_value[:150],
        "api_endpoints": api_endpoints[:200],
        "routes": len(routes),
        "elapsed_s": round(time_marker() - started, 2),
    }
