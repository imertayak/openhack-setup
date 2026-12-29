#!/usr/bin/env python3
"""Apply equal-length JS patches to the OpenHack 2.1.1 binary.

Usage:
    python3 patch_openhack.py [--bind-host 127.0.0.1|0.0.0.0] /usr/local/bin/openhack ~/.local/bin/openhack-enhanced

--bind-host 127.0.0.1 (default): the dashboard listens on loopback only; the Host/Origin restriction is preserved.
--bind-host 0.0.0.0            : the dashboard listens on all interfaces; the Host/Origin restriction is removed for remote access.

Patches:
  - Dashboard binds to the selected host (for 0.0.0.0, the localhost Host/Origin restriction is removed).
  - Research batch 1 segment per task; 24 candidates per agent; 8 tool rounds for research/council; 24 recon risks.
  - More exhaustive system/research/review prompts; expanded related-source context (99K, 6 neighbors, 6400 excerpt).
  - Updated SEVERITY_RUBRIC (MCP/tool local file, SSRF, cross-project authz = high/critical).
"""
import os
import sys


def replace_equal(b, old, new, label, pad=False):
    o = old.encode("utf-8") if isinstance(old, str) else old
    n = new.encode("utf-8") if isinstance(new, str) else new
    c = bytes(b).count(o)
    if c != 1:
        raise SystemExit("%s: expected 1 match, found %d (source binary may be different)" % (label, c))
    if len(n) > len(o):
        raise SystemExit("%s: new text is longer than old text (%d > %d)" % (label, len(n), len(o)))
    if len(n) < len(o):
        if not pad:
            raise SystemExit("%s: new text cannot be shorter (%d < %d)" % (label, len(n), len(o)))
        n = n + b" " * (len(o) - len(n))
    i = bytes(b).find(o)
    b[i:i + len(o)] = n
    print("  OK %-40s (%d bytes%s)" % (label, len(o), ", pad %d" % (len(o) - len(n)) if len(n) < len(o) else ""))


def main():
    args = list(sys.argv[1:])
    bind_host = "127.0.0.1"
    pos = []
    i = 0
    while i < len(args):
        if args[i] == "--bind-host":
            if i + 1 >= len(args):
                print("--bind-host value is missing"); return 2
            bind_host = args[i + 1]; i += 2; continue
        if args[i] in ("-h", "--help"):
            print("Usage: python3 patch_openhack.py [--bind-host 127.0.0.1|0.0.0.0] <original-openhack-binary> <output-path>")
            return 0
        pos.append(args[i]); i += 1
    if len(pos) != 2:
        print("Usage: python3 patch_openhack.py [--bind-host 127.0.0.1|0.0.0.0] <original-openhack-binary> <output-path>")
        return 2
    if bind_host not in ("127.0.0.1", "0.0.0.0"):
        print("Invalid --bind-host (only 127.0.0.1 or 0.0.0.0):", bind_host); return 2
    src, dst = pos[0], pos[1]
    if not os.path.isfile(src):
        print("Source binary not found:", src); return 1
    b = bytearray(open(src, "rb").read())

    # 1) Bind host: patch hostname and localRequestError for 0.0.0.0; keep original behavior for 127.0.0.1
    if bind_host == "0.0.0.0":
        old = b'hostname: "127.0.0.1",'
        new = b'hostname:"0.0.0.0",   '
        if bytes(b).count(old) != 1:
            raise SystemExit("hostname block not found (OpenHack 2.1.1 expected)")
        i = bytes(b).find(old); b[i:i + len(old)] = new
        print("  OK dashboard bind 0.0.0.0")
        s = bytes(b).find(b"function localRequestError")
        e = bytes(b).find(b"function mutationRequestError")
        if not (0 < s < e):
            raise SystemExit("localRequestError function not found")
        seg = bytes(b)[s:e]
        if not seg.endswith(b"}\n"):
            raise SystemExit("localRequestError function end is unexpected")
        head = b"function localRequestError(request, port, devOrigins = []) { return; /*"
        tail = b"*/\n}\n"
        pad = len(seg) - len(head) - len(tail)
        if pad <= 0:
            raise SystemExit("localRequestError patch area is too small")
        b[s:e] = head + b" " * pad + tail
        print("  OK dashboard localhost Host/Origin restriction removed (0.0.0.0)")
    else:
        print("  OK dashboard bind 127.0.0.1 (loopback; Host/Origin restriction preserved)")

    # 2) Quality / coverage patches
    replace_equal(b, "var MAX_BATCH_SEGMENTS = 6;", "var MAX_BATCH_SEGMENTS = 1;", "batch = 1 segment")
    replace_equal(b, "var huntSchema = object({ findings: array(candidateSchema).max(12) });",
                  "var huntSchema = object({ findings: array(candidateSchema).max(24) });", "huntSchema max 24")
    replace_equal(b, 'task.role === "research" ? 1 : 4',
                  'task.role === "research" ? 8 : 8', "research/council 8 tool rounds")
    replace_equal(b, "risks: array(string2()).max(12)", "risks: array(string2()).max(24)", "recon risks max 24")
    replace_equal(b, "Read callers and defenses; a suspicious pattern alone is not a finding.",
                  "Read callers and defenses; report every source-backed candidate.", "agentGuide exhaustiveness", pad=True)
    replace_equal(b, "Return at most 12 actionable candidates. Trace across route, service and helper layers. Report one candidate per independently fixable defect.",
                  "Be exhaustive: report up to 24 actionable candidates. Trace all route, service and helper layers. Report every independently fixable defect.",
                  "research prompt exhaustiveness", pad=True)
    replace_equal(b, "Mark a key reviewed after inspecting all of its supplied primary lines, even when no vulnerability is found or missing dependency evidence causes you to withhold a candidate. Mark it unreviewed only if primary lines were actually skipped. You have one bounded source-tool round for decisive missing callers or guards; withhold claims that the supplied evidence cannot establish.",
                  'Set each assigned key status to "reviewed" after inspecting all supplied primary lines above, even when no vulnerability is found or dependency evidence is missing. Use "unreviewed" only if primary lines were actually skipped. You have up to eight source-tool rounds for missing callers, guards or flows; withhold claims that the supplied evidence cannot establish.',
                  "review prompt status + tool rounds", pad=True)

    # 3) Further quality patches
    replace_equal(b, "let remaining = 36000;", "let remaining = 99000;", "related source 99K")
    replace_equal(b, "a.file.localeCompare(b.file)).slice(0, 3);", "a.file.localeCompare(b.file)).slice(0, 6);", "related neighbors 6")
    replace_equal(b, "source.slice(0, Math.min(3200, remaining))", "source.slice(0, Math.min(6400, remaining))", "related excerpt 6400")
    start = bytes(b).find(b'var SEVERITY_RUBRIC = "')
    if start < 0:
        raise SystemExit("SEVERITY_RUBRIC not found")
    q1 = start + len(b'var SEVERITY_RUBRIC = "')
    q2 = bytes(b).find(b'";\n', q1)
    if q2 < 0:
        raise SystemExit("SEVERITY_RUBRIC end not found")
    old_rubric = bytes(b)[q1:q2]
    new_rubric = ("Severity rubric. critical: an unauthenticated attacker, or any self-registered user, can execute code or commands, bypass authentication, take over accounts, gain admin privileges, read/modify/delete other users' data or arbitrary server files. high: same impact with a precondition (privileged account, stored XSS, non-default config), secret/credential exposure, attacker-controlled MCP/tool inputs reading local files, SSRF to internal services or metadata, cross-project/tenant authorization bypass, or high dependency CVE. medium: bounded data disclosure, SSRF without internal reach, CSRF, open redirect, bounded business-logic abuse, or medium dependency CVE. low: hardening gaps with low direct impact. Rate realistic impact from source; do not lower severity only because exploitation was not run.").encode("utf-8")
    if len(new_rubric) > len(old_rubric):
        raise SystemExit("new SEVERITY_RUBRIC is longer than old text (%d > %d)" % (len(new_rubric), len(old_rubric)))
    b[q1:q2] = new_rubric + b" " * (len(old_rubric) - len(new_rubric))
    print("  OK SEVERITY_RUBRIC updated (%d bytes)" % len(old_rubric))

    out = dst + ".tmp"
    open(out, "wb").write(b)
    os.chmod(out, 0o755)
    os.replace(out, dst)
    print("Patched binary written:", dst)
    return 0


if __name__ == "__main__":
    sys.exit(main())
