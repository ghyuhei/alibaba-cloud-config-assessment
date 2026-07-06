#!/usr/bin/env python3
"""Offline self-test for the Alibaba Cloud assessment skill scripts.

Exercises render_report.py and collect_evidence.py without any network access
or cloud credentials. Run:

    python3 selftest.py

Exits non-zero if any check fails.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import types

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import collect_evidence as ce  # noqa: E402
import render_report as rr  # noqa: E402
import triage_findings as tf  # noqa: E402

PASS = 0
FAIL = 0


def check(name: str, cond: bool) -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS: " + name)
    else:
        FAIL += 1
        print("FAIL: " + name)


def check_raises(name: str, exc, fn) -> None:
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            fn()
        check(name, False)
    except exc:
        check(name, True)
    except Exception:  # noqa: BLE001
        check(name, False)


# ---------------------------------------------------------------------------
# render_report
# ---------------------------------------------------------------------------
def test_render() -> None:
    esc = rr.escape_for_script('{"x":"<a> & </script><b>"}')
    check("escape: no raw '<'", "<" not in esc)
    check("escape: no raw '>'", ">" not in esc)
    check("escape: no raw '&'", "&" not in esc)
    check("escape: produces \\u003c", "\\u003c" in esc)

    masked = rr.mask_value("key LTAI5tABCDEFGH uid 1234567890123456 pub 47.88.1.1 mail a.b@c.com")
    check("mask: AccessKey redacted", "LTAI5tABCDEFGH" not in masked and "LTAI****" in masked)
    check("mask: STS temp key redacted", "STS.NUojABCDEFGH1234" not in rr.mask_value("p STS.NUojABCDEFGH1234"))
    check("mask: UID redacted", "1234567890123456" not in masked)
    check("mask: public IPv4 redacted", "47.88.1.1" not in masked and "x.x.x.x" in masked)
    check("mask: email redacted", "a.b@c.com" not in masked)
    # Behavior contract: sentinels & non-routable addresses are PRESERVED (they are
    # the finding itself / not externally attributable). Regressions here are severe.
    check("mask: 0.0.0.0/0 preserved (exposure signal)", rr.mask_value("sg 0.0.0.0/0 :22") == "sg 0.0.0.0/0 :22")
    check("mask: private IPv4 preserved", rr.mask_value("vm 10.20.30.40") == "vm 10.20.30.40")
    check("mask: loopback/broadcast preserved",
          rr.mask_value("127.0.0.1 255.255.255.255") == "127.0.0.1 255.255.255.255")
    check("mask: invalid quad (octet>255) preserved", rr.mask_value("ver 999.1.2.3") == "ver 999.1.2.3")
    check("mask: public IPv6 redacted", "2400:3200:baba::1" not in rr.mask_value("eip 2400:3200:baba::1"))
    check("mask: only exact IPv6 documentation prefix is preserved",
          rr.mask_value("2001:db8::1") == "2001:db8::1"
          and rr.mask_value("2001:db80::1") == "xx:xx::xx")
    check("mask: IPv6 sentinels preserved",
          rr.mask_value("lb ::/0 host ::1") == "lb ::/0 host ::1")
    check("mask: MAC address preserved (not IPv6)", rr.mask_value("mac 00:1a:2b:3c:4d:5e") == "mac 00:1a:2b:3c:4d:5e")
    nested = rr.mask_data({"a": ["pub 47.88.1.1", {"b": "LTAI5tZZZZZZZZ"}], "keep": "0.0.0.0/0"})
    check("mask_data recurses (redacts public)", "47.88.1.1" not in json.dumps(nested) and "LTAI5tZZZZZZZZ" not in json.dumps(nested))
    check("mask_data preserves 0.0.0.0/0", "0.0.0.0/0" in json.dumps(nested))
    keyed = rr.mask_data({"1234567890123456": "x"})
    check("mask_data redacts sensitive dictionary keys", "1234567890123456" not in json.dumps(keyed))

    check_raises("normalize: non-dict top -> SystemExit", SystemExit, lambda: rr.normalize([1, 2]))
    check_raises("normalize: findings not list -> SystemExit", SystemExit, lambda: rr.normalize({"findings": "x"}))
    out, warns = rr.normalize({})
    check("normalize: missing findings -> empty + warning", out["findings"] == [] and any("findings" in w for w in warns))
    out, warns = rr.normalize({"findings": [{"title": "t", "severity": "weird"}]})
    check("normalize: unknown severity -> Info + warning", out["findings"][0]["severity"] == "Info" and any("severity" in w for w in warns))
    check("normalize: missing id -> synthesized", out["findings"][0]["id"].startswith("F-"))
    out, warns = rr.normalize({"findings": [{"id": "D", "title": "a"}, {"id": "D", "title": "b"}]})
    check("normalize: duplicate id -> warning + collision-safe rename",
          any("重複" in w for w in warns)
          and [f["id"] for f in out["findings"]] == ["D", "D-dup2"])
    outp, _ = rr.normalize({"findings": [{"id": "P1", "severity": "Low", "title": "t", "pillar": "Security"}]})
    check("normalize: pillar lowercased", outp["findings"][0]["pillar"] == "security")

    n1, _ = rr.normalize({"report": {"title": "T", "generatedAt": "2026-01-01"}, "findings": []})
    check("report id deterministic", rr.compute_report_id(n1) == rr.compute_report_id(n1))

    data, _ = rr.normalize({
        "report": {"title": "T<x>", "generatedAt": "2026-01-01"},
        "findings": [{"id": "X1", "severity": "Critical", "title": "</script><img src=x onerror=alert(1)>",
                      "current": "<b>v</b> & y", "externalExposure": True}],
    })
    html = rr.build_html(data, mask_default=False)
    check("html: data script present", '<script type="application/json" id="report-data">' in html)
    check("html: initial review state precedes executable script",
          html.index('id="initial-review-state"') < html.index("<script>\n(function(){"))
    m = re.search(r'<script type="application/json" id="report-data">(.*?)</script>', html, re.S)
    check("html: payload has no raw '<'", m is not None and "<" not in m.group(1))
    check("html: CSP meta present", "Content-Security-Policy" in html and "connect-src 'none'" in html)
    csp_hash = re.search(r"script-src 'sha256-([^']+)'", html)
    executable = re.search(r"<script>(\n\(function\(\).*?)</script>", html, re.S)
    actual_hash = (base64.b64encode(hashlib.sha256(
        executable.group(1).encode("utf-8")).digest()).decode("ascii") if executable else "")
    check("html: CSP pins executable script by hash",
          csp_hash is not None and csp_hash.group(1) == actual_hash
          and "script-src 'unsafe-inline'" not in html)
    # Independent of the production capture regex: hash the bytes a BROWSER hashes
    # (everything between the attribute-less <script> and its </script>). If the
    # production regex ever drifts, this catches it where jsdom (no CSP) cannot.
    browser_view = re.search(r"<script>(.*?)</script>", html, re.S)
    browser_hash = (base64.b64encode(hashlib.sha256(
        browser_view.group(1).encode("utf-8")).digest()).decode("ascii") if browser_view else "")
    check("html: CSP hash matches browser-view script bytes (independent check)",
          csp_hash is not None and csp_hash.group(1) == browser_hash)
    # No inline event handlers / javascript: URLs would be blocked by the hash-only CSP.
    check("html: no inline event handlers (CSP-safe)", re.search(r'\son[a-z]+\s*=\s*["\']', html) is None)
    check("html: no javascript: URLs", "javascript:" not in html)
    check("html: title html-escaped", "<title>T&lt;x&gt;</title>" in html)
    for pat in [r'<script[^>]+src\s*=', r'<link\b', r'@import', r'\bfetch\s*\(', r'XMLHttpRequest', r'<iframe']:
        check("html: no external/loader " + pat, re.search(pat, html, re.I) is None)
    check("html: XSS payload not live", "</script><img" not in html)
    check("html: XSS payload escaped as data", "\\u003c/script\\u003e\\u003cimg" in html)

    # round-trip the payload
    payload = m.group(1)
    restored = payload.replace("\\u003c", "<").replace("\\u003e", ">").replace("\\u0026", "&").replace("\\u2028", " ").replace("\\u2029", " ")
    parsed = json.loads(restored)
    check("html: payload round-trips to JSON", parsed["findings"][0]["title"].startswith("</script><img"))

    # masked build redacts
    data2, _ = rr.normalize({"findings": [{"id": "Y", "severity": "High", "title": "uid 1234567890123456"}]})
    html_m = rr.build_html(rr.mask_data(data2), mask_default=True)
    check("html(masked): UID redacted in output", "1234567890123456" not in html_m)

    # Round 4 UX: CSV export must neutralize spreadsheet formula injection, and
    # the report must keep the new controls while staying fully offline.
    tmpl = rr._TEMPLATE
    check("ux: CSV export present", "function exportCsv" in tmpl and 'id="exportCsv"' in tmpl)
    check("ux: CSV formula-injection guard", "function csvCell" in tmpl and r"/^\s*[=+\-@]/" in tmpl)
    check("ux: clipboard copy + markdown", "function copyText" in tmpl and "function findingMarkdown" in tmpl)
    check("ux: relatedTo cross-links", "f.relatedTo" in tmpl and "relchip" in tmpl)
    check("ux: quick triage + reset presets", 'id="quickAction"' in tmpl and 'id="resetFilter"' in tmpl)
    check("ux: deep-link handler", "location.hash" in tmpl)
    data3, _ = rr.normalize({"findings": [
        {"id": "A1", "severity": "Critical", "title": "x", "relatedTo": ["B2"]},
        {"id": "B2", "severity": "High", "title": "y"}]})
    html3 = rr.build_html(data3, mask_default=False)
    check("ux: relatedTo embedded in payload", '\\"relatedTo\\"' in html3 or '"relatedTo"' in json.dumps(data3))
    for pat in [r'<script[^>]+src\s*=', r'<link\b', r'@import', r'\bfetch\s*\(', r'XMLHttpRequest']:
        check("ux: still no external loader " + pat, re.search(pat, html3, re.I) is None)

    # Round 5 robustness: stable report id, hardened import, large reports.
    a1, _ = rr.normalize({"report": {"title": "T", "generatedAt": "2026-01-01", "target": "acct X"},
                          "findings": [{"id": "1", "title": "a", "severity": "Low"}]})
    a2, _ = rr.normalize({"report": {"title": "T", "generatedAt": "2026-01-01", "target": "acct X"},
                          "findings": [{"id": "1", "title": "a", "severity": "Low"},
                                       {"id": "2", "title": "b", "severity": "Low"}]})
    check("robust: report id stable across finding count", rr.compute_report_id(a1) == rr.compute_report_id(a2))
    c1, _ = rr.normalize({"report": {"title": "T", "reportId": "my id/123"}, "findings": []})
    check("robust: explicit reportId honored + sanitized", rr.compute_report_id(c1) == "my_id_123")
    check("robust: sanitizeEntry + STATUS_SET present", "function sanitizeEntry" in tmpl and "STATUS_SET" in tmpl)
    check("robust: import uses sanitizeEntry", "state[k]=sanitizeEntry(inc[k])" in tmpl)
    check("robust: attacker-controlled maps use null prototypes",
          "Object.create(null)" in tmpl and "FINDING_IDS" in tmpl)
    check("robust: print hides per-finding actions", ".factions{display:none" in tmpl)
    big, _ = rr.normalize({"report": {"title": "big"},
                           "findings": [{"id": f"F{i}", "severity": "Low", "title": f"t{i}", "pillar": "security"}
                                        for i in range(800)]})
    big_html = rr.build_html(big, mask_default=False)
    check("robust: 800-finding report renders one offline file",
          "F799" in big_html and re.search(r'<script[^>]+src=', big_html, re.I) is None)

    # Multi-account report dimension (account field threaded through UI).
    check("account: filter + tag + CSV column present",
          'id="accountSel"' in tmpl and "tag account" in tmpl and 'f.account' in tmpl and '["account","Account"]' in tmpl)
    acc, w = rr.normalize({"findings": [{"id": "A", "severity": "High", "title": "t", "account": "1234567890123456"},
                                        {"id": "B", "severity": "Low", "title": "t2", "account": "9988776655443322"}]})
    check("account: valid accounts produce no warning", w == [])
    _, wbad = rr.normalize({"findings": [{"id": "A", "severity": "High", "title": "t", "account": 12345}]})
    check("account: non-string account warns", any("account" in x for x in wbad))
    acc_html = rr.build_html(rr.mask_data(acc), mask_default=True)
    check("account: UID masked in account-tagged report", "1234567890123456" not in acc_html and "9988776655443322" not in acc_html)

    # Coverage banner: a partial multi-account scan must surface as a caveat.
    check("coverage: renderer present", "function renderCoverage" in tmpl and 'id="coverageBanner"' in tmpl)
    cov, wc = rr.normalize({"coverage": {"accountsAssessed": 2, "accountsTotal": 4,
                                         "unassessedAccounts": ["1234567890123456"]},
                            "findings": [{"id": "A", "severity": "High", "title": "t"}]})
    check("coverage: passed through normalize", cov["coverage"]["accountsTotal"] == 4 and wc == [])
    _, wcb = rr.normalize({"coverage": "oops", "findings": []})
    check("coverage: non-object warns + ignored", any("coverage" in x for x in wcb))
    cov_html = rr.build_html(rr.mask_data(cov), mask_default=True)
    check("coverage: unassessed UID masked", "1234567890123456" not in cov_html)
    check("coverage: rendered first (before exposure banner)",
          cov_html.index('id="coverageBanner"') < cov_html.index('id="exposureBanner"'))


# ---------------------------------------------------------------------------
# mask parity: the in-browser maskText() must match Python mask_value() so the
# 表示上 toggle and the authoritative --mask path never disagree. Skipped (not
# failed) when Node.js is unavailable, keeping the suite dependency-free.
# ---------------------------------------------------------------------------
_PARITY_INPUTS = [
    "安全组 0.0.0.0/0 SSH(22)", "SourceCidrIp=0.0.0.0/0", "Ipv6SourceCidrIp=::/0",
    "EIP 2400:3200:baba::1", "240e:3b7:3251:1d00::100", "2603:1030::1",
    "2001:db8::1 2001:0db8::2 2001:db80::1",
    "47.88.1.1 10.20.30.40 192.168.1.1 172.16.5.4 172.32.0.1",
    "127.0.0.1 255.255.255.255 169.254.1.1",
    "100.64.0.1 203.0.113.5 198.51.100.9 192.0.2.1 198.18.0.1 192.88.99.1",
    "999.1.2.3 256.1.1.1 1.2.3.4", "LTAI5tABCDEFGH STS.NUojABCDEFGH1234",
    "1234567890123456 a.b@c.com", "00:1a:2b:3c:4d:5e 12:34:56",
    "::1 :: dead:beef::cafe fe80::1 fc00::1234 ff02::1", "8.8.8.8 1.1.1.1 240.0.0.1",
]


def test_mask_parity() -> None:
    node = shutil.which("node")
    if not node:
        print("SKIP: mask parity (node.js not found)")
        return
    src = rr._TEMPLATE
    start = src.index("function ipv4IsGlobal")
    end = src.index("function setText(el,t)")
    js_funcs = src[start:end].rstrip().rstrip("\n")
    harness = ("var masking=true;\n" + js_funcs + "\nvar inp=" + json.dumps(_PARITY_INPUTS)
               + ";\nconsole.log(JSON.stringify(inp.map(function(x){return maskText(x);})));\n")
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as fh:
        fh.write(harness)
        harness_path = fh.name
    try:
        out = subprocess.check_output([node, harness_path], text=True, timeout=30)
    finally:
        os.unlink(harness_path)
    js_out = json.loads(out)
    py_out = [rr.mask_value(x) for x in _PARITY_INPUTS]
    for i, (a, b) in enumerate(zip(js_out, py_out)):
        check(f"mask parity[{i}]: {_PARITY_INPUTS[i][:28]!r}", a == b)

    # Syntax-check the embedded report IIFE so a typo can't ship a broken report.
    main = re.search(r"<script>\s*\n(\(function\(\).*?)</script>", rr._TEMPLATE, re.S)
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as fh:
        fh.write(main.group(1) if main else "syntax error")
        js_path = fh.name
    try:
        rc = subprocess.run([node, "--check", js_path], capture_output=True, text=True)
    finally:
        os.unlink(js_path)
    check("report JS: valid syntax (node --check)", rc.returncode == 0)

    # Functionally execute csvCell against hostile inputs (formula injection).
    def _slice(a, b):
        return src[src.index(a):src.index(b)]

    harness2 = ("var masking=false;\n" + _slice("function ipv4IsGlobal", "function setText(el,t)")
                + "\n" + _slice("function csvCell", "function exportCsv")
                + '\nconsole.log(JSON.stringify(["=SUM(A1)","@x","-2","a\\"b","ok","  =CMD()"].map(csvCell)));\n')
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as fh:
        fh.write(harness2)
        h2 = fh.name
    try:
        cells = json.loads(subprocess.check_output([node, h2], text=True, timeout=30))
    finally:
        os.unlink(h2)
    check("csv: formula-prefix neutralized", cells[0] == "\"'=SUM(A1)\"" and cells[1] == "\"'@x\"" and cells[2] == "\"'-2\"")
    check("csv: internal quotes doubled", cells[3] == '"a""b"')
    check("csv: benign cell only quoted", cells[4] == '"ok"')
    check("csv: whitespace-prefixed formula neutralized", cells[5] == '"\'  =CMD()"')


# ---------------------------------------------------------------------------
# collect_evidence
# ---------------------------------------------------------------------------
def test_collector() -> None:
    for verb in ["Describe", "List", "Get", "Query", "Head"]:
        check("readonly verb accepted: " + verb, ce.is_read_only_action(verb + "Things"))
    for verb in ["Create", "Delete", "Modify", "Set", "Put", "Add", "Authorize", "Enable", "Stop"]:
        check("write verb rejected: " + verb, not ce.is_read_only_action(verb + "Thing"))
    check("ossutil: exact read-only forms accepted",
          ce.is_allowed_ossutil_args(["version"])
          and ce.is_allowed_ossutil_args(["ls", "-s"])
          and ce.is_allowed_ossutil_args(["stat", "oss://bucket-a"])
          and ce.is_allowed_ossutil_args(
              ["api", "get-public-access-block", "--output-format", "json"])
          and ce.is_allowed_ossutil_args(
              ["api", "get-bucket-policy", "--bucket", "bucket-a", "--output-format", "json"])
          and ce.is_allowed_ossutil_args(
              ["api", "get-bucket-public-access-block", "--bucket", "bucket-a",
               "--output-format", "json"])
          and ce.is_allowed_ossutil_args(
              ["api", "get-bucket-encryption", "--bucket", "bucket-a", "--output-format", "json"])
          and ce.is_allowed_ossutil_args(
              ["api", "get-bucket-logging", "--bucket", "bucket-a", "--output-format", "json"])
          and ce.is_allowed_ossutil_args(
              ["api", "get-bucket-versioning", "--bucket", "bucket-a", "--output-format", "json"])
          and ce.is_allowed_ossutil_args(
              ["api", "get-bucket-lifecycle", "--bucket", "bucket-a", "--output-format", "json"]))
    check("ossutil: mutating/extra forms rejected",
          not ce.is_allowed_ossutil_args(["api", "put-bucket-policy", "--bucket", "bucket-a"])
          and not ce.is_allowed_ossutil_args(["rm", "oss://bucket-a"])
          and not ce.is_allowed_ossutil_args(["ls", "-s", "--config-file", "unexpected-config"])
          and not ce.is_allowed_ossutil_args(
              ["api", "get-bucket-policy", "--bucket", "bucket-a", "--output-format", "yaml"]))
    check("ossutil: version parser targets tool version",
          ce.parse_ossutil_version("ossutil version 2.2.1 go1.24.0") == (2, 2, 1)
          and ce.parse_ossutil_version("2.3.0") == (2, 3, 0)
          and ce.parse_ossutil_version("unknown") is None)

    all_steps = ce.GLOBAL_STEPS + ce.RD_MEMBER_STEPS + ce.REGIONAL_STEPS
    check("registry: all actions read-only", all(ce.is_read_only_action(s["action"]) for s in all_steps))
    check("registry: every step has label+product+action", all({"label", "product", "action"} <= set(s) for s in all_steps))
    mfa_step = next(s for s in ce.ACCOUNT_GLOBAL_STEPS if s["action"] == "ListVirtualMFADevices")
    check("registry: MFA devices use official IMS list contract",
          mfa_step["product"] == "ims"
          and mfa_step["params"] == {"MaxItems": 100}
          and mfa_step["items"] == ("VirtualMFADevices", "VirtualMFADevice"))
    ims_account_actions = {s["action"] for s in ce.ACCOUNT_GLOBAL_STEPS if s["product"] == "ims"}
    check("registry: account/root MFA and security posture collected",
          {"GetAccountMFAInfo", "GetSecurityPreference", "GetAccountSummary",
           "GetAccountSecurityPracticeReport"} <= ims_account_actions)
    ecs_step = next(s for s in ce.REGIONAL_STEPS
                    if (s["product"], s["action"]) == ("ecs", "DescribeInstances"))
    check("registry: ECS inventory uses current NextToken pagination",
          ecs_step["params"] == {"MaxResults": 100})

    out = tempfile.mkdtemp(prefix="ali-args-")
    check_raises("args: invalid region rejected", SystemExit,
                 lambda: ce.parse_args(["--regions", "bad region!", "--out", out]))
    a = ce.parse_args(["--regions", "ap-southeast-1,cn-hangzhou", "--out", out])
    check("args: regions parsed", a.regions == ["ap-southeast-1", "cn-hangzhou"])
    a2 = ce.parse_args(["--include-oss-acl", "--out", out])
    check("args: --include-oss-acl implies --include-oss", a2.include_oss is True)

    tmp = tempfile.mkdtemp(prefix="ali-selftest-")
    args = ce.parse_args(["--dry-run", "--out", tmp, "--regions", "cn-hangzhou", "--include-rd-members"])
    col = ce.Collector(args)
    check_raises("run_aliyun rejects write action", ValueError,
                 lambda: col.run_aliyun("t", "ecs", "DeleteInstance"))
    check_raises("ossutil rejects non-readonly subcommand", ValueError,
                 lambda: col._run_ossutil("t", ["rm", "oss://x"]))
    check_raises("member ossutil requires assumed credentials", ValueError,
                 lambda: col._run_ossutil("t", ["ls", "-s"], use_assumed_credentials=True))

    # Member-account OSS maps the verified AssumeRole session to ossutil's
    # documented OSS_* environment variables, never to command-line arguments.
    tmp_oss = tempfile.mkdtemp(prefix="ali-moss-")
    col_oss = ce.Collector(ce.parse_args(["--out", tmp_oss, "--regions", "cn-hangzhou", "--include-oss-acl"]))
    col_oss._scope = "accounts/2001"
    col_oss._cred_env = {"ALIBABA_CLOUD_ACCESS_KEY_ID": "k", "ALIBABA_CLOUD_ACCESS_KEY_SECRET": "sekretAKSecret123",
                         "ALIBABA_CLOUD_SECURITY_TOKEN": "STS.LongSessionToken99999"}
    oss_calls: list = []

    def _fake_oss(cmd, **kw):
        oss_calls.append((cmd, kw))
        if cmd[:2] == ["ossutil", "version"]:
            return types.SimpleNamespace(returncode=0, stdout="ossutil version 2.2.1\n", stderr="")
        if cmd[:2] == ["ossutil", "ls"]:
            return types.SimpleNamespace(returncode=0, stdout="oss://member-bucket\n", stderr="")
        if cmd[:3] == ["ossutil", "api", "get-bucket-policy"]:
            return types.SimpleNamespace(
                returncode=1, stdout="", stderr="NoSuchBucketPolicy: policy does not exist")
        return types.SimpleNamespace(returncode=0, stdout="ACL: private (token STS.LongSessionToken99999)\n", stderr="")

    _orig = ce.subprocess.run
    _orig_which = ce.shutil.which
    ce.subprocess.run = _fake_oss
    ce.shutil.which = lambda binary: "/usr/bin/" + binary  # pretend ossutil is on PATH
    # Simulate an operator shell that already authenticates the MANAGEMENT account
    # via env vars — these must NOT leak into the member OSS subprocess.
    os.environ["ALIBABA_CLOUD_ACCESS_KEY_ID"] = "MGMT-COMPETING-KEY"
    os.environ["ALICLOUD_ACCESS_KEY"] = "MGMT-COMPETING-2"
    try:
        col_oss._collect_oss(use_assumed_credentials=True)
    finally:
        ce.subprocess.run = _orig
        ce.shutil.which = _orig_which
        os.environ.pop("ALIBABA_CLOUD_ACCESS_KEY_ID", None)
        os.environ.pop("ALICLOUD_ACCESS_KEY", None)
    check("member-oss: uses ossutil ls", any(c[:2] == ["ossutil", "ls"] for c, _ in oss_calls))
    check("member-oss: validates supported ossutil version",
          any(c[:2] == ["ossutil", "version"] for c, _ in oss_calls))
    check("member-oss: stat per bucket via ossutil", any(c[:2] == ["ossutil", "stat"] for c, _ in oss_calls))
    check("member-oss: account Block Public Access collected",
          any(c[:3] == ["ossutil", "api", "get-public-access-block"] for c, _ in oss_calls))
    check("member-oss: bucket policy + Block Public Access collected",
          any(c[:3] == ["ossutil", "api", "get-bucket-policy"] for c, _ in oss_calls)
          and any(c[:3] == ["ossutil", "api", "get-bucket-public-access-block"] for c, _ in oss_calls))
    check("member-oss: encryption/logging/versioning/lifecycle collected",
          all(any(c[:3] == ["ossutil", "api", operation] for c, _ in oss_calls)
              for operation in ("get-bucket-encryption", "get-bucket-logging",
                                "get-bucket-versioning", "get-bucket-lifecycle")))
    check("member-oss: maps AccessKey ID to official OSS env",
          all(kw["env"]["OSS_ACCESS_KEY_ID"] == "k" for _, kw in oss_calls))
    check("member-oss: maps secret/token to official OSS env",
          all(kw["env"]["OSS_ACCESS_KEY_SECRET"] == "sekretAKSecret123"
              and kw["env"]["OSS_SESSION_TOKEN"] == "STS.LongSessionToken99999"
              for _, kw in oss_calls))
    check("member-oss: deterministic region mapped to OSS env",
          all(kw["env"]["OSS_REGION"] == "cn-hangzhou" for _, kw in oss_calls))
    check("member-oss: competing management creds stripped (no misattribution)",
          all("ALIBABA_CLOUD_ACCESS_KEY_ID" not in kw["env"] and "ALICLOUD_ACCESS_KEY" not in kw["env"]
              for _, kw in oss_calls))
    check("member-oss: secret never on command line",
          all("sekretAKSecret123" not in " ".join(c) for c, _ in oss_calls))
    stat_raw = (pathlib.Path(tmp_oss) / "raw/accounts/2001/oss/stat/member-bucket.json")
    check("member-oss: evidence written under member scope", stat_raw.exists())
    check("member-oss: token scrubbed from saved OSS output",
          "STS.LongSessionToken99999" not in stat_raw.read_text(encoding="utf-8"))
    check("member-oss: absent bucket policy is evidence, not a coverage gap",
          not any(g.get("label") == "oss/policy/member-bucket" for g in col_oss.coverage_gaps))

    # Hardening: unsafe dynamically-derived identifiers must be rejected.
    check("safe-id: normal ids/names accepted",
          ce.is_safe_identifier("sg-abc123") and ce.is_safe_identifier("alice@corp.onaliyun.com"))
    check("safe-id: flag-like / junk rejected",
          not ce.is_safe_identifier("-rf") and not ce.is_safe_identifier("a b") and not ce.is_safe_identifier(""))
    check("account-id: 16-20 digits only",
          ce.ACCOUNT_ID_RE.fullmatch("1234567890123456") is not None
          and ce.ACCOUNT_ID_RE.fullmatch("12345678901234567890") is not None
          and ce.ACCOUNT_ID_RE.fullmatch("acct-123") is None)
    check("oss bucket: official lowercase/hyphen shape",
          ce.OSS_BUCKET_RE.fullmatch("valid-bucket-123") is not None
          and ce.OSS_BUCKET_RE.fullmatch("Invalid_Bucket") is None)

    # Partition/region mismatch advisory.
    col_cn = ce.Collector(ce.parse_args(["--dry-run", "--partition", "international",
                                         "--regions", "cn-hangzhou", "--out", tempfile.mkdtemp()]))
    col_cn._check_partition_regions()
    check("partition: cn region under international -> advisory", any("cn-hangzhou" in a for a in col_cn.advisories))
    col_hk = ce.Collector(ce.parse_args(["--dry-run", "--partition", "international",
                                         "--regions", "cn-hongkong", "--out", tempfile.mkdtemp()]))
    col_hk._check_partition_regions()
    check("partition: cn-hongkong international -> no advisory", col_hk.advisories == [])

    col.collect()  # dry-run: must not touch the network
    manifest = json.loads((pathlib.Path(tmp) / "manifest.json").read_text())
    check("dry-run: manifest dryRun=True", manifest.get("dryRun") is True)
    check("manifest: toolVersion present", manifest.get("toolVersion") == ce.__version__)
    check("manifest: advisories/coverageGaps keys present",
          "advisories" in manifest and "coverageGaps" in manifest)
    check("dry-run: commandCount > 0", manifest.get("commandCount", 0) > 0)
    cmds = [c for c in manifest["commands"] if "cmd" in c]
    check("dry-run: no command marked ok", all(c.get("ok") in (None, False) for c in cmds))
    check("dry-run: every planned action is read-only",
          all(len(c["cmd"]) < 3 or c["cmd"][2].startswith(("Describe", "List", "Get", "Query", "Head")) for c in cmds))
    notes = " ".join(str(c.get("note", "")) for c in manifest["commands"])
    check("dry-run: per-CMK DescribeKey planned (KMS rotation/state)", "DescribeKey per CMK" in notes)
    check("registry: ListRoles collected (trust for attack-path analysis)",
          any(s["action"] == "ListRoles" for s in ce.ACCOUNT_GLOBAL_STEPS))
    colr = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(prefix="ali-role-"),
                                       "--regions", "cn-hangzhou", "--include-ram-user-detail"]))
    colr.save("raw/ram/roles.json", {"data": {"Roles": {"Role": [
        {"RoleName": "ok-role"}, {"RoleName": "-bad flag"}]}}})
    seen_roles: list = []
    colr.run_aliyun = lambda label, *a, **k: (seen_roles.append(label), {})[1]  # type: ignore[method-assign]
    colr._expand_ram_roles()
    check("collector: ListPoliciesForRole only for safe RoleNames",
          seen_roles == ["ram/policies-for-role/ok-role"])
    check("collector: unsafe RoleName -> coverage gap",
          any(g.get("reason") == "invalid-role-name" for g in colr.coverage_gaps))
    colg = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(prefix="ali-grp-"),
                                       "--regions", "cn-hangzhou", "--include-ram-user-detail"]))
    colg.save("raw/ram/groups.json", {"data": {"Groups": {"Group": [
        {"GroupName": "ok-group"}, {"GroupName": "bad group!"}]}}})
    seen_groups: list = []
    colg.run_aliyun = lambda label, *a, **k: (seen_groups.append((label, a)), {})[1]  # type: ignore[method-assign]
    colg._expand_ram_groups()
    check("collector: ListPoliciesForGroup + ListUsersForGroup only for safe GroupNames + correct params",
          seen_groups == [("ram/policies-for-group/ok-group",
                           ("ram", "ListPoliciesForGroup", {"GroupName": "ok-group"})),
                          ("ram/users-for-group/ok-group",
                           ("ram", "ListUsersForGroup", {"GroupName": "ok-group"}))])
    check("collector: unsafe GroupName -> no group calls, coverage gap",
          not any("bad group" in lbl for lbl, _ in seen_groups)
          and any(g.get("reason") == "invalid-group-name" for g in colg.coverage_gaps))
    colp = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(prefix="ali-pol-"),
                                       "--regions", "cn-hangzhou", "--include-ram-user-detail"]))
    colp.save("raw/ram/policies-custom.json", {"data": {"Policies": {"Policy": [
        {"PolicyName": "ok-pol"}, {"PolicyName": "bad name!"}]}}})
    seen_pol: list = []
    colp.run_aliyun = lambda label, *a, **k: (seen_pol.append((label, a)), {})[1]  # type: ignore[method-assign]
    colp._expand_custom_policies()
    check("collector: GetPolicy(Custom) only for safe PolicyNames + correct params",
          seen_pol == [("ram/policy-doc/ok-pol", ("ram", "GetPolicy",
                                                  {"PolicyType": "Custom", "PolicyName": "ok-pol"}))])
    errs = json.loads((pathlib.Path(tmp) / "errors.json").read_text())
    check("dry-run: no errors recorded", errs == [])
    # KMS key-metadata expansion is read-only and identifier-guarded.
    colk = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(prefix="ali-kms-"),
                                       "--regions", "cn-hangzhou"]))
    seen_kms: list = []
    colk.run_aliyun = lambda label, *a, **k: (seen_kms.append((label, a)), {})[1]  # type: ignore[method-assign]
    colk._expand_kms_keys("cn-hangzhou", [{"KeyId": "k-1"}, {"KeyId": "-bad flag"}, {"KeyId": "k-2"}])
    check("collector: DescribeKey issued only for safe KeyIds",
          [lbl for lbl, _ in seen_kms] == ["kms/key/cn-hangzhou/k-1", "kms/key/cn-hangzhou/k-2"])
    check("collector: unsafe KeyId -> coverage gap, not a call",
          any(g.get("reason") == "invalid-kms-key-id" for g in colk.coverage_gaps))
    check("collector: --max-kms-keys validated", isinstance(ce.parse_args(
        ["--out", tempfile.mkdtemp(), "--max-kms-keys", "5"]).max_kms_keys, int))
    check("collector: --max-ram-groups validated", ce.parse_args(
        ["--out", tempfile.mkdtemp(), "--max-ram-groups", "7"]).max_ram_groups == 7)


def test_report_dom() -> None:
    """Render the example and actually execute it in a real DOM (jsdom), asserting
    no runtime errors on load or after exercising the controls. Skipped (not
    failed) when node or jsdom is unavailable."""
    node = shutil.which("node")
    if not node:
        print("SKIP: report DOM test (node.js not found)")
        return
    example = json.loads((ROOT / "examples" / "findings.example.json").read_text(encoding="utf-8"))
    data, _ = rr.normalize(example)
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as fh:
        fh.write(rr.build_html(data, mask_default=False))
        html_path = fh.name
    try:
        res = subprocess.run([node, str(ROOT / "scripts" / "dom_test.js"), html_path],
                             capture_output=True, text=True, timeout=90)
    finally:
        os.unlink(html_path)
    if res.returncode == 2:
        print("SKIP: report DOM test (jsdom not installed — `npm install jsdom`)")
        return
    check("report DOM: renders + interacts with no JS errors", res.returncode == 0)
    if res.returncode != 0:
        print("  " + (res.stdout + res.stderr).strip().replace("\n", "\n  "))


def _fake_collector(tmp: str, pages: list, extra_args: list[str] | None = None):
    args = ce.parse_args(["--out", tmp, "--regions", "cn-hangzhou", *(extra_args or [])])
    col = ce.Collector(args)
    seq = iter(pages)
    calls: list = []

    def fake_run(label, product, action, params=None, region=None):  # noqa: ANN001
        calls.append((label, dict(params or {})))
        try:
            return next(seq)
        except StopIteration:
            return None

    col.run_aliyun = fake_run  # type: ignore[method-assign]
    return col, calls


def test_pagination() -> None:
    check("to_int: str", ce._to_int("5") == 5 and ce._to_int("-3") == -3)
    check("to_int: non-numeric/bool -> None", ce._to_int(True) is None and ce._to_int("x") is None)
    check("rebuild_nested two-level", ce._rebuild_nested(("A", "B"), [1, 2]) == {"A": {"B": [1, 2]}})
    check("rebuild_nested one-level", ce._rebuild_nested(("X",), [1]) == {"X": [1]})

    nt = ce._next_page_params({"NextToken": "t1"}, {"MaxResults": 100, "PageNumber": 2})
    check("next: NextToken wins + drops PageNumber", nt == {"MaxResults": 100, "NextToken": "t1"})
    mk = ce._next_page_params({"IsTruncated": True, "Marker": "m1"}, {})
    check("next: Marker/IsTruncated", mk == {"Marker": "m1"})
    nmk = ce._next_page_params({"IsTruncated": True, "NextMarker": "m2", "Marker": "old"}, {})
    check("next: NextMarker takes precedence", nmk == {"Marker": "m2"})
    pn = ce._next_page_params({"TotalCount": 250, "PageNumber": 1, "PageSize": 100}, {"PageSize": 100})
    check("next: PageNumber advances", pn == {"PageSize": 100, "PageNumber": 2})
    rds = ce._next_page_params(
        {"TotalRecordCount": 250, "PageNumber": 1, "PageRecordCount": 100}, {"PageSize": 100})
    check("next: RDS TotalRecordCount advances", rds == {"PageSize": 100, "PageNumber": 2})
    check("next: exhausted -> None",
          ce._next_page_params({"TotalCount": 250, "PageNumber": 3, "PageSize": 100}, {}) is None)
    check("next: no pagination markers -> None", ce._next_page_params({"Items": []}, {}) is None)

    # End-to-end PageNumber style: 250 items across 3 pages, all merged, no gap.
    tmp = tempfile.mkdtemp(prefix="ali-page-")
    pages = [
        {"Instances": {"Instance": [{"i": 1}] * 100}, "TotalCount": 250, "PageNumber": 1, "PageSize": 100},
        {"Instances": {"Instance": [{"i": 2}] * 100}, "TotalCount": 250, "PageNumber": 2, "PageSize": 100},
        {"Instances": {"Instance": [{"i": 3}] * 50}, "TotalCount": 250, "PageNumber": 3, "PageSize": 100},
    ]
    col, calls = _fake_collector(tmp, pages)
    merged = col._collect_list("ecs/instances/cn-hangzhou", "ecs", "DescribeInstances",
                               {"PageSize": 100}, ("Instances", "Instance"))
    check("paginate PageNumber: all 250 merged", len(merged) == 250)
    check("paginate PageNumber: 3 calls", len(calls) == 3)
    check("paginate PageNumber: no coverage gap", col.coverage_gaps == [])
    agg = json.loads((pathlib.Path(tmp) / "raw/ecs/instances/cn-hangzhou.json").read_text())
    check("paginate: aggregate complete", agg.get("coverageComplete") is True and agg.get("itemCount") == 250)

    # NextToken style
    col2, _ = _fake_collector(tempfile.mkdtemp(prefix="ali-page2-"),
                              [{"LoadBalancers": [1, 2], "NextToken": "t1"},
                               {"LoadBalancers": [3, 4], "NextToken": "t2"},
                               {"LoadBalancers": [5]}])
    m2 = col2._collect_list("alb/lb/cn-hangzhou", "alb", "ListLoadBalancers", {"MaxResults": 100}, ("LoadBalancers",))
    check("paginate NextToken: 5 merged, no gap", len(m2) == 5 and col2.coverage_gaps == [])

    # Marker/IsTruncated style
    col3, _ = _fake_collector(tempfile.mkdtemp(prefix="ali-page3-"),
                              [{"Users": {"User": [{"n": "a"}]}, "IsTruncated": True, "Marker": "m1"},
                               {"Users": {"User": [{"n": "b"}]}, "IsTruncated": False}])
    m3 = col3._collect_list("ram/users", "ram", "ListUsers", None, ("Users", "User"))
    check("paginate Marker: 2 merged, no gap", len(m3) == 2 and col3.coverage_gaps == [])

    # --max-pages truncation -> coverage gap (false-negative guard)
    col4, calls4 = _fake_collector(tempfile.mkdtemp(prefix="ali-page4-"),
                                   [{"X": [1], "NextToken": "a"}, {"X": [2], "NextToken": "b"},
                                    {"X": [3], "NextToken": "c"}], extra_args=["--max-pages", "2"])
    m4 = col4._collect_list("p", "x", "ListX", None, ("X",))
    check("paginate max-pages: stops at limit", len(calls4) == 2 and len(m4) == 2)
    check("paginate max-pages: records page-limit gap",
          any(g.get("reason") == "page-limit" for g in col4.coverage_gaps))

    # Broken APIs/wrappers sometimes repeat a cursor forever. Stop immediately
    # instead of spending the full page budget and pretending the list is complete.
    col5, calls5 = _fake_collector(
        tempfile.mkdtemp(prefix="ali-page5-"),
        [{"Users": {"User": [{"n": "a"}]}, "IsTruncated": True, "Marker": "same"}])
    m5 = col5._collect_list("ram/users", "ram", "ListUsers", {"Marker": "same"}, ("Users", "User"))
    check("paginate stalled: stops after repeated cursor", len(calls5) == 1 and len(m5) == 1)
    check("paginate stalled: records coverage gap",
          any(g.get("reason") == "pagination-stalled" for g in col5.coverage_gaps))


ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_validation() -> None:
    def warns(doc):
        _, w = rr.normalize(doc)
        return w

    base = {"id": "X", "severity": "High", "title": "t"}
    check("validate: unknown pillar warns", any("pillar" in x for x in warns({"findings": [{**base, "pillar": "weird"}]})))
    check("validate: unknown confidence warns",
          any("confidence" in x for x in warns({"findings": [{**base, "confidence": "maybe"}]})))
    check("validate: non-bool externalExposure warns",
          any("externalExposure" in x for x in warns({"findings": [{**base, "externalExposure": "yes"}]})))
    check("validate: references without url warns",
          any("references" in x for x in warns({"findings": [{**base, "references": [{"label": "x"}]}]})))
    check("validate: relatedTo wrong type warns",
          any("relatedTo" in x for x in warns({"findings": [{**base, "relatedTo": [1, 2]}]})))
    check("validate: dangling relatedTo warns",
          any("リンク切れ" in x for x in warns({"findings": [{**base, "relatedTo": ["NOPE"]}]})))
    check("validate: unsafe id warns", any("アンカー" in x for x in warns({"findings": [{**base, "id": "bad id!"}]})))
    check("validate: missing required fields warn",
          len(warns({"findings": [{}]})) >= 3)
    check("validate: non-finite/negative savings warn",
          any("有限数" in x for x in warns({"findings": [{**base, "estimatedMonthlySavings": float("nan")}]}))
          and any("有限数" in x for x in warns({"findings": [{**base, "estimatedMonthlySavings": -1}]})))
    out, _ = rr.normalize({"findings": [{**base, "confidence": "high"}]})
    check("validate: confidence normalized to canonical", out["findings"][0]["confidence"] == "High")

    # --strict must refuse to write output and exit non-zero on any warning.
    bad = pathlib.Path(tempfile.mkdtemp()) / "f.json"
    bad.write_text(json.dumps({"findings": [{**base, "relatedTo": ["MISSING"]}]}), encoding="utf-8")
    out_html = str(bad) + ".html"
    check_raises("strict: warnings cause non-zero exit", SystemExit,
                 lambda: rr.main([str(bad), "-o", out_html, "--strict"]))
    check("strict: no output written when aborting", not pathlib.Path(out_html).exists())

    nonstandard = pathlib.Path(tempfile.mkdtemp()) / "nan.json"
    nonstandard.write_text('{"findings":[{"id":"A","severity":"Low","title":"t",'
                           '"estimatedMonthlySavings":NaN}]}', encoding="utf-8")
    check_raises("json: NaN/Infinity constants rejected", SystemExit,
                 lambda: rr.main([str(nonstandard), "-o", str(nonstandard) + ".html"]))

    # Bundled example must be schema-clean (zero warnings).
    example = json.loads((ROOT / "examples" / "findings.example.json").read_text(encoding="utf-8"))
    check("validate: bundled example has no warnings", warns(example) == [])


def test_schema_sync() -> None:
    schema = json.loads((ROOT / "references" / "findings.schema.json").read_text(encoding="utf-8"))
    check("schema: valid JSON + draft-07", schema.get("$schema", "").endswith("draft-07/schema#"))
    props = schema["properties"]["findings"]["items"]["properties"]
    check("schema: severity enum == code", set(props["severity"]["enum"]) == set(rr.SEVERITIES))
    check("schema: pillar enum == code", set(props["pillar"]["enum"]) == rr.PILLARS)
    check("schema: confidence enum == code", set(props["confidence"]["enum"]) == set(rr.CONFIDENCES))
    check("schema: findings required", schema["properties"]["findings"]["items"]["required"] == ["id", "severity", "title"])


def test_multi_account() -> None:
    # ----- A) AssumeRole credential redaction (security-critical) -----
    # The real run_aliyun path runs; only the subprocess is faked, so the
    # redaction logic itself is exercised. The temp secret/token must NOT reach disk.
    secret, token = "TopSecretAKSecret999XYZ", "STS.FakeSessionToken888ABC"
    fake_stdout = json.dumps({"Credentials": {"AccessKeyId": "STS.AKID0001",
                                              "AccessKeySecret": secret, "SecurityToken": token,
                                              "Expiration": "2026-06-18T00:00:00Z"}})
    tmp = tempfile.mkdtemp(prefix="ali-ma-")
    col = ce.Collector(ce.parse_args(["--out", tmp, "--regions", "cn-hangzhou"]))
    orig = ce.subprocess.run
    ce.subprocess.run = lambda *a, **k: types.SimpleNamespace(returncode=0, stdout=fake_stdout, stderr="")
    try:
        creds = col._assume_role("1234567890123456", "ReadOnlyAuditRole")
    finally:
        ce.subprocess.run = orig
    check("assume: creds parsed for in-memory use", bool(creds) and creds["ALIBABA_CLOUD_ACCESS_KEY_SECRET"] == secret)
    saved = (pathlib.Path(tmp) / "raw/accounts/1234567890123456/_assume.json").read_text(encoding="utf-8")
    check("assume: temp secret NOT written to disk", secret not in saved and token not in saved)
    check("assume: saved record is redacted", "redacted: credential material" in saved)
    check("assume: command log carries no secret", secret not in json.dumps(col.commands))

    # ----- B) member iteration: skip master/self, gap on assume-fail & identity-mismatch -----
    tmp2 = tempfile.mkdtemp(prefix="ali-ma2-")
    col2 = ce.Collector(ce.parse_args(["--out", tmp2, "--regions", "cn-hangzhou", "--rd-assess-members"]))
    master_id = "1000000000000000"
    ok_id = "2001000000000001"
    assume_fail_id = "2002000000000002"
    mismatch_id = "2003000000000003"
    error_id = "2004000000000004"
    invited_id = "2005000000000005"
    transient_id = "2006000000000006"
    col2.save("raw/resourcedirectory/get.json",
              {"data": {"MasterAccountId": master_id, "RootFolderId": "r-1"}})
    col2.save("raw/identity/caller-identity.json", {"data": {"AccountId": master_id}})
    col2.save("raw/resourcedirectory/accounts.json", {"data": {"Accounts": {"Account": [
        {"AccountId": master_id, "Status": "CreateSuccess"},  # master -> skipped
        {"AccountId": ok_id, "Status": "CreateSuccess", "DisplayName": "ok"},
        {"AccountId": assume_fail_id, "Status": "CreateSuccess"},
        {"AccountId": mismatch_id, "Status": "CreateSuccess"},
        {"AccountId": error_id, "Status": "CreateSuccess"},
        {"AccountId": invited_id, "Status": "InviteSuccess"},
        {"AccountId": transient_id, "Status": "PromoteVerifying"},
    ]}}})
    col2._assume_role = lambda uid, role: (None if uid == assume_fail_id
                                           else {"ALIBABA_CLOUD_ACCESS_KEY_ID": "k",
                                                 "ALIBABA_CLOUD_ACCESS_KEY_SECRET": "s",
                                                 "ALIBABA_CLOUD_SECURITY_TOKEN": "t"})

    scopes_seen: list[str] = []

    def fake_run_aliyun(label, product, action, params=None, region=None, sensitive=False, expected_error=None):
        scopes_seen.append(col2._scope)
        if action == "GetCallerIdentity":
            uid = col2._scope.split("/")[-1] if col2._scope else master_id
            return {"AccountId": "9999999999999999" if uid == mismatch_id else uid}
        if col2._scope == f"accounts/{error_id}":
            raise RuntimeError("boom")  # unexpected error must NOT abort the whole scan
        return {}

    col2.run_aliyun = fake_run_aliyun  # type: ignore[method-assign]
    col2._collect_members()
    results = {a["accountId"]: a["result"] for a in col2.accounts}
    check("members: master/self excluded", master_id not in results)
    check("members: healthy member assessed", results.get(ok_id) == "assessed")
    check("members: assume failure -> not assessed", results.get(assume_fail_id) == "assume-failed")
    check("members: identity mismatch caught", results.get(mismatch_id) == "identity-mismatch")
    check("members: per-member error isolated (scan continues)", results.get(error_id) == "error")
    check("members: invited member assessed", results.get(invited_id) == "assessed")
    check("members: transient status is explicit gap", results.get(transient_id) == "skipped-status")
    reasons = {g.get("reason") for g in col2.coverage_gaps}
    check("members: failures recorded as coverage gaps",
          {"assume-failed", "identity-mismatch", "collect-error", "member-status"} <= reasons)
    # Healthy member collected under its own scope; assume-failed never entered a scope;
    # the scope is always reset to "" afterward (no cred/scope leakage between members).
    check("members: healthy member collected under account scope", f"accounts/{ok_id}" in scopes_seen)
    check("members: assume-failed member never scoped", f"accounts/{assume_fail_id}" not in scopes_seen)
    check("members: scope reset after iteration", col2._scope == "" and col2._cred_env is None)

    # ----- C) AssumeRole passes the action guard; writes still rejected -----
    check("guard: AssumeRole allowed", ce.is_allowed_action("AssumeRole"))
    check("guard: read-only check still rejects AssumeRole", not ce.is_read_only_action("AssumeRole"))
    check("guard: write action still blocked", not ce.is_allowed_action("DeleteInstance"))

    # ----- D) Control Policy attachments cover every folder AND account -----
    tmp3 = tempfile.mkdtemp(prefix="ali-cp-")
    col3 = ce.Collector(ce.parse_args(["--out", tmp3, "--regions", "cn-hangzhou", "--include-rd-members"]))
    col3.save("raw/resourcedirectory/accounts.json",
              {"data": {"Accounts": {"Account": [{"AccountId": "2001"}, {"AccountId": "2002"}]}}})
    col3._cp_targets = ["r-root", "fd-1"]
    seen_targets: list = []

    def fake3(label, product, action, params=None, region=None, sensitive=False, expected_error=None):
        if action == "ListControlPolicyAttachmentsForTarget":
            seen_targets.append(params.get("TargetId"))
        return {}

    col3.run_aliyun = fake3  # type: ignore[method-assign]
    col3._expand_control_policy_attachments()
    check("cp-attach: covers folders + accounts", set(seen_targets) == {"r-root", "fd-1", "2001", "2002"})

    # ----- E) secret scrubbing of saved text (exact-match, evidence-safe) -----
    colS = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(prefix="ali-scrub-")]))
    colS._cred_env = {"ALIBABA_CLOUD_ACCESS_KEY_SECRET": "SuperSecretValue12345",
                      "ALIBABA_CLOUD_SECURITY_TOKEN": "STS.TokTokTok99999"}
    check("scrub: active secret redacted", "SuperSecretValue12345" not in colS._scrub_secrets("e SuperSecretValue12345 x"))
    check("scrub: active token redacted", "STS.TokTokTok99999" not in colS._scrub_secrets("t STS.TokTokTok99999"))
    check("scrub: legit AccessKey ID untouched (not the exact secret)",
          colS._scrub_secrets("assessing AK LTAI5tAbcdefGH") == "assessing AK LTAI5tAbcdefGH")
    colNone = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(prefix="ali-scrub2-")]))
    check("scrub: no assumed creds -> text unchanged", colNone._scrub_secrets("LTAI5tKeepMe") == "LTAI5tKeepMe")

    # ----- F) nested MasterAccountId is handled (master excluded) -----
    colN = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(prefix="ali-master-"),
                                       "--regions", "cn-hangzhou", "--rd-assess-members"]))
    colN.save("raw/resourcedirectory/get.json", {"data": {"ResourceDirectory": {"MasterAccountId": "5000"}}})
    colN.save("raw/identity/caller-identity.json", {"data": {"AccountId": "5000"}})
    colN.save("raw/resourcedirectory/accounts.json",
              {"data": {"Accounts": {"Account": [{"AccountId": "5000", "Status": "CreateSuccess"}]}}})
    colN.run_aliyun = lambda *a, **k: {}  # type: ignore[method-assign]
    colN._assume_role = lambda uid, role: {"x": "y"}  # type: ignore[method-assign]
    colN._collect_members()
    check("master (nested MasterAccountId) excluded from member sweep", colN.accounts == [])

    colZero = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(prefix="ali-zero-members-"),
                                          "--regions", "cn-hangzhou", "--rd-assess-members"]))
    colZero.save("raw/resourcedirectory/get.json",
                 {"data": {"MasterAccountId": "5000000000000000"}})
    colZero.save("raw/identity/caller-identity.json",
                 {"data": {"AccountId": "5000000000000000"}})
    colZero.save("raw/resourcedirectory/accounts.json",
                 {"data": {"Accounts": {"Account": []}}})
    colZero._collect_members()
    check("members: zero-member directory is complete, not a coverage gap",
          colZero.accounts == [] and not colZero.coverage_gaps)

    # ----- G) accounts-index.json bridges collector -> report coverage -----
    tmpI = tempfile.mkdtemp(prefix="ali-idx-")
    colI = ce.Collector(ce.parse_args(["--out", tmpI, "--regions", "cn-hangzhou", "--rd-assess-members"]))
    colI.save("raw/identity/caller-identity.json", {"data": {"AccountId": "1000"}})
    colI.save("raw/resourcedirectory/accounts.json", {"data": {"Accounts": {"Account": [
        {"AccountId": "2001"}, {"AccountId": "2002"}, {"AccountId": "2003"}]}}})
    colI.accounts = [{"accountId": "2001", "result": "assessed"},
                     {"accountId": "2002", "result": "assume-failed"},
                     {"accountId": "2003", "result": "identity-mismatch"}]
    colI._finalize()
    idx = json.loads((pathlib.Path(tmpI) / "accounts-index.json").read_text(encoding="utf-8"))
    hint = idx["reportCoverageHint"]
    check("index: accountsTotal includes management + directory members", hint["accountsTotal"] == 4)
    check("index: assessed = management + assessed members", hint["accountsAssessed"] == 2)
    check("index: unassessed members listed", set(hint["unassessedAccounts"]) == {"2002", "2003"})

    # ----- H) permission-denied reads become coverage gaps (honesty) -----
    tmpP = tempfile.mkdtemp(prefix="ali-perm-")
    colP = ce.Collector(ce.parse_args(["--out", tmpP, "--regions", "cn-hangzhou"]))
    orig = ce.subprocess.run
    ce.subprocess.run = lambda *a, **k: types.SimpleNamespace(
        returncode=1, stdout="", stderr="Forbidden.RAM: You are not authorized")
    try:
        colP.run_aliyun("ecs/security-groups/cn-hangzhou", "ecs", "DescribeSecurityGroups")
        colP.run_aliyun("ecs/instances/cn-hangzhou", "ecs", "DescribeInstances")  # same scope
    finally:
        ce.subprocess.run = orig
    check("perm: denied reads counted per scope", colP._perm_denied.get("(management)") == 2)
    colP._finalize()
    pgaps = [g for g in colP.coverage_gaps if g.get("reason") == "permission-denied"]
    check("perm: one deduped coverage gap per scope", len(pgaps) == 1 and pgaps[0]["deniedReads"] == 2)
    mP = json.loads((pathlib.Path(tmpP) / "manifest.json").read_text(encoding="utf-8"))
    check("perm: coverageComplete=false when reads blocked", mP["coverageComplete"] is False)

    tmpE = tempfile.mkdtemp(prefix="ali-ene-")
    colE = ce.Collector(ce.parse_args(["--out", tmpE, "--regions", "cn-hangzhou"]))
    ce.subprocess.run = lambda *a, **k: types.SimpleNamespace(
        returncode=1, stdout="", stderr="EntityNotExist.Service: not enabled")
    try:
        colE.run_aliyun("config/rules/cn-hangzhou", "config", "ListConfigRules")
    finally:
        ce.subprocess.run = orig
    check("perm: EntityNotExist is NOT a permission gap (service simply off)", colE._perm_denied == {})

    # Any other failed read is unassessed and must return None rather than a
    # JSON-looking error payload that downstream code could misread as evidence.
    tmpF = tempfile.mkdtemp(prefix="ali-failclosed-")
    colF = ce.Collector(ce.parse_args(["--out", tmpF, "--regions", "cn-hangzhou"]))
    seen_cmd: list[str] = []
    ce.subprocess.run = lambda cmd, **k: (seen_cmd.extend(cmd), types.SimpleNamespace(
        returncode=1, stdout='{"Code":"InternalError"}', stderr="InternalError: backend failed"))[1]
    try:
        failed_data = colF.run_aliyun("ecs/instances/cn-hangzhou", "ecs", "DescribeInstances")
    finally:
        ce.subprocess.run = orig
    check("fail-closed: failed API returns None", failed_data is None)
    check("fail-closed: generic API failure is coverage gap",
          any(g.get("reason") == "api-error" for g in colF.coverage_gaps))
    check("deterministic output: every aliyun call requests JSON", "--output" in seen_cmd and "json" in seen_cmd)

    tmpZ = tempfile.mkdtemp(prefix="ali-empty-")
    colZ = ce.Collector(ce.parse_args(["--out", tmpZ, "--regions", "cn-hangzhou"]))
    ce.subprocess.run = lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="", stderr="")
    try:
        empty_data = colZ.run_aliyun("ecs/instances/cn-hangzhou", "ecs", "DescribeInstances")
    finally:
        ce.subprocess.run = orig
    check("fail-closed: empty success output returns None", empty_data is None)
    check("fail-closed: empty success output is coverage gap",
          any(g.get("reason") == "empty-json-output" for g in colZ.coverage_gaps))

    # DescribeInstances is unusual: the official contract allows an unauthorized
    # RAM identity to receive an empty list. DryRunOperation is the positive
    # authorization signal and must not itself be recorded as an API failure.
    tmpDP = tempfile.mkdtemp(prefix="ali-dryrun-probe-")
    colDP = ce.Collector(ce.parse_args(["--out", tmpDP, "--regions", "cn-hangzhou"]))
    ce.subprocess.run = lambda *a, **k: types.SimpleNamespace(
        returncode=255, stdout="", stderr="Code: DryRunOperation, Message: Request validation passed")
    try:
        colDP._probe_empty_ecs_inventory_permission("cn-hangzhou")
    finally:
        ce.subprocess.run = orig
    probe = json.loads(
        (pathlib.Path(tmpDP) / "raw/ecs/instances-permission-probe/cn-hangzhou.json").read_text())
    check("ecs auth probe: DryRunOperation is expected success",
          probe["ok"] is True and "expectedError" in probe)
    check("ecs auth probe: expected success creates no error/gap",
          colDP.errors == [] and colDP.coverage_gaps == [])
    tmpO = tempfile.mkdtemp(prefix="ali-oserror-")
    colO = ce.Collector(ce.parse_args(["--out", tmpO, "--regions", "cn-hangzhou"]))
    ce.subprocess.run = lambda *a, **k: (_ for _ in ()).throw(OSError("exec format"))
    try:
        os_error_data = colO.run_aliyun("ecs/instances/cn-hangzhou", "ecs", "DescribeInstances")
    finally:
        ce.subprocess.run = orig
    check("fail-closed: OS execution error returns None + coverage gap",
          os_error_data is None
          and any(g.get("reason") == "cli-execution-error" for g in colO.coverage_gaps))

    check("coverage: banner caps long unassessed list", "slice(0,12)" in rr._TEMPLATE and "…他" in rr._TEMPLATE)

    # ----- J) public-DB detection: RDS/Redis IP whitelist expansion -----
    colDB = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(prefix="ali-db-"), "--regions", "cn-hangzhou"]))
    seen_db: list = []
    colDB.run_aliyun = lambda label, product, action, params=None, region=None, sensitive=False: (  # type: ignore[method-assign]
        seen_db.append((action, dict(params or {}))), {})[1]
    colDB._expand_db_whitelists("cn-hangzhou", [{"DBInstanceId": "rm-abc"}, {"DBInstanceId": "rm-def"}], "rds")
    colDB._expand_db_whitelists("cn-hangzhou", [{"InstanceId": "r-xyz"}], "redis")
    rds_ids = [p["DBInstanceId"] for a, p in seen_db if a == "DescribeDBInstanceIPArrayList"]
    redis_ids = [p["InstanceId"] for a, p in seen_db if a == "DescribeSecurityIps"]
    rds_tde = [p["DBInstanceId"] for a, p in seen_db if a == "DescribeDBInstanceTDE"]
    check("db-exposure: RDS IP whitelist fetched per instance", rds_ids == ["rm-abc", "rm-def"])
    check("db-exposure: Redis whitelist fetched per instance", redis_ids == ["r-xyz"])
    check("db-encryption: RDS TDE status fetched per instance (not Redis)",
          rds_tde == ["rm-abc", "rm-def"] and not any(a == "DescribeDBInstanceTDE" for a, _ in seen_db if _.get("InstanceId")))
    colDB2 = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(), "--regions", "cn-hangzhou", "--max-db-instances", "1"]))
    colDB2.run_aliyun = lambda *a, **k: {}  # type: ignore[method-assign]
    colDB2._expand_db_whitelists("cn-hangzhou", [{"DBInstanceId": "rm-1"}, {"DBInstanceId": "rm-2"}], "rds")
    check("db-exposure: instance-limit truncation -> coverage gap",
          any(g.get("reason") == "db-instance-limit" for g in colDB2.coverage_gaps))
    colDB3 = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(), "--regions", "cn-hangzhou"]))
    skipped: list = []
    colDB3.run_aliyun = lambda *a, **k: skipped.append(a) or {}  # type: ignore[method-assign]
    colDB3._expand_db_whitelists("cn-hangzhou", [{"DBInstanceId": "-evil"}], "rds")
    check("db-exposure: unsafe instance id skipped", skipped == [])
    check("image-exposure: DescribeImages(self) collected (IsPublic/IsSelfShared)",
          any(s["action"] == "DescribeImages" and s.get("params", {}).get("ImageOwnerAlias") == "self"
              for s in ce.REGIONAL_STEPS))

    # ----- K) cost-candidates auto-surfacing (idle EIPs / unattached disks) -----
    tmpC = tempfile.mkdtemp(prefix="ali-cost-")
    colC = ce.Collector(ce.parse_args(["--out", tmpC, "--regions", "cn-hangzhou"]))
    colC.save("raw/vpc/eip-addresses/cn-hangzhou.json", {"data": {"EipAddresses": {"EipAddress": [
        {"Status": "Available"}, {"Status": "InUse"}, {"Status": "Available"}]}}})
    colC.save("raw/ecs/disks/cn-hangzhou.json", {"data": {"Disks": {"Disk": [
        {"Status": "Available"}, {"Status": "In_use"}]}}})
    colC._write_cost_candidates()
    cc = json.loads((pathlib.Path(tmpC) / "cost-candidates.json").read_text(encoding="utf-8"))
    check("cost-candidates: idle EIPs counted (Available only)", cc["totals"]["idleEips"] == 2)
    check("cost-candidates: unattached disks counted (Available only)", cc["totals"]["unattachedDisks"] == 1)

    # Member-account cost evidence is included in the same rollup.
    colC.accounts = [{"accountId": "2233445566778899", "result": "assessed", "displayName": "member"}]
    colC.save("raw/accounts/2233445566778899/vpc/eip-addresses/cn-hangzhou.json",
              {"data": {"EipAddresses": {"EipAddress": [{"Status": "Available"}]}}})
    colC.save("raw/accounts/2233445566778899/ecs/disks/cn-hangzhou.json",
              {"data": {"Disks": {"Disk": [{"Status": "Available"}, {"Status": "Available"}]}}})
    colC.save("raw/accounts/2233445566778899/ecs/instances/cn-hangzhou.json",
              {"data": {"Instances": {"Instance": [
                  {"Status": "Stopped", "InstanceChargeType": "PostPaid", "StoppedMode": "KeepCharging"}]}}})
    colC._write_cost_candidates()
    cc2 = json.loads((pathlib.Path(tmpC) / "cost-candidates.json").read_text(encoding="utf-8"))
    check("cost-candidates: member evidence included",
          cc2["totals"] == {"idleEips": 3, "unattachedDisks": 3, "stoppedBilledEcs": 1}
          and len(cc2["byScope"]) == 2
          and cc2["byScope"][1]["totals"]["stoppedBilledEcs"] == 1)

    # Stopped-but-billed ECS is surfaced as a review candidate, not assumed waste.
    check("cost: PrePaid stopped is billed",
          ce._is_stopped_billed_ecs({"Status": "Stopped", "InstanceChargeType": "PrePaid"}))
    check("cost: PAYG KeepCharging stopped is billed",
          ce._is_stopped_billed_ecs({"Status": "Stopped", "InstanceChargeType": "PostPaid", "StoppedMode": "KeepCharging"}))
    check("cost: PAYG economical-mode stopped is NOT billed",
          not ce._is_stopped_billed_ecs({"Status": "Stopped", "InstanceChargeType": "PostPaid", "StoppedMode": "StopCharging"}))
    check("cost: running instance is not flagged",
          not ce._is_stopped_billed_ecs({"Status": "Running", "InstanceChargeType": "PrePaid"}))
    tmpE = tempfile.mkdtemp(prefix="ali-ecs-")
    colE2 = ce.Collector(ce.parse_args(["--out", tmpE, "--regions", "cn-hangzhou"]))
    colE2.save("raw/ecs/instances/cn-hangzhou.json", {"data": {"Instances": {"Instance": [
        {"Status": "Stopped", "InstanceChargeType": "PrePaid"},
        {"Status": "Stopped", "InstanceChargeType": "PostPaid", "StoppedMode": "KeepCharging"},
        {"Status": "Stopped", "InstanceChargeType": "PostPaid", "StoppedMode": "StopCharging"},
        {"Status": "Running", "InstanceChargeType": "PrePaid"}]}}})
    colE2._write_cost_candidates()
    ccE = json.loads((pathlib.Path(tmpE) / "cost-candidates.json").read_text(encoding="utf-8"))
    check("cost-candidates: stopped-but-billed ECS counted (2 of 4)", ccE["totals"]["stoppedBilledEcs"] == 2)

    # Reusing an output directory must replace, not preserve, old candidates.
    tmpZero = tempfile.mkdtemp(prefix="ali-cost-zero-")
    pathlib.Path(tmpZero, "cost-candidates.json").write_text(
        json.dumps({"totals": {"idleEips": 99}}), encoding="utf-8")
    colZero = ce.Collector(ce.parse_args(["--out", tmpZero, "--regions", "cn-hangzhou"]))
    colZero._write_cost_candidates()
    ccZero = json.loads((pathlib.Path(tmpZero) / "cost-candidates.json").read_text(encoding="utf-8"))
    check("cost-candidates: zero run overwrites stale artifact",
          ccZero["totals"] == {"idleEips": 0, "unattachedDisks": 0, "stoppedBilledEcs": 0}
          and ccZero["byRegion"] == {} and ccZero["byScope"] == [])

    # ----- I) cross-account rollup (widespread misconfig view) -----
    tmpl = rr._TEMPLATE
    check("rollup: renderer + panel present", "function renderRollup" in tmpl and 'id="rollupPanel"' in tmpl)
    check("rollup: findingType in search + CSV", "f.findingType" in tmpl and '["findingType","FindingType"]' in tmpl)
    ft, wft = rr.normalize({"findings": [
        {"id": "A", "severity": "Critical", "title": "t", "account": "1111111111111111", "findingType": "oss-public"},
        {"id": "B", "severity": "High", "title": "t", "account": "2222222222222222", "findingType": "oss-public"},
        {"id": "C", "severity": "Low", "title": "t", "account": "2222222222222222", "findingType": "sg-open"}]})
    check("rollup: findingType passes validation", wft == [])
    _, wftb = rr.normalize({"findings": [{"id": "A", "severity": "High", "title": "t", "findingType": 5}]})
    check("rollup: non-string findingType warns", any("findingType" in x for x in wftb))
    # Replicate the grouping logic to assert "oss-public spans 2 accounts".
    groups: dict = {}
    for f in ft["findings"]:
        k = f.get("findingType")
        if not k:
            continue
        groups.setdefault(k, set()).add(f.get("account"))
    check("rollup: oss-public spans 2 accounts", len(groups["oss-public"]) == 2)
    check("rollup: sg-open spans 1 account", len(groups["sg-open"]) == 1)

    # ----- J) cost savings quantification (business impact) -----
    check("cost: banner renderer + element present", "function renderCostBanner" in tmpl and 'id="costBanner"' in tmpl)
    check("cost: CSV column present", '["estimatedMonthlySavings","EstMonthlySavings"]' in tmpl)
    cs, wcs = rr.normalize({"report": {"currency": "¥"}, "findings": [
        {"id": "A", "severity": "Medium", "title": "t", "estimatedMonthlySavings": 45000},
        {"id": "B", "severity": "Low", "title": "t", "estimatedMonthlySavings": 12000}]})
    check("cost: numeric savings pass validation", wcs == [])
    check("cost: savings total", sum(f.get("estimatedMonthlySavings", 0) for f in cs["findings"]) == 57000)
    _, wcsb = rr.normalize({"findings": [{"id": "A", "severity": "Low", "title": "t", "estimatedMonthlySavings": "lots"}]})
    check("cost: non-number savings warns", any("estimatedMonthlySavings" in x for x in wcsb))
    csn, wcsn = rr.normalize({"findings": [
        {"id": "A", "severity": "Low", "title": "t", "estimatedMonthlySavings": -1}]})
    check("cost: negative savings warns + is removed",
          any("estimatedMonthlySavings" in x for x in wcsn)
          and "estimatedMonthlySavings" not in csn["findings"][0])
    _, wcsf = rr.normalize({"findings": [
        {"id": "A", "severity": "Low", "title": "t", "estimatedMonthlySavings": float("inf")}]})
    check("cost: non-finite savings warns", any("estimatedMonthlySavings" in x for x in wcsf))


def test_deploy_templates() -> None:
    tp = json.loads((ROOT / "deploy" / "trust-policy.json").read_text(encoding="utf-8"))
    st = tp["Statement"][0]
    check("deploy: trust policy allows sts:AssumeRole only",
          st["Action"] == "sts:AssumeRole" and st["Effect"] == "Allow")
    check("deploy: trust policy parameterizes the assessment account",
          "ASSESSMENT_ACCOUNT_UID" in json.dumps(tp))
    tf = (ROOT / "deploy" / "assessment-role.tf").read_text(encoding="utf-8")
    check("deploy: role attaches ReadOnlyAccess (System)",
          "ReadOnlyAccess" in tf and 'policy_type = "System"' in tf)
    check("deploy: role grants NO Administrator/write policy", "AdministratorAccess" not in tf)
    check("deploy: role name is configurable (matches --assume-role-name)", "role_name" in tf)
    check("deploy: variables validate UID/principal/role names", tf.count("validation {") >= 3)
    check("deploy: destroy is not forceful by default", "force                = true" not in tf)
    check("deploy: current non-deprecated provider attributes",
          "assume_role_policy_document" in tf
          and "alicloud_ram_role.assessment.role_name" in tf
          and "\n  name                 = var.role_name" not in tf)


def test_robustness() -> None:
    check("_as_list: dict -> [dict]", ce._as_list({"a": 1}) == [{"a": 1}])
    check("_as_list: list passthrough", ce._as_list([1, 2]) == [1, 2])
    check("_as_list: scalar/None -> []",
          ce._as_list(None) == [] and ce._as_list("x") == [] and ce._as_list(5) == [])

    # A single item returned as a BARE OBJECT must be wrapped, not dropped/crashed.
    colF, _ = _fake_collector(tempfile.mkdtemp(prefix="ali-fuzz-"), [{"Users": {"User": {"UserName": "solo"}}}])
    merged = colF._collect_list("ram/users", "ram", "ListUsers", None, ("Users", "User"))
    check("paginate: single-item-as-dict wrapped (not missed)", merged == [{"UserName": "solo"}])

    # Weird pagination field types must degrade to "no more pages", not crash.
    check("next: junk TotalCount/PageSize/PageNumber -> None",
          ce._next_page_params({"TotalCount": "NaN", "PageSize": [], "PageNumber": None}, {}) is None)
    check("normalize: malformed relatedTo object does not crash",
          any("relatedTo" in w for w in rr.normalize({"findings": [
              {"id": "A", "severity": "High", "title": "t", "relatedTo": [{}]}]})[1]))

    # Regression: _expand_ram_users on a single-user-as-dict used to crash on
    # `users[:max]` (slicing a dict). It must now process the user.
    tmp = tempfile.mkdtemp(prefix="ali-fuzz2-")
    colU = ce.Collector(ce.parse_args(["--out", tmp, "--include-ram-user-detail"]))
    colU.save("raw/ram/users.json", {"data": {"Users": {"User": {"UserName": "solo"}}}})
    seen: list = []
    colU.run_aliyun = lambda label, *a, **k: (seen.append(label), {})[1]  # type: ignore[method-assign]
    colU._expand_ram_users()  # must not raise
    check("expand_ram_users: single-user-as-dict handled (no crash)", any("solo" in s for s in seen))

    # Regression: folder recursion on a single-folder-as-dict must not crash.
    colD = ce.Collector(ce.parse_args(["--out", tempfile.mkdtemp(prefix="ali-fuzz3-"), "--include-rd-members"]))
    colD.save("raw/resourcedirectory/get.json", {"data": {"RootFolderId": "r-1"}})
    colD.run_aliyun = lambda *a, **k: {"Folders": {"Folder": {"FolderId": "fd-9"}}}  # type: ignore[method-assign]
    colD._expand_resource_directory()  # must not raise (iterating a dict-as-list)
    check("expand_resource_directory: single-folder-as-dict handled", "fd-9" in colD._cp_targets or "r-1" in colD._cp_targets)


def _triage_fixture(root: pathlib.Path) -> None:
    """A synthetic evidence tree containing every dangerous pattern the triage
    engine must catch, plus clean resources it must NOT flag."""
    raw = root / "raw"

    def rpc(label: str, data, scope: str = "") -> None:
        parts = (scope + "/" + label if scope else label).split("/")
        path = raw.joinpath(*parts[:-1], parts[-1] + ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"label": label, "ok": True, "data": data}), encoding="utf-8")

    def oss(label: str, stdout: str, scope: str = "") -> None:
        parts = (scope + "/" + label if scope else label).split("/")
        path = raw.joinpath(*parts[:-1], parts[-1] + ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"label": label, "ok": True, "stdout": stdout}), encoding="utf-8")

    rpc("identity/caller-identity", {"AccountId": "1234567890123456", "Arn": "acs:ram::1234567890123456:user/ro"})
    # OSS: account BPA OFF; prod-assets public-read-write (Critical), internal
    # private (clean), web-static private + anon-read policy (High), and
    # bpa-guarded public-read-write bucket whose OWN bucket-BPA is ON (-> High,
    # latent not live). Account-level BPA record present and disabled.
    oss("oss/public-access-block", json.dumps({"PublicAccessBlockConfiguration": {"BlockPublicAccess": False}}))
    oss("oss/stat/prod-assets", "Bucket: prod-assets\nACL: public-read-write\n")
    # World-writable bucket with versioning NOT enabled -> unrecoverable (Round D).
    oss("oss/versioning/prod-assets", json.dumps({"VersioningConfiguration": {"Status": "Suspended"}}))
    # ...and access logging disabled -> exfiltration untraceable (Round G).
    oss("oss/logging/prod-assets", json.dumps({"BucketLoggingStatus": {}}))
    oss("oss/stat/internal-data", "Bucket: internal-data\nACL: private\n")
    oss("oss/stat/web-static", "Bucket: web-static\nACL: private\n")
    oss("oss/policy/web-static", json.dumps({"Statement": [{
        "Effect": "Allow", "Principal": ["*"], "Action": ["oss:GetObject"]}]}))
    oss("oss/stat/bpa-guarded", "Bucket: bpa-guarded\nACL: public-read-write\n")
    oss("oss/public-access-block/bpa-guarded",
        json.dumps({"PublicAccessBlockConfiguration": {"BlockPublicAccess": True}}))
    # Security groups × reachability:
    #   sg-open22   SSH world-open, attached to a PUBLIC-IP instance -> Critical
    #   sg-allports all ports open, attached to a private-only instance -> High
    #   sg-db3306   MySQL open, attached to NOTHING (proven) -> Medium
    #   sg-web      443 only -> Low regardless
    #   sg-private  10.0.0.0/8 only -> must NOT be flagged
    #   cn-hangzhou sg-nocheck: SSH open, NO instance inventory -> stays High (fail closed)
    rpc("ecs/sg-attribute/ap-southeast-1/sg-open22", {"Permissions": {"Permission": [
        {"Direction": "ingress", "Policy": "Accept", "IpProtocol": "TCP",
         "PortRange": "22/22", "SourceCidrIp": "0.0.0.0/0"}]}})
    rpc("ecs/sg-attribute/ap-southeast-1/sg-allports", {"Permissions": {"Permission": [
        {"Direction": "ingress", "Policy": "Accept", "IpProtocol": "ALL",
         "PortRange": "-1/-1", "SourceCidrIp": "0.0.0.0/0"}]}})
    rpc("ecs/sg-attribute/ap-southeast-1/sg-db3306", {"Permissions": {"Permission": [
        {"Direction": "ingress", "Policy": "Accept", "IpProtocol": "TCP",
         "PortRange": "3306/3306", "SourceCidrIp": "0.0.0.0/0"}]}})
    rpc("ecs/sg-attribute/ap-southeast-1/sg-web", {"Permissions": {"Permission": [
        {"Direction": "ingress", "Policy": "Accept", "IpProtocol": "TCP",
         "PortRange": "443/443", "SourceCidrIp": "0.0.0.0/0"}]}})
    rpc("ecs/sg-attribute/ap-southeast-1/sg-private", {"Permissions": {"Permission": [
        {"Direction": "ingress", "Policy": "Accept", "IpProtocol": "TCP",
         "PortRange": "22/22", "SourceCidrIp": "10.0.0.0/8"}]}})
    rpc("ecs/sg-attribute/cn-hangzhou/sg-nocheck", {"Permissions": {"Permission": [
        {"Direction": "ingress", "Policy": "Accept", "IpProtocol": "TCP",
         "PortRange": "22/22", "SourceCidrIp": "0.0.0.0/0"}]}})
    rpc("ecs/instances/ap-southeast-1", {"Instances": {"Instance": [
        {"InstanceId": "i-pub", "InstanceName": "bastion",
         "PublicIpAddress": {"IpAddress": ["47.88.1.2"]},
         "SecurityGroupIds": {"SecurityGroupId": ["sg-open22", "sg-web"]}},
        {"InstanceId": "i-priv", "InstanceName": "worker",
         "PublicIpAddress": {"IpAddress": []},
         "SecurityGroupIds": {"SecurityGroupId": ["sg-allports"]}},
    ]}})
    # Custom images: public (High), cross-account shared (Medium), private (clean).
    rpc("ecs/images/ap-southeast-1", {"Images": {"Image": [
        {"ImageId": "m-pub", "ImageName": "golden-app", "IsPublic": True},
        {"ImageId": "m-shared", "ImageName": "partner", "IsPublic": False, "IsSelfShared": True},
        {"ImageId": "m-priv", "ImageName": "internal", "IsPublic": False}]}})
    # Load balancers: one internet-facing (Low; feeds AP-2 link), one intranet.
    rpc("slb/load-balancers/ap-southeast-1", {"LoadBalancers": {"LoadBalancer": [
        {"LoadBalancerId": "lb-1", "AddressType": "internet"},
        {"LoadBalancerId": "lb-2", "AddressType": "intranet"}]}})
    # Disks: two unencrypted (Medium, aggregated), one encrypted (clean).
    rpc("ecs/disks/ap-southeast-1", {"Disks": {"Disk": [
        {"DiskId": "d-1", "Encrypted": False}, {"DiskId": "d-2", "Encrypted": False},
        {"DiskId": "d-enc", "Encrypted": True}]}})
    # KMS: one CMK pending deletion, one symmetric with rotation off, one clean
    # (rotation on), one EXTERNAL-origin (rotation N/A -> must NOT be flagged).
    rpc("kms/key/ap-southeast-1/k-del", {"KeyMetadata": {"KeyId": "k-del", "KeyState": "PendingDeletion"}})
    rpc("kms/key/ap-southeast-1/k-norot", {"KeyMetadata": {
        "KeyId": "k-norot", "KeyState": "Enabled", "AutomaticRotation": "Disabled",
        "KeyUsage": "ENCRYPT/DECRYPT", "Origin": "Aliyun_KMS"}})
    rpc("kms/key/ap-southeast-1/k-ok", {"KeyMetadata": {
        "KeyId": "k-ok", "KeyState": "Enabled", "AutomaticRotation": "Enabled",
        "KeyUsage": "ENCRYPT/DECRYPT", "Origin": "Aliyun_KMS"}})
    rpc("kms/key/ap-southeast-1/k-ext", {"KeyMetadata": {
        "KeyId": "k-ext", "KeyState": "Enabled", "AutomaticRotation": "Disabled",
        "KeyUsage": "ENCRYPT/DECRYPT", "Origin": "EXTERNAL"}})
    # Resource Directory enabled but NO delegated administrator (Medium).
    rpc("resourcedirectory/get", {"ResourceDirectory": {
        "ResourceDirectoryId": "rd-abc", "MasterAccountId": "1234567890123456",
        "RootFolderId": "r-1"}})
    rpc("resourcedirectory/delegated-admins", {"Accounts": {"Account": []}})
    # Cloud Config: read OK but zero rules (Medium) + no account-group aggregator.
    rpc("config/rules/ap-southeast-1", {"ConfigRules": {"ConfigRuleList": []}})
    rpc("config/aggregators", {"AggregatorsResult": {"Aggregators": []}})
    # Databases: RDS open whitelist (Internet endpoint) + TDE disabled; RDS open
    # whitelist but intranet-only endpoint (-> High); safe RDS (clean);
    # Redis open + password-free (免密); Redis password-free but scoped whitelist.
    rpc("rds/db-instances/ap-southeast-1", {"Items": {"DBInstance": [
        {"DBInstanceId": "rm-prod1", "DBInstanceNetType": "Internet"},
        {"DBInstanceId": "rm-intra", "DBInstanceNetType": "Intranet"},
        {"DBInstanceId": "rm-safe", "DBInstanceNetType": "Intranet"}]}})
    rpc("rds/ip-whitelist/ap-southeast-1/rm-prod1", {"Items": {"DBInstanceIPArray": [
        {"DBInstanceIPArrayName": "default", "SecurityIPList": "0.0.0.0/0"}]}})
    rpc("rds/tde/ap-southeast-1/rm-prod1", {"TDEStatus": "Disabled"})
    rpc("rds/ip-whitelist/ap-southeast-1/rm-intra", {"Items": {"DBInstanceIPArray": [
        {"DBInstanceIPArrayName": "default", "SecurityIPList": "0.0.0.0/0"}]}})
    rpc("rds/ip-whitelist/ap-southeast-1/rm-safe", {"Items": {"DBInstanceIPArray": [
        {"DBInstanceIPArrayName": "default", "SecurityIPList": "10.1.2.0/24"}]}})
    rpc("redis/instances/ap-southeast-1", {"Instances": {"KVStoreInstance": [
        {"InstanceId": "r-cache1", "VpcAuthMode": "Close"},
        {"InstanceId": "r-cache2", "VpcAuthMode": "Close"}]}})
    rpc("redis/security-ips/ap-southeast-1/r-cache1", {"SecurityIpGroups": {"SecurityIpGroup": [
        {"SecurityIpList": "0.0.0.0/0"}]}})
    rpc("redis/security-ips/ap-southeast-1/r-cache2", {"SecurityIpGroups": {"SecurityIpGroup": [
        {"SecurityIpList": "10.0.0.0/8"}]}})
    # Identity + audit + guardrails.
    rpc("ram/account-security-practice", {"AccountSecurityPracticeInfo": {
        "AccountSecurityPracticeUserInfo": {"RootWithAccessKey": 1, "BindMfa": False,
                                            "SubUserWithUnusedAccessKey": 3}}})
    rpc("ram/account-mfa-info", {"IsMFAEnable": False})
    # RAM users: alice = admin, no MFA, stale AK (AP-3); bob = admin WITH MFA
    # (clean); carol = non-admin with stale AK (rotation only).
    rpc("ram/users", {"Users": {"User": [
        {"UserName": "alice"}, {"UserName": "bob"}, {"UserName": "carol"}]}})
    rpc("ram/virtual-mfa-devices", {"VirtualMFADevices": {"VirtualMFADevice": [
        {"User": {"UserName": "bob"}}]}})
    rpc("ram/policies-for-user/alice", {"Policies": {"Policy": [
        {"PolicyName": "AdministratorAccess", "PolicyType": "System"}]}})
    rpc("ram/policies-for-user/bob", {"Policies": {"Policy": [
        {"PolicyName": "AdministratorAccess", "PolicyType": "System"}]}})
    rpc("ram/policies-for-user/carol", {"Policies": {"Policy": [
        {"PolicyName": "AliyunOSSReadOnlyAccess", "PolicyType": "System"}]}})
    rpc("ram/access-keys/alice", {"AccessKeys": {"AccessKey": [
        {"AccessKeyId": "LTAI-a", "Status": "Active", "CreateDate": "2020-01-01T00:00:00Z"}]}})
    rpc("ram/access-keys/bob", {"AccessKeys": {"AccessKey": []}})
    rpc("ram/access-keys/carol", {"AccessKeys": {"AccessKey": [
        {"AccessKeyId": "LTAI-c", "Status": "Active", "CreateDate": "2021-06-15T00:00:00Z"}]}})
    # RAM roles (CIEM / attack path). Trust doc is a JSON string, as the API returns.
    def trust(principal):
        return json.dumps({"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                          "Principal": principal}], "Version": "1"})
    rpc("ram/roles", {"Roles": {"Role": [
        {"RoleName": "r-anyone", "AssumeRolePolicyDocument": trust({"RAM": ["*"]})},
        {"RoleName": "r-anyone-scoped", "AssumeRolePolicyDocument": trust({"RAM": ["*"]})},
        {"RoleName": "r-ecs-admin", "AssumeRolePolicyDocument": trust({"Service": ["ecs.aliyuncs.com"]})},
        {"RoleName": "r-ecs-broad", "AssumeRolePolicyDocument": trust({"Service": ["ecs.aliyuncs.com"]})},
        {"RoleName": "r-ext", "AssumeRolePolicyDocument": trust({"RAM": ["acs:ram::9999888877776666:root"]})},
        {"RoleName": "r-clean", "AssumeRolePolicyDocument": trust({"Service": ["ecs.aliyuncs.com"]})}]}})
    rpc("ram/policies-for-role/r-anyone-scoped", {"Policies": {"Policy": [
        {"PolicyName": "AliyunECSReadOnlyAccess", "PolicyType": "System"}]}})
    rpc("ram/policies-for-role/r-ecs-admin", {"Policies": {"Policy": [
        {"PolicyName": "AdministratorAccess", "PolicyType": "System"}]}})
    rpc("ram/policies-for-role/r-ecs-broad", {"Policies": {"Policy": [
        {"PolicyName": "AliyunOSSFullAccess", "PolicyType": "System"}]}})
    rpc("ram/policies-for-role/r-clean", {"Policies": {"Policy": [
        {"PolicyName": "AliyunOSSReadOnlyAccess", "PolicyType": "System"}]}})
    # Custom policies: one wildcard-admin (High), one scoped (clean).
    rpc("ram/policies-custom", {"Policies": {"Policy": [
        {"PolicyName": "shadow-admin"}, {"PolicyName": "scoped-oss"}]}})
    rpc("ram/policy-doc/shadow-admin", {"DefaultPolicyVersion": {"PolicyDocument": json.dumps(
        {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}], "Version": "1"})}})
    rpc("ram/policy-doc/scoped-oss", {"DefaultPolicyVersion": {"PolicyDocument": json.dumps(
        {"Statement": [{"Effect": "Allow", "Action": ["oss:GetObject"],
                        "Resource": ["acs:oss:*:*:mybucket/*"]}], "Version": "1"})}})
    # RAM groups (CIEM blast-radius): one admin group (High), one broad *FullAccess
    # group (Medium), one scoped group (clean / not flagged).
    rpc("ram/groups", {"Groups": {"Group": [
        {"GroupName": "g-admins"}, {"GroupName": "g-storage"}, {"GroupName": "g-readers"}]}})
    rpc("ram/policies-for-group/g-admins", {"Policies": {"Policy": [
        {"PolicyName": "AdministratorAccess", "PolicyType": "System"}]}})
    rpc("ram/policies-for-group/g-storage", {"Policies": {"Policy": [
        {"PolicyName": "AliyunOSSFullAccess", "PolicyType": "System"}]}})
    rpc("ram/policies-for-group/g-readers", {"Policies": {"Policy": [
        {"PolicyName": "AliyunECSReadOnlyAccess", "PolicyType": "System"}]}})
    # Admin-group membership (AP-3 via group): bob has virtual MFA (protected),
    # dave/erin do not -> 2 single-factor admins reachable only through the group.
    rpc("ram/users-for-group/g-admins", {"Users": {"User": [
        {"UserName": "bob"}, {"UserName": "dave"}, {"UserName": "erin"}]}})
    rpc("ram/users-for-group/g-storage", {"Users": {"User": [{"UserName": "dave"}]}})
    rpc("ram/password-policy", {"PasswordPolicy": {"MinimumPasswordLength": 6}})
    rpc("ram/security-preference", {"SecurityPreference": {
        "LoginProfilePreference": {"EnforceMFAForLogin": False}}})
    rpc("actiontrail/trails/ap-southeast-1", {"TrailList": []})
    rpc("resourcedirectory/control-policy-enablement", {"EnablementStatus": "Disabled"})
    # A member account with its own public bucket (multi-account attribution).
    oss("oss/stat/member-open", "Bucket: member-open\nACL: public-read\n", scope="accounts/2233445566778899")

    (root / "manifest.json").write_text(json.dumps({
        "partition": "international", "regions": ["ap-southeast-1", "cn-hangzhou"],
        "assessedAccountId": "1234567890123456", "multiAccount": True,
        "advisories": ["caller principal appears to be ROOT (主账号). Use a read-only RAM user/role."],
        "coverageGaps": [
            {"label": "ecs/sg-attribute", "region": "ap-southeast-1", "reason": "sg-attr-limit",
             "detail": "120 SGs; first 100 expanded", "scope": "(management)"},
            {"label": "(management)/permissions", "reason": "permission-denied",
             "deniedReads": 3, "detail": "3 reads denied", "scope": "(management)"},
        ],
    }), encoding="utf-8")
    (root / "accounts-index.json").write_text(json.dumps({
        "assessedAccountId": "1234567890123456",
        "members": [{"accountId": "2233445566778899", "result": "assessed"},
                    {"accountId": "9988776655443322", "result": "assume-failed"}],
        "reportCoverageHint": {"accountsTotal": 3, "accountsAssessed": 2,
                               "unassessedAccounts": ["9988776655443322"]},
    }), encoding="utf-8")
    (root / "cost-candidates.json").write_text(json.dumps({
        "totals": {"idleEips": 4, "unattachedDisks": 2, "stoppedBilledEcs": 1},
        "byScope": [{"scope": "management/current account"}],
    }), encoding="utf-8")


def test_triage() -> None:
    root = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-"))
    _triage_fixture(root)
    doc = tf.build_findings(root)
    findings = doc["findings"]
    by_type = {}
    for f in findings:
        by_type.setdefault(f.get("findingType"), []).append(f)

    def sev(finding_type):
        return [f["severity"] for f in by_type.get(finding_type, [])]

    def sg_sev(sg_name):
        return [f["severity"] for f in by_type.get("sg-open-ingress", []) if sg_name in f["title"]]

    # The genuinely-dangerous patterns must be found, at the right severity.
    check("triage: OSS public-read-write (BPA off) -> Critical",
          any("prod-assets" in f["title"] and f["severity"] == "Critical"
              for f in by_type.get("oss-public-write", [])))
    check("triage: OSS public-read-write but bucket-BPA on -> High (latent, not live)",
          any("bpa-guarded" in f["title"] and f["severity"] == "High"
              for f in by_type.get("oss-public-write", [])))
    check("triage: anonymous bucket-policy read -> High", sev("oss-anonymous-policy-read") == ["High"])
    check("triage: world-writable bucket w/o versioning -> Medium, linked to exposure",
          sev("oss-public-write-no-versioning") == ["Medium"]
          and any(by_type["oss-public-write"][0]["id"] in f.get("relatedTo", [])
                  for f in by_type["oss-public-write-no-versioning"]))
    check("triage: public bucket without access logging -> Low, linked to exposure",
          "Low" in sev("oss-public-no-logging")
          and any(f.get("relatedTo") for f in by_type["oss-public-no-logging"]))
    # Reachability correlation (attack-paths.md AP-1):
    check("triage: SG SSH open + public-IP instance -> escalated Critical",
          sg_sev("sg-open22") == ["Critical"])
    check("triage: SG all-ports on private-only instance -> High (not blanket Critical)",
          sg_sev("sg-allports") == ["High"])
    check("triage: SG DB port proven-unattached -> Medium (de-noised)",
          sg_sev("sg-db3306") == ["Medium"])
    check("triage: SG web-only 0.0.0.0/0 -> Low even on public instance",
          sg_sev("sg-web") == ["Low"])
    check("triage: SG without instance inventory -> stays High (fail closed)",
          sg_sev("sg-nocheck") == ["High"])
    check("triage: unknown-inventory SG carries Medium confidence",
          all(f.get("confidence") == "Medium"
              for f in by_type["sg-open-ingress"] if "sg-nocheck" in f["title"]))
    # Databases: endpoint-aware severity + 免密 correlation.
    check("triage: RDS 0.0.0.0/0 + Internet endpoint -> Critical/High-conf",
          any("rm-prod1" in f["title"] and f["severity"] == "Critical" and f["confidence"] == "High"
              for f in by_type.get("db-whitelist-open", [])))
    check("triage: RDS 0.0.0.0/0 but intranet-only endpoint -> High",
          any("rm-intra" in f["title"] and f["severity"] == "High"
              for f in by_type.get("db-whitelist-open", [])))
    check("triage: Redis 0.0.0.0/0 + 免密 -> Critical, no-auth tagged",
          any("r-cache1" in f["title"] and f["severity"] == "Critical" and "no-auth" in f.get("tags", [])
              for f in by_type.get("db-whitelist-open", [])))
    check("triage: Redis 免密 with scoped whitelist -> Medium standalone",
          any("r-cache2" in f["title"] and f["severity"] == "Medium"
              for f in by_type.get("redis-password-free", [])))
    check("triage: root AccessKey -> Critical", sev("root-access-key") == ["Critical"])
    check("triage: root MFA disabled -> High", sev("root-mfa-disabled") == ["High"])
    # RAM user hygiene (AP-3).
    check("triage: admin w/o MFA -> High, MFA'd admin not counted",
          sev("admin-user-no-mfa") == ["High"]
          and any("alice" in f.get("scope", "") and "bob" not in f.get("scope", "")
                  for f in by_type["admin-user-no-mfa"]))
    check("triage: stale active AKs aggregated (alice+carol)",
          sev("stale-access-keys") == ["Medium"]
          and any("2 ユーザー" in f["title"] for f in by_type["stale-access-keys"]))
    check("triage: unused AccessKey account metric -> Medium (count shown)",
          sev("unused-access-keys") == ["Medium"]
          and any("3 名" in f["title"] for f in by_type["unused-access-keys"]))
    check("triage: AP-3 admin-no-MFA <-> stale-AK cross-linked",
          by_type["admin-user-no-mfa"][0]["id"] in by_type["stale-access-keys"][0].get("relatedTo", []))
    # CIEM / RAM role attack-path analysis (Rounds H + review fixes).
    def role_sev(role_name):
        return next((f["severity"] for f in findings
                     if f.get("findingType", "").startswith(("role-", "ecs-role"))
                     and f.get("scope", "").endswith(f"role {role_name}")), None)
    check("triage: role trusting anyone(*), privilege unknown -> High", role_sev("r-anyone") == "High")
    check("triage: role trusting anyone(*) but scoped -> Medium (not dropped)",
          role_sev("r-anyone-scoped") == "Medium")
    check("triage: ECS-assumable ADMIN role -> escalated Critical via AP-1 + SG link",
          role_sev("r-ecs-admin") == "Critical"
          and any("r-ecs-admin" in f.get("scope", "") and f.get("relatedTo") and "AP-1" in f.get("risk", "")
                  for f in by_type.get("ecs-role-admin", [])))
    check("triage: ECS-assumable BROAD (*FullAccess) role -> Medium, NOT escalated to Critical",
          role_sev("r-ecs-broad") == "Medium"
          and not any("ap-1" in f.get("tags", []) for f in by_type.get("ecs-role-broad", [])))
    check("triage: role trusting external account -> Medium",
          sev("role-cross-account-trust") == ["Medium"])
    check("triage: RAM group with AdministratorAccess -> High blast-radius finding",
          sev("group-admin") == ["High"]
          and any("g-admins" in f.get("scope", "") for f in by_type.get("group-admin", [])))
    check("triage: RAM group with broad *FullAccess -> Medium (not admin)",
          sev("group-broad") == ["Medium"]
          and any("g-storage" in f.get("scope", "") for f in by_type.get("group-broad", [])))
    check("triage: scoped RAM group not flagged (no false positive)",
          not any("g-readers" in f.get("scope", "") for f in findings))
    check("triage: admin-group members without virtual MFA -> High (AP-3 via group)",
          sev("admin-group-member-no-mfa") == ["High"]
          and by_type["admin-group-member-no-mfa"][0]["title"].startswith("管理者グループ g-admins")
          and "2 名" in by_type["admin-group-member-no-mfa"][0]["title"])
    check("triage: admin-group-member-no-mfa excludes MFA-bound member, linked to group",
          "bob" not in by_type["admin-group-member-no-mfa"][0].get("scope", "")
          and "dave" in by_type["admin-group-member-no-mfa"][0].get("scope", "")
          and by_type["group-admin"][0]["id"]
          in by_type["admin-group-member-no-mfa"][0].get("relatedTo", []))
    check("triage: broad (non-admin) group does NOT trigger member-MFA finding",
          all("g-storage" not in f.get("scope", "") for f in by_type.get("admin-group-member-no-mfa", [])))
    check("triage: _arn_account exact UID (no substring false match)",
          tf.Triage._arn_account("acs:ram::1234567890123456:root") == "1234567890123456"
          and tf.Triage._arn_account("nonsense") == "")
    check("triage: URL-encoded policy document is parsed (no false-negative)",
          tf.Triage._trust_principals(tf.Triage._parse_trust(
              "%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%22*%22%7D%5D%7D"
          ))["anonymous"] is True
          and tf.Triage._policy_is_wildcard_admin(tf.Triage._parse_trust(
              '%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C'
              '%22Action%22%3A%22*%22%2C%22Resource%22%3A%22*%22%7D%5D%7D')) is True
          and tf.Triage._parse_trust("not json, no percent") is None)
    check("triage: wildcard-admin custom policy -> High (scoped policy clean)",
          sev("custom-policy-wildcard-admin") == ["High"]
          and any("shadow-admin" in f.get("scope", "") for f in by_type["custom-policy-wildcard-admin"])
          and not any("scoped-oss" in f.get("scope", "") for f in by_type["custom-policy-wildcard-admin"]))
    check("triage: wildcard-admin matcher (Action:* Resource:* only)",
          tf.Triage._policy_is_wildcard_admin({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
          and not tf.Triage._policy_is_wildcard_admin(
              {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": ["acs:oss:*:*:b/*"]}]}))
    check("triage: scoped ECS role (read-only) not flagged",
          not any("r-clean" in f.get("scope", "") for f in findings))
    check("triage: trust parser handles string vs dict + wildcard RAM",
          tf.Triage._trust_principals(tf.Triage._parse_trust(
              '{"Statement":[{"Effect":"Allow","Principal":"*"}]}'))["anonymous"]
          and tf.Triage._trust_principals({"Statement": [{"Effect": "Allow",
              "Principal": {"Service": ["ecs.aliyuncs.com"]}}]})["service"] == ["ecs.aliyuncs.com"])
    check("triage: wildcard Service principal (*) -> anonymous (not a named service)",
          tf.Triage._trust_principals({"Statement": [{"Effect": "Allow",
              "Principal": {"Service": ["*"]}}]})["anonymous"] is True
          and tf.Triage._trust_principals({"Statement": [{"Effect": "Allow",
              "Principal": {"Service": ["*"]}}]})["service"] == [])
    check("triage: weak password policy -> Medium", sev("weak-password-policy") == ["Medium"])
    check("triage: console MFA not enforced -> Medium", sev("console-mfa-not-enforced") == ["Medium"])
    check("triage: public custom image -> High, private image clean",
          sev("custom-image-public") == ["High"]
          and not any("m-priv" in f["title"] for f in by_type["custom-image-public"]))
    check("triage: cross-account shared image -> Medium (private not flagged)",
          sev("custom-image-shared") == ["Medium"]
          and any("m-shared" in f.get("scope", "") for f in by_type["custom-image-shared"]))
    check("triage: unencrypted disks aggregated -> one Medium (encrypted excluded)",
          sev("disk-unencrypted") == ["Medium"]
          and any("2 本" in f["title"] and "d-enc" not in f.get("evidence", "")
                  for f in by_type["disk-unencrypted"]))
    check("triage: RD enabled + no delegated admin -> Medium",
          sev("no-delegated-admin") == ["Medium"])
    check("triage: KMS key PendingDeletion -> Medium", sev("kms-key-pending-deletion") == ["Medium"])
    check("triage: KMS symmetric rotation-off -> Medium (external/rotating excluded)",
          sev("kms-rotation-disabled") == ["Medium"]
          and any("1 個" in f["title"] and "k-norot" in f.get("scope", "")
                  and "k-ext" not in f.get("scope", "") and "k-ok" not in f.get("scope", "")
                  for f in by_type["kms-rotation-disabled"]))
    check("triage: Cloud Config read OK but zero rules -> Medium (mgmt only)",
          sev("cloud-config-no-rules") == ["Medium"])
    check("triage: multi-account with no Config aggregator -> Medium",
          sev("config-no-aggregator") == ["Medium"])
    check("triage: run-as-root advisory -> Medium finding",
          sev("assessment-run-as-root") == ["Medium"])
    check("triage: public-IP inventory Info present",
          sev("public-ip-inventory") == ["Info"])
    # AP-2 review link: internet LB + public DB in same account -> linked, no escalation.
    check("triage: AP-2 internet-LB linked to public DB (review-only)",
          bool(by_type.get("internet-facing-lb"))
          and bool(by_type["internet-facing-lb"][0].get("relatedTo"))
          and "AP-2" in by_type["internet-facing-lb"][0].get("risk", "")
          and by_type["internet-facing-lb"][0]["severity"] == "Low")
    check("triage: no ActionTrail -> High", sev("actiontrail-missing") == ["High"])
    check("triage: Control Policy disabled -> High",
          any(f["id"].startswith("CP-") and f["severity"] == "High" for f in findings))
    check("triage: RDS TDE disabled -> Medium", sev("rds-tde-disabled") == ["Medium"])
    check("triage: member public-read bucket attributed to member account",
          any(f.get("findingType") == "oss-public-read"
              and f.get("account") == "2233445566778899" for f in findings))

    # Clean resources must NOT be flagged (no false positives).
    all_text = json.dumps(findings, ensure_ascii=False)
    check("triage: internal-only SG not flagged", "sg-private" not in all_text)
    check("triage: scoped RDS whitelist not flagged",
          not any("rm-safe" in f["title"] for f in findings))
    check("triage: private bucket not flagged as exposure",
          not any("internal-data" in f["title"] for f in findings))

    # Coverage gaps become EVIDENCE-* findings — never silently 'clean'.
    check("triage: sg-attr-limit gap -> High EVIDENCE",
          any(f.get("findingType") == "coverage-sg-attr-limit" and f["severity"] == "High"
              for f in findings))
    check("triage: permission-denied gap -> High EVIDENCE",
          any(f.get("findingType") == "coverage-permission-denied" and f["severity"] == "High"
              for f in findings))

    # Attack-path (AP-5): public OSS <-> missing audit trail cross-linked.
    oss_crit = by_type["oss-public-write"][0]
    audit = by_type["actiontrail-missing"][0]
    check("triage: AP-5 chain linked (exposure -> audit)", audit["id"] in oss_crit.get("relatedTo", []))
    check("triage: AP-5 chain linked (audit -> exposure)", oss_crit["id"] in audit.get("relatedTo", []))

    # Report contract: coverage banner data + severity-ordered ids + strict-valid.
    check("triage: coverage block from accounts-index",
          doc.get("coverage", {}).get("unassessedAccounts") == ["9988776655443322"])
    check("triage: worst finding first",
          findings[0]["severity"] == "Critical" and findings[0].get("externalExposure") is True)
    ids = [f["id"] for f in findings]
    check("triage: ids unique", len(ids) == len(set(ids)))
    check("triage: EXPOSURE ids numbered in severity order",
          [f["id"] for f in findings if f["id"].startswith("EXPOSURE-")]
          == sorted(f["id"] for f in findings if f["id"].startswith("EXPOSURE-")))
    normalized, warnings = rr.normalize(json.loads(json.dumps(doc)))
    check("triage: output passes render_report strict validation (0 warnings)", warnings == [])
    check("triage: topRisks lead with a chained (toxic-combination) finding",
          any(f["title"] == doc["summary"]["topRisks"][0] and f.get("relatedTo")
              for f in findings))
    check("triage: overview surfaces the toxic-combination chain count",
          "複合リスク" in doc["summary"]["overview"])
    check("triage: report.constraints set from coverage gaps",
          "EVIDENCE-*" in doc["report"].get("constraints", ""))
    check("triage: china partition -> 等保2.0 expectedStateBasis",
          "等保2.0" in tf.build_findings(root, partition="china")["report"]["expectedStateBasis"])

    # Regression: a MULTI-PAGE ECS inventory is written as an aggregate record
    # (aggregated=True, no `ok` field). Reachability correlation must still fire
    # off it, otherwise every large (paginated) estate silently loses escalation.
    agg_root = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-agg-"))
    (agg_root / "raw").mkdir(parents=True)
    (agg_root / "manifest.json").write_text(json.dumps({
        "regions": ["ap-southeast-1"], "assessedAccountId": "1234567890123456"}), encoding="utf-8")
    (agg_root / "raw/ecs/sg-attribute/ap-southeast-1").mkdir(parents=True)
    (agg_root / "raw/ecs/sg-attribute/ap-southeast-1/sg-x.json").write_text(json.dumps({
        "ok": True, "data": {"Permissions": {"Permission": [
            {"Direction": "ingress", "Policy": "Accept", "IpProtocol": "TCP",
             "PortRange": "22/22", "SourceCidrIp": "0.0.0.0/0"}]}}}), encoding="utf-8")
    (agg_root / "raw/ecs/instances").mkdir(parents=True)
    # Aggregate shape written by collect_evidence._collect_list when pages > 1.
    (agg_root / "raw/ecs/instances/ap-southeast-1.json").write_text(json.dumps({
        "aggregated": True, "pages": 3, "coverageComplete": True,
        "data": {"Instances": {"Instance": [
            {"InstanceId": "i-agg", "PublicIpAddress": {"IpAddress": ["47.0.0.9"]},
             "SecurityGroupIds": {"SecurityGroupId": ["sg-x"]}}]}}}), encoding="utf-8")
    agg_doc = tf.build_findings(agg_root)
    check("triage: reachability fires on paginated aggregate inventory (no `ok` field)",
          any(f.get("findingType") == "sg-open-ingress" and f["severity"] == "Critical"
              for f in agg_doc["findings"]))

    # Robustness: Alibaba can serialize a single-element array as a bare string.
    # Reachability must still correlate a bare-string SG id / public IP, and
    # malformed shapes must never crash the triage.
    bs = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-bare-"))
    (bs / "raw/ecs/sg-attribute/ap-southeast-1").mkdir(parents=True)
    (bs / "raw/ecs/instances").mkdir(parents=True)
    (bs / "manifest.json").write_text(json.dumps({
        "regions": ["ap-southeast-1"], "assessedAccountId": "1"}), encoding="utf-8")
    (bs / "raw/ecs/sg-attribute/ap-southeast-1/sg-b.json").write_text(json.dumps({
        "ok": True, "data": {"Permissions": {"Permission": {  # single rule as a bare object
            "Direction": "ingress", "Policy": "Accept", "IpProtocol": "TCP",
            "PortRange": "22/22", "SourceCidrIp": "0.0.0.0/0"}}}}), encoding="utf-8")
    (bs / "raw/ecs/instances/ap-southeast-1.json").write_text(json.dumps({
        "ok": True, "data": {"Instances": {"Instance": [{
            "InstanceId": "i-b", "PublicIpAddress": {"IpAddress": "47.1.1.1"},  # bare string
            "SecurityGroupIds": {"SecurityGroupId": "sg-b"}}]}}}), encoding="utf-8")  # bare string
    bs_findings = tf.build_findings(bs)["findings"]
    check("triage: bare-string SG id + public IP still escalates to Critical",
          any(f.get("findingType") == "sg-open-ingress" and f["severity"] == "Critical"
              and "reachable-public" in f.get("tags", []) for f in bs_findings))
    check("triage: _str_list wraps bare string / drops non-strings",
          tf._str_list("x") == ["x"] and tf._str_list(["a", 1, "b"]) == ["a", "b"]
          and tf._str_list(None) == [] and tf._str_list("") == [])

    # An empty evidence dir must not fabricate findings or crash.
    empty = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-empty-"))
    (empty / "manifest.json").write_text(json.dumps({"regions": []}), encoding="utf-8")
    doc_empty = tf.build_findings(empty)
    check("triage: empty evidence -> no fabricated findings", doc_empty["findings"] == [])

    # Port-range parsing corner cases.
    check("triage: -1/-1 and 1/65535 mean all ports",
          tf._parse_port_range("-1/-1", "ALL") == "all" and tf._parse_port_range("1/65535", "TCP") == "all")
    check("triage: 22/22 parses numeric", tf._parse_port_range("22/22", "TCP") == (22, 22))
    check("triage: open cidr matcher exact",
          tf._cidr_is_open("0.0.0.0/0") and tf._cidr_is_open("::/0")
          and not tf._cidr_is_open("10.0.0.0/8") and not tf._cidr_is_open("100.0.0.0/1"))
    check("triage: AK age parser (stale vs bad data)",
          tf._age_days("2020-01-01T00:00:00Z") > 365 and tf._age_days("garbage") == 0
          and tf._age_days("2020-13-40") == 0)

    # CLI --fail-on gate (CI usage): exit 2 when a Critical/High exists, and the
    # written findings.json renders through the real renderer under --strict.
    cli_dir = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-cli-"))
    out_json, html_out = cli_dir / "f.json", cli_dir / "r.html"
    with contextlib.redirect_stderr(io.StringIO()):
        rc_crit = tf.main([str(root), "-o", str(out_json), "--fail-on", "critical"])
        rc_html = rr.main([str(out_json), "--strict", "-o", str(html_out)])
    check("triage: --fail-on critical exits 2 when Critical present", rc_crit == 2)
    check("triage: written findings.json renders via render_report --strict",
          rc_html == 0 and html_out.exists())
    empty2 = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-empty2-"))
    (empty2 / "manifest.json").write_text(json.dumps({"regions": []}), encoding="utf-8")
    with contextlib.redirect_stderr(io.StringIO()):
        rc_clean = tf.main([str(empty2), "-o", str(cli_dir / "empty.json"), "--fail-on", "high"])
    check("triage: --fail-on high exits 0 when nothing found", rc_clean == 0)

    # Versioning negative: a world-writable bucket WITH versioning enabled must
    # not raise the recovery finding.
    verd = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-ver-"))
    (verd / "raw/oss/stat").mkdir(parents=True)
    (verd / "raw/oss/versioning").mkdir(parents=True)
    (verd / "manifest.json").write_text(json.dumps({"regions": [], "assessedAccountId": "1"}), encoding="utf-8")
    (verd / "raw/oss/stat/w.json").write_text(json.dumps({
        "ok": True, "stdout": "Bucket: w\nACL: public-read-write\n"}), encoding="utf-8")
    (verd / "raw/oss/versioning/w.json").write_text(json.dumps({
        "ok": True, "stdout": json.dumps({"VersioningConfiguration": {"Status": "Enabled"}})}), encoding="utf-8")
    ver_types = {f.get("findingType") for f in tf.build_findings(verd)["findings"]}
    check("triage: world-writable bucket WITH versioning -> no recovery finding",
          "oss-public-write-no-versioning" not in ver_types and "oss-public-write" in ver_types)

    # Cloud Config negative: when rules DO exist, no no-rules finding; and when
    # config was never read (no file), stay silent (not a clean-wash).
    cfg = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-cfg-"))
    (cfg / "raw/config/rules").mkdir(parents=True)
    (cfg / "manifest.json").write_text(json.dumps({
        "regions": ["ap-southeast-1"], "assessedAccountId": "1"}), encoding="utf-8")
    (cfg / "raw/config/rules/ap-southeast-1.json").write_text(json.dumps({
        "ok": True, "data": {"ConfigRules": {"ConfigRuleList": [{"ConfigRuleId": "cr-1"}]}}}),
        encoding="utf-8")
    cfg_types = {f.get("findingType") for f in tf.build_findings(cfg)["findings"]}
    check("triage: Cloud Config with rules present -> no no-rules finding",
          "cloud-config-no-rules" not in cfg_types)
    unread = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-cfgn-"))
    (unread / "manifest.json").write_text(json.dumps({"regions": ["ap-southeast-1"]}), encoding="utf-8")
    check("triage: Cloud Config never read -> silent (no clean-wash)",
          "cloud-config-no-rules" not in {f.get("findingType") for f in tf.build_findings(unread)["findings"]})

    # ActionTrail delivery integrity (Round A): a trail delivering to a bucket
    # that is itself public = the audit log is world-readable (Critical toxic
    # combo, cross-linked). And a trail not covering all regions -> Medium.
    at = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-at-"))
    (at / "raw/oss/stat").mkdir(parents=True)
    (at / "raw/actiontrail/trails").mkdir(parents=True)
    (at / "manifest.json").write_text(json.dumps({
        "regions": ["ap-southeast-1"], "assessedAccountId": "1234567890123456"}), encoding="utf-8")
    (at / "raw/oss/stat/audit-logs.json").write_text(json.dumps({
        "ok": True, "stdout": "Bucket: audit-logs\nACL: public-read\n"}), encoding="utf-8")
    (at / "raw/actiontrail/trails/ap-southeast-1.json").write_text(json.dumps({
        "ok": True, "data": {"TrailList": [
            {"Name": "org-trail", "Status": "Enable", "TrailRegion": "cn-hangzhou",
             "EventRW": "Write", "OssBucketName": "audit-logs"}]}}), encoding="utf-8")
    at_doc = tf.build_findings(at)
    at_types = {f.get("findingType"): f for f in at_doc["findings"]}
    check("triage: audit log delivered to public bucket -> Critical toxic combo",
          at_types.get("audit-log-bucket-public", {}).get("severity") == "Critical")
    check("triage: audit-log-bucket-public cross-linked to the OSS finding",
          bool(at_types.get("audit-log-bucket-public", {}).get("relatedTo"))
          and at_types["oss-public-read"]["id"]
          in at_types["audit-log-bucket-public"].get("relatedTo", []))
    check("triage: trail not TrailRegion=All -> Medium coverage finding",
          at_types.get("actiontrail-not-all-region", {}).get("severity") == "Medium")
    check("triage: trail EventRW!=All -> Low partial-events finding",
          at_types.get("actiontrail-partial-events", {}).get("severity") == "Low")

    # Same trail but bucket is private and TrailRegion=All -> no audit findings.
    at2 = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-at2-"))
    (at2 / "raw/oss/stat").mkdir(parents=True)
    (at2 / "raw/actiontrail/trails").mkdir(parents=True)
    (at2 / "manifest.json").write_text(json.dumps({
        "regions": ["ap-southeast-1"], "assessedAccountId": "1"}), encoding="utf-8")
    (at2 / "raw/oss/stat/audit-logs.json").write_text(json.dumps({
        "ok": True, "stdout": "Bucket: audit-logs\nACL: private\n"}), encoding="utf-8")
    (at2 / "raw/actiontrail/trails/ap-southeast-1.json").write_text(json.dumps({
        "ok": True, "data": {"TrailList": [
            {"Name": "t", "Status": "Enable", "TrailRegion": "All",
             "OssBucketName": "audit-logs"}]}}), encoding="utf-8")
    at2_types = {f.get("findingType") for f in tf.build_findings(at2)["findings"]}
    check("triage: private audit bucket + all-region trail -> no audit finding",
          "audit-log-bucket-public" not in at2_types
          and "actiontrail-not-all-region" not in at2_types
          and "actiontrail-missing" not in at2_types)

    # Alternate {"TrailList": {"Trail": [...]}} wrapper shape: an active trail is
    # still recognised (no false "actiontrail-missing"), and its coverage fields
    # are still read (TrailRegion!=All -> Medium).
    at3 = pathlib.Path(tempfile.mkdtemp(prefix="ali-triage-at3-"))
    (at3 / "raw/actiontrail/trails").mkdir(parents=True)
    (at3 / "manifest.json").write_text(json.dumps({
        "regions": ["ap-southeast-1"], "assessedAccountId": "1"}), encoding="utf-8")
    (at3 / "raw/actiontrail/trails/ap-southeast-1.json").write_text(json.dumps({
        "ok": True, "data": {"TrailList": {"Trail": [
            {"Name": "t", "Status": "Enable", "TrailRegion": "cn-hangzhou"}]}}}),
        encoding="utf-8")
    at3_types = {f.get("findingType") for f in tf.build_findings(at3)["findings"]}
    check("triage: TrailList{Trail:[...]} wrapper -> active trail recognised (no false-missing)",
          "actiontrail-missing" not in at3_types
          and "actiontrail-not-all-region" in at3_types)


def main() -> int:
    print("== render_report ==")
    test_render()
    print("== validation / schema ==")
    test_validation()
    test_schema_sync()
    test_deploy_templates()
    print("== multi-account (assume-role) ==")
    test_multi_account()
    print("== mask parity (python ⇆ in-browser) ==")
    test_mask_parity()
    print("== report DOM (jsdom) ==")
    test_report_dom()
    print("== pagination ==")
    test_pagination()
    print("== robustness (malformed responses) ==")
    test_robustness()
    print("== triage (evidence -> findings) ==")
    test_triage()
    print("== collect_evidence ==")
    test_collector()
    print()
    if FAIL:
        print(f"{FAIL} FAILED ({PASS} passed)")
        return 1
    print(f"ALL PASS ({PASS} checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
