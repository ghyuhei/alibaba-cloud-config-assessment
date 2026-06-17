#!/usr/bin/env python3
"""Offline self-test for the Alibaba Cloud assessment skill scripts.

Exercises render_report.py and collect_evidence.py without any network access
or cloud credentials. Run:

    python3 selftest.py

Exits non-zero if any check fails.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import re
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import collect_evidence as ce  # noqa: E402
import render_report as rr  # noqa: E402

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

    masked = rr.mask_value("key LTAI5tABCDEFGH uid 1234567890123456 ip 10.20.30.40 mail a.b@c.com")
    check("mask: AccessKey redacted", "LTAI5tABCDEFGH" not in masked and "LTAI****" in masked)
    check("mask: UID redacted", "1234567890123456" not in masked)
    check("mask: IP redacted", "10.20.30.40" not in masked and "x.x.x.x" in masked)
    check("mask: email redacted", "a.b@c.com" not in masked)
    nested = rr.mask_data({"a": ["ip 10.0.0.1", {"b": "LTAI5tZZZZZZZZ"}]})
    check("mask_data recurses", "10.0.0.1" not in json.dumps(nested) and "LTAI5tZZZZZZZZ" not in json.dumps(nested))

    check_raises("normalize: non-dict top -> SystemExit", SystemExit, lambda: rr.normalize([1, 2]))
    check_raises("normalize: findings not list -> SystemExit", SystemExit, lambda: rr.normalize({"findings": "x"}))
    out, warns = rr.normalize({})
    check("normalize: missing findings -> empty + warning", out["findings"] == [] and any("findings" in w for w in warns))
    out, warns = rr.normalize({"findings": [{"title": "t", "severity": "weird"}]})
    check("normalize: unknown severity -> Info + warning", out["findings"][0]["severity"] == "Info" and any("severity" in w for w in warns))
    check("normalize: missing id -> synthesized", out["findings"][0]["id"].startswith("F-"))
    out, warns = rr.normalize({"findings": [{"id": "D", "title": "a"}, {"id": "D", "title": "b"}]})
    check("normalize: duplicate id -> warning", any("重複" in w for w in warns))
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
    m = re.search(r'<script type="application/json" id="report-data">(.*?)</script>', html, re.S)
    check("html: payload has no raw '<'", m is not None and "<" not in m.group(1))
    check("html: CSP meta present", "Content-Security-Policy" in html and "connect-src 'none'" in html)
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


# ---------------------------------------------------------------------------
# collect_evidence
# ---------------------------------------------------------------------------
def test_collector() -> None:
    for verb in ["Describe", "List", "Get", "Query", "Head"]:
        check("readonly verb accepted: " + verb, ce.is_read_only_action(verb + "Things"))
    for verb in ["Create", "Delete", "Modify", "Set", "Put", "Add", "Authorize", "Enable", "Stop"]:
        check("write verb rejected: " + verb, not ce.is_read_only_action(verb + "Thing"))

    all_steps = ce.GLOBAL_STEPS + ce.RD_MEMBER_STEPS + ce.REGIONAL_STEPS
    check("registry: all actions read-only", all(ce.is_read_only_action(s["action"]) for s in all_steps))
    check("registry: every step has label+product+action", all({"label", "product", "action"} <= set(s) for s in all_steps))

    check_raises("args: invalid region rejected", SystemExit,
                 lambda: ce.parse_args(["--regions", "bad region!", "--out", "/tmp/x"]))
    a = ce.parse_args(["--regions", "ap-southeast-1,cn-hangzhou", "--out", "/tmp/x"])
    check("args: regions parsed", a.regions == ["ap-southeast-1", "cn-hangzhou"])
    a2 = ce.parse_args(["--include-oss-acl", "--out", "/tmp/x"])
    check("args: --include-oss-acl implies --include-oss", a2.include_oss is True)

    tmp = tempfile.mkdtemp(prefix="ali-selftest-")
    args = ce.parse_args(["--dry-run", "--out", tmp, "--regions", "cn-hangzhou", "--include-rd-members"])
    col = ce.Collector(args)
    check_raises("run_aliyun rejects write action", ValueError,
                 lambda: col.run_aliyun("t", "ecs", "DeleteInstance"))
    check_raises("ossutil rejects non-readonly subcommand", ValueError,
                 lambda: col._run_ossutil("t", ["rm", "oss://x"]))

    col.collect()  # dry-run: must not touch the network
    manifest = json.loads((pathlib.Path(tmp) / "manifest.json").read_text())
    check("dry-run: manifest dryRun=True", manifest.get("dryRun") is True)
    check("dry-run: commandCount > 0", manifest.get("commandCount", 0) > 0)
    cmds = [c for c in manifest["commands"] if "cmd" in c]
    check("dry-run: no command marked ok", all(c.get("ok") in (None, False) for c in cmds))
    check("dry-run: every planned action is read-only",
          all(len(c["cmd"]) < 3 or c["cmd"][2].startswith(("Describe", "List", "Get", "Query", "Head")) for c in cmds))
    errs = json.loads((pathlib.Path(tmp) / "errors.json").read_text())
    check("dry-run: no errors recorded", errs == [])


def main() -> int:
    print("== render_report ==")
    test_render()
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
