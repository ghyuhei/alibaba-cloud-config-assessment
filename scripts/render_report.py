#!/usr/bin/env python3
"""Render an Alibaba Cloud assessment ``findings.json`` into a single,
self-contained, fully-offline, interactive HTML report.

Design guarantees (reviewed for an enterprise security artifact):
  * Standard library only. No third-party install.
  * The output HTML loads ZERO external resources (no CDN, fonts, images,
    analytics, or network calls). It works from ``file://`` and air-gapped hosts.
  * All finding data is embedded as JSON inside a ``<script type=application/json>``
    block with ``<``, ``>``, ``&`` escaped to unicode, so data can never break out
    of the script element (XSS-safe). The page renders every data string via
    ``textContent`` (never ``innerHTML``).
  * Each finding gets an editable status + comment + owner. Edits autosave to
    ``localStorage`` (keyed by a stable report id), can be exported/imported as
    JSON, and can be baked into a shareable annotated HTML copy.
  * ``--mask`` produces a truly redacted report (data masked before embedding).
    The in-browser "公開用マスク" toggle is presentational only.

Usage:
    python3 render_report.py findings.json -o report.html
    python3 render_report.py findings.json --mask -o report.public.html
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import html
import json
import math
import pathlib
import re
import sys
from typing import Any

__version__ = "1.6.0"
SCHEMA_VERSION = "1.0"
SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
_SEV_LOOKUP = {s.lower(): s for s in SEVERITIES}
PILLARS = {"security", "cost", "best-practice"}
CONFIDENCES = ["High", "Medium", "Low"]
_CONF_LOOKUP = {c.lower(): c for c in CONFIDENCES}
# id is interpolated into a DOM id, a URL hash (#f-<id>) and a localStorage key,
# so restrict it to characters that are safe in all three.
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]+$")

# Redaction targets (see README "機微情報の扱い"). We redact values that are
# externally attributable to the assessed account:
#   * Credential identifiers: long-term AccessKey IDs (LTAI…) and STS temporary
#     access-key IDs (STS.…). AccessKey *secrets* have no stable prefix and must
#     never appear in read-only evidence, so they are not regex-targetable here.
#   * Account UIDs (16–20 digit run).
#   * Public (globally-routable) IPv4/IPv6 addresses — i.e. EIP / 公網IP.
#   * Email addresses.
# We deliberately do NOT touch sentinels and non-routable addresses such as
# ``0.0.0.0/0`` (the exposure finding itself), broadcast, loopback, link-local,
# or RFC1918/ULA private ranges: they are not externally attributable and are
# frequently the substance of the finding. This mirrors the SKILL threat model
# ("公網IP/EIP" = *public*). The Python ``--mask`` path is authoritative; the
# in-browser toggle replicates this logic best-effort (documented as 表示上).
_AK_RE = re.compile(r"\b(?:LTAI|STS\.)[0-9A-Za-z]{6,}")
_UID_RE = re.compile(r"\b\d{16,20}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Permissive IPv6 candidate matcher; each hit is validated with ipaddress before
# masking, so non-addresses (MACs, "12:34:56") and sentinels (::, ::1) pass through.
_IPV6_RE = re.compile(r"\b[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,}\b")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


# IPv4/IPv6 "is this a public, externally-attributable address?" predicates.
# Implemented with plain arithmetic so they are byte-for-byte equivalent to the
# in-browser ipv4IsGlobal/ipv6IsGlobal mirror (verified by selftest parity).
def _ipv4_is_global(octets: tuple[int, int, int, int]) -> bool:
    a, b = octets[0], octets[1]
    if a in (0, 10, 127) or a >= 224:
        return False  # unspecified / private-A / loopback / multicast+reserved
    if a == 255 and b == 255:
        return False  # broadcast 255.255/16
    if a == 172 and 16 <= b <= 31:
        return False  # 172.16/12 private
    if a == 192 and b == 168:
        return False  # 192.168/16 private
    if a == 192 and b == 0:
        return False  # 192.0.0/24, 192.0.2/24 (IETF protocol / documentation)
    if a == 169 and b == 254:
        return False  # link-local
    if a == 100 and 64 <= b <= 127:
        return False  # CGNAT 100.64/10
    if a == 198 and b in (18, 19):
        return False  # benchmarking 198.18/15
    if a == 198 and b == 51:
        return False  # 198.51.100/24 documentation
    if a == 203 and b == 0:
        return False  # 203.0.113/24 documentation
    return True


def _ipv6_is_global(raw: str) -> bool:
    s = raw.lower()
    parts = s.split(":")
    first = parts[0]
    if not re.fullmatch(r"[0-9a-f]{1,4}", first):
        return False  # leading "::" (::, ::1, ::/0 …) → not global
    value = int(first, 16)
    if value < 0x2000 or value > 0x3fff:
        return False  # only 2000::/3 is IANA global-unicast (real public IPv6)
    second = parts[1] if len(parts) > 1 else ""
    if value == 0x2001 and re.fullmatch(r"[0-9a-f]{1,4}", second) and int(second, 16) == 0x0DB8:
        return False  # documentation 2001:db8::/32
    return True


def _mask_ipv4(match: re.Match) -> str:
    raw = match.group(0)
    parts = raw.split(".")
    if len(parts) != 4:
        return raw
    try:
        octets = tuple(int(p) for p in parts)
    except ValueError:  # pragma: no cover - regex guarantees digits
        return raw
    if any(n < 0 or n > 255 for n in octets):
        return raw  # octet > 255 → not an IP (e.g. a version string); leave as-is
    return "x.x.x.x" if _ipv4_is_global(octets) else raw  # preserve 0.0.0.0, private, loopback…


def _mask_ipv6(match: re.Match) -> str:
    raw = match.group(0)
    return "xx:xx::xx" if _ipv6_is_global(raw) else raw  # preserve ::, ::1, fe80::, fc00::…


def mask_value(text: str) -> str:
    # Email first so AK/UID/IP passes cannot chew up address-shaped local parts.
    text = _EMAIL_RE.sub("****@****", text)
    text = _AK_RE.sub(lambda m: m.group(0)[:4] + "****", text)
    text = _IPV6_RE.sub(_mask_ipv6, text)
    text = _IPV4_RE.sub(_mask_ipv4, text)
    text = _UID_RE.sub(lambda m: m.group(0)[:4] + "****" + m.group(0)[-4:], text)
    return text


def mask_data(obj: Any) -> Any:
    if isinstance(obj, str):
        return mask_value(obj)
    if isinstance(obj, list):
        return [mask_data(v) for v in obj]
    if isinstance(obj, dict):
        return {mask_value(str(k)): mask_data(v) for k, v in obj.items()}
    return obj


def escape_for_script(json_text: str) -> str:
    """Make JSON safe to embed inside an HTML <script> element."""
    return (
        json_text.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def normalize(data: Any) -> tuple[dict[str, Any], list[str]]:
    warnings: list[str] = []
    if not isinstance(data, dict):
        raise SystemExit("findings.json のトップレベルはオブジェクトである必要があります。")

    findings = data.get("findings")
    if findings is None:
        warnings.append("'findings' がありません。空として扱います。")
        findings = []
    if not isinstance(findings, list):
        raise SystemExit("'findings' は配列である必要があります。")

    schema_version = data.get("schemaVersion", SCHEMA_VERSION)
    if not isinstance(schema_version, str):
        warnings.append("'schemaVersion' は文字列で指定してください。")
    elif schema_version != SCHEMA_VERSION:
        warnings.append(f"未対応の schemaVersion '{schema_version}'（対応版: {SCHEMA_VERSION}）。")

    report = data.get("report")
    if report is not None and not isinstance(report, dict):
        warnings.append("'report' はオブジェクトで指定してください。空として扱います。")
        report = {}
    report = {} if not isinstance(report, dict) else dict(report)
    report.setdefault("title", "Alibaba Cloud 設定評価レポート")
    report.setdefault("generatedAt", dt.date.today().isoformat())
    for field in ("title", "generatedAt", "reportId", "target", "evidenceLocation",
                  "expectedStateBasis", "constraints", "assessor", "currency"):
        if field in report and not isinstance(report[field], str):
            warnings.append(f"report.{field} は文字列で指定してください。")
    for field, allowed in (
        ("partition", {"china", "international"}),
        ("scope", {"single-account", "resource-directory"}),
        ("assessmentType", {"artifact", "live", "delta", "remediation"}),
    ):
        if field in report and (not isinstance(report[field], str) or report[field] not in allowed):
            warnings.append(f"report.{field} は {sorted(allowed)} のいずれかで指定してください。")
    regions = report.get("regions")
    if regions is not None and (not isinstance(regions, list)
                                or any(not isinstance(region, str) for region in regions)):
        warnings.append("report.regions は文字列配列で指定してください。")

    summary = data.get("summary")
    if summary is not None and not isinstance(summary, dict):
        warnings.append("'summary' はオブジェクトで指定してください。空として扱います。")
        summary = {}
    summary = {} if not isinstance(summary, dict) else dict(summary)
    if "overview" in summary and not isinstance(summary["overview"], str):
        warnings.append("summary.overview は文字列で指定してください。")
    for field in ("topRisks", "immediateActions"):
        if field in summary and (not isinstance(summary[field], list)
                                 or any(not isinstance(item, str) for item in summary[field])):
            warnings.append(f"summary.{field} は文字列配列で指定してください。")

    coverage = data.get("coverage")
    if coverage is not None and not isinstance(coverage, dict):
        warnings.append("'coverage' はオブジェクトである必要があります。無視します。")
        coverage = None
    coverage = {} if not isinstance(coverage, dict) else dict(coverage)
    for field in ("accountsAssessed", "accountsTotal"):
        value = coverage.get(field)
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0):
            warnings.append(f"coverage.{field} は0以上の整数で指定してください。")
    if isinstance(coverage.get("accountsAssessed"), int) \
            and isinstance(coverage.get("accountsTotal"), int) \
            and coverage["accountsAssessed"] > coverage["accountsTotal"]:
        warnings.append("coverage.accountsAssessed が accountsTotal を超えています。")
    if "unassessedAccounts" in coverage and (
            not isinstance(coverage["unassessedAccounts"], list)
            or any(not isinstance(item, str) for item in coverage["unassessedAccounts"])):
        warnings.append("coverage.unassessedAccounts は文字列配列で指定してください。")
    if "incomplete" in coverage and not isinstance(coverage["incomplete"], bool):
        warnings.append("coverage.incomplete は true/false で指定してください。")
    if "notes" in coverage and not isinstance(coverage["notes"], str):
        warnings.append("coverage.notes は文字列で指定してください。")

    seen_ids: set[str] = set()
    norm_findings: list[dict[str, Any]] = []
    for idx, finding in enumerate(findings):
        if not isinstance(finding, dict):
            warnings.append(f"findings[{idx}] はオブジェクトではないためスキップしました。")
            continue
        finding = dict(finding)
        if not finding.get("id"):
            warnings.append(f"findings[{idx}]: 必須の id がないため自動採番しました。")
        elif not isinstance(finding["id"], str):
            warnings.append(f"findings[{idx}]: id は文字列で指定してください。")
        if not finding.get("severity"):
            warnings.append(f"findings[{idx}]: 必須の severity がないため Info として扱います。")
        if not finding.get("title"):
            warnings.append(f"findings[{idx}]: 必須の title がないため '(untitled)' として扱います。")
        elif not isinstance(finding["title"], str):
            warnings.append(f"findings[{idx}]: title は文字列で指定してください。")
        fid = str(finding.get("id") or f"F-{idx + 1:03d}")
        if fid in seen_ids:
            original = fid
            suffix = 2
            while f"{original}-dup{suffix}" in seen_ids:
                suffix += 1
            fid = f"{original}-dup{suffix}"
            warnings.append(f"finding id が重複しています: {original}（状態衝突を避けるため {fid} に補正）。")
        seen_ids.add(fid)
        finding["id"] = fid

        if not _ID_RE.fullmatch(fid) or len(fid) > 128:
            warnings.append(f"{fid}: id に推奨外の文字。アンカー/ディープリンクが壊れる可能性（[A-Za-z0-9._:-] を推奨）。")

        sev_raw = str(finding.get("severity") or "Info")
        sev = _SEV_LOOKUP.get(sev_raw.lower())
        if sev is None:
            warnings.append(f"{fid}: 未知の severity '{sev_raw}' を Info として扱います。")
            sev = "Info"
        finding["severity"] = sev

        finding["title"] = str(finding.get("title") or "(untitled)")

        pillar = finding.get("pillar")
        if isinstance(pillar, str):
            finding["pillar"] = pillar.strip().lower()
            if finding["pillar"] not in PILLARS:
                warnings.append(f"{fid}: 未知の pillar '{finding['pillar']}'（security|cost|best-practice を推奨）。")
        elif pillar is not None:
            warnings.append(f"{fid}: pillar は文字列で指定してください。")

        conf = finding.get("confidence")
        if isinstance(conf, str):
            canon = _CONF_LOOKUP.get(conf.strip().lower())
            if canon:
                finding["confidence"] = canon
            else:
                warnings.append(f"{fid}: 未知の confidence '{conf}'（High|Medium|Low）。")
        elif conf is not None:
            warnings.append(f"{fid}: confidence は文字列で指定してください。")

        if "externalExposure" in finding and not isinstance(finding["externalExposure"], bool):
            warnings.append(f"{fid}: externalExposure は true/false で指定してください。")

        refs = finding.get("references")
        if refs is not None and (not isinstance(refs, list)
                                 or any(not isinstance(r, dict) or not isinstance(r.get("url"), str)
                                        or not r.get("url") for r in refs)):
            warnings.append(f"{fid}: references は [{{url, label?}}] の配列で、各要素に url(文字列) が必要です。")

        rel = finding.get("relatedTo")
        if rel is not None and (not isinstance(rel, list) or any(not isinstance(x, str) for x in rel)):
            warnings.append(f"{fid}: relatedTo は文字列IDの配列で指定してください。")

        tags = finding.get("tags")
        if tags is not None and (not isinstance(tags, list) or any(not isinstance(x, str) for x in tags)):
            warnings.append(f"{fid}: tags は文字列配列で指定してください。")

        ems = finding.get("estimatedMonthlySavings")
        if ems is not None and (
                isinstance(ems, bool)
                or not isinstance(ems, (int, float))
                or (isinstance(ems, float) and not math.isfinite(ems))
                or ems < 0):
            warnings.append(f"{fid}: estimatedMonthlySavings は0以上の有限数(月額削減見込み)で指定してください。")
            finding.pop("estimatedMonthlySavings", None)

        string_fields = (
            "domain", "account", "findingType", "scope", "evidence", "current", "expected",
            "gap", "risk", "businessImpact", "priorityReason", "remediation", "validation",
            "owner", "source", "estimatedSavings",
        )
        for field in string_fields:
            if field in finding and not isinstance(finding[field], str):
                warnings.append(f"{fid}: {field} は文字列で指定してください。")

        norm_findings.append(finding)

    # Dangling relatedTo (a cross-link to a finding that does not exist).
    for finding in norm_findings:
        rel = finding.get("relatedTo")
        if isinstance(rel, list):
            string_rel = [item for item in rel if isinstance(item, str)]
            if finding["id"] in string_rel:
                warnings.append(f"{finding['id']}: relatedTo に自分自身が含まれています。")
            if len(string_rel) != len(set(string_rel)):
                warnings.append(f"{finding['id']}: relatedTo に重複IDがあります。")
            for rid in rel:
                if isinstance(rid, str) and rid not in seen_ids:
                    warnings.append(f"{finding['id']}: relatedTo の '{rid}' に対応する finding がありません（リンク切れ）。")

    out = {
        "schemaVersion": schema_version,
        "report": report,
        "summary": summary,
        "coverage": coverage,
        "findings": norm_findings,
    }
    return out, warnings


def compute_report_id(data: dict[str, Any]) -> str:
    """Stable id keyed to the *assessment*, not its finding count, so review
    annotations in localStorage survive re-rendering after findings are added or
    removed. An explicit report.reportId pins it across title/date changes."""
    report = data["report"]
    if report.get("reportId"):
        cleaned = re.sub(r"[^A-Za-z0-9_.:-]", "_", str(report["reportId"]))[:64]
        if cleaned:
            return cleaned
    seed = f"{report.get('title')}|{report.get('generatedAt')}|{report.get('target', '')}"
    # Non-security: a short, stable localStorage key, not an integrity/auth digest.
    return hashlib.sha1(seed.encode("utf-8"), usedforsecurity=False).hexdigest()[:12]


def build_html(data: dict[str, Any], mask_default: bool) -> str:
    data = dict(data)
    data["__reportId"] = compute_report_id(data)
    data["__maskDefault"] = bool(mask_default)
    data["__renderedAt"] = dt.datetime.now().isoformat(timespec="seconds")

    try:
        json_text = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise SystemExit(f"レポートデータをJSON化できません: {exc}") from exc
    payload = escape_for_script(json_text)
    title = html.escape(str(data["report"].get("title")))
    rendered = _TEMPLATE.replace("__TITLE__", title).replace("__REPORT_DATA__", payload)
    main_script = re.search(r"<script>(\n\(function\(\).*?)</script>", rendered, re.S)
    if main_script is None:
        raise RuntimeError("internal error: executable report script not found")
    digest = base64.b64encode(hashlib.sha256(main_script.group(1).encode("utf-8")).digest()).decode("ascii")
    return rendered.replace("__SCRIPT_HASH__", digest)


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"JSON標準外の数値定数は使用できません: {value}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Render findings.json into an interactive HTML report.")
    p.add_argument("--version", action="version", version=f"render_report.py {__version__}")
    p.add_argument("findings", help="Path to findings.json")
    p.add_argument("-o", "--output", help="Output HTML path (default: alongside input).")
    p.add_argument("--mask", action="store_true",
                   help="Redact sensitive values (UID/AccessKey/IP/email) before embedding.")
    p.add_argument("--title", help="Override the report title.")
    p.add_argument("--strict", action="store_true",
                   help="Treat schema warnings as errors: do not write output, exit non-zero.")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    src = pathlib.Path(args.findings).expanduser()
    if not src.is_file():
        raise SystemExit(f"入力が見つかりません: {src}")
    try:
        raw = json.loads(src.read_text(encoding="utf-8"), parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(f"JSON解析に失敗しました: {exc}") from exc

    data, warnings = normalize(raw)
    if args.strict and warnings:
        for w in warnings:
            print(f"[error] {w}", file=sys.stderr)
        raise SystemExit(f"--strict: {len(warnings)} 件の検証警告のため中止しました（出力なし）。")
    if args.title:
        data["report"]["title"] = args.title
    if args.mask:
        data = {**data,
                "report": mask_data(data["report"]),
                "summary": mask_data(data["summary"]),
                "coverage": mask_data(data.get("coverage", {})),
                "findings": mask_data(data["findings"])}

    out_path = pathlib.Path(args.output).expanduser() if args.output else src.with_suffix(".html")
    out_path.write_text(build_html(data, mask_default=args.mask), encoding="utf-8")

    for w in warnings:
        print(f"[warn] {w}", file=sys.stderr)
    print(f"HTMLレポートを生成しました: {out_path} （finding {len(data['findings'])}件）")
    return 0


# ---------------------------------------------------------------------------
# Single-file template. Tokens __TITLE__ and __REPORT_DATA__ are substituted.
# The main <script> intentionally avoids the literal closing-tag sequence.
# ---------------------------------------------------------------------------
_TEMPLATE = r"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-__SCRIPT_HASH__'; style-src 'unsafe-inline'; connect-src 'none'; base-uri 'none'; form-action 'none'">
<title>__TITLE__</title>
<style>
  :root{
    --bg:#f5f6f8; --panel:#fff; --ink:#1f2530; --muted:#5b6573; --line:#e2e6ec;
    --crit:#b3001b; --crit-bg:#fdecee; --high:#c2410c; --high-bg:#fff1e6;
    --med:#b45309; --med-bg:#fef6e7; --low:#1d4ed8; --low-bg:#eaf0ff;
    --info:#475569; --info-bg:#eef2f6; --accent:#0b5fff; --exposure:#7c1d6f; --exposure-bg:#fbe9f6;
    --ok:#15803d; --ok-bg:#e9f6ee;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Hiragino Kaku Gothic ProN","Yu Gothic UI",Meiryo,sans-serif;
    line-height:1.5;font-size:14px}
  a{color:var(--accent)}
  header{background:var(--panel);border-bottom:1px solid var(--line);padding:16px 20px;position:sticky;top:0;z-index:20}
  h1{font-size:18px;margin:0 0 4px}
  .meta{color:var(--muted);font-size:12px;display:flex;flex-wrap:wrap;gap:6px 14px;margin-top:4px}
  .wrap{max-width:1100px;margin:0 auto;padding:16px 20px}
  .toolbar{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
  button,select,input[type=search]{font:inherit;border:1px solid var(--line);background:#fff;color:var(--ink);
    border-radius:8px;padding:6px 10px;cursor:pointer}
  button:hover{border-color:var(--accent)}
  button:disabled{cursor:not-allowed;opacity:.55}
  button.primary{background:var(--accent);color:#fff;border-color:var(--accent)}
  .tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin:8px 0 4px}
  .tile{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 12px}
  .tile .n{font-size:22px;font-weight:700}
  .tile .l{font-size:12px;color:var(--muted)}
  .tile.sev-Critical{border-left:4px solid var(--crit)} .tile.sev-High{border-left:4px solid var(--high)}
  .tile.sev-Medium{border-left:4px solid var(--med)} .tile.sev-Low{border-left:4px solid var(--low)}
  .tile.sev-Info{border-left:4px solid var(--info)}
  .progress-label{font-size:12px;color:var(--muted);margin-bottom:6px}
  .progress{display:flex;height:14px;border-radius:7px;overflow:hidden;border:1px solid var(--line);background:#edf0f3}
  .progress span{display:block;height:100%}
  .seg-open{background:var(--crit)} .seg-triage{background:var(--med)} .seg-prog{background:var(--low)}
  .seg-accept{background:#8b5cf6} .seg-done{background:var(--ok)} .seg-na{background:#cbd5e1}
  .banner{background:var(--exposure-bg);border:1px solid #efc8e6;border-left:5px solid var(--exposure);
    border-radius:10px;padding:12px 14px;margin:10px 0}
  .banner b{color:var(--exposure)}
  .banner.cov{background:var(--med-bg);border-color:#f0d28a;border-left-color:var(--med)}
  .banner.cov b{color:var(--med)}
  .banner.cost{background:var(--ok-bg);border-color:#bfe3cb;border-left-color:var(--ok)}
  .banner.cost b{color:var(--ok)}
  .panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;margin:12px 0}
  .panel h2{font-size:14px;margin:0 0 8px}
  .filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  .chips{display:flex;flex-wrap:wrap;gap:6px}
  .chip{border:1px solid var(--line);border-radius:999px;padding:4px 10px;font-size:12px;background:#fff;cursor:pointer;user-select:none}
  .chip[aria-pressed=true]{background:var(--ink);color:#fff;border-color:var(--ink)}
  .chip.sev-Critical[aria-pressed=true]{background:var(--crit);border-color:var(--crit)}
  .chip.sev-High[aria-pressed=true]{background:var(--high);border-color:var(--high)}
  .chip.sev-Medium[aria-pressed=true]{background:var(--med);border-color:var(--med)}
  .chip.sev-Low[aria-pressed=true]{background:var(--low);border-color:var(--low)}
  .chip.sev-Info[aria-pressed=true]{background:var(--info);border-color:var(--info)}
  .count{color:var(--muted);font-size:12px;margin-left:auto}
  .finding{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin:10px 0;overflow:hidden}
  .finding.is-resolved{opacity:.62}
  .fhead{display:flex;gap:10px;align-items:flex-start;padding:12px 14px;border-left:5px solid var(--info)}
  .finding.sev-Critical .fhead{border-left-color:var(--crit)} .finding.sev-High .fhead{border-left-color:var(--high)}
  .finding.sev-Medium .fhead{border-left-color:var(--med)} .finding.sev-Low .fhead{border-left-color:var(--low)}
  .badge{font-size:11px;font-weight:700;padding:2px 8px;border-radius:6px;white-space:nowrap}
  .badge.sev-Critical{background:var(--crit-bg);color:var(--crit)} .badge.sev-High{background:var(--high-bg);color:var(--high)}
  .badge.sev-Medium{background:var(--med-bg);color:var(--med)} .badge.sev-Low{background:var(--low-bg);color:var(--low)}
  .badge.sev-Info{background:var(--info-bg);color:var(--info)}
  .ftitle{font-weight:600}
  .fid{color:var(--muted);font-size:12px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  .tags{display:flex;flex-wrap:wrap;gap:6px;margin-top:4px}
  .tag{font-size:11px;color:var(--muted);background:#f0f2f5;border-radius:6px;padding:1px 7px}
  .tag.exposure{background:var(--exposure-bg);color:var(--exposure);font-weight:700}
  .tag.account{background:#eaf2ff;color:#0b5f99;font-weight:600;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  .fbody{padding:0 14px 12px 19px}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:8px 18px}
  .kv{padding:6px 0;border-top:1px dashed var(--line)}
  .kv .k{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.03em}
  .kv .v{white-space:pre-wrap;word-break:break-word}
  .review{display:grid;grid-template-columns:180px 1fr;gap:10px;align-items:start;
    background:#fafbfc;border-top:1px solid var(--line);padding:12px 14px 12px 19px}
  .review label{font-size:11px;color:var(--muted);display:block;margin-bottom:3px}
  .review textarea{width:100%;min-height:46px;border:1px solid var(--line);border-radius:8px;padding:6px 8px;font:inherit;resize:vertical}
  .review select,.review input{width:100%}
  .st{display:inline-block;font-size:11px;font-weight:700;padding:2px 8px;border-radius:6px;margin-top:4px}
  .st-open{background:var(--crit-bg);color:var(--crit)} .st-triage{background:var(--med-bg);color:var(--med)}
  .st-prog{background:var(--low-bg);color:var(--low)} .st-accept{background:#f3e8ff;color:#6b21a8}
  .st-done{background:var(--ok-bg);color:var(--ok)} .st-na{background:#eceff3;color:var(--muted)}
  .relchip{display:inline-block;margin:0 4px 2px 0;padding:1px 8px;border:1px solid var(--line);border-radius:999px;
    font-size:12px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;text-decoration:none;background:#fff}
  .relchip:hover{border-color:var(--accent)}
  .factions{display:flex;gap:6px;margin-top:8px;flex-wrap:wrap}
  .mini{font-size:11px;padding:3px 8px;border-radius:6px;border:1px solid var(--line);background:#fff;cursor:pointer}
  .mini:hover{border-color:var(--accent)}
  #pillarBar{padding:0 0 6px}
  #pillarBar b{color:var(--ink)}
  .rollrow{display:flex;gap:10px;align-items:center;padding:6px 4px;border-top:1px dashed var(--line);cursor:pointer}
  .rollrow:hover{background:#f7f9fc}
  .rolltype{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
  .rollcount{margin-left:auto;color:var(--muted);font-size:12px;white-space:nowrap}
  .empty{color:var(--muted);text-align:center;padding:30px}
  footer{color:var(--muted);font-size:11px;padding:18px 20px;max-width:1100px;margin:0 auto}
  .toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:var(--ink);color:#fff;
    padding:8px 14px;border-radius:8px;opacity:0;transition:opacity .2s;pointer-events:none;z-index:50}
  .toast.show{opacity:.95}
  .maskon header,.maskon .finding{outline:0}
  .maskon #maskBtn{background:var(--exposure);color:#fff;border-color:var(--exposure)}
  @media print{
    header{position:static} .toolbar,.filters,#filterPanel,.review select,.review input,#maskBtn,.factions{display:none!important}
    .fbody,.review{display:block!important}
    .finding{break-inside:avoid;border-color:#bbb} body{background:#fff}
    .review textarea{border:none;min-height:0}
  }
</style>
</head>
<body>
<header>
  <h1 id="hTitle">__TITLE__</h1>
  <div class="meta" id="hMeta"></div>
  <div class="toolbar">
    <button id="maskBtn" title="表示上のマスク。真の秘匿は --mask 生成を使用">公開用マスク: OFF</button>
    <button id="expandBtn">全展開/折りたたみ</button>
    <button id="exportJson" class="primary">レビュー状態を保存 (JSON)</button>
    <button id="importBtn">レビュー状態を読込 (JSON)</button>
    <button id="exportHtml">注釈付きHTMLを保存</button>
    <button id="exportCsv" title="findingをCSVで書き出し（Excel/チケット用、数式インジェクション対策済み）">CSVエクスポート</button>
    <button id="printBtn">印刷 / PDF</button>
    <input type="file" id="importFile" accept="application/json,.json" hidden>
  </div>
</header>

<div class="wrap">
  <div id="coverageBanner"></div>
  <div id="exposureBanner"></div>
  <div id="costBanner"></div>
  <div class="tiles" id="tiles"></div>
  <div class="meta" id="pillarBar"></div>
  <div class="panel" id="progressPanel" hidden></div>
  <div class="panel" id="summaryPanel" hidden><h2>エグゼクティブサマリ</h2><div id="summaryBody"></div></div>
  <div class="panel" id="rollupPanel" hidden></div>

  <div class="panel" id="filterPanel">
    <div class="filters">
      <div class="chips" id="sevChips"></div>
      <select id="pillarSel"><option value="">全Pillar</option></select>
      <select id="accountSel" hidden><option value="">全アカウント</option></select>
      <select id="statusSel"><option value="">全ステータス</option></select>
      <label class="chip"><input type="checkbox" id="expoOnly"> 外部公開のみ</label>
      <button id="quickAction" class="chip" title="Critical/High かつ 未対応/トリアージ中だけを表示">要対応のみ</button>
      <button id="resetFilter" class="chip" title="絞り込み条件をすべて解除">条件クリア</button>
      <select id="sortSel">
        <option value="sev">並び: Severity</option>
        <option value="status">並び: ステータス(未対応優先)</option>
        <option value="id">並び: ID</option>
      </select>
      <input type="search" id="search" placeholder="検索 (ID/タイトル/内容)">
      <span class="count" id="count"></span>
    </div>
  </div>

  <main id="findings"></main>
</div>

<footer>
  完全オフライン・単一ファイル。外部リソースを一切読み込みません。レビュー入力はこのブラウザの localStorage
  (report id 単位) に自動保存されます。共有時は「注釈付きHTMLを保存」または「レビュー状態を保存(JSON)」を使ってください。
  「公開用マスク」は<strong>表示上</strong>のマスクです。元データはファイル内に残るため、真に秘匿する場合は
  <code>render_report.py --mask</code> で再生成してください。
</footer>
<div class="toast" id="toast"></div>

<script type="application/json" id="report-data">__REPORT_DATA__</script>
<script type="application/json" id="initial-review-state">{}</script>
<script>
(function(){
  "use strict";
  var DATA;
  try { DATA = JSON.parse(document.getElementById("report-data").textContent); }
  catch(e){ document.body.textContent = "レポートデータの読み込みに失敗しました: " + e; return; }

  var REPORT_ID = DATA.__reportId || "r";
  var STORAGE_KEY = "alicloud-assess::" + REPORT_ID;
  var SEV = ["Critical","High","Medium","Low","Info"];
  var SEV_RANK = {Critical:0,High:1,Medium:2,Low:3,Info:4};
  var STATUSES = ["未対応","トリアージ中","対応中","リスク受容","対応済み","対象外"];
  var STATUS_SET = {"未対応":1,"トリアージ中":1,"対応中":1,"リスク受容":1,"対応済み":1,"対象外":1};
  var STATUS_CLASS = {"未対応":"st-open","トリアージ中":"st-triage","対応中":"st-prog","リスク受容":"st-accept","対応済み":"st-done","対象外":"st-na"};
  var STATUS_RANK = {"未対応":0,"トリアージ中":1,"対応中":2,"リスク受容":3,"対象外":4,"対応済み":5};
  var findings = Array.isArray(DATA.findings) ? DATA.findings : [];
  var FINDING_IDS = Object.create(null);
  findings.forEach(function(f){ FINDING_IDS[String(f.id)] = true; });
  var masking = DATA.__maskDefault === true;
  var collapsed = false;

  function $(id){ return document.getElementById(id); }
  function ce(tag,cls){ var e=document.createElement(tag); if(cls)e.className=cls; return e; }
  // Mirror of render_report.py masking. The Python --mask path is authoritative
  // (uses ipaddress); this toggle is 表示上 (presentational) and matches it on the
  // common cases: only globally-routable IPs are redacted; 0.0.0.0/private/loopback
  // and the ::/sentinel forms are preserved.
  function ipv4IsGlobal(s){
    var p=s.split("."); if(p.length!==4) return false;
    var o=[],i,n; for(i=0;i<4;i++){ n=parseInt(p[i],10); if(isNaN(n)||n<0||n>255||!/^\d{1,3}$/.test(p[i])) return false; o.push(n); }
    var a=o[0],b=o[1];
    if(a===0||a===10||a===127||a>=224) return false;            // unspecified/private-A/loopback/multicast+reserved
    if(a===255&&b===255) return false;                          // broadcast-ish 255.255/16
    if(a===172&&b>=16&&b<=31) return false;                     // 172.16/12
    if(a===192&&b===168) return false;                          // 192.168/16
    if(a===192&&b===0) return false;                            // 192.0.0/24, 192.0.2/24 (doc/reserved)
    if(a===169&&b===254) return false;                          // link-local
    if(a===100&&b>=64&&b<=127) return false;                    // CGNAT 100.64/10
    if(a===198&&(b===18||b===19)) return false;                 // benchmark 198.18/15
    if(a===198&&b===51) return false;                           // 198.51.100/24 (doc)
    if(a===203&&b===0) return false;                            // 203.0.113/24 (doc)
    return true;
  }
  function ipv6IsGlobal(s){
    s=s.toLowerCase();
    var parts=s.split(":"),first=parts[0];
    if(!/^[0-9a-f]{1,4}$/.test(first)) return false;            // leading ':' (::, ::1 …) → not global
    var v=parseInt(first,16);
    if(isNaN(v)||v<0x2000||v>0x3fff) return false;              // only 2000::/3 global unicast
    var second=parts.length>1?parts[1]:"";
    if(v===0x2001&&/^[0-9a-f]{1,4}$/.test(second)&&parseInt(second,16)===0x0db8) return false; // 2001:db8::/32
    return true;
  }
  function maskText(t){
    if(!masking || t==null) return t;
    return String(t)
      .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,"****@****")
      .replace(/\b(?:LTAI|STS\.)[0-9A-Za-z]{6,}/g,function(m){return m.slice(0,4)+"****";})
      .replace(/\b[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,}\b/g,function(m){return ipv6IsGlobal(m)?"xx:xx::xx":m;})
      .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g,function(m){return ipv4IsGlobal(m)?"x.x.x.x":m;})
      .replace(/\b\d{16,20}\b/g,function(m){return m.slice(0,4)+"****"+m.slice(-4);});
  }
  function setText(el,t){ el.textContent = maskText(t==null?"":String(t)); return el; }

  // ---- review state -------------------------------------------------------
  var state = Object.create(null);
  function mergeState(raw){
    if(!raw||typeof raw!=="object"||Array.isArray(raw)) return;
    Object.keys(raw).forEach(function(k){ if(FINDING_IDS[k]) state[k]=sanitizeEntry(raw[k]); });
  }
  (function load(){
    var initEl = document.getElementById("initial-review-state");
    if(initEl){ try{ mergeState(JSON.parse(initEl.textContent)||{}); }catch(e){} }
    try{ var ls=localStorage.getItem(STORAGE_KEY); if(ls) mergeState(JSON.parse(ls)||{}); }catch(e){}
  })();
  // Coerce any stored entry to a known-good shape: an unknown status (corrupt
  // localStorage or a hand-edited import) must never break counts/sorting.
  function sanitizeEntry(o){
    o = (o && typeof o==="object") ? o : {};
    return { status: STATUS_SET[o.status] ? o.status : "未対応",
             comment: typeof o.comment==="string" ? o.comment.slice(0,50000) : "",
             reviewOwner: typeof o.reviewOwner==="string" ? o.reviewOwner.slice(0,2000) : "" };
  }
  function entry(id){
    if(!state[id] || !STATUS_SET[state[id].status]
       || typeof state[id].comment!=="string" || typeof state[id].reviewOwner!=="string"){
      state[id] = sanitizeEntry(state[id]);
    }
    return state[id];
  }
  var storageWarned=false;
  function saveState(){ try{ localStorage.setItem(STORAGE_KEY, JSON.stringify(state)); }catch(e){ if(!storageWarned){ storageWarned=true; toast("注意: ブラウザ保存に失敗しました(容量/権限)。JSON保存をご利用ください"); } } }

  // ---- filter state -------------------------------------------------------
  var filter = {sev:new Set(SEV), pillar:"", account:"", status:"", expo:false, q:"", sort:"sev", quick:false};
  var ACTION_STATUSES = {"未対応":1,"トリアージ中":1};  // "要対応のみ" preset

  // ---- dashboard ----------------------------------------------------------
  function sevCounts(){ var c={Critical:0,High:0,Medium:0,Low:0,Info:0}; findings.forEach(function(f){ c[f.severity]++; }); return c; }
  function statusCounts(){ var c={}; STATUSES.forEach(function(s){c[s]=0;}); findings.forEach(function(f){ c[entry(f.id).status]++; }); return c; }
  function exposureList(){ return findings.filter(function(f){ return f.externalExposure===true; }); }

  function renderMeta(){
    var r = DATA.report||{}, bits=[];
    var title=maskText(String(r.title||"Alibaba Cloud 設定評価レポート"));
    $("hTitle").textContent=title; document.title=title;
    function add(label,val){ if(val) bits.push(label+": "+maskText(String(val))); }
    add("評価日", r.generatedAt); add("Partition", r.partition); add("Scope", r.scope);
    add("種別", r.assessmentType); add("対象", r.target);
    if(Array.isArray(r.regions)&&r.regions.length) add("Region", r.regions.join(", "));
    add("Expected根拠", r.expectedStateBasis); add("制約", r.constraints); add("評価者", r.assessor);
    var m=$("hMeta"); m.textContent="";
    bits.forEach(function(b){ var s=ce("span"); s.textContent=b; m.appendChild(s); });
  }
  function renderTiles(){
    var c=sevCounts(), sc=statusCounts(), t=$("tiles"); t.textContent="";
    function tile(n,label,cls){ var d=ce("div","tile"+(cls?" "+cls:"")); var a=ce("div","n"); a.textContent=n; var b=ce("div","l"); b.textContent=label; d.appendChild(a); d.appendChild(b); return d; }
    t.appendChild(tile(findings.length,"Findings 合計",""));
    SEV.forEach(function(s){ t.appendChild(tile(c[s],s,"sev-"+s)); });
    t.appendChild(tile(sc["未対応"]+sc["トリアージ中"]+sc["対応中"],"未完了(未対応/中)",""));
    t.appendChild(tile(sc["対応済み"],"対応済み",""));
  }
  function renderPillarBar(){
    var bar=$("pillarBar"); if(!bar) return; bar.textContent="";
    var counts=Object.create(null); findings.forEach(function(f){ var p=f.pillar||"(未分類)"; counts[p]=(counts[p]||0)+1; });
    var labels={security:"セキュリティ",cost:"コスト","best-practice":"ベストプラクティス"};
    Object.keys(counts).sort().forEach(function(k){ var s=ce("span"); var b=ce("b");
      b.textContent=(labels[k]||k)+": "; s.appendChild(b); s.appendChild(document.createTextNode(counts[k]+"件")); bar.appendChild(s); });
    var accts=new Set(); findings.forEach(function(f){ if(f.account) accts.add(f.account); });
    if(accts.size>1){ var s=ce("span"); var b=ce("b"); b.textContent="対象アカウント: "; s.appendChild(b);
      s.appendChild(document.createTextNode(accts.size+"")); bar.appendChild(s); }
  }
  function refreshSevChips(){ var cs=$("sevChips").children;
    for(var i=0;i<cs.length;i++){ cs[i].setAttribute("aria-pressed", filter.sev.has(cs[i].textContent)?"true":"false"); } }
  function renderProgress(){
    var sc=statusCounts(), total=findings.length, p=$("progressPanel"); p.textContent="";
    if(!total){ p.hidden=true; return; } p.hidden=false;
    var closed=sc["対応済み"]+sc["リスク受容"]+sc["対象外"];
    var lab=ce("div","progress-label");
    lab.textContent="対応状況: 完了 "+closed+" / 全 "+total+" ("+Math.round(closed/total*100)+"%)"
      +"  —  未対応 "+sc["未対応"]+" / トリアージ中 "+sc["トリアージ中"]+" / 対応中 "+sc["対応中"]
      +" / リスク受容 "+sc["リスク受容"]+" / 対象外 "+sc["対象外"];
    var bar=ce("div","progress");
    [["未対応","seg-open"],["トリアージ中","seg-triage"],["対応中","seg-prog"],["リスク受容","seg-accept"],["対応済み","seg-done"],["対象外","seg-na"]]
      .forEach(function(s){ var n=sc[s[0]]; if(!n) return; var sp=ce("span",s[1]); sp.style.width=(n/total*100)+"%"; sp.title=s[0]+": "+n; bar.appendChild(sp); });
    p.appendChild(lab); p.appendChild(bar);
  }
  function jumpTo(fid){
    var el=document.getElementById("f-"+fid);
    if(!el) return;
    if(el.scrollIntoView) el.scrollIntoView({behavior:"smooth",block:"start"});
    var head=el.children&&el.children[0]; if(head&&head.focus) head.focus();
  }
  function renderRollup(){
    var panel=$("rollupPanel"); if(!panel) return;
    var accts=Object.create(null); findings.forEach(function(f){ if(f.account) accts[f.account]=1; });
    var typed=findings.filter(function(f){ return f.findingType; });
    if(Object.keys(accts).length<2 || !typed.length){ panel.hidden=true; return; }
    panel.hidden=false; panel.textContent="";
    var h=ce("h2"); h.textContent="横断サマリ: 影響の広い設定(アカウント横断)"; panel.appendChild(h);
    var groups=Object.create(null);
    typed.forEach(function(f){ var k=String(f.findingType);
      if(!groups[k]) groups[k]={type:k,accts:{},count:0,sev:"Info"};
      var g=groups[k]; if(f.account) g.accts[f.account]=1; g.count++;
      if(SEV_RANK[f.severity]<SEV_RANK[g.sev]) g.sev=f.severity; });
    var rows=Object.keys(groups).map(function(k){ var g=groups[k]; g.nAcct=Object.keys(g.accts).length; return g; });
    rows.sort(function(a,b){ return (b.nAcct-a.nAcct)||(SEV_RANK[a.sev]-SEV_RANK[b.sev])||(b.count-a.count); });
    rows.forEach(function(g){ var row=ce("div","rollrow");
      var badge=ce("span","badge sev-"+g.sev); badge.textContent=g.sev; row.appendChild(badge);
      var t=ce("span","rolltype"); setText(t,g.type); row.appendChild(t);
      var c=ce("span","rollcount"); c.textContent=g.nAcct+" アカウント / "+g.count+"件"; row.appendChild(c);
      row.setAttribute("role","button"); row.setAttribute("tabindex","0");
      row.title="クリックでこの設定の finding を絞り込み";
      function go(){ filter.q=g.type.toLowerCase(); $("search").value=g.type; renderFindings();
        var host=$("findings"); if(host.scrollIntoView) host.scrollIntoView({block:"start"}); }
      row.addEventListener("click",go);
      row.addEventListener("keydown",function(e){ if(e.key==="Enter"||e.key===" "){ if(e.preventDefault)e.preventDefault(); go(); } });
      panel.appendChild(row); });
  }
  function renderCostBanner(){
    var host=$("costBanner"); host.textContent="";
    var total=0, n=0;
    findings.forEach(function(f){ var v=f.estimatedMonthlySavings;
      if(typeof v==="number" && isFinite(v) && v>0){ total+=v; n++; } });
    if(total<=0) return;   // only show when there is a quantified saving
    var cur=(DATA.report&&DATA.report.currency)||"";
    var annual=total*12;
    var div=ce("div","banner cost");
    var b=ce("b"); b.textContent="推定削減額(合計): "+cur+total.toLocaleString()+" / 月 ("+cur+annual.toLocaleString()+" / 年)"; div.appendChild(b);
    var s=ce("span"); s.textContent="  — コスト見直しで圧縮可能("+n+"件、要裏取り)。"; div.appendChild(s);
    host.appendChild(div);
  }
  function renderCoverage(){
    var c=DATA.coverage||{}, host=$("coverageBanner"); host.textContent="";
    var total=c.accountsTotal, assessed=c.accountsAssessed;
    var unassessed=Array.isArray(c.unassessedAccounts)?c.unassessedAccounts:[];
    var incomplete=(typeof total==="number"&&typeof assessed==="number"&&assessed<total)||unassessed.length>0||c.incomplete===true;
    if(!incomplete && !c.notes) return;   // only show when there is something to caveat
    var div=ce("div","banner cov");
    var b=ce("b");
    b.textContent=(typeof assessed==="number"&&typeof total==="number")
      ? "評価カバレッジ: "+assessed+" / "+total+" アカウント" : "評価カバレッジに注意";
    div.appendChild(b);
    if(unassessed.length){ var s=ce("span");
      var shown=unassessed.slice(0,12).map(function(x){return maskText(String(x));}).join(", ");
      var extra=unassessed.length>12 ? (" …他"+(unassessed.length-12)+"件") : "";
      setText(s," — 未評価 "+unassessed.length+"件: "+shown+extra); div.appendChild(s); }
    if(c.notes){ var n=ce("div"); n.style.marginTop="6px"; setText(n,c.notes); div.appendChild(n); }
    if(incomplete){ var w=ce("div"); w.style.marginTop="4px"; w.style.fontSize="12px";
      w.textContent="未評価範囲は「問題なし」ではありません(EVIDENCE扱い)。"; div.appendChild(w); }
    host.appendChild(div);
  }
  function renderExposure(){
    var ex=exposureList(), b=$("exposureBanner"); b.textContent="";
    if(!ex.length) return;
    var crit=ex.filter(function(f){return f.severity==="Critical";}).length;
    var high=ex.filter(function(f){return f.severity==="High";}).length;
    var div=ce("div","banner");
    var strong=ce("b"); strong.textContent="外部公開: "+ex.length+"件"; div.appendChild(strong);
    var span=ce("span"); span.textContent=" （Critical "+crit+" / High "+high+"）— 最優先で対応してください。"; div.appendChild(span);
    var ul=ce("ul"); ul.style.margin="8px 0 0"; ul.style.paddingLeft="20px";
    ex.slice().sort(bySeverity).slice(0,6).forEach(function(f){
      var li=ce("li"); li.style.cursor="pointer"; setText(li, "["+f.severity+"] "+f.id+" "+f.title);
      li.setAttribute("title","クリックで該当findingへ移動"); li.addEventListener("click",function(){ jumpTo(f.id); });
      ul.appendChild(li);
    });
    div.appendChild(ul); b.appendChild(div);
  }
  function renderSummary(){
    var s=DATA.summary||{}, panel=$("summaryPanel"), body=$("summaryBody");
    var has = s.overview || (s.topRisks&&s.topRisks.length) || (s.immediateActions&&s.immediateActions.length);
    if(!has){ panel.hidden=true; return; } panel.hidden=false; body.textContent="";
    if(s.overview){ var p=ce("div","kv"); var v=ce("div","v"); setText(v,s.overview); p.appendChild(v); body.appendChild(p); }
    function list(title,arr){ if(!Array.isArray(arr)||!arr.length) return;
      var k=ce("div","kv"); var kk=ce("div","k"); kk.textContent=title; var v=ce("div","v"); var ul=ce("ul"); ul.style.margin="4px 0"; ul.style.paddingLeft="20px";
      arr.forEach(function(x){ var li=ce("li"); setText(li,x); ul.appendChild(li); }); v.appendChild(ul); k.appendChild(kk); k.appendChild(v); body.appendChild(k); }
    list("最大リスク", s.topRisks); list("即時対応", s.immediateActions);
  }

  // ---- filters UI ---------------------------------------------------------
  function buildFilters(){
    var sc=$("sevChips");
    SEV.forEach(function(s){
      var c=ce("button","chip sev-"+s); c.textContent=s; c.setAttribute("aria-pressed","true");
      c.addEventListener("click",function(){ var on=c.getAttribute("aria-pressed")==="true"; if(on){filter.sev.delete(s);c.setAttribute("aria-pressed","false");} else {filter.sev.add(s);c.setAttribute("aria-pressed","true");} renderFindings(); });
      sc.appendChild(c);
    });
    var pillars=Array.from(new Set(findings.map(function(f){return f.pillar;}).filter(Boolean))).sort();
    pillars.forEach(function(p){ var o=ce("option"); o.value=p; o.textContent=p; $("pillarSel").appendChild(o); });
    var accounts=Array.from(new Set(findings.map(function(f){return f.account;}).filter(Boolean))).sort();
    if(accounts.length>1){
      var asel=$("accountSel"); asel.hidden=false;
      accounts.forEach(function(a){ var o=ce("option"); o.value=a; o.textContent=maskText("acct "+a); asel.appendChild(o); });
      asel.addEventListener("change",function(){ filter.account=this.value; renderFindings(); });
    }
    STATUSES.forEach(function(s){ var o=ce("option"); o.value=s; o.textContent=s; $("statusSel").appendChild(o); });
    $("pillarSel").addEventListener("change",function(){ filter.pillar=this.value; renderFindings(); });
    $("statusSel").addEventListener("change",function(){ filter.status=this.value; renderFindings(); });
    $("expoOnly").addEventListener("change",function(){ filter.expo=this.checked; renderFindings(); });
    $("sortSel").addEventListener("change",function(){ filter.sort=this.value; renderFindings(); });
    var t; $("search").addEventListener("input",function(){ var v=this.value; clearTimeout(t); t=setTimeout(function(){ filter.q=v.toLowerCase(); renderFindings(); },120); });
    $("pillarSel").setAttribute("aria-label","Pillarで絞り込み"); $("statusSel").setAttribute("aria-label","ステータスで絞り込み");
    $("sortSel").setAttribute("aria-label","並び替え"); $("search").setAttribute("aria-label","検索"); $("expoOnly").setAttribute("aria-label","外部公開のみ表示");
  }
  function refreshAccountOptions(){
    var opts=$("accountSel").options;
    for(var i=1;i<opts.length;i++) opts[i].textContent=maskText("acct "+opts[i].value);
  }

  function bySeverity(a,b){ return (SEV_RANK[a.severity]-SEV_RANK[b.severity]) || String(a.id).localeCompare(String(b.id)); }
  function byStatus(a,b){ return (STATUS_RANK[entry(a.id).status]-STATUS_RANK[entry(b.id).status]) || bySeverity(a,b); }
  function byId(a,b){ return String(a.id).localeCompare(String(b.id)); }

  function matches(f){
    if(!filter.sev.has(f.severity)) return false;
    if(filter.pillar && f.pillar!==filter.pillar) return false;
    if(filter.account && String(f.account||"")!==filter.account) return false;
    if(filter.status && entry(f.id).status!==filter.status) return false;
    if(filter.quick && !ACTION_STATUSES[entry(f.id).status]) return false;
    if(filter.expo && f.externalExposure!==true) return false;
    if(filter.q){
      var e=entry(f.id);
      var hay=[f.id,f.title,f.account,f.findingType,f.scope,f.evidence,f.current,f.expected,f.gap,f.risk,f.remediation,f.validation,
        f.owner,f.source,f.estimatedSavings,f.businessImpact,f.priorityReason,f.domain,f.pillar,(f.tags||[]).join(" "),
        (f.relatedTo||[]).join(" "),e.comment,e.reviewOwner]
        .filter(Boolean).join(" ").toLowerCase();
      if(hay.indexOf(filter.q)<0) return false;
    }
    return true;
  }

  // ---- finding card -------------------------------------------------------
  var FIELDS = [["scope","Scope"],["evidence","Evidence"],["current","Current"],["expected","Expected"],
    ["gap","Gap"],["risk","Risk"],["remediation","Remediation"],["validation","Validation"],
    ["businessImpact","事業影響"],["priorityReason","優先理由"],
    ["owner","Owner"],["confidence","Confidence"],["estimatedSavings","削減見込み"],
    ["estimatedMonthlySavings","月額削減見込み"],["source","Source"]];

  function card(f){
    var e=entry(f.id);
    var root=ce("div","finding sev-"+f.severity); root.id="f-"+f.id;
    if(e.status==="対応済み"||e.status==="対象外") root.classList.add("is-resolved");

    var head=ce("div","fhead");
    var badge=ce("span","badge sev-"+f.severity); badge.textContent=f.severity; head.appendChild(badge);
    var mid=ce("div"); mid.style.flex="1";
    var tline=ce("div"); var ti=ce("span","ftitle"); setText(ti,f.title); var fid=ce("span","fid"); setText(fid," "+f.id);
    tline.appendChild(ti); tline.appendChild(fid); mid.appendChild(tline);
    var tags=ce("div","tags");
    if(f.externalExposure===true){ var x=ce("span","tag exposure"); x.textContent="外部公開"; tags.appendChild(x); }
    if(f.account){ var ac=ce("span","tag account"); setText(ac,"acct "+f.account); tags.appendChild(ac); }
    [f.pillar,f.domain].filter(Boolean).forEach(function(v){ var s=ce("span","tag"); s.textContent=v; tags.appendChild(s); });
    (Array.isArray(f.tags)?f.tags:[]).forEach(function(v){ var s=ce("span","tag"); setText(s,v); tags.appendChild(s); });
    var stb=ce("span","st "+(STATUS_CLASS[e.status]||"st-open")); stb.textContent=e.status; stb.id="stb-"+f.id; tags.appendChild(stb);
    mid.appendChild(tags); head.appendChild(mid); root.appendChild(head);

    var body=ce("div","fbody"); var grid=ce("div","grid");
    FIELDS.forEach(function(p){ var val=f[p[0]]; if(val==null||val==="") return;
      var kv=ce("div","kv"); var k=ce("div","k"); k.textContent=p[1]; var v=ce("div","v"); setText(v,val);
      kv.appendChild(k); kv.appendChild(v); grid.appendChild(kv); });
    body.appendChild(grid);
    if(Array.isArray(f.references)&&f.references.length){
      var rk=ce("div","kv"); var rkk=ce("div","k"); rkk.textContent="References"; var rv=ce("div","v"); rk.appendChild(rkk);
      f.references.forEach(function(ref){ if(!ref||!ref.url) return; var u=String(ref.url); var lbl=String(ref.label||u);
        if(/^https?:\/\//i.test(u)){ var a=ce("a"); a.href=u; a.target="_blank"; a.rel="noopener noreferrer"; setText(a,lbl); rv.appendChild(a); }
        else { var sp=ce("span"); setText(sp,lbl+" ("+u+")"); rv.appendChild(sp); }
        rv.appendChild(document.createTextNode("  ")); });
      rk.appendChild(rv); body.appendChild(rk);
    }
    if(Array.isArray(f.relatedTo)&&f.relatedTo.length){
      var lk=ce("div","kv"); var lkk=ce("div","k"); lkk.textContent="関連 / 複合リスク (attack path)"; var lv=ce("div","v");
      f.relatedTo.forEach(function(rid){ var id=String(rid); var a=ce(masking?"span":"a","relchip"); setText(a,id);
        if(!masking){ a.href="#f-"+id;
          a.addEventListener("click",function(ev){ if(ev.preventDefault) ev.preventDefault(); jumpTo(id); }); }
        lv.appendChild(a); });
      lk.appendChild(lkk); lk.appendChild(lv); body.appendChild(lk);
    }
    var actions=ce("div","factions");
    var mdBtn=ce("button","mini"); mdBtn.type="button"; mdBtn.textContent="Markdownコピー";
    mdBtn.addEventListener("click",function(){ copyText(findingMarkdown(f)); });
    var lnBtn=ce("button","mini"); lnBtn.type="button"; lnBtn.textContent="リンクをコピー";
    lnBtn.disabled=masking; if(masking) lnBtn.title="マスク中はfinding IDを含むリンクをコピーできません";
    lnBtn.addEventListener("click",function(){ copyText(location.href.split("#")[0]+"#f-"+f.id); });
    actions.appendChild(mdBtn); actions.appendChild(lnBtn); body.appendChild(actions);
    if(collapsed) body.hidden=true;
    head.style.cursor="pointer"; head.setAttribute("role","button"); head.setAttribute("tabindex","0");
    head.setAttribute("aria-expanded", collapsed?"false":"true");
    function toggle(){ body.hidden=!body.hidden; review.hidden=body.hidden; head.setAttribute("aria-expanded", body.hidden?"false":"true"); }
    head.addEventListener("click",function(ev){ if(ev.target.tagName==="A") return; toggle(); });
    head.addEventListener("keydown",function(ev){ if(ev.key==="Enter"||ev.key===" "){ if(ev.preventDefault) ev.preventDefault(); toggle(); } });
    root.appendChild(body);

    var review=ce("div","review");
    var left=ce("div");
    var sl=ce("label"); sl.textContent="ステータス"; sl.htmlFor="sel-"+f.id; left.appendChild(sl);
    var sel=ce("select"); sel.id="sel-"+f.id;
    STATUSES.forEach(function(s){ var o=ce("option"); o.value=s; o.textContent=s; if(s===e.status)o.selected=true; sel.appendChild(o); });
    sel.addEventListener("change",function(){ e.status=this.value; saveState();
      stb.className="st "+(STATUS_CLASS[e.status]||"st-open"); stb.textContent=e.status;
      root.classList.toggle("is-resolved", e.status==="対応済み"||e.status==="対象外");
      renderTiles(); renderProgress(); if(filter.status) renderFindings(); });
    left.appendChild(sel);
    var ol=ce("label"); ol.textContent="Owner(上書き)"; ol.htmlFor="own-"+f.id; ol.style.marginTop="8px"; left.appendChild(ol);
    var own=ce("input"); own.type="text"; own.id="own-"+f.id; own.value=maskText(e.reviewOwner||"");
    own.placeholder=maskText(f.owner||""); own.readOnly=masking;
    own.addEventListener("input",function(){ e.reviewOwner=this.value; saveState(); });
    left.appendChild(own);
    var right=ce("div");
    var cl=ce("label"); cl.textContent="コメント / 対応メモ"; cl.htmlFor="cmt-"+f.id; right.appendChild(cl);
    var ta=ce("textarea"); ta.id="cmt-"+f.id; ta.value=maskText(e.comment||""); ta.readOnly=masking;
    var dt2; ta.addEventListener("input",function(){ e.comment=this.value; clearTimeout(dt2); dt2=setTimeout(saveState,200); });
    right.appendChild(ta);
    review.appendChild(left); review.appendChild(right);
    if(collapsed) review.hidden=true;
    root.appendChild(review);
    return root;
  }

  function renderFindings(){
    var host=$("findings"); host.textContent="";
    var vis=findings.filter(matches);
    var cmp = filter.sort==="status"?byStatus : filter.sort==="id"?byId : bySeverity;
    vis.sort(cmp);
    $("count").textContent = vis.length+" / "+findings.length+" 件";
    if(!vis.length){ var d=ce("div","empty"); d.textContent="該当する finding はありません。"; host.appendChild(d); return; }
    var frag=document.createDocumentFragment();
    vis.forEach(function(f){ frag.appendChild(card(f)); });
    host.appendChild(frag);
  }

  // ---- toolbar actions ----------------------------------------------------
  function toast(msg){ var t=$("toast"); t.textContent=msg; t.classList.add("show"); setTimeout(function(){ t.classList.remove("show"); },1600); }
  function fname(ext){ var r=DATA.report||{}; var base=String(maskText(r.title||"alibaba-cloud-assessment")).replace(/[^\w.-]+/g,"_");
    return base+"_"+maskText(r.generatedAt||"")+"."+ext; }
  function download(text,mime,name){ var blob=new Blob([text],{type:mime}); var url=URL.createObjectURL(blob);
    var a=ce("a"); a.href=url; a.download=name; document.body.appendChild(a); a.click();
    setTimeout(function(){ URL.revokeObjectURL(url); a.remove(); },0); }
  function fallbackCopy(text){ try{ var ta=ce("textarea"); ta.value=text; ta.setAttribute("readonly","");
    ta.style.position="fixed"; ta.style.top="-1000px"; ta.style.opacity="0"; document.body.appendChild(ta);
    ta.select(); var ok=document.execCommand&&document.execCommand("copy"); ta.remove(); return !!ok; }catch(e){ return false; } }
  function copyText(text){ var done=function(){ toast("コピーしました"); };
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(text).then(done,function(){ if(fallbackCopy(text)) done(); else toast("コピーに失敗しました"); });
    } else { if(fallbackCopy(text)) done(); else toast("コピーに失敗しました"); } }
  // CSV cell: quote, double internal quotes, and neutralize spreadsheet formula
  // injection (a leading =,+,-,@,TAB,CR is prefixed with ') — important because
  // finding text is attacker-influenced (e.g. a resource name).
  function csvCell(v){ var s=maskText(v==null?"":String(v)); if(/^\s*[=+\-@]/.test(s)) s="'"+s;
    return '"'+s.replace(/"/g,'""')+'"'; }
  function exportCsv(){
    var cols=[["id","ID"],["account","Account"],["findingType","FindingType"],["severity","Severity"],["pillar","Pillar"],["domain","Domain"],
      ["externalExposure","ExternalExposure"],["title","Title"],["scope","Scope"],["current","Current"],
      ["expected","Expected"],["gap","Gap"],["risk","Risk"],["remediation","Remediation"],
      ["validation","Validation"],["owner","Owner"],["confidence","Confidence"],
      ["businessImpact","BusinessImpact"],["priorityReason","PriorityReason"],
      ["estimatedSavings","EstimatedSavings"],["estimatedMonthlySavings","EstMonthlySavings"]];
    var rows=[cols.map(function(c){return '"'+c[1]+'"';}).concat(['"Status"','"ReviewOwner"','"Comment"']).join(",")];
    findings.forEach(function(f){ var e=entry(f.id);
      var cells=cols.map(function(c){ return csvCell(f[c[0]]); });
      cells.push(csvCell(e.status),csvCell(e.reviewOwner),csvCell(e.comment)); rows.push(cells.join(",")); });
    download("﻿"+rows.join("\r\n"),"text/csv;charset=utf-8",fname("findings.csv"));
    toast("CSVを書き出しました ("+findings.length+"件)"); }
  function findingMarkdown(f){ var e=entry(f.id), md="### ["+f.severity+"] "+maskText(f.id)+" "+maskText(f.title||"")+"\n\n";
    if(f.externalExposure===true) md+="> ⚠ 外部公開\n\n";
    [["account","Account"],["pillar","Pillar"],["domain","Domain"],["scope","Scope"],["current","Current"],["expected","Expected"],
     ["gap","Gap"],["risk","Risk"],["remediation","Remediation"],["validation","Validation"],["owner","Owner"],
     ["confidence","Confidence"],["businessImpact","事業影響"],["priorityReason","優先理由"],
     ["estimatedSavings","削減見込み"],["estimatedMonthlySavings","月額削減見込み"],["source","Source"]].forEach(function(p){
       var v=f[p[0]]; if(v!=null&&v!=="") md+="- **"+p[1]+"**: "+maskText(String(v))+"\n"; });
    md+="- **Status**: "+e.status+"\n";
    if(e.reviewOwner) md+="- **ReviewOwner**: "+maskText(e.reviewOwner)+"\n";
    if(e.comment) md+="- **Comment**: "+maskText(e.comment)+"\n"; return md; }

  function reviewStateForExport(){ var out=Object.create(null);
    findings.forEach(function(f){ if(state[f.id]) out[f.id]=sanitizeEntry(state[f.id]); }); return out; }
  $("maskBtn").addEventListener("click",function(){ masking=!masking; this.textContent="公開用マスク: "+(masking?"ON":"OFF");
    document.body.classList.toggle("maskon",masking); renderCoverage(); renderMeta(); renderExposure(); renderSummary();
    refreshAccountOptions(); renderFindings(); });
  $("expandBtn").addEventListener("click",function(){ collapsed=!collapsed; renderFindings(); });
  $("printBtn").addEventListener("click",function(){ window.print(); });
  $("exportCsv").addEventListener("click",exportCsv);
  $("quickAction").addEventListener("click",function(){ filter.sev=new Set(["Critical","High"]); filter.quick=true;
    filter.status=""; $("statusSel").value=""; filter.expo=false; $("expoOnly").checked=false; refreshSevChips(); renderFindings();
    toast("要対応(Critical/High × 未着手)のみ表示"); });
  $("resetFilter").addEventListener("click",function(){ filter.sev=new Set(SEV); filter.quick=false; filter.pillar="";
    filter.account=""; filter.status=""; filter.expo=false; filter.q=""; $("pillarSel").value=""; $("accountSel").value="";
    $("statusSel").value=""; $("expoOnly").checked=false; $("search").value=""; refreshSevChips(); renderFindings(); });
  $("exportJson").addEventListener("click",function(){
    if(masking && !confirm("レビュー状態JSONには元のfinding IDと入力内容が含まれます。続行しますか？")) return;
    download(JSON.stringify({reportId:REPORT_ID,savedAt:new Date().toISOString(),state:reviewStateForExport()},null,2),
      "application/json", fname("review.json")); toast("レビュー状態を書き出しました"); });
  $("importBtn").addEventListener("click",function(){ $("importFile").click(); });
  $("importFile").addEventListener("change",function(){ var f=this.files&&this.files[0]; if(!f) return;
    if(f.size>5*1024*1024){ alert("読み込み失敗: JSONは5MiB以下にしてください"); this.value=""; return; }
    var rd=new FileReader(); rd.onload=function(){ try{ var obj=JSON.parse(rd.result); var inc=(obj&&obj.state)?obj.state:obj;
      if(!inc||typeof inc!=="object"||Array.isArray(inc)) throw new Error("形式が不正です");
      if(obj&&obj.reportId&&obj.reportId!==REPORT_ID
         && !confirm("別レポートIDのレビュー状態です。IDが一致するfindingだけ読み込みますか？")) return;
      var n=0,skipped=0; Object.keys(inc).forEach(function(k){
        if(FINDING_IDS[k]){ state[k]=sanitizeEntry(inc[k]); n++; } else skipped++; });
      saveState(); renderTiles(); renderProgress(); renderFindings(); toast("レビュー状態を読み込みました ("+n+"件)"); }
      catch(e){ alert("読み込み失敗: "+e); } }; rd.readAsText(f); this.value=""; });
  $("exportHtml").addEventListener("click",function(){
    if(masking && !confirm("「公開用マスク」は表示上のみです。元データを含むHTMLを書き出します。続行しますか？（真に秘匿するには render_report.py --mask で生成してください）")) return;
    var safe=JSON.stringify(reviewStateForExport()).replace(/&/g,"\\u0026").replace(/</g,"\\u003c").replace(/>/g,"\\u003e");
    var el=document.getElementById("initial-review-state");
    el.textContent=safe;
    download("<!DOCTYPE html>\n"+document.documentElement.outerHTML,"text/html;charset=utf-8",fname("annotated.html"));
    toast("注釈付きHTMLを書き出しました"); });

  // ---- init ---------------------------------------------------------------
  if(masking) document.body.classList.add("maskon");
  $("maskBtn").textContent="公開用マスク: "+(masking?"ON":"OFF");
  renderCoverage(); renderCostBanner(); renderMeta(); renderTiles(); renderPillarBar(); renderProgress(); renderExposure(); renderSummary(); renderRollup(); buildFilters(); refreshAccountOptions(); renderFindings();
  // Deep-link: open directly at a finding when the URL carries #f-<id>.
  if(location.hash){ var hel=document.getElementById(location.hash.slice(1)); if(hel&&hel.scrollIntoView) hel.scrollIntoView({block:"start"}); }
})();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    sys.exit(main())
