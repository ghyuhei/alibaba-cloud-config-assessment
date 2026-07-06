#!/usr/bin/env python3
"""Deterministic triage of collected Alibaba Cloud evidence into findings.json.

This is the missing link between ``collect_evidence.py`` (which writes read-only
``raw/`` evidence) and ``render_report.py`` (which renders ``findings.json``).
Instead of a human hand-reading dozens of raw JSON files, this script scans the
evidence tree and emits the HIGH-CONFIDENCE, GENUINELY-DANGEROUS findings
automatically, so the worst exposures surface in one shot:

  * OSS bucket public-read / public-read-write / anonymous bucket policy
  * Security group 0.0.0.0/0 (or ::/0) to a sensitive/admin port, or all ports
  * RDS / Redis IP whitelist containing 0.0.0.0/0 (public database)
  * root (主账号) account with an active AccessKey
  * root / account MFA not enabled
  * ActionTrail missing or disabled (no audit trail)
  * Resource Directory Control Policy feature not enabled (no guardrails)
  * RDS TDE (encryption at rest) disabled
  * internet-facing load balancers (observation; escalated near an open SG)

It also does the two things a human triager most often gets wrong:

  * Coverage gaps (truncated lists, permission-denied reads, skipped scopes) are
    turned into EVIDENCE-* findings — never silently read as "clean".
  * Idle cost candidates become COST-* findings WITHOUT asserting a saving
    amount (that needs BSS verification), so the report stays honest.

The output is a schema-valid ``findings.json`` (see references/findings-schema.md)
that ``render_report.py`` consumes directly, including ``--strict``. It is a
STARTING POINT for a human review, not a substitute: severities follow the
taxonomy, but reachability/intent still needs an assessor's judgement. Every
finding carries the raw evidence path it came from.

This script is READ-ONLY and OFFLINE: it only reads files under the evidence
directory. It never calls the network or a cloud API. Standard library only.

Usage:
    python3 triage_findings.py ./alicloud-evidence-YYYYMMDD -o findings.json
    python3 render_report.py findings.json -o report.html
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import re
import sys
import urllib.parse
from collections.abc import Iterable
from typing import Any

__version__ = "1.0.0"

# Ports whose public (0.0.0.0/0) exposure is essentially never intended: remote
# admin, databases, orchestration and admin-UI back-ends (the list follows
# references/external-exposure.md §2.1). Value = short label.
SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
    27017: "MongoDB", 1433: "MSSQL", 9200: "Elasticsearch", 9300: "Elasticsearch",
    5601: "Kibana", 2375: "Docker", 2376: "Docker", 6443: "Kubernetes-API",
    5984: "CouchDB", 11211: "Memcached", 23: "Telnet", 445: "SMB", 135: "RPC",
    5985: "WinRM", 5986: "WinRM", 8080: "管理UI(8080)", 8888: "管理UI(8888)",
}
# AccessKey older than this (days) counts as unrotated (finding-taxonomy.md: Medium).
STALE_KEY_DAYS = 90
OPEN_CIDRS = ("0.0.0.0/0", "::/0")
# The whole IPv4/IPv6 space written a few equivalent ways.
ALL_IP_RE = re.compile(r"^(?:0\.0\.0\.0/0|::/0|0/0)$")


# --------------------------------------------------------------------------
# Small JSON helpers (mirror collect_evidence.py so shapes are handled the same)
# --------------------------------------------------------------------------
def _dig(data: Any, *keys: str) -> Any:
    cur = data
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    return cur


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return []


def _str_list(value: Any) -> list[str]:
    """Normalize an array-of-strings field that Alibaba may serialize as a single
    bare string. Returns only the string elements (a nested {"IpAddress": [...]}
    style wrapper is NOT unwrapped here — callers pass the already-dug leaf)."""
    if isinstance(value, str):
        return [value] if value else []
    return [v for v in _as_list(value) if isinstance(v, str)]


def _find_first(obj: Any, key_pattern: re.Pattern[str]) -> Any:
    """Recursively return the first value whose key matches ``key_pattern``.

    Used for identity/security-posture responses whose exact nesting varies by
    API version; we match a documented field name defensively rather than assume
    a rigid path (and set confidence accordingly on the resulting finding)."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str) and key_pattern.search(key) and not isinstance(value, (dict, list)):
                return value
        for value in obj.values():
            found = _find_first(value, key_pattern)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_first(item, key_pattern)
            if found is not None:
                return found
    return None


def _find_all_strings(obj: Any, key_pattern: re.Pattern[str]) -> list[str]:
    """Recursively collect every string value whose key matches ``key_pattern``."""
    out: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str) and key_pattern.search(key) and isinstance(value, str):
                out.append(value)
            else:
                out.extend(_find_all_strings(value, key_pattern))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_find_all_strings(item, key_pattern))
    return out


def _truthy_flag(value: Any) -> bool | None:
    """Interpret an Alibaba flag that may be bool, 0/1, or "true"/"false"."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "yes", "enable", "enabled", "1"):
            return True
        if low in ("false", "no", "disable", "disabled", "0", ""):
            return False
    return None


def _age_days(create_date: Any) -> int:
    """Age in days of an ISO-ish timestamp (e.g. RAM CreateDate '2020-10-12T09:12:00Z').
    Unparseable input -> 0 (never counted as stale on bad data)."""
    match = re.match(r"(\d{4})-(\d{2})-(\d{2})", str(create_date or ""))
    if not match:
        return 0
    try:
        then = dt.date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    except ValueError:
        return 0
    return max((dt.date.today() - then).days, 0)


def _cidr_is_open(cidr: str) -> bool:
    parts = [p.strip() for p in str(cidr).split(",") if p.strip()]
    return any(ALL_IP_RE.match(p) for p in parts)


def _parse_port_range(port_range: Any, protocol: Any) -> tuple[int, int] | str:
    """Return (low, high) for a numeric port range, or a string sentinel.

    ``-1/-1`` (all ports) and ICMP/GRE ranges are returned as descriptive
    strings so the caller can treat "all ports" distinctly from a numeric range.
    """
    text = str(port_range or "").strip()
    proto = str(protocol or "").strip().lower()
    if text in ("-1/-1", "-1", ""):
        return "all"
    match = re.fullmatch(r"(\d{1,5})/(\d{1,5})", text)
    if not match:
        return text or "unknown"
    low, high = int(match.group(1)), int(match.group(2))
    if low == -1 or (low == 1 and high == 65535):
        return "all"
    if proto in ("icmp", "gre", "all") and low <= 0:
        return "all"
    return (low, high)


# --------------------------------------------------------------------------
# Evidence store: scope-aware access to the collector's raw/ tree.
# --------------------------------------------------------------------------
class Evidence:
    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        self.raw = root / "raw"
        self.manifest = self._read_json(root / "manifest.json") or {}
        self.accounts_index = self._read_json(root / "accounts-index.json") or {}
        self.cost = self._read_json(root / "cost-candidates.json") or {}

    @staticmethod
    def _read_json(path: pathlib.Path) -> Any:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def _scope_dir(self, scope: str) -> pathlib.Path:
        return self.raw / scope if scope else self.raw

    def record(self, scope: str, label: str) -> Any:
        """Return the full saved record ({data|stdout, ok, ...}) for one label."""
        parts = [re.sub(r"[^A-Za-z0-9._-]", "_", p) for p in label.split("/") if p]
        if not parts:
            return None
        path = self._scope_dir(scope).joinpath(*parts[:-1], f"{parts[-1]}.json")
        return self._read_json(path)

    def data(self, scope: str, label: str) -> Any:
        """Return the ``data`` payload of an aliyun (RPC) record, else None."""
        rec = self.record(scope, label)
        if isinstance(rec, dict):
            return rec.get("data")
        return None

    def stdout(self, scope: str, label: str) -> str | None:
        """Return the ``stdout`` text of an ossutil record, else None."""
        rec = self.record(scope, label)
        if isinstance(rec, dict) and isinstance(rec.get("stdout"), str):
            return rec["stdout"]
        return None

    def list_ids(self, scope: str, subdir: str) -> list[str]:
        """List the per-resource evidence file stems under a scope subdir
        (e.g. ecs/sg-attribute/<region>) in sorted, deterministic order."""
        base = self._scope_dir(scope) / subdir
        if not base.is_dir():
            return []
        return sorted(p.stem for p in base.glob("*.json") if p.is_file())

    @property
    def regions(self) -> list[str]:
        regions = self.manifest.get("regions")
        return [r for r in regions if isinstance(r, str)] if isinstance(regions, list) else []

    def scopes(self) -> list[tuple[str, str]]:
        """Return (rawScope, accountLabel) pairs: management first, then every
        assessed member. accountLabel is the UID (or 'management')."""
        mgmt_id = self.manifest.get("assessedAccountId") or self.accounts_index.get("assessedAccountId")
        result: list[tuple[str, str]] = [("", str(mgmt_id) if mgmt_id else "management")]
        for member in _as_list(self.accounts_index.get("members")):
            if isinstance(member, dict) and member.get("result") == "assessed":
                uid = str(member.get("accountId") or "")
                if re.fullmatch(r"[0-9]{16,20}", uid):
                    result.append((f"accounts/{uid}", uid))
        return result


# --------------------------------------------------------------------------
# Finding assembly
# --------------------------------------------------------------------------
class FindingBuilder:
    def __init__(self) -> None:
        self._findings: list[dict[str, Any]] = []
        self._counters: dict[str, int] = {}

    def add(self, prefix: str, **fields: Any) -> str:
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        fid = f"{prefix}-{self._counters[prefix]:03d}"
        finding = {"id": fid}
        finding.update({k: v for k, v in fields.items() if v is not None})
        self._findings.append(finding)
        return fid

    @property
    def findings(self) -> list[dict[str, Any]]:
        return self._findings


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


class Triage:
    def __init__(self, evidence: Evidence, partition: str | None = None) -> None:
        self.ev = evidence
        self.fb = FindingBuilder()
        self.multi_account = bool(self.ev.manifest.get("multiAccount"))
        self.partition = partition or self.ev.manifest.get("partition")
        # Memoized ECS-inventory correlation, keyed by (scope, region).
        self._inst_cache: dict[tuple[str, str], tuple[dict[str, list[dict[str, Any]]], bool]] = {}
        # Effectively-public OSS buckets per account_label -> {bucket: finding_id},
        # so a downstream detector (e.g. audit log delivered to a public bucket)
        # can build a cross-referenced toxic-combination finding.
        self._public_buckets: dict[str, dict[str, str]] = {}

    def _link(self, id_a: str, id_b: str) -> None:
        """Bidirectionally cross-link two findings by id (attack-path chain)."""
        for fid, other in ((id_a, id_b), (id_b, id_a)):
            for f in self.fb.findings:
                if f["id"] == fid and other not in f.setdefault("relatedTo", []):
                    f["relatedTo"].append(other)

    def _account(self, scope: str, account_label: str) -> str | None:
        """The `account` field for a finding — only meaningful multi-account."""
        return account_label if self.multi_account else None

    # ---- detectors -------------------------------------------------------
    def detect_oss(self, scope: str, account_label: str) -> None:
        account = self._account(scope, account_label)
        account_bpa = self._oss_bpa_enabled(self.ev.stdout(scope, "oss/public-access-block"))
        for bucket in self.ev.list_ids(scope, "oss/stat"):
            stat = self.ev.stdout(scope, f"oss/stat/{bucket}") or ""
            acl_match = re.search(r"ACL\s*[:=]\s*(private|public-read-write|public-read)", stat, re.IGNORECASE)
            acl = acl_match.group(1).lower() if acl_match else None
            bucket_bpa = self._oss_bpa_enabled(self.ev.stdout(scope, f"oss/public-access-block/{bucket}"))
            bpa_on = bucket_bpa if bucket_bpa is not None else account_bpa
            bpa_note = ("" if bpa_on is None
                        else "、Block Public Access 有効(公開ACLはBPAで現在遮断)" if bpa_on
                        else "、Block Public Access 無効")
            if acl == "public-read-write":
                # BPA precedence: when Block Public Access is enabled it overrides
                # a public ACL, so the bucket is not currently reachable — a latent
                # misconfig (High), not live anonymous write (Critical).
                sev = "High" if bpa_on else "Critical"
                fid = self.fb.add(
                    "EXPOSURE", severity=sev, pillar="security", domain="external-exposure",
                    account=account, findingType="oss-public-write",
                    title=f"OSSバケットACLが匿名書き込み可 (public-read-write){'・BPAで現在遮断' if bpa_on else ''}: {bucket}",
                    scope=f"{account_label} / oss://{bucket}",
                    evidence=f"raw/{scope + '/' if scope else ''}oss/stat/{bucket}.json → ACL=public-read-write",
                    current=f"バケットACL=public-read-write{bpa_note}",
                    expected="ACL=private、アカウント/バケットで Block Public Access 有効、匿名 Allow なし",
                    gap=("BPAで現在は遮断されているが、ACL自体がpublic-read-write。BPA解除で即座に匿名書き込み可"
                         if bpa_on else "インターネットの誰でもがオブジェクトを読み取り・書き込み・削除できる"),
                    risk="情報漏えい、データ改ざん、暗号化型攻撃(ランサム)、マルウェア配布の踏み台化",
                    priorityReason="BPAが唯一の歯止め。ACL自体を是正しないと設定1つで即公開に戻る。" if bpa_on else None,
                    remediation="1) ACLをprivateへ 2) アカウントレベルBlock Public Accessを有効化 "
                                "3) bucket policyの匿名Allowを削除 4) アクセスログ/バージョニング/SSEを確認",
                    validation="ossutil stat が ACL=private、get-bucket-public-access-block=有効",
                    confidence="High", externalExposure=True, tags=["oss", "anonymous-write"],
                    references=[{"label": "OSS Block Public Access",
                                 "url": "https://www.alibabacloud.com/help/en/oss/user-guide/block-public-access"}],
                )
                if not bpa_on:
                    self._public_buckets.setdefault(account_label, {})[bucket] = fid
                    self._oss_public_hygiene(scope, account, account_label, bucket, fid, is_write=True)
            elif acl == "public-read":
                sev = "Medium" if bpa_on else "High"
                fid = self.fb.add(
                    "EXPOSURE", severity=sev, pillar="security", domain="external-exposure",
                    account=account, findingType="oss-public-read",
                    title=f"OSSバケットACLが匿名読み取り可 (public-read){'・BPAで現在遮断' if bpa_on else ''}: {bucket}",
                    scope=f"{account_label} / oss://{bucket}",
                    evidence=f"raw/{scope + '/' if scope else ''}oss/stat/{bucket}.json → ACL=public-read",
                    current=f"バケットACL=public-read{bpa_note}",
                    expected="ACL=private(静的公開用途でなければ)、Block Public Access 有効",
                    gap=("BPAで現在は遮断されているが、ACL自体がpublic-read。BPA解除で即公開"
                         if bpa_on else "インターネットの誰でもがオブジェクトを読み取れる"),
                    risk="機微データなら情報漏えいに直結。用途不明の公開は誤用リスク",
                    priorityReason="機微データを含む場合はCritical相当。公開用途か要確認。",
                    remediation="公開用途でなければ ACL=private、Block Public Access を有効化。"
                                "静的公開が必要なら対象prefixを最小化しRefererやCDN経由に限定。",
                    validation="ossutil stat が ACL=private、または公開が意図的で最小化されている",
                    confidence="High", externalExposure=True, tags=["oss", "public-read"],
                )
                if not bpa_on:
                    self._public_buckets.setdefault(account_label, {})[bucket] = fid
                    self._oss_public_hygiene(scope, account, account_label, bucket, fid, is_write=False)
            self._detect_oss_policy(scope, account_label, account, bucket)

    def _oss_public_hygiene(self, scope: str, account: str | None, account_label: str,
                            bucket: str, exposure_fid: str, is_write: bool) -> None:
        """Compound risks on an effectively-public bucket: no versioning (a
        world-writable bucket can't recover from anonymous tamper/ransom) and no
        access logging (exfiltration can't be detected or traced). Linked to the
        exposure finding so the report shows the full picture."""
        raw_prefix = f"raw/{scope + '/' if scope else ''}oss"
        if is_write and self._oss_versioning_enabled(scope, bucket) is False:
            rid = self.fb.add(
                "DATA", severity="Medium", pillar="security", domain="data",
                account=account, findingType="oss-public-write-no-versioning",
                title=f"匿名書き込み可バケットにバージョニングなし(復旧不可): {bucket}",
                scope=f"{account_label} / oss://{bucket}",
                evidence=f"{raw_prefix}/versioning/{bucket}.json → Status≠Enabled",
                current="public-read-write かつバケットバージョニングが無効",
                expected="バージョニング有効(できれば WORM/保持ポリシー)+アクセスログ",
                gap="匿名の上書き・削除が発生しても以前の版に戻せない",
                risk="ランサム的な暗号化上書き・データ破壊からの復旧手段がない。ログもなければ追跡も不可",
                remediation="まずACLをprivate化(EXPOSURE)。並行してバージョニング+アクセスログを有効化。",
                validation="get-bucket-versioning が Status=Enabled",
                confidence="High", externalExposure=False, tags=["oss", "versioning", "recovery"],
            )
            self._link(rid, exposure_fid)
        if self._oss_logging_enabled(scope, bucket) is False:
            lid = self.fb.add(
                "DATA", severity="Low", pillar="security", domain="data",
                account=account, findingType="oss-public-no-logging",
                title=f"公開バケットにアクセスログなし(持ち出しを追跡不能): {bucket}",
                scope=f"{account_label} / oss://{bucket}",
                evidence=f"{raw_prefix}/logging/{bucket}.json → LoggingEnabled なし",
                current="公開状態のバケットでアクセスログ(バケットロギング)が無効",
                expected="公開/機微バケットはアクセスログを別バケットへ記録し、異常アクセスを検知",
                gap="誰が何を持ち出したか(または改ざんしたか)を後から追えない",
                risk="漏えい/改ざんの発生・範囲・時期を特定できず、インシデント対応と法対応が困難",
                remediation="バケットのアクセスログを有効化(ログ先は非公開バケット)。まずACLをprivate化。",
                validation="get-bucket-logging に LoggingEnabled がある",
                confidence="High", externalExposure=False, tags=["oss", "logging", "detection"],
            )
            self._link(lid, exposure_fid)

    def _oss_logging_enabled(self, scope: str, bucket: str) -> bool | None:
        """True/False if bucket access-logging state is known, else None.
        get-bucket-logging returns BucketLoggingStatus.LoggingEnabled.TargetBucket
        when on, and an empty status when off."""
        raw = self.ev.stdout(scope, f"oss/logging/{bucket}")
        if raw is None:
            return None
        try:
            return _find_first(json.loads(raw), re.compile(r"^TargetBucket$", re.IGNORECASE)) is not None
        except json.JSONDecodeError:
            return None

    def _detect_oss_policy(self, scope: str, account_label: str, account: str | None, bucket: str) -> None:
        raw = self.ev.stdout(scope, f"oss/policy/{bucket}")
        if not raw:
            return
        try:
            policy = json.loads(raw)
        except json.JSONDecodeError:
            return
        anon_write = anon_read = False
        for stmt in _as_list(_dig(policy, "Statement")) or _as_list(policy.get("Statement") if isinstance(policy, dict) else None):
            if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).lower() != "allow":
                continue
            principals = stmt.get("Principal")
            flat = principals if isinstance(principals, list) else [principals]
            if not any(p == "*" or (isinstance(p, str) and p.strip() == "*") for p in flat):
                continue
            actions = stmt.get("Action")
            action_list = [a.lower() for a in (actions if isinstance(actions, list) else [actions]) if isinstance(a, str)]
            joined = " ".join(action_list)
            if "*" in joined or any(w in joined for w in ("put", "delete", "write", "append")):
                anon_write = True
            if any(w in joined for w in ("get", "list", "read")) or "*" in joined:
                anon_read = True
        if anon_write:
            self.fb.add(
                "EXPOSURE", severity="Critical", pillar="security", domain="external-exposure",
                account=account, findingType="oss-anonymous-policy-write",
                title=f"OSS bucket policy が匿名(*)に書き込みを許可: {bucket}",
                scope=f"{account_label} / oss://{bucket} (bucket policy)",
                evidence=f"raw/{scope + '/' if scope else ''}oss/policy/{bucket}.json → Principal:* Allow write",
                current="bucket policy に Principal=* の書き込みAllow文がある",
                expected="匿名Allowなし。公開が必要でも対象prefix/操作を最小化",
                gap="ACLと独立に、匿名ユーザーが書き込み可能",
                risk="データ改ざん・破壊、踏み台化。ACLをprivateにしてもpolicyで開いていれば公開のまま",
                remediation="bucket policy の匿名(Principal:*)書き込みAllow文を削除。Block Public Access を有効化。",
                validation="get-bucket-policy に Principal:* の書き込みAllowが無い",
                confidence="High", externalExposure=True, tags=["oss", "bucket-policy", "anonymous-write"],
            )
        elif anon_read:
            self.fb.add(
                "EXPOSURE", severity="High", pillar="security", domain="external-exposure",
                account=account, findingType="oss-anonymous-policy-read",
                title=f"OSS bucket policy が匿名(*)に読み取りを許可: {bucket}",
                scope=f"{account_label} / oss://{bucket} (bucket policy)",
                evidence=f"raw/{scope + '/' if scope else ''}oss/policy/{bucket}.json → Principal:* Allow read",
                current="bucket policy に Principal=* の読み取りAllow文がある",
                expected="匿名Allowなし、または静的公開用途で対象prefixを最小化",
                gap="ACLと独立に、匿名ユーザーが読み取り可能",
                risk="機微データなら情報漏えい。ACLをprivateにしてもpolicyで開いていれば公開のまま",
                remediation="不要なら匿名Allow文を削除。必要でも対象prefix/操作を最小化。",
                validation="get-bucket-policy に不要な Principal:* Allowが無い",
                confidence="High", externalExposure=True, tags=["oss", "bucket-policy", "public-read"],
            )

    @staticmethod
    def _oss_bpa_enabled(raw: str | None) -> bool | None:
        if not raw:
            return None
        try:
            return _truthy_flag(_find_first(json.loads(raw), re.compile(r"blockpublicaccess", re.IGNORECASE)))
        except json.JSONDecodeError:
            return None

    def _oss_versioning_enabled(self, scope: str, bucket: str) -> bool | None:
        """True/False if the bucket versioning state is known, else None.
        get-bucket-versioning returns Status=Enabled/Suspended, or an empty
        config (no Status) when versioning was never turned on."""
        raw = self.ev.stdout(scope, f"oss/versioning/{bucket}")
        if raw is None:
            return None
        try:
            status = _find_first(json.loads(raw), re.compile(r"^Status$", re.IGNORECASE))
        except json.JSONDecodeError:
            return None
        if status is None:
            return False  # valid empty config == versioning never enabled
        return str(status).strip().lower() == "enabled"

    def _instances_by_sg(self, scope: str, region: str) -> tuple[dict[str, list[dict[str, Any]]], bool]:
        """Map SecurityGroupId -> attached instances (with public-IP info).

        Returns (mapping, inventory_known). inventory_known is True only when
        the ECS inventory read verifiably succeeded — an EMPTY list is trusted
        only if the DryRun permission probe proved the caller was authorized
        (DescribeInstances silently returns [] to unauthorized identities).
        When the inventory is NOT known, callers must fail closed: keep the
        rule-based severity instead of downgrading to "unattached".

        Results are memoized per (scope, region): the correlation is consulted by
        both the SG detector and the public-IP inventory.
        """
        cache_key = (scope, region)
        if cache_key in self._inst_cache:
            return self._inst_cache[cache_key]
        rec = self.ev.record(scope, f"ecs/instances/{region}")
        # A single-page read carries ok=True; a multi-page run is written as an
        # aggregate (aggregated=True) with no ok field. Accept either, else the
        # correlation would silently never fire on any large (paginated) estate.
        if not isinstance(rec, dict) or not (rec.get("ok") is True or rec.get("aggregated") is True):
            result: tuple[dict[str, list[dict[str, Any]]], bool] = ({}, False)
            self._inst_cache[cache_key] = result
            return result
        instances = _as_list(_dig(rec.get("data"), "Instances", "Instance"))
        if not instances:
            probe = self.ev.record(scope, f"ecs/instances-permission-probe/{region}")
            if not (isinstance(probe, dict) and probe.get("ok") is True):
                self._inst_cache[cache_key] = ({}, False)
                return {}, False
        by_sg: dict[str, list[dict[str, Any]]] = {}
        for inst in instances:
            if not isinstance(inst, dict):
                continue
            # These fields are arrays, but Alibaba can serialize a single element
            # as a bare string; _str_list wraps that so we don't drop a public IP
            # or a security-group association (which would weaken the correlation).
            ips = [ip for ip in _str_list(_dig(inst, "PublicIpAddress", "IpAddress")) if ip]
            eip = _dig(inst, "EipAddress", "IpAddress")
            if isinstance(eip, str) and eip:
                ips.append(eip)
            entry = {"id": str(inst.get("InstanceId") or "?"),
                     "name": str(inst.get("InstanceName") or ""),
                     "public": bool(ips), "ip": ips[0] if ips else None}
            for sg in _str_list(_dig(inst, "SecurityGroupIds", "SecurityGroupId")):
                if sg:
                    by_sg.setdefault(sg, []).append(entry)
        self._inst_cache[cache_key] = (by_sg, True)
        return by_sg, True

    def detect_security_groups(self, scope: str, account_label: str) -> None:
        account = self._account(scope, account_label)
        for region in self.ev.regions:
            subdir = f"ecs/sg-attribute/{region}"
            sg_ids = self.ev.list_ids(scope, subdir)
            if not sg_ids:
                continue
            by_sg, inventory_known = self._instances_by_sg(scope, region)
            for sg_id in sg_ids:
                data = self.ev.data(scope, f"{subdir}/{sg_id}")
                open_hits = self._open_ingress_rules(_as_list(_dig(data, "Permissions", "Permission")))
                if not open_hits:
                    continue
                all_ports = any(h["port"] == "all" for h in open_hits)
                sensitive = sorted({h["label"] for h in open_hits if h.get("label")})
                web_only = all(isinstance(h["port"], tuple)
                               and set(range(h["port"][0], h["port"][1] + 1)) <= {80, 443}
                               for h in open_hits)
                if all_ports:
                    base, title_suffix = "Critical", "全ポートを 0.0.0.0/0 で開放"
                elif sensitive:
                    base = "Critical" if len(sensitive) > 1 else "High"
                    title_suffix = f"機微ポート({', '.join(sensitive)})を 0.0.0.0/0 で開放"
                elif web_only:
                    # Intentional web publishing (80/443) is usually fine; flag only
                    # for the WAF/intent review, per the exposure priority matrix.
                    base, title_suffix = "Low", "Web(80/443)を 0.0.0.0/0 で公開"
                else:
                    base, title_suffix = "Medium", "0.0.0.0/0 のインバウンド許可あり"

                # Reachability correlation (attack-paths.md: 到達可能性を必ず確認する)。
                # Escalate when the SG is on an instance that holds a public IP/EIP;
                # de-noise a dormant rule ONLY when the inventory verifiably proves
                # nothing is attached. Unknown inventory keeps the rule severity.
                attached = by_sg.get(sg_id, [])
                public_hosts = [a for a in attached if a["public"]]
                sev, confidence = base, "High"
                if web_only:
                    reach = "意図的なWeb公開の可能性が高い(WAF/認証/ログを確認)。"
                elif not inventory_known:
                    reach = "インスタンス関連付けは証跡未取得のため未確認(到達性は保守的に評価)。"
                    confidence = "Medium"
                elif public_hosts:
                    sev = "Critical" if base in ("Critical", "High") else base
                    example = public_hosts[0]
                    reach = (f"公網IP保持インスタンス {len(public_hosts)}台にアタッチ"
                             f"(例: {example['id']} {example['ip']})。公網から直接到達可能。"
                             "インスタンスRAMロールが付与されていれば資格情報奪取→横展開の燃料になる(AP-1)。")
                elif attached:
                    sev = "High" if base in ("Critical", "High") else base
                    reach = (f"アタッチ先 {len(attached)}台に公網IP/EIPなし"
                             "(公網からの直接経路の証跡なし。LB/NAT経由の到達は要確認)。")
                else:
                    sev = "Medium" if base in ("Critical", "High") else "Low"
                    reach = "どのインスタンスにも未アタッチ(現時点で到達経路なし。将来のアタッチで即公開)。"

                port_desc = "; ".join(sorted({h["desc"] for h in open_hits}))
                self.fb.add(
                    "EXPOSURE", severity=sev, pillar="security", domain="external-exposure",
                    account=account, findingType="sg-open-ingress",
                    title=f"安全组 {sg_id} が {title_suffix} ({region})",
                    scope=f"{account_label} / {sg_id} ({region})",
                    evidence=f"raw/{scope + '/' if scope else ''}{subdir}/{sg_id}.json → {port_desc}",
                    current=f"インバウンドで Source=0.0.0.0/0(または ::/0)・Policy=Accept: {port_desc}。{reach}",
                    expected="公網からの到達は最小限。管理/データポートは踏み台・VPN・特定運用IPに限定",
                    gap="インターネット全域から該当ポートへ到達できる設定",
                    risk=("全ポート開放は侵入の総合入口。" if all_ports else "")
                         + "総当たり攻撃・脆弱性スキャン・初期侵入の入口。到達先の認証が弱ければ即侵害。",
                    priorityReason=("公網IP保持インスタンスに実際に到達可能なため最優先。" if public_hosts
                                    else "外部公開設定。到達先と意図を確認して確定する。"),
                    remediation="該当の 0.0.0.0/0 Accept ルールを削除し、送信元を特定CIDR/踏み台に限定。"
                                "意図的なWeb公開(80/443)ならWAF/認証/ログを確認。",
                    validation="DescribeSecurityGroupAttribute に該当ポートの 0.0.0.0/0 Accept が無い",
                    confidence=confidence, externalExposure=True,
                    tags=["security-group", "0.0.0.0/0"]
                         + (["all-ports"] if all_ports else [])
                         + (["reachable-public"] if public_hosts else []),
                )

    @staticmethod
    def _open_ingress_rules(perms: Iterable[Any]) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        for perm in perms:
            if not isinstance(perm, dict):
                continue
            if str(perm.get("Direction", "ingress")).lower() not in ("ingress", "in", ""):
                continue
            if str(perm.get("Policy", "Accept")).lower() != "accept":
                continue
            source = perm.get("SourceCidrIp") or ""
            source6 = perm.get("Ipv6SourceCidrIp") or ""
            if not (_cidr_is_open(source) or _cidr_is_open(source6)):
                continue
            port = _parse_port_range(perm.get("PortRange"), perm.get("IpProtocol"))
            proto = str(perm.get("IpProtocol") or "").upper()
            if port == "all":
                hits.append({"port": "all", "label": None,
                             "desc": f"{proto} 全ポート 0.0.0.0/0 Accept"})
            elif isinstance(port, tuple):
                low, high = port
                labels = sorted({name for p, name in SENSITIVE_PORTS.items() if low <= p <= high})
                for label in (labels or [None]):
                    hits.append({"port": (low, high), "label": label,
                                 "desc": f"{proto} {low}-{high} 0.0.0.0/0 Accept"
                                         + (f" [{label}]" if label else "")})
        return hits

    def detect_public_databases(self, scope: str, account_label: str) -> None:
        account = self._account(scope, account_label)
        ip_list_re = re.compile(r"SecurityIp?List", re.IGNORECASE)
        for region in self.ev.regions:
            rds_net = self._rds_net_types(scope, region)
            for db_id in self.ev.list_ids(scope, f"rds/ip-whitelist/{region}"):
                data = self.ev.data(scope, f"rds/ip-whitelist/{region}/{db_id}")
                if any(_cidr_is_open(s) for s in _find_all_strings(data, ip_list_re)):
                    self._add_public_db(scope, account, account_label, "RDS", region, db_id,
                                        "rds/ip-whitelist", net_type=rds_net.get(db_id))
            redis_auth = self._redis_password_free(scope, region)
            flagged_open: set[str] = set()
            for db_id in self.ev.list_ids(scope, f"redis/security-ips/{region}"):
                data = self.ev.data(scope, f"redis/security-ips/{region}/{db_id}")
                if any(_cidr_is_open(s) for s in _find_all_strings(data, ip_list_re)):
                    flagged_open.add(db_id)
                    self._add_public_db(scope, account, account_label, "Redis", region, db_id,
                                        "redis/security-ips", password_free=redis_auth.get(db_id))
            # Password-free Redis whose whitelist is NOT wide-open: still a
            # lateral-movement amplifier (AP-2) — any host on the allowed
            # network reads/writes everything without credentials.
            for db_id, free in sorted(redis_auth.items()):
                if free and db_id not in flagged_open:
                    self.fb.add(
                        "DATA", severity="Medium", pillar="security", domain="data",
                        account=account, findingType="redis-password-free",
                        title=f"Redis が免密(パスワードなし)アクセス許可: {db_id} ({region})",
                        scope=f"{account_label} / Redis {db_id} ({region})",
                        evidence=f"raw/{scope + '/' if scope else ''}redis/instances/{region}.json → VpcAuthMode=Close",
                        current="VpcAuthMode=Close(VPC内からパスワードなしで接続可能)",
                        expected="パスワード/ACL認証を必須にする(免密を無効化)",
                        gap="ホワイトリスト内のあらゆるホストが認証なしで全データにアクセスできる",
                        risk="SSRF・侵害済みホストからの横展開時に、認証という最後の砦がない(AP-2)",
                        remediation="免密アクセスを無効化しパスワード/ACLを有効化。接続元アプリの資格情報対応を先に準備。",
                        validation="DescribeInstances (r-kvstore) で VpcAuthMode=Open",
                        confidence="High", externalExposure=False, tags=["redis", "no-auth"],
                    )

    def _rds_net_types(self, scope: str, region: str) -> dict[str, str]:
        """DBInstanceId -> DBInstanceNetType (Internet/Intranet) from the RDS list."""
        data = self.ev.data(scope, f"rds/db-instances/{region}")
        out: dict[str, str] = {}
        for inst in _as_list(_dig(data, "Items", "DBInstance")):
            if isinstance(inst, dict) and inst.get("DBInstanceId"):
                net = inst.get("DBInstanceNetType")
                if isinstance(net, str) and net:
                    out[str(inst["DBInstanceId"])] = net
        return out

    def _redis_password_free(self, scope: str, region: str) -> dict[str, bool]:
        """InstanceId -> True when VpcAuthMode=Close (password-free access)."""
        data = self.ev.data(scope, f"redis/instances/{region}")
        out: dict[str, bool] = {}
        for inst in _as_list(_dig(data, "Instances", "KVStoreInstance")):
            if isinstance(inst, dict) and inst.get("InstanceId"):
                mode = str(inst.get("VpcAuthMode") or "").strip().lower()
                if mode:
                    out[str(inst["InstanceId"])] = mode == "close"
        return out

    def _add_public_db(self, scope: str, account: str | None, account_label: str,
                       kind: str, region: str, db_id: str, subdir: str,
                       net_type: str | None = None, password_free: bool | None = None) -> None:
        # Severity honesty (external-exposure.md §5): 0.0.0.0/0 + public endpoint
        # is Critical. With an INTRANET-ONLY endpoint proven by evidence, the
        # internet cannot reach it directly -> High (still an AP-2 pivot). With
        # no endpoint evidence, fail closed: Critical at Medium confidence.
        severity, confidence = "Critical", "Medium"
        if isinstance(net_type, str) and net_type.strip().lower() == "internet":
            confidence = "High"
            endpoint_note = "公網(Internet)エンドポイントの証跡あり: 事実上インターネットに開いたDB。"
        elif isinstance(net_type, str) and net_type.strip().lower() == "intranet":
            severity, confidence = "High", "High"
            endpoint_note = ("エンドポイントは内網(Intranet)の証跡: 公網からの直接到達経路はないが、"
                             "SSRF・侵害ホスト経由の横展開で全面開放が刺さる(AP-2)。")
        else:
            endpoint_note = "公網接続の有無は証跡未取得(DescribeDBInstanceNetInfo で要確認)。保守的にCritical扱い。"
        auth_note = ""
        if kind == "Redis" and password_free:
            severity, confidence = "Critical", "High"
            auth_note = "さらに VpcAuthMode=Close(免密)のため、到達=無認証で全データ操作可能。"
        self.fb.add(
            "EXPOSURE", severity=severity, pillar="security", domain="external-exposure",
            account=account, findingType="db-whitelist-open",
            title=f"{kind} の IPホワイトリストに 0.0.0.0/0 (全許可): {db_id} ({region})"
                  + (" + 免密" if auth_note else ""),
            scope=f"{account_label} / {kind} {db_id} ({region})",
            evidence=f"raw/{scope + '/' if scope else ''}{subdir}/{region}/{db_id}.json → SecurityIPList に 0.0.0.0/0",
            current=f"{kind} のアクセスホワイトリストが 0.0.0.0/0(全IP許可)。{endpoint_note}{auth_note}",
            expected="ホワイトリストは特定CIDRのみ。公網接続は原則無効。認証必須(Redisは免密禁止)",
            gap="ネットワーク層のアクセス制御が実質無効",
            risk="到達できれば認証次第で全データの読み書き・削除。" + (auth_note or "Redis免密なら認証なしで侵害。"),
            priorityReason="データストアの外部到達は最も影響が大きい。ホワイトリスト是正が最優先。",
            remediation="ホワイトリストから 0.0.0.0/0 を削除し特定IPへ。公網接続を無効化。"
                        + ("Redisはパスワード/ACL認証を有効化。" if kind == "Redis" else "SSL/TLSを有効化。"),
            validation=("DescribeSecurityIps" if kind == "Redis" else "DescribeDBInstanceIPArrayList")
                       + " に 0.0.0.0/0 が無く、公網エンドポイントが無効",
            confidence=confidence, externalExposure=True,
            tags=[kind.lower(), "0.0.0.0/0", "public-database"] + (["no-auth"] if auth_note else []),
        )

    def detect_rds_tde(self, scope: str, account_label: str) -> None:
        account = self._account(scope, account_label)
        for region in self.ev.regions:
            for db_id in self.ev.list_ids(scope, f"rds/tde/{region}"):
                data = self.ev.data(scope, f"rds/tde/{region}/{db_id}")
                status = _find_first(data, re.compile(r"^TDEStatus$", re.IGNORECASE))
                if isinstance(status, str) and status.strip().lower() in ("disabled", "disable", "0"):
                    self.fb.add(
                        "DATA", severity="Medium", pillar="security", domain="data",
                        account=account, findingType="rds-tde-disabled",
                        title=f"RDS の保管時暗号化(TDE)が無効: {db_id} ({region})",
                        scope=f"{account_label} / RDS {db_id} ({region})",
                        evidence=f"raw/{scope + '/' if scope else ''}rds/tde/{region}/{db_id}.json → TDEStatus=Disabled",
                        current="TDE(透明数据加密)=Disabled",
                        expected="機微データを扱うRDSはTDEまたはディスク暗号化を有効化",
                        gap="保管時暗号化がなく、規制/監査要件に不足する場合がある",
                        risk="ストレージ層の窃取・不適切アクセス時にデータが平文で読める。等保/PCI等で不備",
                        remediation="対象RDSでTDEを有効化(要KMS)。既存データへの影響と性能を検証してから適用。",
                        validation="DescribeDBInstanceTDE が TDEStatus=Enabled",
                        confidence="High", externalExposure=False, tags=["rds", "encryption-at-rest"],
                    )

    def detect_internet_lbs(self, scope: str, account_label: str) -> None:
        account = self._account(scope, account_label)
        internet = 0
        example_region = None
        for region in self.ev.regions:
            for label, path in (("slb/load-balancers", ("LoadBalancers", "LoadBalancer")),
                                ("alb/load-balancers", ("LoadBalancers",)),
                                ("nlb/load-balancers", ("LoadBalancers",))):
                data = self.ev.data(scope, f"{label}/{region}")
                for lb in _as_list(_dig(data, *path)):
                    if isinstance(lb, dict) and str(lb.get("AddressType", "")).lower() == "internet":
                        internet += 1
                        example_region = example_region or region
        if internet:
            self.fb.add(
                "NET", severity="Low", pillar="security", domain="network",
                account=account, findingType="internet-facing-lb",
                title=f"インターネット向けロードバランサ {internet} 個",
                scope=f"{account_label} (例: {example_region})",
                evidence="DescribeLoadBalancers/ListLoadBalancers → AddressType=internet",
                current=f"AddressType=internet のLBが {internet} 個",
                expected="internet向けLBは公開前提のWeb/APIに限定。管理画面/DB/内部APIは非公開",
                gap="公開LBの背後に管理/内部サービスがあると重大化(要バックエンド確認)",
                risk="意図的なWeb公開なら低リスク。管理/内部サービス公開ならHigh〜Critical",
                priorityReason="単体では観測事実。開いた安全组や管理UIと重なる場合に優先度が上がる。",
                remediation="各internet LBのリスナ/バックエンドが公開意図どおりか確認。管理系はintranet化。",
                validation="internet LBが公開意図のサービスに限定され、HTTPS/WAF/ログが有効",
                confidence="Medium", externalExposure=True, tags=["load-balancer", "internet-facing"],
            )

    def detect_root_and_mfa(self, scope: str, account_label: str) -> None:
        account = self._account(scope, account_label)
        practice = self.ev.data(scope, "ram/account-security-practice")
        root_ak = _find_first(practice, re.compile(r"^RootWithAccessKey$", re.IGNORECASE))
        if _truthy_flag(root_ak):
            self.fb.add(
                "RAM", severity="Critical", pillar="security", domain="ram",
                account=account, findingType="root-access-key",
                title="root(主账号)に有効な AccessKey が存在",
                scope=f"{account_label} (root / 主账号)",
                evidence=f"raw/{scope + '/' if scope else ''}ram/account-security-practice.json → RootWithAccessKey",
                current="root アカウントに AccessKey が存在する",
                expected="root AccessKey は存在しない。自動化は最小権限のRAMロール/STSへ",
                gap="無制限権限の長期鍵が存在する",
                risk="漏えい時にアカウント全体を掌握される。Control Policy も RAM 境界も効かない最上位権限",
                priorityReason="単独でもCritical。RD全体掌握(AP-8)の起点になり得る。",
                remediation="root AccessKey を削除。必要な自動化は最小権限のRAMロール/STSへ移行し、rootにMFAを設定。",
                validation="rootにAccessKeyが無いこと(コンソール/IMSで確認)",
                confidence="High", externalExposure=False, tags=["root", "access-key"],
            )

        mfa_info = self.ev.data(scope, "ram/account-mfa-info")
        root_mfa = _find_first(mfa_info, re.compile(r"IsMFAEnable|MFAEnabled", re.IGNORECASE))
        confidence = "High"
        if root_mfa is None:
            root_mfa = _find_first(practice, re.compile(r"^BindMfa$", re.IGNORECASE))
            confidence = "Medium"
        if root_mfa is not None and _truthy_flag(root_mfa) is False:
            self.fb.add(
                "RAM", severity="High", pillar="security", domain="ram",
                account=account, findingType="root-mfa-disabled",
                title="root(主账号)の MFA が未設定",
                scope=f"{account_label} (root / 主账号)",
                evidence=f"raw/{scope + '/' if scope else ''}ram/account-mfa-info.json → MFA無効",
                current="root アカウントの多要素認証(MFA)が無効",
                expected="root は MFA 必須。日常操作は root を使わず最小権限のRAMで行う",
                gap="最上位アカウントが単一要素(パスワード)で保護されている",
                risk="root 資格情報の漏えい/総当たりでアカウント全体を掌握される",
                remediation="root に仮想/ハードウェアMFAを設定。root の日常利用を停止しRAMへ移行。",
                validation="GetAccountMFAInfo が MFA有効",
                confidence=confidence, externalExposure=False, tags=["root", "mfa"],
            )

        # The account's own security-practice metric flags RAM users holding an
        # UNUSED AccessKey — a standing credential-leak surface (AP-3 fuel). This
        # signal is available WITHOUT --include-ram-user-detail, so it catches
        # key hygiene even on a light scan (distinct from the stale/rotation axis).
        unused = _find_first(practice, re.compile(r"^SubUserWithUnusedAccessKey$", re.IGNORECASE))
        unused_n = unused if isinstance(unused, int) and not isinstance(unused, bool) else None
        if (unused_n is not None and unused_n > 0) or (unused_n is None and _truthy_flag(unused)):
            count_txt = f"{unused_n} 名" if unused_n is not None else "あり"
            self.fb.add(
                "RAM", severity="Medium", pillar="security", domain="ram",
                account=account, findingType="unused-access-keys",
                title=f"未使用の AccessKey を持つ RAM ユーザーが存在 ({count_txt})",
                scope=f"{account_label}",
                evidence=f"raw/{scope + '/' if scope else ''}ram/account-security-practice.json "
                         "→ SubUserWithUnusedAccessKey",
                current=f"アカウントのセキュリティ診断が、未使用AccessKeyを持つRAMユーザーを {count_txt} 報告",
                expected="未使用AccessKeyは削除。必要な自動化はロール/STSへ。AKは定期ローテーション",
                gap="使われていない静的資格情報が放置されている",
                risk="コード/ログ/イメージへの混入や過去の漏えいが今も有効な鍵として残る(AP-3)",
                remediation="GetAccessKeyLastUsed で未使用AKを特定し削除。発行元をSTS/ロールへ移行。",
                validation="GetAccountSecurityPracticeReport の未使用AK件数が0",
                confidence="High", externalExposure=False, tags=["ram", "access-key", "unused"],
            )

    def detect_ram_roles(self, scope: str, account_label: str) -> None:
        """CIEM / attack-path (AP-1, AP-8): analyse RAM role TRUST (who can assume)
        against role PRIVILEGE (what it grants). A role that anyone — or any ECS —
        can assume into administrator is the classic 'public workload → permissive
        role → account takeover' path. Trust comes from ListRoles
        (AssumeRolePolicyDocument); privilege from ListPoliciesForRole (needs
        --include-ram-user-detail)."""
        account = self._account(scope, account_label)
        self_uid = str(_dig(self.ev.data(scope, "identity/caller-identity"), "AccountId") or "")
        for role in _as_list(_dig(self.ev.data(scope, "ram/roles"), "Roles", "Role")):
            if not isinstance(role, dict) or not role.get("RoleName"):
                continue
            name = str(role["RoleName"])
            trust = self._parse_trust(role.get("AssumeRolePolicyDocument"))
            principals = self._trust_principals(trust)
            priv = self._role_privilege(scope, name)  # "admin" | "broad" | "scoped" | None
            is_admin = priv == "admin"
            priv_note = ("。付与ポリシーに管理者権限(AdministratorAccess)あり" if is_admin
                         else "。付与ポリシーに広範な *FullAccess あり" if priv == "broad"
                         else "。付与ポリシーは未収集(--include-ram-user-detail)" if priv is None else "")
            ecs_assumable = any(p == "ecs.aliyuncs.com" or p.endswith(".ecs.aliyuncs.com")
                                for p in principals.get("service", []))
            anyone = principals.get("anonymous", False)
            external_accounts = [a for a in principals.get("accounts", [])
                                 if self_uid and self._arn_account(a) not in ("", self_uid)]

            if anyone:
                # An open trust boundary (Principal:*) is a finding regardless of
                # privilege: Critical for admin, High if broad/unknown, Medium if
                # the grant is known-scoped.
                sev = "Critical" if is_admin else "Medium" if priv == "scoped" else "High"
                self.fb.add(
                    "RAM", severity=sev, pillar="security", domain="ram",
                    account=account, findingType="role-assumable-by-anyone",
                    title=f"RAMロールが任意プリンシパル(*)からassume可能: {name}"
                          + ("(管理者権限)" if is_admin else ""),
                    scope=f"{account_label} / role {name}",
                    evidence=f"raw/{scope + '/' if scope else ''}ram/roles.json → AssumeRolePolicyDocument Principal '*'",
                    current=f"信頼ポリシーが Principal=* を許可{priv_note}",
                    expected="assume可能元を特定サービス/アカウント/条件に限定。管理者権限ロールは特に厳格化",
                    gap="誰でも(条件次第で外部含む)このロールを引き受けられる",
                    risk=("任意プリンシパルが管理者権限を取得→アカウント乗っ取り(AP-8)" if is_admin
                          else "任意プリンシパルがこのロールの権限を取得できる"),
                    priorityReason="信頼境界の全開放。攻撃対象領域が最大化する。",
                    remediation="信頼ポリシーの Principal を最小化(特定サービス/アカウント+Condition)。",
                    validation="AssumeRolePolicyDocument に Principal=* が無い",
                    confidence="High", externalExposure=False, tags=["ciem", "ram-role", "trust"],
                )
            elif ecs_assumable and priv in ("admin", "broad"):
                self.fb.add(
                    "RAM", severity="High" if is_admin else "Medium", pillar="security", domain="ram",
                    account=account, findingType="ecs-role-admin" if is_admin else "ecs-role-broad",
                    title=(f"ECSインスタンスロールが管理者権限: {name}" if is_admin
                           else f"ECSインスタンスロールが広範権限(*FullAccess): {name}"),
                    scope=f"{account_label} / role {name}",
                    evidence=f"raw/{scope + '/' if scope else ''}ram/roles.json (trust=ecs) + "
                             f"ram/policies-for-role/{name}.json ({'AdministratorAccess' if is_admin else '*FullAccess'})",
                    current=f"ecs.aliyuncs.com がassume可能かつ{'管理者' if is_admin else '広範(*FullAccess)'}権限を付与",
                    expected="インスタンスロールは最小権限。管理者権限を持たせない",
                    gap="このロールを持つECSが侵害されると当該権限が奪われる",
                    risk=("公網公開ECS(EXPOSURE)→メタデータ→本ロールの一時認証→アカウント全体へ横展開(AP-1)"
                          if is_admin else "このロールを持つECSの侵害で当該サービスの広範な操作(データ持ち出し等)が可能"),
                    priorityReason="公開ECSと組み合わさると優先度が上がる。まず権限を絞る。",
                    remediation="ロールの付与ポリシーを最小権限に。ECSメタデータ加固モードを有効化。",
                    validation="ListPoliciesForRole に AdministratorAccess/広範FullAccessが無い",
                    confidence="High",
                    externalExposure=False,
                    tags=["ciem", "ram-role", "instance-role"] + (["ap-1"] if is_admin else []),
                )
            elif external_accounts:
                self.fb.add(
                    "RAM", severity="High" if is_admin else "Medium", pillar="security", domain="ram",
                    account=account, findingType="role-cross-account-trust",
                    title=f"RAMロールが外部アカウントからassume可能: {name}" + ("(管理者権限)" if is_admin else ""),
                    scope=f"{account_label} / role {name}",
                    evidence=f"raw/{scope + '/' if scope else ''}ram/roles.json → 信頼先に外部UID "
                             f"{', '.join(external_accounts[:3])}",
                    current=f"信頼ポリシーが現アカウント以外のRAMプリンシパルを許可{priv_note}",
                    expected="外部信頼は意図した相手のみ。ExternalId等の条件で保護",
                    gap="外部アカウントがこのロールを引き受け可能(意図的パートナー連携なら受容)",
                    risk="外部/委任先の侵害が波及。管理者権限付きなら影響大",
                    remediation="信頼先UIDを確認し不要なら削除。必要ならExternalId/Conditionを付与。",
                    validation="信頼先が意図した外部アカウントのみ",
                    confidence="Medium", externalExposure=False, tags=["ciem", "ram-role", "cross-account"],
                )

    @staticmethod
    def _parse_trust(doc: Any) -> Any:
        """A policy document (trust policy or custom-policy PolicyDocument) may be
        an already-parsed dict, a JSON string, or a URL-encoded JSON string
        (some API/CLI serializations percent-encode it). Try direct parse first,
        then an unquote fallback — unquote is a no-op on a normal JSON string, so
        this only ever helps. Returns None when it can't be parsed."""
        if isinstance(doc, dict):
            return doc
        if isinstance(doc, str) and doc.strip():
            try:
                return json.loads(doc)
            except json.JSONDecodeError:
                pass
            if "%" in doc:
                try:
                    return json.loads(urllib.parse.unquote(doc))
                except (json.JSONDecodeError, ValueError):
                    return None
        return None

    @staticmethod
    def _trust_principals(trust: Any) -> dict[str, Any]:
        """Extract Allow-statement principals from a trust policy into
        {service:[...], accounts:[...], anonymous:bool}."""
        services: list[str] = []
        accounts: list[str] = []
        anonymous = False
        for stmt in _as_list(_dig(trust, "Statement")):
            if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).lower() != "allow":
                continue
            principal = stmt.get("Principal")
            if principal == "*" or (isinstance(principal, str) and principal.strip() == "*"):
                anonymous = True
                continue
            if not isinstance(principal, dict):
                continue
            for svc in _str_list(principal.get("Service")):
                # A bare "*" under Service is an open trust boundary too (any
                # service can assume), not a named service principal — treat it
                # like RAM:* / Federated:* so it still triggers the anyone-assume
                # finding instead of being filed as an ordinary service.
                if svc.strip() == "*":
                    anonymous = True
                else:
                    services.append(svc)
            for ram in _str_list(principal.get("RAM")):
                if ram.strip() == "*":
                    anonymous = True
                else:
                    accounts.append(ram)
            if "*" in _str_list(principal.get("Federated")):
                anonymous = True
        return {"service": services, "accounts": accounts, "anonymous": anonymous}

    def _role_privilege(self, scope: str, role_name: str) -> str | None:
        """Classify a role's attached policies: "admin" (AdministratorAccess),
        "broad" (some *FullAccess, e.g. AliyunOSSFullAccess), or "scoped".
        None when the policies were not collected (--include-ram-user-detail off)
        — so callers can stay conservative instead of assuming clean. Only
        AdministratorAccess is treated as account-takeover admin (a broad
        service FullAccess is serious but not full account control)."""
        return self._policies_privilege(self.ev.data(scope, f"ram/policies-for-role/{role_name}"))

    @staticmethod
    def _policies_privilege(data: Any) -> str | None:
        """Classify an attached-policy list (ListPoliciesFor{Role,Group}) into
        "admin" / "broad" / "scoped", or None when the list was not collected.
        Shared by role (attack-path) and group (blast-radius) analysis so both
        apply the identical AdministratorAccess-vs-*FullAccess distinction."""
        if data is None:
            return None
        names = [p.get("PolicyName") for p in _as_list(_dig(data, "Policies", "Policy"))
                 if isinstance(p, dict)]
        names = [n for n in names if isinstance(n, str)]
        if any(n == "AdministratorAccess" for n in names):
            return "admin"
        if any(n.endswith("FullAccess") for n in names):
            return "broad"
        return "scoped"

    @staticmethod
    def _arn_account(arn: str) -> str:
        """Extract the numeric account UID from a RAM principal ARN
        (acs:ram::<uid>:root / :user/x / :role/y), else "". Exact segment match
        avoids treating one UID as another's substring."""
        m = re.search(r"acs:ram::(\d+):", arn) if isinstance(arn, str) else None
        return m.group(1) if m else ""

    def detect_custom_policies(self, scope: str, account_label: str) -> None:
        """Custom RAM policies that grant Action:* on Resource:* are shadow-admin
        — an over-privilege that policy names hide. Needs the policy document
        (GetPolicy via --include-ram-user-detail)."""
        account = self._account(scope, account_label)
        for policy in _as_list(_dig(self.ev.data(scope, "ram/policies-custom"), "Policies", "Policy")):
            if not isinstance(policy, dict) or not policy.get("PolicyName"):
                continue
            name = str(policy["PolicyName"])
            doc_raw = _find_first(self.ev.data(scope, f"ram/policy-doc/{name}"),
                                  re.compile(r"^PolicyDocument$", re.IGNORECASE))
            document = self._parse_trust(doc_raw)  # same JSON-string-or-dict handling
            if document is None:
                continue
            if self._policy_is_wildcard_admin(document):
                self.fb.add(
                    "RAM", severity="High", pillar="security", domain="ram",
                    account=account, findingType="custom-policy-wildcard-admin",
                    title=f"実質管理者権限のカスタムポリシー(Action:* Resource:*): {name}",
                    scope=f"{account_label} / custom policy {name}",
                    evidence=f"raw/{scope + '/' if scope else ''}ram/policy-doc/{name}.json "
                             "→ Allow Action:* Resource:*",
                    current="カスタムポリシーが全アクション×全リソースを Allow",
                    expected="最小権限。ワイルドカードは必要な操作/リソースに限定",
                    gap="ポリシー名では分からない管理者相当の権限が付与されている",
                    risk="このポリシーを持つユーザー/ロール/グループは実質何でもできる。権限昇格の温床",
                    priorityReason="付与先(ユーザー/ロール)次第で即アカウント掌握。まず範囲を絞る。",
                    remediation="Action/Resource を必要最小限へ。管理者相当が必要なら AdministratorAccess を明示付与し監査。",
                    validation="当該カスタムポリシーに Action:* かつ Resource:* の Allow が無い",
                    confidence="High", externalExposure=False, tags=["ciem", "custom-policy", "wildcard"],
                )

    def detect_ram_groups(self, scope: str, account_label: str) -> None:
        """CIEM blast-radius: a RAM GROUP directly attached AdministratorAccess (or
        a broad *FullAccess) makes every member inherit that power — an over-grant
        that hides one indirection away from the user list. Needs the attached
        policies (ListPoliciesForGroup via --include-ram-user-detail); absent that
        the group is skipped (not asserted clean)."""
        account = self._account(scope, account_label)
        mfa_bound = self._virtual_mfa_bound(scope)
        for group in _as_list(_dig(self.ev.data(scope, "ram/groups"), "Groups", "Group")):
            if not isinstance(group, dict) or not group.get("GroupName"):
                continue
            name = str(group["GroupName"])
            level = self._policies_privilege(self.ev.data(scope, f"ram/policies-for-group/{name}"))
            if level not in ("admin", "broad"):
                continue  # None (not collected) or "scoped" -> nothing to flag
            is_admin = level == "admin"
            group_fid = self.fb.add(
                "RAM", severity="High" if is_admin else "Medium", pillar="security", domain="ram",
                account=account,
                findingType="group-admin" if is_admin else "group-broad",
                title=(f"RAMグループが管理者権限(AdministratorAccess): {name}" if is_admin
                       else f"RAMグループが広範権限(*FullAccess): {name}"),
                scope=f"{account_label} / group {name}",
                evidence=f"raw/{scope + '/' if scope else ''}ram/policies-for-group/{name}.json "
                         f"→ {'AdministratorAccess' if is_admin else '*FullAccess'}",
                current=f"グループ {name} に{'管理者' if is_admin else '広範(*FullAccess)'}ポリシーが直接付与",
                expected="グループ権限は職務に最小化。管理者権限はグループ経由で配らず、"
                         "個別付与+MFA+監査で限定",
                gap="このグループの全メンバーが当該権限を継承する(メンバー追加で権限が自動拡大)",
                risk=("メンバー全員が実質アカウント管理者。1人分の資格情報漏えいで全体掌握。"
                      "グループは棚卸し漏れしやすく気付きにくい" if is_admin
                      else "メンバー全員が当該サービスの広範な操作(データ持ち出し等)が可能"),
                priorityReason=("管理者権限がグループ経由で拡散。メンバー構成を確認し即最小化。" if is_admin
                                else "広範権限の共有。メンバーと用途を確認して絞る。"),
                remediation="グループから管理者/広範ポリシーを外し、職務に応じた最小権限ポリシーへ。"
                            "管理者が必要なメンバーには個別付与+MFAで限定し監査。",
                validation="ListPoliciesForGroup に AdministratorAccess/広範FullAccess が無い",
                confidence="High", externalExposure=False,
                tags=["ciem", "ram-group"] + (["admin"] if is_admin else []),
            )
            if is_admin:
                self._flag_admin_group_members_no_mfa(scope, account, account_label,
                                                      name, group_fid, mfa_bound)

    def _flag_admin_group_members_no_mfa(self, scope: str, account: str | None, account_label: str,
                                         group_name: str, group_fid: str, mfa_bound: set[str]) -> None:
        """AP-3 via group: members of an ADMIN group who have no virtual MFA are
        single-factor administrators — a path detect_ram_users misses because the
        admin comes from group membership, not a directly-attached policy. Fires
        only when membership is actually collected (ListUsersForGroup); absent
        that, the group finding already stands on its own."""
        members_data = self.ev.data(scope, f"ram/users-for-group/{group_name}")
        if members_data is None:
            return  # membership not collected -> don't assert anything about it
        members = [str(u["UserName"]) for u in _as_list(_dig(members_data, "Users", "User"))
                   if isinstance(u, dict) and u.get("UserName")]
        unprotected = [m for m in members if m not in mfa_bound]
        if not unprotected:
            return
        examples = ", ".join(unprotected[:5]) + ("…" if len(unprotected) > 5 else "")
        fid = self.fb.add(
            "RAM", severity="High", pillar="security", domain="ram",
            account=account, findingType="admin-group-member-no-mfa",
            title=f"管理者グループ {group_name} のメンバー {len(unprotected)} 名に仮想MFAの証跡なし",
            scope=f"{account_label} / group {group_name} → {examples}",
            evidence=f"raw/{scope + '/' if scope else ''}ram/users-for-group/{group_name}.json + "
                     "ram/virtual-mfa-devices.json の突き合わせ",
            current=f"AdministratorAccess を継承する管理者グループ {group_name} のメンバーのうち "
                    f"{len(unprotected)} 名が仮想MFAデバイス未バインド。",
            expected="管理者権限を継承するユーザーはMFA必須。常設Adminを減らしロール昇格へ",
            gap="グループ経由で管理者権限を持つユーザーが単一要素で全権を行使できる"
                "(直接付与ではないため見落とされやすい)",
            risk="資格情報漏えい/フィッシング1回でアカウント全体を掌握される(AP-3、グループ継承経路)",
            priorityReason="管理者相当かつMFAなし。直接付与の穴と同じ危険度だが検出されにくい。",
            remediation="対象メンバーにMFAをバインド。またはグループの管理者権限を外し個別最小権限へ。",
            validation="ListVirtualMFADevices に当該メンバーがバインド済み、または管理者グループから除外",
            confidence="Medium",  # U2F/パスキーは ListVirtualMFADevices に現れない
            externalExposure=False, tags=["ram", "mfa", "admin", "ram-group"],
        )
        self._link(fid, group_fid)

    @staticmethod
    def _policy_is_wildcard_admin(document: Any) -> bool:
        for stmt in _as_list(_dig(document, "Statement")):
            if not isinstance(stmt, dict) or str(stmt.get("Effect", "")).lower() != "allow":
                continue
            actions = _str_list(stmt.get("Action")) or _str_list(stmt.get("action"))
            resources = _str_list(stmt.get("Resource")) or _str_list(stmt.get("resource"))
            action_all = any(a in ("*", "*:*") for a in actions)
            resource_all = any(r == "*" for r in resources)
            if action_all and resource_all:
                return True
        return False

    def _virtual_mfa_bound(self, scope: str) -> set[str]:
        """UserNames that have a VIRTUAL MFA device bound (ListVirtualMFADevices).
        NOTE: U2F/passkey MFA does not appear here, so absence is 'no virtual-MFA
        evidence', not proof of no MFA — callers stay at Medium confidence."""
        return {name for d in _as_list(_dig(self.ev.data(scope, "ram/virtual-mfa-devices"),
                                            "VirtualMFADevices", "VirtualMFADevice"))
                if isinstance(d, dict) and isinstance(name := _dig(d, "User", "UserName"), str)}

    def detect_ram_users(self, scope: str, account_label: str) -> None:
        """AP-3: AdministratorAccess user without MFA (+ active AK) and stale
        active AccessKeys. Uses the per-user detail collected with
        --include-ram-user-detail; when absent, says so instead of staying silent."""
        account = self._account(scope, account_label)
        users = [u for u in _as_list(_dig(self.ev.data(scope, "ram/users"), "Users", "User"))
                 if isinstance(u, dict) and u.get("UserName")]
        if not users:
            return
        mfa_bound = self._virtual_mfa_bound(scope)
        admins_no_mfa: list[str] = []
        admins_no_mfa_with_ak: list[str] = []
        stale_keys: list[tuple[str, int]] = []
        detail_seen = False
        for user in users:
            name = str(user["UserName"])
            policies = self.ev.data(scope, f"ram/policies-for-user/{name}")
            keys = self.ev.data(scope, f"ram/access-keys/{name}")
            if policies is not None or keys is not None:
                detail_seen = True
            is_admin = any(isinstance(p, dict) and p.get("PolicyName") == "AdministratorAccess"
                           for p in _as_list(_dig(policies, "Policies", "Policy")))
            active = [k for k in _as_list(_dig(keys, "AccessKeys", "AccessKey"))
                      if isinstance(k, dict) and str(k.get("Status", "")).lower() == "active"]
            oldest = max((_age_days(k.get("CreateDate")) for k in active), default=0)
            if oldest > STALE_KEY_DAYS:
                stale_keys.append((name, oldest))
            if is_admin and name not in mfa_bound:
                admins_no_mfa.append(name)
                if active:
                    admins_no_mfa_with_ak.append(name)

        admin_fid = stale_fid = None
        if admins_no_mfa:
            examples = ", ".join(admins_no_mfa[:5]) + ("…" if len(admins_no_mfa) > 5 else "")
            ak_note = (f"うち {len(admins_no_mfa_with_ak)} 名は有効なAccessKeyも保持: "
                       "コンソールMFAはAPIに効かず、AK漏えいだけで全権API操作が可能(AP-3)。"
                       if admins_no_mfa_with_ak else "")
            admin_fid = self.fb.add(
                "RAM", severity="High", pillar="security", domain="ram",
                account=account, findingType="admin-user-no-mfa",
                title=f"AdministratorAccess 付与ユーザー {len(admins_no_mfa)} 名に仮想MFAの証跡なし",
                scope=f"{account_label} / RAM users: {examples}",
                evidence=f"raw/{scope + '/' if scope else ''}ram/policies-for-user/*.json + "
                         "ram/virtual-mfa-devices.json の突き合わせ",
                current=f"AdministratorAccess を持つユーザーのうち {len(admins_no_mfa)} 名が"
                        f"仮想MFAデバイス未バインド。{ak_note}",
                expected="高権限ユーザーはMFA必須(2025-03-28以降コンソールは強制)。むしろ常設Adminを減らしロール昇格に",
                gap="単一要素で全権を行使できるアイデンティティが存在する",
                risk="資格情報漏えい/フィッシング1回でアカウント全体を掌握される",
                remediation="各ユーザーにMFAをバインド。常設AdministratorAccessを見直し、"
                            "自動化はAKではなくロール/STSへ移行。",
                validation="ListVirtualMFADevices に全高権限ユーザーがバインド済み",
                confidence="Medium",  # U2F/パスキー等はListVirtualMFADevicesに現れない
                externalExposure=False, tags=["ram", "mfa", "admin"],
            )
        if stale_keys:
            stale_keys.sort(key=lambda item: -item[1])
            worst_user, worst_age = stale_keys[0]
            stale_fid = self.fb.add(
                "RAM", severity="Medium", pillar="security", domain="ram",
                account=account, findingType="stale-access-keys",
                title=f"{STALE_KEY_DAYS}日超の未ローテーションAccessKey: {len(stale_keys)} ユーザー",
                scope=f"{account_label} / 最古: {worst_user} ({worst_age}日)",
                evidence=f"raw/{scope + '/' if scope else ''}ram/access-keys/*.json → Status=Active かつ CreateDate 古",
                current=f"有効なAccessKeyのうち {len(stale_keys)} ユーザー分が {STALE_KEY_DAYS} 日超",
                expected=f"AKは{STALE_KEY_DAYS}日以内のローテーション。未使用AKは削除。可能ならAK自体を廃しロールへ",
                gap="長期固定の静的資格情報が残っている",
                risk="コード/ログ/イメージへの混入・過去の漏えいが今も有効(AP-3の燃料)",
                remediation="GetAccessKeyLastUsed で未使用を特定→削除。使用中はローテーション計画を作り、"
                            "発行元をSTS/ロールへ移行。",
                validation="全AKの CreateDate が基準内、未使用AKなし",
                confidence="High", externalExposure=False, tags=["ram", "access-key", "rotation"],
            )
        if admin_fid and stale_fid and set(admins_no_mfa) & {n for n, _ in stale_keys}:
            for f in self.fb.findings:
                if f["id"] == admin_fid:
                    f.setdefault("relatedTo", []).append(stale_fid)
                elif f["id"] == stale_fid:
                    f.setdefault("relatedTo", []).append(admin_fid)
        if not detail_seen:
            self.fb.add(
                "EVIDENCE", severity="Info", pillar="best-practice", domain="evidence",
                account=account, findingType="ram-user-detail-missing",
                title="RAMユーザー別のAK/ポリシー証跡が未収集(MFA/AK衛生は未評価)",
                scope=f"{account_label} / {len(users)} RAM users",
                evidence="raw/ram/access-keys/・ram/policies-for-user/ が存在しない",
                current="ListUsers はあるが per-user detail がない",
                expected="collect_evidence.py --include-ram-user-detail で収集",
                gap="高権限×MFAなし×長期AKの組み合わせ(AP-3)を確認できていない",
                risk="アイデンティティ経路の重大リスクが未評価のまま残る",
                remediation="--include-ram-user-detail を付けて再収集し、再トリアージする。",
                validation="per-user 証跡が揃い、本findingが消える",
                confidence="High", externalExposure=False, tags=["coverage", "ram"],
            )

    def detect_public_images(self, scope: str, account_label: str) -> None:
        """AP-7: a published custom image hands credentials/source baked into it
        to any Alibaba Cloud user."""
        account = self._account(scope, account_label)
        shared: list[str] = []
        for region in self.ev.regions:
            for img in _as_list(_dig(self.ev.data(scope, f"ecs/images/{region}"), "Images", "Image")):
                if not isinstance(img, dict):
                    continue
                image_id = str(img.get("ImageId") or "?")
                if _truthy_flag(img.get("IsPublic")):
                    self.fb.add(
                        "EXPOSURE", severity="High", pillar="security", domain="external-exposure",
                        account=account, findingType="custom-image-public",
                        title=f"自定义镜像(カスタムイメージ)が公開設定: {image_id} ({region})",
                        scope=f"{account_label} / {image_id} ({region})"
                              + (f" [{img.get('ImageName')}]" if img.get("ImageName") else ""),
                        evidence=f"raw/{scope + '/' if scope else ''}ecs/images/{region}.json → IsPublic=true",
                        current="自己所有のカスタムイメージが IsPublic=true(誰でも起動可能)",
                        expected="イメージ共有は必要アカウント限定。public公開は原則禁止",
                        gap="イメージ内容(設定・資格情報・ソース・データ)が第三者に渡る",
                        risk="イメージに焼き込まれたAK/秘密鍵/ソースの流出 → AP-3/AP-7で全面侵害に接続",
                        remediation="公開を解除し共有先を限定。イメージ内の資格情報を洗い出してローテーション。",
                        validation="DescribeImages で IsPublic=false、DescribeImageSharePermission で共有先最小",
                        confidence="High", externalExposure=True, tags=["image", "public-share"],
                    )
                elif _truthy_flag(img.get("IsSelfShared")):
                    shared.append(f"{image_id} ({region})")
        if shared:
            # Narrower than public: shared to specific external accounts (still
            # leaks baked-in credentials/source to a third party — AP-7).
            self.fb.add(
                "EXPOSURE", severity="Medium", pillar="security", domain="external-exposure",
                account=account, findingType="custom-image-shared",
                title=f"カスタムイメージが他アカウントへ共有 {len(shared)} 件",
                scope=f"{account_label} / {', '.join(shared[:5])}{'…' if len(shared) > 5 else ''}",
                evidence=f"raw/{scope + '/' if scope else ''}ecs/images/<region>.json → IsSelfShared=true",
                current=f"{len(shared)} 件のカスタムイメージが他アカウントに共有されている",
                expected="共有先は意図したアカウントのみ。不要な共有は解除",
                gap="イメージ内容が共有先アカウントに渡る",
                risk="共有先が信頼できない/侵害されると、イメージ内のAK/ソース/データが流出(AP-7)",
                remediation="DescribeImageSharePermission で共有先を確認し、不要なら ModifyImageSharePermission で解除。",
                validation="共有先が意図したアカウントのみ",
                confidence="High", externalExposure=True, tags=["image", "cross-account-share"],
            )

    def detect_password_policy(self, scope: str, account_label: str) -> None:
        account = self._account(scope, account_label)
        policy = _dig(self.ev.data(scope, "ram/password-policy"), "PasswordPolicy")
        if not isinstance(policy, dict):
            return
        min_len = policy.get("MinimumPasswordLength")
        if isinstance(min_len, int) and 0 < min_len < 8:
            self.fb.add(
                "RAM", severity="Medium", pillar="security", domain="ram",
                account=account, findingType="weak-password-policy",
                title=f"RAMパスワードポリシーが弱い (最小長 {min_len})",
                scope=f"{account_label} / password policy",
                evidence=f"raw/{scope + '/' if scope else ''}ram/password-policy.json → MinimumPasswordLength={min_len}",
                current=f"最小パスワード長 {min_len} 文字",
                expected="最小8文字以上 + 複数文字種(CIS/公式推奨)。MFAで補強",
                gap="推測・総当たりに弱いパスワードを許容している",
                risk="コンソールログオンの初期侵入が容易になる",
                remediation="パスワードポリシーを強化(長さ・文字種・履歴)。全ユーザーMFAを優先。",
                validation="GetPasswordPolicy が基準を満たす",
                confidence="High", externalExposure=False, tags=["ram", "password-policy"],
            )

    def detect_security_preference(self, scope: str, account_label: str) -> None:
        account = self._account(scope, account_label)
        pref = self.ev.data(scope, "ram/security-preference")
        enforce = _find_first(pref, re.compile(r"EnforceMFAForLogin", re.IGNORECASE))
        if enforce is not None and _truthy_flag(enforce) is False:
            self.fb.add(
                "RAM", severity="Medium", pillar="security", domain="ram",
                account=account, findingType="console-mfa-not-enforced",
                title="RAMコンソールログオンのMFA強制(EnforceMFAForLogin)が無効",
                scope=f"{account_label} / Security Preference",
                evidence=f"raw/{scope + '/' if scope else ''}ram/security-preference.json → EnforceMFAForLogin=false",
                current="Security Preference でMFA強制が無効(個別バインド任せ)",
                expected="アカウント全体でコンソールMFAを強制",
                gap="MFA未バインドのユーザーがパスワードのみでログオンできる",
                risk="フィッシング/漏えいパスワードでの初期侵入(高権限ユーザーならAP-3へ)",
                remediation="SetSecurityPreference でMFA強制を有効化(利用者へ事前周知の上)。",
                validation="GetSecurityPreference で EnforceMFAForLogin=true",
                confidence="High", externalExposure=False, tags=["ram", "mfa"],
            )

    def detect_public_ip_inventory(self, scope: str, account_label: str) -> None:
        """Info-level surface inventory: how many instances actually hold a
        public IP/EIP. Feeds the exposure summary and the SG correlation."""
        account = self._account(scope, account_label)
        total = 0
        examples: list[str] = []
        for region in self.ev.regions:
            by_sg, known = self._instances_by_sg(scope, region)
            if not known:
                continue
            seen: set[str] = set()
            for entries in by_sg.values():
                for e in entries:
                    if e["public"] and e["id"] not in seen:
                        seen.add(e["id"])
                        total += 1
                        if len(examples) < 3:
                            examples.append(f"{e['id']} ({region})")
        if total:
            self.fb.add(
                "NET", severity="Info", pillar="security", domain="network",
                account=account, findingType="public-ip-inventory",
                title=f"公網IP/EIP保持インスタンス {total} 台(露出面インベントリ)",
                scope=f"{account_label} (例: {', '.join(examples)})",
                evidence="DescribeInstances → PublicIpAddress / EipAddress",
                current=f"{total} 台のECSが公網IPまたはEIPを保持",
                expected="公網IPは公開が必要な資産のみ。内部資産はNAT/踏み台経由",
                gap="(観測事実)公網到達面の大きさ",
                risk="緩い安全组・弱い認証と組み合わさったときに入口になる",
                remediation="各インスタンスの公開意図を棚卸しし、不要な公網IP/EIPを解放。",
                validation="公網IP保持台数が意図した台数と一致する",
                confidence="High", externalExposure=True, tags=["public-ip", "inventory"],
            )

    def detect_unencrypted_disks(self, scope: str, account_label: str) -> None:
        """Data-at-rest: cloud disks with Encrypted=false. Aggregated per scope so
        a large estate yields one actionable finding, not hundreds."""
        account = self._account(scope, account_label)
        unencrypted: list[str] = []
        regions_hit: set[str] = set()
        for region in self.ev.regions:
            for disk in _as_list(_dig(self.ev.data(scope, f"ecs/disks/{region}"), "Disks", "Disk")):
                if isinstance(disk, dict) and _truthy_flag(disk.get("Encrypted")) is False:
                    unencrypted.append(str(disk.get("DiskId") or "?"))
                    regions_hit.add(region)
        if not unencrypted:
            return
        example = ", ".join(unencrypted[:5]) + ("…" if len(unencrypted) > 5 else "")
        self.fb.add(
            "DATA", severity="Medium", pillar="security", domain="data",
            account=account, findingType="disk-unencrypted",
            title=f"暗号化されていないクラウドディスク {len(unencrypted)} 本",
            scope=f"{account_label} / {', '.join(sorted(regions_hit))}",
            evidence=f"raw/{scope + '/' if scope else ''}ecs/disks/<region>.json → Encrypted=false (例: {example})",
            current=f"{len(unencrypted)} 本のディスクが Encrypted=false(保管時暗号化なし)",
            expected="機微データを扱うディスクは作成時にKMS暗号化を有効化",
            gap="保管時暗号化がなく、規制/監査要件(等保/PCI/ISO)に不足する場合がある",
            risk="ストレージ層の窃取・スナップショット共有・不正アクセス時にデータが平文で読める",
            remediation="新規ディスクは暗号化して作成。既存は暗号化スナップショット→新ディスクで移行(直接切替不可)。"
                        "デフォルト暗号化ポリシーの適用も検討。",
            validation="DescribeDisks で対象ディスクが Encrypted=true",
            confidence="High", externalExposure=False, tags=["disk", "encryption-at-rest"],
        )

    @staticmethod
    def _read_ok(rec: Any) -> bool:
        """A read is usable if it succeeded (ok) or is a paginated aggregate."""
        return isinstance(rec, dict) and (rec.get("ok") is True or rec.get("aggregated") is True)

    def detect_cloud_config(self, scope: str, account_label: str) -> None:
        """Detection coverage: Cloud Config (配置审计) rules are the deterministic,
        continuous compliance check. Zero rules across every readable region means
        no config-drift / compliance monitoring is in place. Only fires when at
        least one region was actually read (else it's a coverage gap, not 'clean')."""
        account = self._account(scope, account_label)
        read_ok = False
        total = 0
        for region in self.ev.regions:
            rec = self.ev.record(scope, f"config/rules/{region}")
            if not self._read_ok(rec):
                continue
            read_ok = True
            total += len(_as_list(_dig(rec.get("data"), "ConfigRules", "ConfigRuleList")))
        if read_ok and total == 0:
            self.fb.add(
                "CONFIG", severity="Medium", pillar="security", domain="config",
                account=account, findingType="cloud-config-no-rules",
                title="Cloud Config のルールが無い(設定コンプライアンス監視が未整備)",
                scope=f"{account_label} / {', '.join(self.ev.regions)}",
                evidence=f"raw/{scope + '/' if scope else ''}config/rules/<region>.json → ルール0件",
                current="読み取れた全リージョンで Cloud Config ルールが0件",
                expected="等保2.0/CIS等のコンプライアンスパック、または主要リソースの設定ルールを適用し継続監視",
                gap="設定ドリフト・非準拠(public化・暗号化欠如・監査無効化など)を継続検知できない",
                risk="逸脱が検知されず放置される。監査時に準拠を証明できない",
                priorityReason="他findingの再発防止(継続検知)が効かない。別のCSPM運用があるなら受容可。",
                remediation="Cloud Config を有効化しコンプライアンスパック/ルールを適用。"
                            "マルチアカウントはアカウントグループ(Aggregator)で中央集約。",
                validation="ListConfigRules に有効ルールがあり、非準拠が運用されている",
                confidence="Medium",  # 別手段(Security Center/3rd party)で代替の可能性
                externalExposure=False, tags=["cloud-config", "cspm", "detection"],
            )

    def detect_kms(self, scope: str, account_label: str) -> None:
        """KMS CMK posture from per-key DescribeKey metadata: keys scheduled for
        deletion (data becomes unrecoverable) and symmetric CMKs with automatic
        rotation disabled. Aggregated per scope."""
        account = self._account(scope, account_label)
        pending: list[str] = []
        no_rotation: list[str] = []
        for region in self.ev.regions:
            for key_id in self.ev.list_ids(scope, f"kms/key/{region}"):
                meta = _dig(self.ev.data(scope, f"kms/key/{region}/{key_id}"), "KeyMetadata")
                if not isinstance(meta, dict):
                    continue
                state = str(meta.get("KeyState") or "").strip().lower()
                if state == "pendingdeletion":
                    pending.append(f"{key_id} ({region})")
                    continue  # a key being deleted is the headline; rotation is moot
                rotation = str(meta.get("AutomaticRotation") or "").strip().lower()
                usage = str(meta.get("KeyUsage") or "").strip().upper()
                origin = str(meta.get("Origin") or "").strip().upper()
                # Rotation only applies to Aliyun_KMS-origin symmetric encrypt keys.
                symmetric_managed = usage in ("", "ENCRYPT/DECRYPT") and origin != "EXTERNAL"
                if rotation == "disabled" and symmetric_managed:
                    no_rotation.append(f"{key_id} ({region})")
        if pending:
            self.fb.add(
                "KMS", severity="Medium", pillar="security", domain="kms",
                account=account, findingType="kms-key-pending-deletion",
                title=f"削除予定(PendingDeletion)の KMS キー {len(pending)} 個",
                scope=f"{account_label} / {', '.join(pending[:5])}{'…' if len(pending) > 5 else ''}",
                evidence=f"raw/{scope + '/' if scope else ''}kms/key/<region>/<id>.json → KeyState=PendingDeletion",
                current=f"{len(pending)} 個の CMK が削除待ち状態",
                expected="使用中のキーは削除しない。不要なら暗号化データの移行後に削除",
                gap="削除されるとそのキーで暗号化した全データが復号不能になる",
                risk="意図しない/未移行の削除でデータ恒久喪失。誤操作・破壊工作の兆候の可能性",
                remediation="対象キーの用途を確認し、使用中ならCancelKeyDeletionで撤回。移行計画を確認。",
                validation="使用中CMKが Enabled、削除予定は移行完了済みのみ",
                confidence="High", externalExposure=False, tags=["kms", "pending-deletion"],
            )
        if no_rotation:
            self.fb.add(
                "KMS", severity="Medium", pillar="security", domain="kms",
                account=account, findingType="kms-rotation-disabled",
                title=f"自動ローテーション無効の対称CMK {len(no_rotation)} 個",
                scope=f"{account_label} / {', '.join(no_rotation[:5])}{'…' if len(no_rotation) > 5 else ''}",
                evidence=f"raw/{scope + '/' if scope else ''}kms/key/<region>/<id>.json → AutomaticRotation=Disabled",
                current=f"{len(no_rotation)} 個の対称CMKで自動ローテーションが無効",
                expected="用途に応じ自動ローテーションを有効化(非破壊。旧版は復号用に保持)",
                gap="鍵材料が長期固定される",
                risk="鍵侵害時の影響期間が長期化。暗号運用のベストプラクティス不適合",
                remediation="対象CMKに自動ローテーション(適切な間隔)を設定。外部/非対称キーは対象外。",
                validation="DescribeKey の AutomaticRotation=Enabled",
                confidence="High", externalExposure=False, tags=["kms", "rotation"],
            )

    def detect_rd_governance(self) -> None:
        """Resource Directory governance (management scope): if RD is enabled but
        no delegated administrator exists, audit/security work runs from the
        management account itself — the highest-blast-radius principal (AP-8)."""
        rd_rec = self.ev.record("", "resourcedirectory/get")
        if not (isinstance(rd_rec, dict) and rd_rec.get("ok") is True):
            return
        rd = rd_rec.get("data")
        # RD is present only when we actually got a directory id back.
        rd_id = _find_first(rd, re.compile(r"ResourceDirectoryId", re.IGNORECASE))
        if not rd_id:
            return
        deleg_rec = self.ev.record("", "resourcedirectory/delegated-admins")
        if not (isinstance(deleg_rec, dict) and deleg_rec.get("ok") is True):
            return  # couldn't read it -> coverage gap territory, not a clean pass
        admins = _as_list(_dig(deleg_rec.get("data"), "Accounts", "Account"))
        if not admins:
            self.fb.add(
                "RD", severity="Medium", pillar="security", domain="rd",
                findingType="no-delegated-admin",
                title="委任管理(delegated admin)アカウントが未設定",
                scope="Resource Directory 全体",
                evidence="raw/resourcedirectory/delegated-admins.json → Accounts 空",
                current="監査/セキュリティ系サービスの委任管理アカウントが無い",
                expected="監査・セキュリティ・Config等を専用アカウントへ委任し、管理アカウント常用を避ける",
                gap="統制運用が管理アカウント依存になっている",
                risk="管理アカウント侵害がRD全体に波及(AP-8)。最上位権限の露出面が拡大",
                remediation="Security/Audit 用アカウントを作り、ActionTrail/Config/Security Center等を委任管理に。",
                validation="ListDelegatedAdministrators に監査/セキュリティアカウントが登録済み",
                confidence="Medium",  # 委任は任意運用。組織方針次第で受容もあり得る
                externalExposure=False, tags=["resource-directory", "delegated-admin"],
            )

        # Multi-account Config aggregation: an RD without a Cloud Config account
        # group means compliance is evaluated per-account, never centrally.
        agg_rec = self.ev.record("", "config/aggregators")
        if self.multi_account and self._read_ok(agg_rec) and not _as_list(
                _dig(agg_rec.get("data"), "AggregatorsResult", "Aggregators")):
            self.fb.add(
                "CONFIG", severity="Medium", pillar="security", domain="config",
                findingType="config-no-aggregator",
                title="Cloud Config のアカウントグループ(集約)が未構成",
                scope="Resource Directory 全体",
                evidence="raw/config/aggregators.json → Aggregators 空",
                current="マルチアカウントだが Cloud Config のアカウントグループが無い",
                expected="管理/委任アカウントでアカウントグループを作り全メンバーの準拠を中央評価",
                gap="各メンバーの設定準拠が中央から見えず横断評価できない",
                risk="あるメンバーの非準拠(public化等)が組織横断で検知されない",
                remediation="Cloud Config でアカウントグループ(Aggregator)を作成し全メンバーを追加。",
                validation="ListAggregators に全メンバーを含むアカウントグループがある",
                confidence="Medium", externalExposure=False, tags=["cloud-config", "aggregator"],
            )

    def detect_advisories(self) -> None:
        advisories = [a for a in _as_list(self.ev.manifest.get("advisories")) if isinstance(a, str)]
        root_run = [a for a in advisories if "ROOT" in a.upper()]
        others = [a for a in advisories if a not in root_run]
        if root_run:
            self.fb.add(
                "RAM", severity="Medium", pillar="security", domain="ram",
                findingType="assessment-run-as-root",
                title="証跡収集が root(主账号)プリンシパルで実行された",
                scope="collection principal",
                evidence="manifest.json advisories → caller principal appears to be ROOT",
                current="評価用の読み取りが root 資格情報で行われた",
                expected="評価は最小権限の読み取り専用RAMユーザー/ロール(STS)で行う",
                gap="日常運用にrootが使われている兆候。root資格情報の露出面が増える",
                risk="root常用はAP-4(全統制の上位)への近道。漏えい時の影響が最大化",
                remediation="読み取り専用RAMユーザー/ロールを作成して再収集し、rootの利用を停止。",
                validation="GetCallerIdentity の Arn が root でない",
                confidence="High", externalExposure=False, tags=["root", "operational"],
            )
        if others:
            self.fb.add(
                "EVIDENCE", severity="Info", pillar="best-practice", domain="evidence",
                findingType="collector-advisories",
                title=f"収集時のadvisory {len(others)}件(partition/OSS帰属など)",
                scope="collection",
                evidence="manifest.json advisories",
                current="; ".join(others)[:500],
                expected="advisoryの内容を確認し、証跡の帰属・partition整合を確定する",
                gap="放置すると証跡の解釈を誤る可能性がある",
                risk="別partition・別アカウントの状態を評価対象と取り違える",
                remediation="各advisoryを確認し、必要なら profile/partition/region を直して再収集。",
                validation="advisoryが解消された状態で再収集できている",
                confidence="High", externalExposure=False, tags=["coverage"],
            )

    def detect_actiontrail(self, scope: str, account_label: str) -> None:
        # ActionTrail is collected once, against region[0], for the management scope.
        account = self._account(scope, account_label)
        regions = self.ev.regions
        if not regions:
            return
        rec = self.ev.record(scope, f"actiontrail/trails/{regions[0]}")
        if not isinstance(rec, dict) or rec.get("ok") is not True:
            return  # a failed/absent read is handled as a coverage gap, not "clean"
        # DescribeTrails returns TrailList as a direct array; guard the alternate
        # {"TrailList": {"Trail": [...]}} wrapper too. Unwrap BEFORE _as_list so we
        # never wrap the container dict itself as a bogus (Status-less) trail —
        # that would misread a configured account as "no audit trail".
        raw_trails = _dig(rec.get("data"), "TrailList")
        if isinstance(raw_trails, dict) and "Trail" in raw_trails:
            raw_trails = raw_trails.get("Trail")
        trails = [t for t in _as_list(raw_trails) if isinstance(t, dict)]
        active = [t for t in trails if isinstance(t, dict)
                  and str(t.get("Status", "")).lower() in ("enable", "enabled", "true")]
        if not trails or not active:
            self.fb.add(
                "AUDIT", severity="High", pillar="security", domain="audit",
                account=account, findingType="actiontrail-missing",
                title="ActionTrail の有効な証跡(trail)が無い",
                scope=f"{account_label}",
                evidence=f"raw/{scope + '/' if scope else ''}actiontrail/trails/{regions[0]}.json → 有効trailなし",
                current="有効な ActionTrail trail が存在しない(または全て Disable)",
                expected="全region+グローバルイベントを捕捉する有効なtrailを、改変防止したSLS/OSSへ配信",
                gap="API操作の監査証跡が残らない",
                risk="侵害・設定改ざん・データ持ち出しを検知も追跡もできない。監査不合格",
                priorityReason="監査基盤の欠落は、他の露出の被害を「見えなく」する(AP-5)。",
                remediation="全region対象のtrailを作成し、配信先(SLS/OSS)を暗号化・改変防止。RDならマルチアカウントtrailで中央集約。",
                validation="DescribeTrails に Status=Enable のtrailがあり、配信先が保護されている",
                confidence="High", externalExposure=False, tags=["actiontrail", "audit"],
            )
            return
        if self.multi_account and not any(_truthy_flag(t.get("IsOrganizationTrail")) for t in active):
            self.fb.add(
                "AUDIT", severity="High", pillar="security", domain="audit",
                account=account, findingType="actiontrail-not-org",
                title="ActionTrail のマルチアカウント(組織)trailが無い",
                scope="Resource Directory 全体",
                evidence=f"raw/{scope + '/' if scope else ''}actiontrail/trails/{regions[0]}.json → IsOrganizationTrail なし",
                current="有効trailはあるが、マルチアカウント(組織)trailが構成されていない",
                expected="管理/委任アカウントで組織trailを構成し、全メンバーのイベントを中央集約",
                gap="メンバーアカウントの操作監査が分散し横断調査が困難",
                risk="インシデント時の追跡性低下・監査不備",
                remediation="組織trailを作成し配信先を保護(暗号化・改変防止)。",
                validation="DescribeTrails に IsOrganizationTrail=true の有効trailがある",
                confidence="Medium", externalExposure=False, tags=["actiontrail", "organization"],
            )

        # Toxic combination: an active trail delivering to an OSS bucket that is
        # itself effectively public means the AUDIT LOG is world-readable (and,
        # if public-read-write, tamperable) — the log meant to catch an intrusion
        # can be read and erased by the intruder. Cross-referenced with detect_oss.
        public = self._public_buckets.get(account_label, {})
        for trail in active:
            bucket = trail.get("OssBucketName")
            if isinstance(bucket, str) and bucket in public:
                audit_fid = self.fb.add(
                    "AUDIT", severity="Critical", pillar="security", domain="audit",
                    account=account, findingType="audit-log-bucket-public",
                    title=f"ActionTrail の配信先OSSバケットが公開: {bucket}",
                    scope=f"{account_label} / trail={trail.get('Name', '?')} → oss://{bucket}",
                    evidence=f"DescribeTrails.OssBucketName={bucket} かつ当該バケットが公開ACL(EXPOSURE参照)",
                    current="監査ログの配信先OSSバケットが匿名アクセス可能",
                    expected="監査ログバケットは非公開・暗号化・改変防止(WORM/バージョニング)必須",
                    gap="監査証跡そのものが第三者に読める(public-read-write なら消去・改ざんも可)",
                    risk="侵入者が自分の操作ログを読み・消せる。インシデント調査の根拠が失われる(AP-5の最悪形)",
                    priorityReason="監査の最後の砦が公開。他のどの是正よりも先にバケットを閉じる。",
                    remediation="配信先バケットを即 private 化+Block Public Access、SSE、バージョニング/WORMで改変防止。",
                    validation="配信先バケットが非公開かつ改変防止設定",
                    confidence="High", externalExposure=True, tags=["actiontrail", "oss", "audit-integrity"],
                )
                self._link(audit_fid, public[bucket])

        # Regional blind spots: an active trail exists but none covers all regions
        # (TrailRegion=All). Only fire when the field is actually present, so an
        # older API response that omits it never yields a false positive.
        # Event coverage: a trail logging only Write (or only Read) events misses
        # half the audit surface. EventRW=All is the complete setting.
        have_rw_field = any("EventRW" in t for t in active)
        covers_all_events = any(str(t.get("EventRW", "")).strip().lower() == "all" for t in active)
        if have_rw_field and not covers_all_events:
            self.fb.add(
                "AUDIT", severity="Low", pillar="security", domain="audit",
                account=account, findingType="actiontrail-partial-events",
                title="ActionTrail が全イベント種別(Read/Write)を捕捉していない",
                scope=f"{account_label}",
                evidence=f"raw/{scope + '/' if scope else ''}actiontrail/trails/{regions[0]}.json → EventRW≠All",
                current="有効trailはあるが、どれも EventRW=All ではない(Write または Read のみ)",
                expected="監査trailは Read+Write 双方(EventRW=All)を捕捉",
                gap="読み取り操作(データ閲覧・探索)または書き込み操作の一方が記録されない",
                risk="偵察・データ閲覧(Read)や変更(Write)の一方が監査から漏れる",
                remediation="trail の EventRW を All に設定。",
                validation="DescribeTrails に EventRW=All の有効trailがある",
                confidence="Medium", externalExposure=False, tags=["actiontrail", "event-coverage"],
            )

        have_region_field = any("TrailRegion" in t for t in active)
        covers_all = any(str(t.get("TrailRegion", "")).strip().lower() == "all" for t in active)
        if have_region_field and not covers_all:
            self.fb.add(
                "AUDIT", severity="Medium", pillar="security", domain="audit",
                account=account, findingType="actiontrail-not-all-region",
                title="ActionTrail が全リージョンを対象にしていない",
                scope=f"{account_label}",
                evidence=f"raw/{scope + '/' if scope else ''}actiontrail/trails/{regions[0]}.json → TrailRegion≠All",
                current="有効trailはあるが、どれも TrailRegion=All ではない",
                expected="全リージョン+グローバルイベントを捕捉する trail を1つ以上",
                gap="対象外リージョンでのAPI操作が監査されない(攻撃者は未監査regionを選ぶ)",
                risk="未監査リージョンでのリソース作成・持ち出しが記録されない",
                remediation="TrailRegion=All の trail を構成(または全regionをカバー)。",
                validation="DescribeTrails に TrailRegion=All の有効trailがある",
                confidence="Medium", externalExposure=False, tags=["actiontrail", "coverage"],
            )

    def detect_control_policy(self) -> None:
        # Resource-Directory-wide: only the management scope.
        rec = self.ev.record("", "resourcedirectory/control-policy-enablement")
        if not isinstance(rec, dict) or rec.get("ok") is not True:
            return
        status = _find_first(rec.get("data"), re.compile(r"EnablementStatus", re.IGNORECASE))
        if isinstance(status, str) and status.strip().lower() in ("disabled", "disable"):
            self.fb.add(
                "CP", severity="High", pillar="security", domain="control-policy",
                title="Control Policy 機能が未有効(予防ガードレール不在)",
                scope="Resource Directory 全体",
                evidence="raw/resourcedirectory/control-policy-enablement.json → EnablementStatus=Disabled",
                current="Resource Directory の Control Policy 機能が無効",
                expected="監査サービス無効化・public化・未承認region利用を防ぐControl Policyを段階適用",
                gap="メンバーアカウントが監査無効化やpublic化を実行できる(上限ガードレールが無い)",
                risk="統制のすり抜け・監査証跡の欠落。既存の外部公開/監査不備を助長(AP-6)",
                remediation="検証folderで段階適用→本番folderへ。監査サービス無効化・public化・未承認regionをdeny。",
                validation="GetControlPolicyEnablementStatus=Enabled、対象folderにattach済み",
                confidence="High", externalExposure=False, tags=["control-policy", "guardrail"],
            )

    def detect_coverage_gaps(self) -> None:
        """Turn collector coverage gaps into EVIDENCE-* findings. A blocked read
        is 'we could not see this', never 'clean'."""
        gaps = _as_list(self.ev.manifest.get("coverageGaps"))
        # Group by (reason) so N truncated regions become one finding, not N.
        by_reason: dict[str, list[dict[str, Any]]] = {}
        for gap in gaps:
            if isinstance(gap, dict):
                by_reason.setdefault(str(gap.get("reason", "unknown")), []).append(gap)
        high_reasons = {"no-regions", "permission-denied", "sg-attr-limit", "db-instance-limit",
                        "bucket-limit", "ossutil-not-found", "cli-not-found", "page-limit",
                        "identity-mismatch", "assume-failed"}
        for reason in sorted(by_reason):
            items = by_reason[reason]
            scopes = sorted({str(g.get("scope", "(management)")) for g in items})
            labels = sorted({str(g.get("label", "?")) for g in items})[:8]
            severity = "High" if reason in high_reasons else "Medium"
            self.fb.add(
                "EVIDENCE", severity=severity, pillar="best-practice", domain="evidence",
                findingType=f"coverage-{reason}",
                title=f"評価不能/未取得: {reason} ({len(items)}件)",
                scope="; ".join(scopes)[:300],
                evidence=f"manifest.json coverageGaps[reason={reason}] labels: {', '.join(labels)}",
                current=f"{reason} により一部の証跡が取得できていない",
                expected="対象範囲を完全に取得できる権限・region指定・上限緩和で再収集",
                gap="未取得範囲がある。ここを『問題なし』と読み替えてはならない",
                risk="外部公開・root・監査に関わる未取得は、重大リスクを見落とす",
                priorityReason="未評価が外部公開/監査/rootに触れるため、優先して塞ぐ。",
                remediation=self._gap_remediation(reason),
                validation="再収集で当該範囲の coverageGaps が解消する",
                confidence="High", externalExposure=False, tags=["coverage", reason],
            )

    @staticmethod
    def _gap_remediation(reason: str) -> str:
        return {
            "no-regions": "--regions か --all-regions を付けて再収集(ネットワーク露出は未評価)。",
            "permission-denied": "評価用RAMに読み取り権限を付与して再収集。権限不足=公開なしではない。",
            "sg-attr-limit": "--max-sg-attributes を上げて全安全组のルールを展開(未展開SGに0.0.0.0/0があれば見落とす)。",
            "db-instance-limit": "--max-db-instances を上げて全DBのホワイトリストを取得。",
            "bucket-limit": "--max-oss-buckets を上げて全バケットを検査。",
            "page-limit": "--max-pages を上げるか Cloud Config/Resource Center と突き合わせる。",
            "ossutil-not-found": "ossutil(>=2.2.1,<3)を導入して --include-oss で再収集。OSS未評価。",
            "assume-failed": "当該メンバーに読み取りロールを展開し再収集。未評価=問題なしではない。",
            "identity-mismatch": "env認証が正しく効くよう修正して再収集(誤帰属防止でスキップ済み)。",
        }.get(reason, "manifest.json coverageGaps の detail に従い、対象範囲を再収集する。")

    def detect_cost(self) -> None:
        """Idle cost candidates → COST-* findings. No saving amount is asserted;
        BSS verification and owner/usage review are required first."""
        totals = self.ev.cost.get("totals") if isinstance(self.ev.cost, dict) else None
        if not isinstance(totals, dict):
            return
        idle_eips = int(totals.get("idleEips") or 0)
        disks = int(totals.get("unattachedDisks") or 0)
        ecs = int(totals.get("stoppedBilledEcs") or 0)
        if not (idle_eips or disks or ecs):
            return
        parts = []
        if idle_eips:
            parts.append(f"アイドルEIP {idle_eips}個")
        if disks:
            parts.append(f"未アタッチディスク {disks}本")
        if ecs:
            parts.append(f"停止中課金ECS {ecs}台")
        self.fb.add(
            "COST", severity="Low", pillar="cost", domain="cost",
            findingType="idle-resources",
            title=f"アイドル/未使用リソース: {', '.join(parts)}",
            scope="; ".join(f"{s.get('scope')}" for s in _as_list(self.ev.cost.get("byScope"))
                            if isinstance(s, dict))[:300] or "management/current",
            evidence="cost-candidates.json totals",
            current=", ".join(parts),
            expected="未使用リソースは解放、または保持理由をタグで明示",
            gap="使用していないリソースに継続課金",
            risk="コストの無駄(可用性影響は低い)",
            businessImpact="月額コストを圧縮できる。金額はBSSで裏取りが必要。",
            priorityReason="リスクは低いが削減効果が明確。owner確認後に進めやすい。",
            remediation="owner/用途/固定IP依存を確認の上、未使用EIPを解放、ディスクはスナップショット後に削除、"
                        "停止中課金ECSは不要なら解放。金額は QueryInstanceBill 等で裏取り。",
            validation="DescribeEipAddresses/DescribeDisks で Available が解消、停止中課金ECSが解消",
            confidence="Medium", externalExposure=False, tags=["cost", "idle"],
        )

    # ---- attack-path linking --------------------------------------------
    def link_attack_paths(self) -> None:
        """Conservative toxic-combination linking on evidence we actually have
        (attack-paths.md). Reachability we can't prove is flagged, not asserted.

        AP-5: public OSS bucket + no audit trail in the SAME account = a leak that
        is neither prevented nor detectable.
        AP-2: an internet-facing LB + an open/public database in the same account
        is a plausible SSRF/pivot path — linked for review, NOT escalated (the
        backend mapping isn't in evidence)."""
        exposure_by_account: dict[str, list[str]] = {}
        audit_by_account: dict[str, str] = {}
        lb_by_account: dict[str, list[str]] = {}
        db_by_account: dict[str, list[str]] = {}
        public_sg_by_account: dict[str, list[str]] = {}
        ecs_role_by_account: dict[str, list[str]] = {}
        for f in self.fb.findings:
            acct = f.get("account") or "management"
            ftype = f.get("findingType", "")
            if ftype.startswith("oss-public") and f["severity"] in ("Critical", "High"):
                exposure_by_account.setdefault(acct, []).append(f["id"])
            if ftype == "actiontrail-missing":
                audit_by_account[acct] = f["id"]
            if ftype == "internet-facing-lb":
                lb_by_account.setdefault(acct, []).append(f["id"])
            if ftype == "db-whitelist-open":
                db_by_account.setdefault(acct, []).append(f["id"])
            if ftype == "sg-open-ingress" and "reachable-public" in f.get("tags", []):
                public_sg_by_account.setdefault(acct, []).append(f["id"])
            if ftype == "ecs-role-admin":
                ecs_role_by_account.setdefault(acct, []).append(f["id"])

        # AP-5
        for acct, exposure_ids in exposure_by_account.items():
            audit_id = audit_by_account.get(acct)
            if not audit_id:
                continue
            for eid in exposure_ids:
                self._link(eid, audit_id)
            for f in self.fb.findings:
                if f["id"] in exposure_ids and "AP-5" not in f.get("risk", ""):
                    f["risk"] = (f.get("risk", "") + " 監査証跡が無いため漏えい/改ざんを検知できない(AP-5)。").strip()

        # AP-2 (review-only link + note, no severity change)
        for acct, lb_ids in lb_by_account.items():
            db_ids = db_by_account.get(acct)
            if not db_ids:
                continue
            for lid in lb_ids:
                for did in db_ids:
                    self._link(lid, did)
                for f in self.fb.findings:
                    if f["id"] == lid and "AP-2" not in f.get("risk", ""):
                        f["risk"] = (f.get("risk", "")
                                     + " 要確認: 公開LB配下のアプリからSSRF/内部到達で公開DBに刺さる経路がないか(AP-2)。").strip()

        # AP-1: a reachable public ECS (open SG on a public-IP host) + an admin
        # instance role in the same account = the classic public-workload → role →
        # takeover path. Link + escalate the role finding to Critical (both halves
        # are evidence-backed: reachability is proven, the role IS admin).
        for acct, role_ids in ecs_role_by_account.items():
            sg_ids = public_sg_by_account.get(acct)
            if not sg_ids:
                continue
            for rid in role_ids:
                for sid in sg_ids:
                    self._link(rid, sid)
                for f in self.fb.findings:
                    if f["id"] == rid:
                        f["severity"] = "Critical"
                        if "AP-1" not in f.get("risk", ""):
                            f["risk"] = (f.get("risk", "")
                                         + " 同一アカウントに公網到達可能なECSが存在: 公開ECS→本ロール→"
                                           "アカウント乗っ取りの経路が現実的(AP-1)。").strip()

    # ---- orchestration ---------------------------------------------------
    def run(self) -> None:
        for scope, account_label in self.ev.scopes():
            self.detect_oss(scope, account_label)
            self.detect_security_groups(scope, account_label)
            self.detect_public_databases(scope, account_label)
            self.detect_rds_tde(scope, account_label)
            self.detect_unencrypted_disks(scope, account_label)
            self.detect_kms(scope, account_label)
            self.detect_internet_lbs(scope, account_label)
            self.detect_public_images(scope, account_label)
            self.detect_public_ip_inventory(scope, account_label)
            self.detect_root_and_mfa(scope, account_label)
            self.detect_ram_users(scope, account_label)
            self.detect_ram_roles(scope, account_label)
            self.detect_custom_policies(scope, account_label)
            self.detect_ram_groups(scope, account_label)
            self.detect_password_policy(scope, account_label)
            self.detect_security_preference(scope, account_label)
            self.detect_cloud_config(scope, account_label)
            self.detect_actiontrail(scope, account_label)
        self.detect_control_policy()
        self.detect_rd_governance()
        self.detect_advisories()
        self.detect_coverage_gaps()
        self.detect_cost()
        self.link_attack_paths()

    # ---- report assembly -------------------------------------------------
    def build_document(self) -> dict[str, Any]:
        findings = sorted(
            self.fb.findings,
            key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9),
                           0 if f.get("externalExposure") else 1, f["id"]),
        )
        # Renumber per prefix in severity order (EXPOSURE-001 = worst exposure)
        # and remap relatedTo so the cross-links stay valid.
        counters: dict[str, int] = {}
        id_map: dict[str, str] = {}
        for finding in findings:
            prefix = finding["id"].rsplit("-", 1)[0]
            counters[prefix] = counters.get(prefix, 0) + 1
            id_map[finding["id"]] = f"{prefix}-{counters[prefix]:03d}"
        for finding in findings:
            finding["id"] = id_map[finding["id"]]
            if isinstance(finding.get("relatedTo"), list):
                finding["relatedTo"] = [id_map.get(r, r) for r in finding["relatedTo"]]
        counts = {sev: sum(1 for f in findings if f["severity"] == sev)
                  for sev in ("Critical", "High", "Medium", "Low", "Info")}
        exposures = [f for f in findings if f.get("externalExposure")]
        # Prefer chained (toxic-combination) findings at the top of topRisks — the
        # deepest path is what a reviewer should read first (attack-paths.md).
        crit_high = [f for f in findings if f["severity"] in ("Critical", "High")]
        chains = sorted((f for f in crit_high if f.get("relatedTo")),
                        key=lambda f: (SEVERITY_ORDER[f["severity"]], -len(f["relatedTo"])))
        top_order = chains + [f for f in crit_high if not f.get("relatedTo")]
        top = [f["title"] for f in top_order][:5]
        immediate = [f.get("remediation", f["title"]).split("。")[0] + "。"
                     for f in findings if f["severity"] == "Critical"][:5]
        # Widespread misconfig: a findingType present in >1 account (Wiz-style).
        by_type_accounts: dict[str, set[str]] = {}
        for f in findings:
            if f.get("findingType") and f.get("account"):
                by_type_accounts.setdefault(f["findingType"], set()).add(f["account"])
        widespread = sorted(((t, len(a)) for t, a in by_type_accounts.items() if len(a) > 1),
                            key=lambda x: -x[1])
        chain_count = sum(1 for f in findings if f.get("relatedTo"))

        report = {
            "title": "Alibaba Cloud 設定評価レポート (自動トリアージ)",
            "generatedAt": dt.date.today().isoformat(),
            "assessmentType": "live",
            "evidenceLocation": str(self.ev.root),
            "expectedStateBasis": ("外部公開最優先 + 等保2.0(MLPS)/CIS 相当(中国サイト)"
                                   if self.partition == "china"
                                   else "外部公開最優先 + Alibaba Cloud セキュリティベストプラクティス/CIS 相当"),
            "assessor": f"triage_findings.py v{__version__} (自動生成・要人手レビュー)",
        }
        if self.partition in ("china", "international"):
            report["partition"] = self.partition
        if self.ev.regions:
            report["regions"] = self.ev.regions
        report["scope"] = "resource-directory" if self.multi_account else "single-account"
        assessed_id = self.ev.manifest.get("assessedAccountId")
        if assessed_id:
            report["target"] = str(assessed_id)
        gap_count = len(_as_list(self.ev.manifest.get("coverageGaps")))
        if gap_count:
            report["constraints"] = (f"未取得/評価不能の範囲が {gap_count} 件(EVIDENCE-* 参照)。"
                                     "この範囲は『問題なし』ではない。")

        overview_lines = [
            f"収集済み証跡を自動トリアージした結果、Critical {counts['Critical']}件 / "
            f"High {counts['High']}件 / Medium {counts['Medium']}件 を検出。"
            f"うち外部公開ベクタは {len(exposures)} 件。"
        ]
        if chain_count:
            overview_lines.append(
                f"複合リスク(attack path / toxic combination)として相互リンクされた finding は "
                f"{chain_count} 件。単発severityより高く扱うべき連鎖を優先確認すること。")
        if widespread:
            t, n = widespread[0]
            overview_lines.append(
                f"同一の設定不備が複数アカウントに横断: 最大 {n} アカウント(type={t})。"
                "レポートの findingType 集約で全体像を確認。")
        overview_lines.append(
            "これは決定論的な自動抽出であり、到達性・意図・機微度は人手で確認して確定させること。")
        summary = {"overview": "\n".join(overview_lines), "topRisks": top, "immediateActions": immediate}

        document: dict[str, Any] = {
            "schemaVersion": "1.0",
            "report": report,
            "summary": summary,
            "findings": findings,
        }
        coverage = self._coverage_block()
        if coverage:
            document["coverage"] = coverage
        return document

    def _coverage_block(self) -> dict[str, Any] | None:
        hint = self.ev.accounts_index.get("reportCoverageHint")
        if not isinstance(hint, dict):
            return None
        block: dict[str, Any] = {}
        total = hint.get("accountsTotal")
        assessed = hint.get("accountsAssessed")
        if isinstance(total, int) and total >= 0:
            block["accountsTotal"] = total
        if isinstance(assessed, int) and assessed >= 0:
            block["accountsAssessed"] = assessed
        unassessed = [str(a) for a in _as_list(hint.get("unassessedAccounts")) if a is not None]
        if unassessed:
            block["unassessedAccounts"] = unassessed
            block["notes"] = "未評価アカウントがある。EVIDENCE-* を参照し、読み取りロールを展開して再評価する。"
        return block or None


def build_findings(evidence_dir: pathlib.Path, partition: str | None = None) -> dict[str, Any]:
    ev = Evidence(evidence_dir)
    triage = Triage(ev, partition=partition)
    triage.run()
    return triage.build_document()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Triage collected Alibaba Cloud evidence into a schema-valid findings.json.")
    parser.add_argument("evidence_dir", help="Collector output directory (contains raw/, manifest.json).")
    parser.add_argument("-o", "--out", default="findings.json", help="Output findings.json path.")
    parser.add_argument("--partition", choices=["china", "international"],
                        help="Override partition for the report header (else read from manifest).")
    parser.add_argument("--stdout", action="store_true", help="Also print the document to stdout.")
    parser.add_argument("--fail-on", choices=["never", "critical", "high"], default="never",
                        help="Exit 2 when findings at/above this severity exist (CI gate). Default: never.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    evidence_dir = pathlib.Path(args.evidence_dir).expanduser().resolve()
    if not evidence_dir.is_dir():
        print(f"error: evidence directory not found: {evidence_dir}", file=sys.stderr)
        return 2
    if not (evidence_dir / "manifest.json").exists():
        print(f"warning: {evidence_dir}/manifest.json not found — is this a collector output dir?",
              file=sys.stderr)
    else:
        manifest = Evidence._read_json(evidence_dir / "manifest.json")
        if isinstance(manifest, dict) and manifest.get("dryRun"):
            print("warning: this evidence set is a --dry-run PLAN (no real API data); "
                  "0 findings here means 'nothing was collected', not 'clean'.", file=sys.stderr)
    document = build_findings(evidence_dir, partition=args.partition)
    text = json.dumps(document, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    pathlib.Path(args.out).expanduser().write_text(text, encoding="utf-8")
    if args.stdout:
        print(text)

    findings = document["findings"]
    by_sev = {sev: sum(1 for f in findings if f["severity"] == sev)
              for sev in ("Critical", "High", "Medium", "Low", "Info")}
    print(f"triaged {len(findings)} finding(s): "
          + ", ".join(f"{sev}={by_sev[sev]}" for sev in ("Critical", "High", "Medium", "Low", "Info")),
          file=sys.stderr)
    # Put the worst risks in the operator's face immediately (the whole point).
    worst = [f for f in findings if f["severity"] in ("Critical", "High")]
    for f in worst[:12]:
        flag = "!!" if f["severity"] == "Critical" else " !"
        print(f"  {flag} [{f['severity']}] {f['id']}: {f['title']}", file=sys.stderr)
    if len(worst) > 12:
        print(f"  … 他 {len(worst) - 12} 件の Critical/High はレポート参照", file=sys.stderr)
    print(f"wrote {args.out} — render with: python3 scripts/render_report.py {args.out} -o report.html",
          file=sys.stderr)
    threshold = {"never": (), "critical": ("Critical",), "high": ("Critical", "High")}[args.fail_on]
    if any(by_sev[sev] for sev in threshold):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
