#!/usr/bin/env python3
"""Read-only Alibaba Cloud (Aliyun) configuration evidence collector.

The script shells out to the Alibaba Cloud CLI (``aliyun``) and, optionally,
``ossutil`` for OSS, and writes JSON evidence files. It NEVER calls anything
outside read-only API actions (``Describe*`` / ``List*`` / ``Get*`` /
``Query*`` / ``Head*``), with one non-mutating exception used only for
cross-account collection: ``AssumeRole`` (authentication, not a resource
change). The allow-list is enforced for the static registry (validated at
startup, even in --dry-run) and for every individual call.

It does not modify any cloud resource, does not pass credentials on the command
line (it relies on an ``aliyun`` CLI profile, or assumed-role temp credentials
injected via the environment), and never writes AccessKey/STS material to disk
(the AssumeRole response is redacted from the saved record).

Multi-account (Resource Directory): with ``--rd-assess-members`` the collector
enumerates every member account, AssumeRoles into a read-only role in each, and
collects its posture under ``raw/accounts/<uid>/``. The assumed identity is
verified per account so data is never misattributed; any account that cannot be
assessed becomes a coverage gap, never a silent "clean".

Usage:
    # show the read-only command plan without touching the network
    python3 collect_evidence.py --profile ro --partition international \
        --regions ap-southeast-1,cn-hangzhou --out ./evidence --dry-run

    # single account
    python3 collect_evidence.py --profile ro --partition international \
        --regions ap-southeast-1,cn-hangzhou --out ./evidence

    # whole Resource Directory (management/delegated creds)
    python3 collect_evidence.py --profile mgmt-ro --partition international \
        --all-regions --rd-assess-members --assume-role-name ReadOnlyAuditRole \
        --out ./evidence
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
from typing import Any

__version__ = "1.9.0"

READ_ONLY_PREFIXES = ("Describe", "List", "Get", "Query", "Head")
# Authentication actions that are NOT resource mutations. AssumeRole only mints a
# temporary session; every call made with that session is still gated by the
# read-only prefix check, so cross-account collection cannot modify anything.
AUTH_ACTIONS = frozenset({"AssumeRole"})
# Default to the dedicated read-only role shipped in deploy/. The Resource
# Directory auto-created ResourceDirectoryAccountAccessRole is AdministratorAccess
# and must be an explicit operator choice, not the safe default.
DEFAULT_RD_ROLE = "ReadOnlyAuditRole"
READ_TIMEOUT_SECONDS = 90
REGION_RE = re.compile(r"^[a-z]{2,}-[a-z0-9-]+$")
# Conservative shape for dynamically-derived resource IDs / RAM logon names that
# we interpolate into subsequent calls. Must start alphanumeric (so a value can
# never be mistaken for a CLI flag) and stay within a sane charset/length.
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,128}$")
# Transient server-side conditions worth retrying with backoff (read-only, so
# retries are always safe). Matched case-insensitively against stderr.
RETRYABLE_RE = re.compile(
    r"Throttling|RequestThrottled|ServiceUnavailable|InternalError|"
    r"SDK\.ServerUnreachable|i/o timeout|connection reset|Client\.Timeout",
    re.IGNORECASE,
)
# A read blocked by permissions means "we could not see this", which is a COVERAGE
# gap (not 'clean') — distinct from EntityNotExist/ResourceNotFound which mean the
# resource/service genuinely is not configured.
PERMISSION_DENIED_RE = re.compile(
    r"Forbidden|NoPermission|AccessDenied|NotAuthorized|InvalidAccessKeyId|"
    r"\bUnauthorized(?:Operation)?\b|STS\.Forbidden|Forbidden\.RAM",
    re.IGNORECASE,
)
EXPECTED_ABSENCE_RE = re.compile(
    r"EntityNotExist\.(?:ResourceDirectory|Service)|resource directory .* not enabled",
    re.IGNORECASE,
)
# DescribeInstances can return an empty list when the caller lacks permission.
# Its documented DryRun=true behavior returns this error only after validation
# and authorization succeed.
DRY_RUN_AUTHORIZED_RE = re.compile(r"\bDryRunOperation\b", re.IGNORECASE)
ROLE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$")
ROLE_SESSION_NAME_RE = re.compile(r"^[A-Za-z0-9.@_-]{2,64}$")
ACCOUNT_ID_RE = re.compile(r"^[0-9]{16,20}$")
ACTIVE_MEMBER_STATUSES = frozenset({"CreateSuccess", "PromoteSuccess", "InviteSuccess"})
OSS_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
# Single source of truth for the read-only ossutil 2.x `api` operations this
# collector runs. Both the validator (is_allowed_ossutil_args) and the manifest
# display (OSSUTIL_READONLY) derive from these, so the allow-list cannot drift.
_OSS_ACCOUNT_API_OPS = ("get-public-access-block",)
_OSS_BUCKET_API_OPS = (
    "get-bucket-policy", "get-bucket-public-access-block", "get-bucket-encryption",
    "get-bucket-logging", "get-bucket-versioning", "get-bucket-lifecycle",
)
OSSUTIL_READONLY = {"version", "ls", "stat",
                    *(f"api:{op}" for op in _OSS_ACCOUNT_API_OPS + _OSS_BUCKET_API_OPS)}
OSSUTIL_EXPECTED_ABSENCE_RE = re.compile(
    r"\b(?:NoSuchBucketPolicy|NoSuchLifecycle|NoSuchBucketEncryption|"
    r"ServerSideEncryptionConfigurationNotFoundError)\b",
    re.IGNORECASE,
)
OSSUTIL_VERSION_RE = re.compile(r"\b([0-9]+)\.([0-9]+)\.([0-9]+)\b")
MIN_OSSUTIL_VERSION = (2, 2, 1)
# Credential env vars that ossutil could resolve INSTEAD of the OSS_* member
# session; stripped from the member-OSS subprocess env to prevent cross-account
# misattribution (OSS has no per-call identity check like the RPC path).
_COMPETING_CRED_ENV = (
    "ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_SECRET",
    "ALIBABA_CLOUD_SECURITY_TOKEN", "ALIBABA_CLOUD_PROFILE", "ALIBABA_CLOUD_CREDENTIALS_FILE",
    "ALICLOUD_ACCESS_KEY", "ALICLOUD_SECRET_KEY", "ALICLOUD_SECURITY_TOKEN",
    "ALICLOUD_ACCESS_KEY_ID", "ALICLOUD_ACCESS_KEY_SECRET",
    "OSS_CONFIG_FILE", "OSSUTIL_CONFIG_FILE",
)


def is_read_only_action(action: str) -> bool:
    return action.startswith(READ_ONLY_PREFIXES)


def is_allowed_action(action: str) -> bool:
    """Read-only actions plus the non-mutating auth action(s) we need for
    cross-account collection (AssumeRole)."""
    return is_read_only_action(action) or action in AUTH_ACTIONS


def is_safe_identifier(value: Any) -> bool:
    """True if a dynamically-derived id/name is safe to interpolate into a call."""
    return isinstance(value, str) and bool(SAFE_ID_RE.match(value))


def is_allowed_ossutil_args(args: list[str]) -> bool:
    """Allow only the exact read-only ossutil forms emitted by this collector."""
    if args in (["version"], ["ls", "-s"]):
        return True
    if len(args) == 2 and args[0] == "stat":
        return bool(args[1].startswith("oss://") and OSS_BUCKET_RE.fullmatch(args[1][6:]))
    if len(args) == 4 and args[0] == "api" and args[1] in _OSS_ACCOUNT_API_OPS:
        return args[2:] == ["--output-format", "json"]
    if len(args) == 6 and args[0] == "api" and args[1] in _OSS_BUCKET_API_OPS \
            and args[2] == "--bucket" and args[4:] == ["--output-format", "json"]:
        return bool(OSS_BUCKET_RE.fullmatch(args[3]))
    return False


def parse_ossutil_version(text: str) -> tuple[int, int, int] | None:
    """Extract the ossutil semantic version without mistaking a Go runtime
    version in the same output for the tool version."""
    specific = re.search(
        r"(?i)\bossutil(?:\s+version)?(?:\s*[:=])?\s*v?([0-9]+)\.([0-9]+)\.([0-9]+)\b",
        text,
    )
    match = specific or OSSUTIL_VERSION_RE.search(text)
    return tuple(map(int, match.groups())) if match else None


def safe_path_part(part: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", part)
    return cleaned or "x"


# --------------------------------------------------------------------------
# Static collection registry. Every entry is a read-only call.
# scope: "global" (no RegionId) or "regional" (RegionId injected per region).
# Dynamic per-resource expansions (security group rules, per-user access keys,
# OSS bucket stat) are handled separately after the relevant list call.
# --------------------------------------------------------------------------
# Each list step carries an ``items`` path = where the array lives in the JSON
# response, so the paginator can merge every page and report coverage. Steps
# without ``items`` are single-shot reads (GetCallerIdentity, GetPasswordPolicy…).
#
# ACCOUNT_GLOBAL_STEPS are per-account (identity + RAM): they run for the
# management account AND, with --rd-assess-members, inside every member account
# (via AssumeRole). ORG_GLOBAL_STEPS are Resource-Directory-wide and run ONCE,
# only against the management/delegated account.
ACCOUNT_GLOBAL_STEPS: list[dict[str, Any]] = [
    {"label": "identity/caller-identity", "product": "sts", "action": "GetCallerIdentity"},
    {"label": "ram/users", "product": "ram", "action": "ListUsers", "items": ("Users", "User")},
    {"label": "ram/groups", "product": "ram", "action": "ListGroups", "items": ("Groups", "Group")},
    {"label": "ram/password-policy", "product": "ram", "action": "GetPasswordPolicy"},
    # IMS exposes account/root MFA, RAM-user MFA, security preferences, and
    # security-practice metrics that cannot be inferred safely from ListUsers.
    {"label": "ram/account-mfa-info", "product": "ims", "action": "GetAccountMFAInfo"},
    {"label": "ram/security-preference", "product": "ims", "action": "GetSecurityPreference"},
    {"label": "ram/account-summary", "product": "ims", "action": "GetAccountSummary"},
    {"label": "ram/account-security-practice", "product": "ims",
     "action": "GetAccountSecurityPracticeReport"},
    {"label": "ram/virtual-mfa-devices", "product": "ims", "action": "ListVirtualMFADevices",
     "params": {"MaxItems": 100}, "items": ("VirtualMFADevices", "VirtualMFADevice")},
    {"label": "ram/policies-system", "product": "ram", "action": "ListPolicies",
     "params": {"PolicyType": "System"}, "items": ("Policies", "Policy")},
    {"label": "ram/policies-custom", "product": "ram", "action": "ListPolicies",
     "params": {"PolicyType": "Custom"}, "items": ("Policies", "Policy")},
    # RAM roles carry their trust policy (AssumeRolePolicyDocument) in ListRoles,
    # so entitlement/attack-path analysis (who can assume into what) works even
    # without the per-role detail expansion.
    {"label": "ram/roles", "product": "ram", "action": "ListRoles", "items": ("Roles", "Role")},
]

ORG_GLOBAL_STEPS: list[dict[str, Any]] = [
    {"label": "resourcedirectory/get", "product": "resourcemanager", "action": "GetResourceDirectory"},
    {"label": "resourcedirectory/control-policy-enablement", "product": "resourcemanager",
     "action": "GetControlPolicyEnablementStatus"},
    {"label": "resourcedirectory/control-policies-custom", "product": "resourcemanager",
     "action": "ListControlPolicies", "params": {"PolicyType": "Custom"},
     "items": ("ControlPolicies", "ControlPolicy")},
    {"label": "resourcedirectory/control-policies-system", "product": "resourcemanager",
     "action": "ListControlPolicies", "params": {"PolicyType": "System"},
     "items": ("ControlPolicies", "ControlPolicy")},
    {"label": "resourcedirectory/delegated-admins", "product": "resourcemanager",
     "action": "ListDelegatedAdministrators", "items": ("Accounts", "Account")},
]

# Back-compat alias: the full set of global read steps (validator/tests use this).
GLOBAL_STEPS: list[dict[str, Any]] = ACCOUNT_GLOBAL_STEPS + ORG_GLOBAL_STEPS

# Steps that need the resource directory to be enabled (added only if RD present
# and --include-rd-members is set).
RD_MEMBER_STEPS: list[dict[str, Any]] = [
    {"label": "resourcedirectory/accounts", "product": "resourcemanager", "action": "ListAccounts",
     "items": ("Accounts", "Account")},
    {"label": "config/aggregators", "product": "config", "action": "ListAggregators",
     "items": ("AggregatorsResult", "Aggregators")},
]

# PageSize/MaxResults raise the default page (often 10) toward the documented max.
# The paginator follows PageNumber/Marker/NextToken across pages; see _finalize()
# coverage for any list that still hit --max-pages.
REGIONAL_STEPS: list[dict[str, Any]] = [
    {"label": "ecs/instances", "product": "ecs", "action": "DescribeInstances",
     "params": {"MaxResults": 100}, "items": ("Instances", "Instance")},
    {"label": "ecs/security-groups", "product": "ecs", "action": "DescribeSecurityGroups",
     "params": {"PageSize": 100}, "items": ("SecurityGroups", "SecurityGroup")},
    {"label": "ecs/disks", "product": "ecs", "action": "DescribeDisks",
     "params": {"PageSize": 100}, "items": ("Disks", "Disk")},
    {"label": "ecs/images", "product": "ecs", "action": "DescribeImages",
     "params": {"ImageOwnerAlias": "self", "PageSize": 100}, "items": ("Images", "Image")},
    {"label": "vpc/vpcs", "product": "vpc", "action": "DescribeVpcs",
     "params": {"PageSize": 50}, "items": ("Vpcs", "Vpc")},
    {"label": "vpc/eip-addresses", "product": "vpc", "action": "DescribeEipAddresses",
     "params": {"PageSize": 100}, "items": ("EipAddresses", "EipAddress")},
    {"label": "vpc/nat-gateways", "product": "vpc", "action": "DescribeNatGateways",
     "params": {"PageSize": 50}, "items": ("NatGateways", "NatGateway")},
    {"label": "slb/load-balancers", "product": "slb", "action": "DescribeLoadBalancers",
     "items": ("LoadBalancers", "LoadBalancer")},
    {"label": "alb/load-balancers", "product": "alb", "action": "ListLoadBalancers",
     "params": {"MaxResults": 100}, "items": ("LoadBalancers",)},
    {"label": "nlb/load-balancers", "product": "nlb", "action": "ListLoadBalancers",
     "params": {"MaxResults": 100}, "items": ("LoadBalancers",)},
    {"label": "rds/db-instances", "product": "rds", "action": "DescribeDBInstances",
     "params": {"MaxResults": 100}, "items": ("Items", "DBInstance")},
    {"label": "redis/instances", "product": "r-kvstore", "action": "DescribeInstances",
     "params": {"PageSize": 100}, "items": ("Instances", "KVStoreInstance")},
    {"label": "kms/keys", "product": "kms", "action": "ListKeys",
     "params": {"PageSize": 100}, "items": ("Keys", "Key")},
    {"label": "config/rules", "product": "config", "action": "ListConfigRules",
     "params": {"MaxResults": 100}, "items": ("ConfigRules", "ConfigRuleList")},
]


class Collector:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.out = pathlib.Path(args.out).expanduser().resolve()
        self.raw = self.out / "raw"
        self.errors: list[dict[str, Any]] = []
        self.commands: list[dict[str, Any]] = []
        # Coverage gaps are first-class: anything that may cause a FALSE NEGATIVE
        # (truncated list, skipped scope) is recorded so the assessment can raise
        # an EVIDENCE-* finding instead of silently reporting "clean".
        self.coverage_gaps: list[dict[str, Any]] = []
        # Non-fatal advisories (wrong partition, root principal, …) that the
        # assessor should see but that don't block collection.
        self.advisories: list[str] = []
        # Per-member-account collection outcome (multi-account / Resource Directory).
        self.accounts: list[dict[str, Any]] = []
        # Count of permission-denied reads per scope (deduped into one coverage gap
        # per scope at finalize, so a no-perms account doesn't flood the gap list).
        self._perm_denied: dict[str, int] = {}
        # RD targets (root + folders) discovered during recursion, for Control
        # Policy attachment evidence (where guardrails actually apply).
        self._cp_targets: list[str] = []
        self.cli_version: str | None = None
        # Multi-account scope: when set, evidence is written under raw/<scope>/ and
        # calls use assumed-role temp creds (env) instead of the management profile.
        self._scope = ""
        self._cred_env: dict[str, str] | None = None
        self.out.mkdir(parents=True, exist_ok=True)
        self.raw.mkdir(parents=True, exist_ok=True)

    # ----- output helpers -------------------------------------------------
    def save(self, relative_path: str, data: Any) -> None:
        path = (self.out / relative_path).resolve()
        if not path.is_relative_to(self.out):
            raise ValueError(f"refusing to write outside output directory: {relative_path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n",
            encoding="utf-8",
        )

    def raw_path_for(self, label: str) -> pathlib.Path:
        scope = f"{self._scope}/" if self._scope else ""
        parts = [safe_path_part(p) for p in (scope + label).split("/") if p] or ["command"]
        return self.raw.joinpath(*parts[:-1], f"{parts[-1]}.json")

    def _save_record(self, label: str, record: Any) -> None:
        """Persist a per-call evidence record at its scope-aware raw/ path."""
        self.save(str(self.raw_path_for(label).relative_to(self.out)), record)

    def add_coverage_gap(self, gap: dict[str, Any], scope: str | None = None) -> None:
        """Record an incomplete read with explicit account/organization scope."""
        item = dict(gap)
        item.setdefault("scope", scope or self._scope or "(management)")
        self.coverage_gaps.append(item)

    # ----- command execution ---------------------------------------------
    def run_aliyun(self, label: str, product: str, action: str,
                   params: dict[str, Any] | None = None, region: str | None = None,
                   sensitive: bool = False,
                   expected_error: re.Pattern[str] | None = None) -> Any:
        if not is_allowed_action(action):
            raise ValueError(f"refusing non-read-only action: {product} {action}")
        params = dict(params or {})
        if region:
            params.setdefault("RegionId", region)

        cmd = ["aliyun", product, action, "--output", "json"]
        for key, value in params.items():
            cmd += [f"--{key}", str(value)]
        # Assumed-role temp creds go through the environment, never the command
        # line; with a profile we pass --profile. (cmd is logged; env is not.)
        env = os.environ.copy()
        if self._cred_env:
            env.update(self._cred_env)
        elif self.args.profile:
            cmd += ["--profile", self.args.profile]

        record: dict[str, Any] = {
            "label": label, "product": product, "action": action,
            "region": region, "cmd": cmd,
            "started": dt.datetime.now(dt.timezone.utc).isoformat(),
        }

        if self.args.dry_run:
            record.update({"dryRun": True, "ok": None})
            self.commands.append({"label": label, "cmd": cmd, "region": region, "dryRun": True})
            self._save_record(label, record)
            return None

        proc = None
        attempts = 0
        for attempt in range(self.args.max_retries + 1):
            attempts = attempt + 1
            try:
                proc = subprocess.run(
                    cmd, check=False, text=True, capture_output=True,
                    timeout=self.args.timeout, env=env,
                )
            except subprocess.TimeoutExpired:
                if attempt < self.args.max_retries:
                    time.sleep(min(2 ** attempt, 8))
                    continue
                record.update({"ok": False, "error": "timeout",
                               "timeoutSeconds": self.args.timeout, "attempts": attempts})
                self._record_error(label, record)
                if is_read_only_action(action):
                    self.add_coverage_gap({
                        "label": label, "region": region, "reason": "command-timeout",
                        "detail": f"aliyun {product} {action} timed out after {self.args.timeout}s; "
                                  "the requested evidence is unassessed.",
                    })
                return None
            except FileNotFoundError:
                record.update({"ok": False, "error": "aliyun CLI not found on PATH"})
                self._record_error(label, record)
                if is_read_only_action(action):
                    self.add_coverage_gap({
                        "label": label, "region": region, "reason": "cli-not-found",
                        "detail": "aliyun CLI was not found; the requested evidence is unassessed.",
                    })
                return None
            except OSError as exc:
                record.update({"ok": False, "error": f"aliyun execution failed: {exc}"})
                self._record_error(label, record)
                if is_read_only_action(action):
                    self.add_coverage_gap({
                        "label": label, "region": region, "reason": "cli-execution-error",
                        "detail": f"aliyun could not be executed: {str(exc)[:300]}; "
                                  "the requested evidence is unassessed.",
                    })
                return None
            # Retry only transient, server-side conditions (safe: read-only).
            if proc.returncode != 0 and RETRYABLE_RE.search(proc.stderr or "") \
                    and attempt < self.args.max_retries:
                time.sleep(min(2 ** attempt, 8))
                continue
            break

        stdout = proc.stdout or ""
        stderr = (proc.stderr or "").strip()
        expected_error_match = (
            proc.returncode != 0
            and expected_error is not None
            and bool(expected_error.search(stdout + "\n" + stderr))
        )
        record["returncode"] = proc.returncode
        record["attempts"] = attempts
        record["stderr"] = self._scrub_secrets(stderr[:4000])

        data: Any = {}
        output_error: str | None = None
        if expected_error_match:
            record["expectedError"] = expected_error.pattern
        elif stdout.strip():
            try:
                data = json.loads(stdout)
            except json.JSONDecodeError:
                output_error = "non-json-output"
                data = {} if sensitive else {"rawStdout": self._scrub_secrets(stdout[:20000])}
        else:
            output_error = "empty-json-output"

        record["ok"] = expected_error_match or (proc.returncode == 0 and output_error is None)
        if proc.returncode != 0 and not expected_error_match:
            record["error"] = f"aliyun exited with status {proc.returncode}"
        elif output_error:
            record["error"] = output_error
        # Never persist credential material (AssumeRole returns a temp secret/token).
        record["data"] = "<redacted: credential material>" if sensitive else data

        self.commands.append({"label": label, "cmd": cmd, "region": region,
                              "returncode": proc.returncode, "ok": record["ok"]})
        if not record["ok"]:
            self.errors.append({k: record.get(k) for k in
                                ("label", "product", "action", "region", "stderr", "error")})
            # A permission-blocked read = "we couldn't see this" = coverage gap.
            if PERMISSION_DENIED_RE.search(record["stderr"]):
                scope = self._scope or "(management)"
                self._perm_denied[scope] = self._perm_denied.get(scope, 0) + 1
            elif is_read_only_action(action) and proc.returncode != 0 \
                    and not EXPECTED_ABSENCE_RE.search(record["stderr"]):
                self.add_coverage_gap({
                    "label": label, "region": region, "reason": "api-error",
                    "returncode": proc.returncode,
                    "detail": f"aliyun {product} {action} failed; this evidence is unassessed. "
                              f"stderr: {record['stderr'][:500]}",
                })
            elif is_read_only_action(action) and output_error:
                self.add_coverage_gap({
                    "label": label, "region": region, "reason": output_error,
                    "detail": "aliyun returned no usable JSON. The result is unusable for deterministic "
                              "assessment and must not be interpreted as an empty/clean result.",
                })
        self._save_record(label, record)
        return data if record["ok"] else None

    def _probe_empty_ecs_inventory_permission(self, region: str) -> None:
        """Disambiguate an empty ECS inventory from silent permission denial.

        Alibaba Cloud documents that DescribeInstances may return an empty list
        for an unauthorized RAM identity. DryRunOperation proves that request
        validation and authorization succeeded without changing resources.
        Any other failure is recorded as a coverage gap by run_aliyun.
        """
        self.run_aliyun(
            f"ecs/instances-permission-probe/{region}",
            "ecs",
            "DescribeInstances",
            {"DryRun": "true", "MaxResults": 1},
            region=region,
            expected_error=DRY_RUN_AUTHORIZED_RE,
        )

    def _scrub_secrets(self, text: str) -> str:
        """Defense-in-depth: redact the EXACT active assumed-session secret/token
        from any text before it is persisted. Exact-match only, so legitimate
        evidence (e.g. an LTAI AccessKey *ID* we are assessing) is never touched.
        Long-term AccessKey *secrets* never reach this collector at all."""
        if not text or not self._cred_env:
            return text
        for value in self._cred_env.values():
            if value and len(value) >= 8:
                text = text.replace(value, "<redacted-credential>")
        return text

    def _record_error(self, label: str, record: dict[str, Any]) -> None:
        self.commands.append({"label": label, "cmd": record["cmd"], "region": record.get("region"),
                              "ok": False, "error": record.get("error")})
        self.errors.append({"label": label, "error": record.get("error"), "cmd": record["cmd"]})
        self._save_record(label, record)

    # ----- pagination -----------------------------------------------------
    def run_step(self, step: dict[str, Any], region: str | None = None) -> Any:
        """Run one registry step. Paginated when the step declares ``items``."""
        label = step["label"] + (f"/{region}" if region else "")
        if "items" not in step:
            return self.run_aliyun(label, step["product"], step["action"],
                                   step.get("params"), region=region)
        return self._collect_list(label, step["product"], step["action"],
                                  step.get("params"), step["items"], region=region)

    def _collect_list(self, label: str, product: str, action: str,
                      params: dict[str, Any] | None, items_path: tuple[str, ...],
                      region: str | None = None) -> list[Any]:
        """Page through a read-only list call (PageNumber / Marker / NextToken)
        and merge every item, so a resource on page N is never missed. Each page
        is saved as ``<label>.pNN``; the merged result is saved under ``<label>``
        with a coverageComplete flag. Bounded by ``--max-pages``."""
        params = dict(params or {})
        if self.args.dry_run:
            self.run_aliyun(label, product, action, params, region=region)
            self.commands.append({"note": f"paginated: {label} follows PageNumber/Marker/NextToken "
                                          f"until exhausted (bounded by --max-pages={self.args.max_pages})"})
            return []

        merged: list[Any] = []
        pages = 0
        complete = True
        reason = ""
        while True:
            page_label = label if pages == 0 else f"{label}.p{pages + 1}"
            data = self.run_aliyun(page_label, product, action, params, region=region)
            pages += 1
            if not isinstance(data, dict):
                if pages == 1:
                    return []  # first call failed; run_aliyun already recorded the error
                complete, reason = False, "page-error"
                break
            merged.extend(_as_list(_dig(data, *items_path)))
            next_params = _next_page_params(data, params)
            if next_params is None:
                break  # natural end of list = complete coverage
            if pages >= self.args.max_pages:
                complete, reason = False, "page-limit"
                break
            if next_params == params:
                complete, reason = False, "pagination-stalled"
                break
            params = next_params

        if not complete:
            self.add_coverage_gap({
                "label": label, "region": region, "reason": reason,
                "pagesFetched": pages, "itemsSoFar": len(merged),
                "detail": (f"stopped at --max-pages={self.args.max_pages}; more pages remained"
                           if reason == "page-limit"
                           else "pagination returned the same cursor repeatedly; the list may be incomplete"
                           if reason == "pagination-stalled"
                           else "a page call failed mid-pagination; the list may be incomplete"),
            })
        # Only write an aggregate when we actually paged (>1); a single page is
        # already complete and run_aliyun's per-call raw (with .data) suffices,
        # which also preserves the error record on a first-page failure.
        if pages > 1:
            self.save(str(self.raw_path_for(label).relative_to(self.out)), {
                "label": label, "product": product, "action": action, "region": region,
                "aggregated": True, "pages": pages, "coverageComplete": complete,
                "itemCount": len(merged), "data": _rebuild_nested(items_path, merged),
            })
        return merged

    # ----- collection flow ------------------------------------------------
    def collect(self) -> None:
        self._validate_registry()
        self._capture_cli_meta()
        self._resolve_regions()
        self._check_partition_regions()

        # Resource-Directory-wide structure (management/delegated account only).
        for step in ORG_GLOBAL_STEPS:
            self.run_step(step)
        if self.args.include_rd_members or self.args.rd_assess_members:
            for step in RD_MEMBER_STEPS:
                self.run_step(step)
        self._expand_resource_directory()
        self._expand_control_policy_attachments()

        # Posture of the account we are authenticated as (management/delegated).
        self._collect_account_scope(is_management=True)

        # Posture of every member account via AssumeRole (multi-account).
        if self.args.rd_assess_members:
            self._collect_members()

        self._finalize()

    def _collect_account_scope(self, is_management: bool) -> None:
        """Collect identity + RAM + regional posture for the CURRENT scope
        (management account, or a member account when self._cred_env is set)."""
        for step in ACCOUNT_GLOBAL_STEPS:
            self.run_step(step)

        if not self.args.dry_run:
            self._expand_ram_users()
            self._expand_ram_roles()
            self._expand_custom_policies()
            self._expand_ram_groups()
        elif self.args.include_ram_user_detail and is_management:
            self.commands.append({"note": "dynamic: per-user ListAccessKeys/ListPoliciesForUser "
                                          "(per account, bounded by --max-ram-users)"})
            self.commands.append({"note": "dynamic: per-role ListPoliciesForRole "
                                          "(entitlement/attack-path analysis; bounded by --max-ram-roles)"})
            self.commands.append({"note": "dynamic: per-custom-policy GetPolicy "
                                          "(wildcard-admin detection; bounded by --max-custom-policies)"})
            self.commands.append({"note": "dynamic: per-group ListPoliciesForGroup "
                                          "(admin-group blast-radius; bounded by --max-ram-groups)"})

        if not self.args.regions and is_management and not (self.args.dry_run and self.args.all_regions):
            self._warn_no_regions()
        for region in self.args.regions:
            for step in REGIONAL_STEPS:
                data = self.run_step(step, region=region)
                key = (step["product"], step["action"])
                if key == ("ecs", "DescribeInstances") and data == []:
                    self._probe_empty_ecs_inventory_permission(region)
                elif key == ("ecs", "DescribeSecurityGroups"):
                    if not self.args.dry_run:
                        self._expand_security_groups(region, data)
                    elif is_management:
                        self.commands.append({"note": f"dynamic: DescribeSecurityGroupAttribute per SG in {region} "
                                                      f"(bounded by --max-sg-attributes)"})
                elif key == ("rds", "DescribeDBInstances"):
                    if not self.args.dry_run:
                        self._expand_db_whitelists(region, data, "rds")
                    elif is_management:
                        self.commands.append({"note": f"dynamic: DescribeDBInstanceIPArrayList + DescribeDBInstanceTDE "
                                                      f"per RDS in {region} (0.0.0.0/0 public-DB + encryption-at-rest "
                                                      "detection; bounded by --max-db-instances)"})
                elif key == ("r-kvstore", "DescribeInstances"):
                    if not self.args.dry_run:
                        self._expand_db_whitelists(region, data, "redis")
                    elif is_management:
                        self.commands.append({"note": f"dynamic: DescribeSecurityIps per Redis in {region} "
                                                      "(0.0.0.0/0 public-Redis detection; bounded by --max-db-instances)"})
                elif key == ("kms", "ListKeys"):
                    if not self.args.dry_run:
                        self._expand_kms_keys(region, data)
                    elif is_management:
                        self.commands.append({"note": f"dynamic: DescribeKey per CMK in {region} "
                                                      "(rotation/KeyState detection; bounded by --max-kms-keys)"})

        # ActionTrail trails are account-wide; one regional call is enough.
        if self.args.regions:
            self.run_aliyun("actiontrail/trails", "actiontrail", "DescribeTrails", region=self.args.regions[0])

        # OSS: management uses the operator's ossutil configuration (capture the
        # aliyun caller first for drift detection). Member accounts use the same
        # binary with the verified AssumeRole session mapped to ossutil's official
        # OSS_* environment variables.
        if self.args.include_oss and self._cred_env is None:
            self._verify_oss_identity()
            self._collect_oss()
        elif self.args.include_oss and self._cred_env is not None:
            self._collect_oss(use_assumed_credentials=True)

    def _collect_members(self) -> None:
        """AssumeRole into each RD member and collect its posture under
        raw/accounts/<uid>/. A member we cannot assess is a coverage gap, never
        silently 'clean'. The assumed identity is verified to prevent
        misattributing data to the wrong account."""
        if self.args.dry_run:
            self.commands.append({
                "note": f"dynamic: per-member AssumeRole into role '{self.args.assume_role_name}', then "
                        f"read-only collection under raw/accounts/<uid>/ "
                        f"(bounded by --max-rd-accounts={self.args.max_rd_accounts})"})
            return

        rd = self._load_raw("resourcedirectory/get")
        master = None
        if isinstance(rd, dict):
            master = rd.get("MasterAccountId") or _dig(rd, "ResourceDirectory", "MasterAccountId")
        master = str(master) if master else None
        ident = self._load_raw("identity/caller-identity")
        current = str(ident.get("AccountId")) if isinstance(ident, dict) else None
        accounts_data = self._load_raw("resourcedirectory/accounts")
        if not isinstance(accounts_data, dict):
            self.add_coverage_gap({
                "label": "accounts", "reason": "no-member-list",
                "detail": "ListAccounts が空/未取得。--rd-assess-members には管理/委任アカウントの権限が必要。"},
                scope="organization")
            return
        member_value = _dig(accounts_data, "Accounts", "Account")
        if member_value is None:
            self.add_coverage_gap({
                "label": "accounts", "reason": "malformed-member-list",
                "detail": "ListAccounts succeeded but did not contain Accounts.Account; "
                          "member coverage cannot be established.",
            }, scope="organization")
            return
        accounts = _as_list(member_value)
        if not accounts:
            self.commands.append({"note": "members: Resource Directory has no member accounts; "
                                          "management/current account only"})
            return

        members = [a for a in accounts if isinstance(a, dict)
                   and str(a.get("AccountId")) not in {master, current}]
        assessed = failed = skipped = 0
        for acct in members[: self.args.max_rd_accounts]:
            uid = str(acct.get("AccountId") or "")
            if not ACCOUNT_ID_RE.fullmatch(uid):
                self.accounts.append({"accountId": uid or None, "result": "invalid-account-id",
                                      "displayName": acct.get("DisplayName")})
                self.add_coverage_gap({
                    "label": "accounts/<invalid>", "reason": "invalid-account-id",
                    "detail": f"ListAccounts returned an unusable AccountId: {uid!r}; member was not assessed.",
                }, scope="organization")
                failed += 1
                continue
            status = acct.get("Status")
            if status not in (None, "", *ACTIVE_MEMBER_STATUSES):
                self.accounts.append({"accountId": uid, "result": "skipped-status", "status": status,
                                      "displayName": acct.get("DisplayName")})
                self.add_coverage_gap({
                    "label": f"accounts/{uid}", "reason": "member-status",
                    "detail": f"member status {status!r} is not assessable; the account was not assessed.",
                }, scope=f"accounts/{uid}")
                skipped += 1
                continue

            creds = self._assume_role(uid, self.args.assume_role_name)
            if not creds:
                self.accounts.append({"accountId": uid, "result": "assume-failed",
                                      "role": self.args.assume_role_name})
                self.add_coverage_gap({
                    "label": f"accounts/{uid}", "reason": "assume-failed",
                    "detail": f"AssumeRole '{self.args.assume_role_name}' 失敗。未評価=「問題なし」ではない。"
                              "読み取り用ロールを当該アカウントに展開して再実行する。"},
                    scope=f"accounts/{uid}")
                failed += 1
                continue

            self._scope = f"accounts/{uid}"
            self._cred_env = creds
            try:
                got = self.run_aliyun("identity/caller-identity", "sts", "GetCallerIdentity")
                got_uid = str(got.get("AccountId")) if isinstance(got, dict) else None
                if got_uid != uid:
                    self.accounts.append({"accountId": uid, "result": "identity-mismatch", "got": got_uid})
                    self.add_coverage_gap({
                        "label": f"accounts/{uid}", "reason": "identity-mismatch",
                        "detail": f"assumed session が AccountId={got_uid!r}(期待 {uid})に解決。env-credential が "
                                  "有効でない可能性。データ誤帰属を防ぐためスキップ。"},
                        scope=f"accounts/{uid}")
                    failed += 1
                    continue
                self._collect_account_scope(is_management=False)
                self.accounts.append({"accountId": uid, "result": "assessed",
                                      "displayName": acct.get("DisplayName")})
                assessed += 1
            except Exception as exc:  # noqa: BLE001 - one member must never abort the whole RD scan
                self.accounts.append({"accountId": uid, "result": "error", "error": str(exc)[:200]})
                self.add_coverage_gap({"label": f"accounts/{uid}", "reason": "collect-error",
                                       "detail": f"unexpected error collecting member: {str(exc)[:200]}"},
                                      scope=f"accounts/{uid}")
                failed += 1
            finally:
                self._scope = ""
                self._cred_env = None

        if len(members) > self.args.max_rd_accounts:
            for acct in members[self.args.max_rd_accounts:]:
                uid = str(acct.get("AccountId") or "") if isinstance(acct, dict) else ""
                self.accounts.append({"accountId": uid or None, "result": "not-attempted-limit",
                                      "displayName": acct.get("DisplayName") if isinstance(acct, dict) else None})
            self.add_coverage_gap({
                "label": "accounts", "reason": "account-limit",
                "detail": f"{len(members)} members; first {self.args.max_rd_accounts} assessed "
                          "(raise --max-rd-accounts)."},
                scope="organization")
        self.commands.append({"note": f"members: {assessed} assessed / {failed} failed / {skipped} skipped "
                                      f"of {len(members)}"})

    def _assume_role(self, uid: str, role_name: str) -> dict[str, str] | None:
        if not is_safe_identifier(role_name):
            return None
        role_arn = f"acs:ram::{uid}:role/{role_name}"
        data = self.run_aliyun(f"accounts/{uid}/_assume", "sts", "AssumeRole",
                               {"RoleArn": role_arn, "RoleSessionName": self.args.role_session_name},
                               sensitive=True)
        creds = data.get("Credentials") if isinstance(data, dict) else None
        if not isinstance(creds, dict):
            return None
        kid, sec, tok = creds.get("AccessKeyId"), creds.get("AccessKeySecret"), creds.get("SecurityToken")
        if not (kid and sec and tok):
            return None
        return {"ALIBABA_CLOUD_ACCESS_KEY_ID": str(kid),
                "ALIBABA_CLOUD_ACCESS_KEY_SECRET": str(sec),
                "ALIBABA_CLOUD_SECURITY_TOKEN": str(tok)}

    def _resolve_regions(self) -> None:
        """With --all-regions, discover enabled regions via a read-only call."""
        if not self.args.all_regions or self.args.regions:
            return
        if self.args.dry_run:
            self.run_aliyun("meta/regions", "ecs", "DescribeRegions")
            self.commands.append({"note": "dynamic: DescribeRegions expands --all-regions into regional read-only "
                                          "calls; dry-run cannot know the final region list without network access."})
            return
        data = self.run_aliyun("meta/regions", "ecs", "DescribeRegions")
        regions = [r.get("RegionId") for r in _as_list(_dig(data, "Regions", "Region"))
                   if isinstance(r, dict) and r.get("RegionId")]
        self.args.regions = [r for r in regions if REGION_RE.match(r)]
        self.commands.append({"note": f"--all-regions resolved {len(self.args.regions)} regions"})

    def _check_partition_regions(self) -> None:
        """Soft advisory: cn-* regions belong to the China site, others to the
        international site (cn-hongkong is on the international site). A mismatch
        usually means a wrong --partition/profile and yields empty results that
        must not be read as 'clean'."""
        for region in self.args.regions:
            china_site = region.startswith("cn-") and region != "cn-hongkong"
            if self.args.partition == "china" and not china_site:
                self.advisories.append(
                    f"region {region} belongs to the international site but --partition=china")
            elif self.args.partition == "international" and china_site:
                self.advisories.append(
                    f"region {region} is a China-mainland region but --partition=international "
                    "(China and international are separate accounts/sites)")

    def _warn_no_regions(self) -> None:
        msg = ("no --regions given: ALL regional exposure checks (security groups, public IPs, "
               "load balancers, RDS/Redis, KMS, Config rules) were SKIPPED. This evidence set does "
               "NOT cover network exposure. Re-run with --regions or --all-regions.")
        print(f"[WARNING] {msg}", file=sys.stderr)
        self.add_coverage_gap({"label": "regional/*", "reason": "no-regions", "detail": msg})
        self.errors.append({"label": "coverage/regions", "error": msg})

    def _validate_registry(self) -> None:
        bad = [f"{s['product']} {s['action']}"
               for s in (GLOBAL_STEPS + RD_MEMBER_STEPS + REGIONAL_STEPS)
               if not is_read_only_action(s["action"])]
        if bad:
            raise SystemExit("registry contains non-read-only actions: " + ", ".join(bad))

    def _expand_ram_users(self) -> None:
        if not self.args.include_ram_user_detail:
            return
        users = _as_list(_dig(self._load_raw("ram/users"), "Users", "User"))
        if len(users) > self.args.max_ram_users:
            self.add_coverage_gap({
                "label": "ram/users-detail", "reason": "ram-user-limit",
                "detail": f"{len(users)} RAM users; per-user AK/policy detail fetched for first "
                          f"{self.args.max_ram_users} only (raise --max-ram-users).",
            })
        for user in users[: self.args.max_ram_users]:
            name = user.get("UserName") if isinstance(user, dict) else None
            if not name:
                continue
            if not is_safe_identifier(name):
                self.errors.append({"label": "ram/users-detail", "error": f"skipped unsafe UserName: {name!r}"})
                self.add_coverage_gap({
                    "label": "ram/users-detail", "reason": "invalid-user-name",
                    "detail": f"ListUsers returned an unusable UserName {name!r}; that user's details are unassessed.",
                })
                continue
            self.run_aliyun(f"ram/access-keys/{name}", "ram", "ListAccessKeys", {"UserName": name})
            self.run_aliyun(f"ram/policies-for-user/{name}", "ram", "ListPoliciesForUser", {"UserName": name})

    def _expand_ram_roles(self) -> None:
        """Per-role attached policies (ListPoliciesForRole). The trust policy is
        already in ListRoles, so this only adds *what a role can do* — needed to
        tell an over-privileged assumable role (attack-path) from a scoped one."""
        if not self.args.include_ram_user_detail:
            return
        roles = _as_list(_dig(self._load_raw("ram/roles"), "Roles", "Role"))
        if len(roles) > self.args.max_ram_roles:
            self.add_coverage_gap({
                "label": "ram/roles-detail", "reason": "ram-role-limit",
                "detail": f"{len(roles)} RAM roles; per-role attached-policy detail fetched for first "
                          f"{self.args.max_ram_roles} only (raise --max-ram-roles). "
                          "An over-privileged assumable role beyond the limit would be MISSED.",
            })
        for role in roles[: self.args.max_ram_roles]:
            name = role.get("RoleName") if isinstance(role, dict) else None
            if not name:
                continue
            if not is_safe_identifier(name):
                self.errors.append({"label": "ram/roles-detail", "error": f"skipped unsafe RoleName: {name!r}"})
                self.add_coverage_gap({
                    "label": "ram/roles-detail", "reason": "invalid-role-name",
                    "detail": f"ListRoles returned an unusable RoleName {name!r}; that role's policies are unassessed.",
                })
                continue
            self.run_aliyun(f"ram/policies-for-role/{name}", "ram", "ListPoliciesForRole", {"RoleName": name})

    def _expand_ram_groups(self) -> None:
        """Per-group attached policies (ListPoliciesForGroup). ListGroups returns
        names only; the attached policies are where an admin grant hides. A group
        with AdministratorAccess makes EVERY member an admin — an over-privilege
        that is easy to miss because it is one indirection away from the user."""
        if not self.args.include_ram_user_detail:
            return
        groups = _as_list(_dig(self._load_raw("ram/groups"), "Groups", "Group"))
        if len(groups) > self.args.max_ram_groups:
            self.add_coverage_gap({
                "label": "ram/groups-detail", "reason": "ram-group-limit",
                "detail": f"{len(groups)} RAM groups; per-group attached-policy detail fetched for first "
                          f"{self.args.max_ram_groups} only (raise --max-ram-groups). "
                          "An admin-granting group beyond the limit would be MISSED.",
            })
        for group in groups[: self.args.max_ram_groups]:
            name = group.get("GroupName") if isinstance(group, dict) else None
            if not name:
                continue
            if not is_safe_identifier(name):
                self.errors.append({"label": "ram/groups-detail", "error": f"skipped unsafe GroupName: {name!r}"})
                self.add_coverage_gap({
                    "label": "ram/groups-detail", "reason": "invalid-group-name",
                    "detail": f"ListGroups returned an unusable GroupName {name!r}; that group's policies are unassessed.",
                })
                continue
            self.run_aliyun(f"ram/policies-for-group/{name}", "ram", "ListPoliciesForGroup", {"GroupName": name})
            # Membership too: a group grant only bites through its members. Needed
            # to correlate an admin group with members lacking MFA (AP-3).
            self.run_aliyun(f"ram/users-for-group/{name}", "ram", "ListUsersForGroup", {"GroupName": name})

    def _expand_custom_policies(self) -> None:
        """Fetch each CUSTOM policy document (GetPolicy). ListPolicies returns
        names only; the document is where a wildcard ``Action:* Resource:*``
        shadow-admin grant hides."""
        if not self.args.include_ram_user_detail:
            return
        policies = _as_list(_dig(self._load_raw("ram/policies-custom"), "Policies", "Policy"))
        if len(policies) > self.args.max_custom_policies:
            self.add_coverage_gap({
                "label": "ram/policy-doc", "reason": "custom-policy-limit",
                "detail": f"{len(policies)} custom policies; documents fetched for first "
                          f"{self.args.max_custom_policies} only (raise --max-custom-policies). "
                          "A wildcard-admin custom policy beyond the limit would be MISSED.",
            })
        for policy in policies[: self.args.max_custom_policies]:
            name = policy.get("PolicyName") if isinstance(policy, dict) else None
            if not name:
                continue
            if not is_safe_identifier(name):
                self.errors.append({"label": "ram/policy-doc", "error": f"skipped unsafe PolicyName: {name!r}"})
                self.add_coverage_gap({
                    "label": "ram/policy-doc", "reason": "invalid-policy-name",
                    "detail": f"ListPolicies returned an unusable PolicyName {name!r}; its document is unassessed.",
                })
                continue
            self.run_aliyun(f"ram/policy-doc/{name}", "ram", "GetPolicy",
                            {"PolicyType": "Custom", "PolicyName": name})

    def _expand_security_groups(self, region: str, groups: Any) -> None:
        # `groups` is the merged security-group list returned by the paginator.
        if not isinstance(groups, list):
            groups = []
        if len(groups) > self.args.max_sg_attributes:
            self.add_coverage_gap({
                "label": "ecs/sg-attribute", "region": region, "reason": "sg-attr-limit",
                "detail": f"{len(groups)} security groups in {region}; rules expanded for first "
                          f"{self.args.max_sg_attributes} only (raise --max-sg-attributes). "
                          "An open 0.0.0.0/0 rule on an un-expanded SG would be MISSED.",
            })
        for group in groups[: self.args.max_sg_attributes]:
            sg_id = group.get("SecurityGroupId") if isinstance(group, dict) else None
            if not sg_id:
                continue
            if not is_safe_identifier(sg_id):
                self.errors.append({"label": "ecs/sg-attribute", "error": f"skipped unsafe SecurityGroupId: {sg_id!r}"})
                self.add_coverage_gap({
                    "label": "ecs/sg-attribute", "region": region, "reason": "invalid-security-group-id",
                    "detail": f"DescribeSecurityGroups returned an unusable SecurityGroupId {sg_id!r}; "
                              "its rules are unassessed.",
                })
                continue
            self.run_aliyun(f"ecs/sg-attribute/{region}/{sg_id}", "ecs",
                            "DescribeSecurityGroupAttribute",
                            {"SecurityGroupId": sg_id}, region=region)

    def _expand_db_whitelists(self, region: str, instances: Any, kind: str) -> None:
        """Fetch each database instance's IP whitelist — where ``0.0.0.0/0`` public
        exposure is actually configured. Listing the instances is not enough: a
        public RDS/Redis is invisible without its whitelist. ``kind`` is rds|redis."""
        if not isinstance(instances, list):
            instances = []
        if kind == "rds":
            id_field, product, action, base = "DBInstanceId", "rds", "DescribeDBInstanceIPArrayList", "rds/ip-whitelist"
        else:
            id_field, product, action, base = "InstanceId", "r-kvstore", "DescribeSecurityIps", "redis/security-ips"
        if len(instances) > self.args.max_db_instances:
            self.add_coverage_gap({
                "label": base, "region": region, "reason": "db-instance-limit",
                "detail": f"{len(instances)} {kind} instances in {region}; IP whitelists fetched for first "
                          f"{self.args.max_db_instances} only (raise --max-db-instances). "
                          "A PUBLIC (0.0.0.0/0) database on an un-expanded instance would be MISSED.",
            })
        for inst in instances[: self.args.max_db_instances]:
            db_id = inst.get(id_field) if isinstance(inst, dict) else None
            if not db_id:
                continue
            if not is_safe_identifier(db_id):
                self.errors.append({"label": base, "error": f"skipped unsafe {id_field}: {db_id!r}"})
                self.add_coverage_gap({
                    "label": base, "region": region, "reason": "invalid-db-instance-id",
                    "detail": f"the instance list returned an unusable {id_field} {db_id!r}; "
                              "its IP whitelist is unassessed.",
                })
                continue
            self.run_aliyun(f"{base}/{region}/{db_id}", product, action, {id_field: db_id}, region=region)
            if kind == "rds":
                # Encryption at rest: TDEStatus=Disabled on a production DB is a
                # data-protection / compliance gap. Verified read-only API.
                self.run_aliyun(f"rds/tde/{region}/{db_id}", "rds", "DescribeDBInstanceTDE",
                                {"DBInstanceId": db_id}, region=region)

    def _expand_kms_keys(self, region: str, keys: Any) -> None:
        """Fetch each CMK's metadata (DescribeKey) — where AutomaticRotation and
        KeyState (e.g. PendingDeletion) live. ListKeys alone only returns IDs, so
        rotation/deletion posture is invisible without this per-key read."""
        if not isinstance(keys, list):
            keys = []
        if len(keys) > self.args.max_kms_keys:
            self.add_coverage_gap({
                "label": "kms/key", "region": region, "reason": "kms-key-limit",
                "detail": f"{len(keys)} CMKs in {region}; metadata fetched for first "
                          f"{self.args.max_kms_keys} only (raise --max-kms-keys). "
                          "A key with disabled rotation or PendingDeletion may be MISSED.",
            })
        for key in keys[: self.args.max_kms_keys]:
            key_id = key.get("KeyId") if isinstance(key, dict) else None
            if not key_id:
                continue
            if not is_safe_identifier(key_id):
                self.errors.append({"label": "kms/key", "error": f"skipped unsafe KeyId: {key_id!r}"})
                self.add_coverage_gap({
                    "label": "kms/key", "region": region, "reason": "invalid-kms-key-id",
                    "detail": f"ListKeys returned an unusable KeyId {key_id!r}; its metadata is unassessed.",
                })
                continue
            self.run_aliyun(f"kms/key/{region}/{key_id}", "kms", "DescribeKey",
                            {"KeyId": key_id}, region=region)

    def _capture_cli_meta(self) -> None:
        if self.args.dry_run or shutil.which("aliyun") is None:
            return
        try:
            proc = subprocess.run(["aliyun", "version"], text=True, capture_output=True, timeout=15)
            self.cli_version = (proc.stdout or proc.stderr or "").strip()[:200] or None
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            self.cli_version = None

    def _expand_resource_directory(self) -> None:
        """Recurse the RD folder tree from the root folder (bounded)."""
        if not self.args.include_rd_members:
            return
        if self.args.dry_run:
            self.commands.append({"note": "dynamic: ListFoldersForParent recursion from RootFolderId "
                                          "(bounded by --max-folders)"})
            return
        rd = self._load_raw("resourcedirectory/get")
        root = None
        if isinstance(rd, dict):
            root = rd.get("RootFolderId") or _dig(rd, "ResourceDirectory", "RootFolderId")
        if not root:
            return
        if not is_safe_identifier(root):
            self.add_coverage_gap({
                "label": "resourcedirectory/folders", "reason": "invalid-root-folder-id",
                "detail": f"GetResourceDirectory returned an unusable RootFolderId {root!r}; "
                          "folder hierarchy and inherited Control Policies are unassessed.",
            }, scope="organization")
            return
        seen: set[str] = set()
        queue: list[str] = [root]
        count = 0
        while queue and count < self.args.max_folders:
            parent = queue.pop(0)
            if parent in seen or not is_safe_identifier(parent):
                continue
            seen.add(parent)
            self._cp_targets.append(parent)  # root + every folder = a Control Policy target
            count += 1
            data = self.run_aliyun(f"resourcedirectory/folders/{parent}", "resourcemanager",
                                   "ListFoldersForParent", {"ParentFolderId": parent})
            for fd in _as_list(_dig(data, "Folders", "Folder")):
                fid = fd.get("FolderId") if isinstance(fd, dict) else None
                if fid:
                    queue.append(fid)
        if queue:
            self.add_coverage_gap({
                "label": "resourcedirectory/folders", "reason": "folder-limit",
                "detail": f"folder recursion stopped at --max-folders={self.args.max_folders}; "
                          f"at least {len(queue)} folder(s) remained queued.",
            }, scope="organization")

    def _expand_control_policy_attachments(self) -> None:
        """For every folder and account, list which Control Policies are attached
        — the evidence needed to judge whether members are actually guarded
        (Control Policy is inherited down the folder tree)."""
        if not (self.args.include_rd_members or self.args.rd_assess_members):
            return
        if self.args.dry_run:
            self.commands.append({"note": "dynamic: ListControlPolicyAttachmentsForTarget per folder/account "
                                          f"(bounded by --max-cp-targets={self.args.max_cp_targets})"})
            return
        accounts = _as_list(_dig(self._load_raw("resourcedirectory/accounts"), "Accounts", "Account"))
        account_ids = [str(a.get("AccountId")) for a in accounts
                       if isinstance(a, dict) and a.get("AccountId")]
        targets = list(dict.fromkeys(self._cp_targets + account_ids))  # de-dup, keep order
        if len(targets) > self.args.max_cp_targets:
            self.add_coverage_gap({
                "label": "control-policy/attachments", "reason": "cp-target-limit",
                "detail": f"{len(targets)} folders/accounts; attachments fetched for first "
                          f"{self.args.max_cp_targets} (raise --max-cp-targets).",
            })
        for target in targets[: self.args.max_cp_targets]:
            if not is_safe_identifier(target):
                self.add_coverage_gap({
                    "label": "control-policy/attachments", "reason": "invalid-cp-target-id",
                    "detail": f"an unusable Control Policy target ID {target!r} was skipped.",
                }, scope="organization")
                continue
            self.run_aliyun(f"control-policy/attachments/{target}", "resourcemanager",
                            "ListControlPolicyAttachmentsForTarget", {"TargetId": target})

    def _load_raw(self, label: str) -> Any:
        path = self.raw_path_for(label)
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8")).get("data")
        except (json.JSONDecodeError, OSError):
            return None

    def _load_raw_in_scope(self, scope: str, label: str) -> Any:
        old_scope = self._scope
        self._scope = scope
        try:
            return self._load_raw(label)
        finally:
            self._scope = old_scope

    # ----- OSS (best-effort via ossutil, read-only only) ------------------
    def _collect_oss(self, use_assumed_credentials: bool = False) -> None:
        # ossutil 2.x officially accepts temporary credentials through
        # OSS_ACCESS_KEY_ID / OSS_ACCESS_KEY_SECRET / OSS_SESSION_TOKEN. Mapping
        # the already-verified member session to those variables closes the OSS
        # coverage gap without putting credentials on the command line or disk.
        tool = "ossutil"

        def run_one(label: str, args: list[str]) -> str | None:
            return self._run_ossutil(
                label, args, use_assumed_credentials=use_assumed_credentials)

        note: dict[str, Any] = {
            "tool": tool, "scope": self._scope or "management/current",
            "readonlySubcommands": sorted(OSSUTIL_READONLY),
            "securityChecks": [
                "bucket ACL/metadata",
                "bucket policy",
                "account Block Public Access",
                "bucket Block Public Access",
                "server-side encryption",
                "access logging",
                "versioning",
                "lifecycle rules",
            ],
        }
        if use_assumed_credentials:
            note["credentialSource"] = (
                "verified AssumeRole session via OSS_ACCESS_KEY_ID, "
                "OSS_ACCESS_KEY_SECRET, and OSS_SESSION_TOKEN")
        else:
            note["identityCaveat"] = ("ossutil uses its own credential/config store. Compare "
                                      "raw/oss/_aliyun-caller-before-ossutil.json with the ossutil "
                                      "configured account before attributing OSS evidence.")
            note["aliyunCallerEvidence"] = "raw/oss/_aliyun-caller-before-ossutil.json"
        if self.args.dry_run:
            note["plannedCommands"] = ([] if use_assumed_credentials else
                                       ["aliyun sts GetCallerIdentity --output json (caller before ossutil)"]) + [
                f"{tool} version (require >= {'.'.join(map(str, MIN_OSSUTIL_VERSION))})",
                f"{tool} api get-public-access-block --output-format json",
                f"{tool} ls -s",
                f"{tool} stat oss://<bucket> (per bucket)",
                f"{tool} api get-bucket-policy --bucket <bucket> --output-format json",
                f"{tool} api get-bucket-public-access-block --bucket <bucket> --output-format json",
                f"{tool} api get-bucket-encryption --bucket <bucket> --output-format json",
                f"{tool} api get-bucket-logging --bucket <bucket> --output-format json",
                f"{tool} api get-bucket-versioning --bucket <bucket> --output-format json",
                f"{tool} api get-bucket-lifecycle --bucket <bucket> --output-format json",
            ]
            self.save(self._oss_raw("_plan"), note)
            return
        if shutil.which("ossutil") is None:
            note["status"] = "ossutil not found on PATH; OSS skipped"
            self.save(self._oss_raw("_plan"), note)
            self.errors.append({"label": "oss", "error": "ossutil not found"})
            self.add_coverage_gap({
                "label": "oss", "reason": "ossutil-not-found",
                "detail": "OSS collection was requested but ossutil was not found; OSS is unassessed.",
            })
            return
        version_output = run_one("oss/version", ["version"])
        version = parse_ossutil_version(version_output or "")
        if version is None or version < MIN_OSSUTIL_VERSION or version[0] != 2:
            note["status"] = "unsupported ossutil version"
            note["detectedVersion"] = ".".join(map(str, version)) if version else None
            self.save(self._oss_raw("_plan"), note)
            self.add_coverage_gap({
                "label": "oss/version",
                "reason": "unsupported-ossutil-version",
                "detail": f"ossutil >= {'.'.join(map(str, MIN_OSSUTIL_VERSION))} and < 3.0.0 is required "
                          "for the audited policy and Block Public Access commands.",
            })
            return
        run_one(
            "oss/public-access-block",
            ["api", "get-public-access-block", "--output-format", "json"],
        )
        listing = run_one("oss/ls", ["ls", "-s"])
        note["status"] = "collected" if listing is not None else "collection failed"
        self.save(self._oss_raw("_plan"), note)
        if listing is None:
            return
        if not use_assumed_credentials:
            self.advisories.append(
                "OSS evidence was collected via ossutil, whose credentials are independent from aliyun CLI; "
                "compare raw/oss/_aliyun-caller-before-ossutil.json with ossutil configuration before "
                "treating OSS data as belonging to the assessed account.")
        discovered = sorted(set(re.findall(r"oss://([^\s/]+)", listing)))
        buckets = [bucket for bucket in discovered if OSS_BUCKET_RE.fullmatch(bucket)]
        invalid_buckets = [bucket for bucket in discovered if not OSS_BUCKET_RE.fullmatch(bucket)]
        if invalid_buckets:
            self.add_coverage_gap({
                "label": "oss/buckets", "reason": "invalid-bucket-name",
                "detail": f"{tool} output contained {len(invalid_buckets)} unusable bucket name(s); "
                          "those buckets were not inspected.",
            })
        if len(buckets) > self.args.max_oss_buckets:
            self.add_coverage_gap({
                "label": "oss/buckets", "reason": "bucket-limit",
                "detail": f"{len(buckets)} buckets found; only first {self.args.max_oss_buckets} "
                          "inspected (raise --max-oss-buckets). A public bucket may be unexamined.",
            })
        for bucket in buckets[: self.args.max_oss_buckets]:
            run_one(f"oss/stat/{bucket}", ["stat", f"oss://{bucket}"])
            for op in _OSS_BUCKET_API_OPS:
                run_one(f"oss/{op.removeprefix('get-bucket-')}/{bucket}",
                        ["api", op, "--bucket", bucket, "--output-format", "json"])

    def _oss_raw(self, name: str) -> str:
        """Scope-aware relative path for an OSS evidence file (member scopes land
        under raw/accounts/<uid>/oss/)."""
        return str(self.raw_path_for(f"oss/{name}").relative_to(self.out))

    def _verify_oss_identity(self) -> None:
        """ossutil uses a separate credential store. Capture the aliyun caller
        identity immediately before OSS collection so reviewers can catch account
        drift instead of attributing OSS evidence to the wrong account."""
        self.run_aliyun("oss/_aliyun-caller-before-ossutil", "sts", "GetCallerIdentity")

    def _run_ossutil(self, label: str, ossutil_args: list[str],
                     use_assumed_credentials: bool = False) -> str | None:
        if not is_allowed_ossutil_args(ossutil_args):
            raise ValueError(f"refusing unsafe or unsupported ossutil arguments: {ossutil_args!r}")
        cmd = ["ossutil", *ossutil_args]
        env = None
        if use_assumed_credentials:
            if not self._cred_env:
                raise ValueError("assumed OSS collection requires verified temporary credentials")
            env = os.environ.copy()
            # Remove any COMPETING credential env vars inherited from the operator's
            # shell so ossutil cannot silently resolve a different (e.g. management)
            # account and misattribute this member's OSS evidence. OSS has no
            # per-call identity check like the RPC path, so this is the safeguard.
            for var in _COMPETING_CRED_ENV:
                env.pop(var, None)
            env.update({
                "OSS_ACCESS_KEY_ID": self._cred_env["ALIBABA_CLOUD_ACCESS_KEY_ID"],
                "OSS_ACCESS_KEY_SECRET": self._cred_env["ALIBABA_CLOUD_ACCESS_KEY_SECRET"],
                "OSS_SESSION_TOKEN": self._cred_env["ALIBABA_CLOUD_SECURITY_TOKEN"],
            })
            if self.args.regions:
                env["OSS_REGION"] = self.args.regions[0]
        record: dict[str, Any] = {"label": label, "cmd": cmd,
                                  "started": dt.datetime.now(dt.timezone.utc).isoformat()}
        try:
            proc = subprocess.run(cmd, check=False, text=True, capture_output=True,
                                  timeout=self.args.timeout, env=env)
        except (subprocess.TimeoutExpired, OSError) as exc:
            record.update({"ok": False, "error": str(exc)})
            self._save_record(label, record)
            self.errors.append({"label": label, "error": str(exc)})
            self.add_coverage_gap({
                "label": label, "reason": "ossutil-execution-error",
                "detail": f"ossutil read failed: {str(exc)[:300]}; this OSS evidence is unassessed.",
            })
            return None
        stdout = proc.stdout or ""
        stderr = (proc.stderr or "").strip()
        expected_absence = proc.returncode != 0 and bool(
            OSSUTIL_EXPECTED_ABSENCE_RE.search(stdout + "\n" + stderr))
        record.update({"returncode": proc.returncode, "ok": proc.returncode == 0 or expected_absence,
                       "stdout": self._scrub_secrets(stdout[:20000]),
                       "stderr": self._scrub_secrets((proc.stderr or "").strip()[:2000])})
        if expected_absence:
            record["expectedAbsence"] = "optional OSS bucket configuration is not present"
        self._save_record(label, record)
        if proc.returncode != 0 and not expected_absence:
            self.errors.append({"label": label, "stderr": record["stderr"]})
            self.add_coverage_gap({
                "label": label, "reason": "ossutil-error", "returncode": proc.returncode,
                "detail": f"ossutil read failed; this OSS evidence is unassessed. "
                          f"stderr: {record['stderr'][:500]}",
            })
            return None
        return stdout

    def _write_cost_candidates(self) -> None:
        """Write current cost-reduction candidates from collected evidence.

        Always overwrite the artifact, including when every count is zero, so a
        reused output directory cannot retain stale candidates from a prior run.
        Covers the management/current scope and assessed members under
        raw/accounts/<uid>/.
        """
        if self.args.dry_run:
            return
        identity = self._load_raw("identity/caller-identity")
        account_id = str(identity.get("AccountId")) if isinstance(identity, dict) and identity.get("AccountId") else None
        scopes: list[dict[str, Any]] = [{
            "name": "management/current account",
            "rawScope": "",
            "accountId": account_id,
            "rawPath": "raw/",
        }]
        for acct in self.accounts:
            uid = str(acct.get("accountId") or "")
            if acct.get("result") == "assessed" and is_safe_identifier(uid):
                scopes.append({
                    "name": f"account {uid}",
                    "rawScope": f"accounts/{uid}",
                    "accountId": uid,
                    "displayName": acct.get("displayName"),
                    "rawPath": f"raw/accounts/{uid}/",
                })

        by_region: dict[str, dict[str, int]] = {}
        by_scope: list[dict[str, Any]] = []
        idle_eips = unattached_disks = stopped_billed_ecs = 0
        for scope in scopes:
            scope_regions: dict[str, dict[str, int]] = {}
            scope_eips = scope_disks = scope_ecs = 0
            for region in self.args.regions:
                raw_scope = str(scope["rawScope"])
                eips = _as_list(_dig(self._load_raw_in_scope(raw_scope, f"vpc/eip-addresses/{region}"),
                                     "EipAddresses", "EipAddress"))
                disks = _as_list(_dig(self._load_raw_in_scope(raw_scope, f"ecs/disks/{region}"),
                                      "Disks", "Disk"))
                instances = _as_list(_dig(self._load_raw_in_scope(raw_scope, f"ecs/instances/{region}"),
                                          "Instances", "Instance"))
                r_eips = sum(1 for e in eips if isinstance(e, dict) and str(e.get("Status")) == "Available")
                r_disks = sum(1 for d in disks if isinstance(d, dict) and str(d.get("Status")) == "Available")
                r_ecs = sum(1 for i in instances if _is_stopped_billed_ecs(i))
                if r_eips or r_disks or r_ecs:
                    counts = {"idleEips": r_eips, "unattachedDisks": r_disks, "stoppedBilledEcs": r_ecs}
                    scope_regions[region] = counts
                    agg = by_region.setdefault(region, {"idleEips": 0, "unattachedDisks": 0, "stoppedBilledEcs": 0})
                    for key, value in counts.items():
                        agg[key] += value
                scope_eips += r_eips
                scope_disks += r_disks
                scope_ecs += r_ecs
            if scope_eips or scope_disks or scope_ecs:
                by_scope.append({
                    "scope": scope["name"],
                    "accountId": scope.get("accountId"),
                    "displayName": scope.get("displayName"),
                    "rawPath": scope["rawPath"],
                    "totals": {"idleEips": scope_eips, "unattachedDisks": scope_disks, "stoppedBilledEcs": scope_ecs},
                    "byRegion": scope_regions,
                })
            idle_eips += scope_eips
            unattached_disks += scope_disks
            stopped_billed_ecs += scope_ecs
        self.save("cost-candidates.json", {
            "scope": "resource-directory" if len(scopes) > 1 else "management/current account",
            "totals": {"idleEips": idle_eips, "unattachedDisks": unattached_disks,
                       "stoppedBilledEcs": stopped_billed_ecs},
            "byRegion": by_region,
            "byScope": by_scope,
            "hint": "Create COST-* findings with estimatedMonthlySavings (number) and report.currency "
                    "so the report totals monthly and annualized savings. Verify amounts with BSS before asserting. "
                    "Idle EIP / unattached disk / stopped-but-billed ECS は owner・用途・固定IP依存を確認してから削減提案する。",
        })

    # ----- finalize -------------------------------------------------------
    def _finalize(self) -> None:
        # Self-describe which account was actually assessed (prevents the
        # "assessed the wrong account" mistake) and flag a root principal.
        identity = self._load_raw("identity/caller-identity")
        account_id = identity.get("AccountId") if isinstance(identity, dict) else None
        arn = identity.get("Arn") if isinstance(identity, dict) else None
        if isinstance(arn, str) and re.search(r":root\b|:root$", arn):
            self.advisories.append(
                "caller principal appears to be ROOT (主账号). Use a read-only RAM user/role or STS, not root.")
        # One coverage gap per scope with permission-denied reads (so coverageComplete
        # cannot say 'complete' while reads were blocked, without flooding the list).
        for scope, count in sorted(self._perm_denied.items()):
            self.add_coverage_gap({
                "label": f"{scope}/permissions", "reason": "permission-denied", "scope": scope,
                "deniedReads": count,
                "detail": f"{count} read(s) in {scope} were permission-denied (Forbidden/NoPermission). "
                          "That scope is partly UNASSESSED — treat as EVIDENCE-*, grant read access and re-run.",
            })
        self.save("manifest.json", {
            "generatedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
            "toolVersion": __version__,
            "partition": self.args.partition,
            "regions": self.args.regions,
            "profile": self.args.profile,
            "assessedAccountId": account_id,
            "assessedArn": arn,
            "multiAccount": bool(self.args.rd_assess_members),
            "assumeRoleName": self.args.assume_role_name if self.args.rd_assess_members else None,
            "memberAccountsAssessed": sum(1 for a in self.accounts if a.get("result") == "assessed"),
            "memberAccounts": self.accounts,
            "cliVersion": self.cli_version,
            "dryRun": self.args.dry_run,
            "advisories": self.advisories,
            "coverageNote": "List calls are paginated (PageNumber/Marker/NextToken) up to --max-pages "
                            f"(={self.args.max_pages}). Any list that hit that bound, or scopes skipped "
                            "for lack of regions/permissions, is in coverageGaps below — treat those as "
                            "EVIDENCE-* findings (NOT 'clean'). Cross-check large estates with Cloud "
                            "Config / Resource Center.",
            "coverageComplete": not self.coverage_gaps,
            "coverageGaps": self.coverage_gaps,
            "commandCount": len(self.commands),
            "commands": self.commands,
        })
        self.save("errors.json", self.errors)

        # Account index: a clean collector→report bridge. Maps directly onto the
        # report's `coverage` block and tells the assessment which raw/ subtree
        # belongs to which account (so every finding can be tagged with account).
        if self.args.rd_assess_members:
            members = self.accounts
            assessed = sum(1 for a in members if a.get("result") == "assessed")
            all_accounts = _as_list(_dig(self._load_raw("resourcedirectory/accounts"), "Accounts", "Account"))
            directory_ids = {str(a.get("AccountId")) for a in all_accounts
                             if isinstance(a, dict) and a.get("AccountId")}
            if account_id:
                directory_ids.add(str(account_id))
            in_directory = len(directory_ids) if directory_ids else None
            unassessed = [a for a in members if a.get("result") != "assessed"]
            self.save("accounts-index.json", {
                "assessedAccountId": account_id,
                "managementRawPath": "raw/ (root)",
                "accountsInDirectory": in_directory,
                "managementAssessed": bool(account_id),
                "memberAssessedCount": assessed,
                "members": members,
                "rawLayout": "raw/accounts/<uid>/ per member; management account at raw/ root",
                "reportCoverageHint": {
                    "accountsTotal": in_directory,
                    "accountsAssessed": (1 + assessed) if account_id else assessed,
                    "unassessedAccounts": [a.get("accountId") for a in unassessed],
                    "note": "findings.json の coverage に転記。各 finding に account を付ける。",
                },
            })

        self._write_cost_candidates()

        # Human-visible coverage flag at the top of README.txt.
        gap_line = ("COVERAGE: COMPLETE (no truncation/skip detected).\n" if not self.coverage_gaps
                    else f"COVERAGE: {len(self.coverage_gaps)} GAP(S) — see manifest.json coverageGaps; "
                         "do NOT read missing data as 'no problem'.\n")
        ma_line = ""
        if self.args.rd_assess_members:
            n = sum(1 for a in self.accounts if a.get("result") == "assessed")
            ma_line = (f"MULTI-ACCOUNT: {n} member account(s) assessed via AssumeRole "
                       f"'{self.args.assume_role_name}' under raw/accounts/<uid>/. "
                       "Members not assessed are in coverageGaps (NOT 'clean').\n")
        readme = (
            "Alibaba Cloud read-only evidence collection.\n"
            "All calls are Describe/List/Get/Query/Head only (+ AssumeRole for cross-account). "
            "No resource was modified.\n"
            "SENSITIVE: raw/ may contain account UID, RAM names, IPs, resource IDs. "
            "Temp credentials from AssumeRole are NOT written to disk.\n"
            "Mask these before any external/public sharing.\n"
            "Block Public Access (OSS) is NOT collected by ossutil; verify via OSS API.\n"
            + ma_line + gap_line
        )
        (self.out / "README.txt").write_text(readme, encoding="utf-8")


def _dig(data: Any, *keys: str) -> Any:
    cur = data
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    return cur


def _as_list(value: Any) -> list[Any]:
    """Normalize a list-shaped field. Alibaba list APIs usually return an array,
    but some return a single item as a BARE OBJECT — slicing/iterating that as a
    list would crash or silently drop the item. dict -> [dict]; list -> list;
    anything else -> []."""
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return []


def _is_stopped_billed_ecs(inst: Any) -> bool:
    """Return whether a stopped ECS remains a cost-optimization candidate.

    Subscription (PrePaid) capacity is paid regardless of stop, and PAYG standard
    mode (StoppedMode=KeepCharging) continues billing. This is not proof that the
    instance is unnecessary; ownership, DR, reservation, and restart requirements
    must be validated before any remediation.
    """
    if not isinstance(inst, dict) or str(inst.get("Status")) != "Stopped":
        return False
    return str(inst.get("InstanceChargeType")) == "PrePaid" or str(inst.get("StoppedMode")) == "KeepCharging"


def _to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    return None


def _rebuild_nested(items_path: tuple[str, ...], merged: list[Any]) -> Any:
    """Wrap a merged item list back into its original nested shape so existing
    consumers (e.g. _dig(data, "SecurityGroups", "SecurityGroup")) keep working."""
    node: Any = merged
    for key in reversed(items_path):
        node = {key: node}
    return node


def _next_page_params(data: dict[str, Any], params: dict[str, Any]) -> dict[str, Any] | None:
    """Next-page params for the three Alibaba pagination styles, or None if the
    list is exhausted. NextToken (ALB/NLB/Config/RM) > Marker/IsTruncated (RAM) >
    PageNumber/PageSize/TotalCount (classic RPC)."""
    token = data.get("NextToken")
    if isinstance(token, str) and token:
        nxt = dict(params)
        nxt["NextToken"] = token
        nxt.pop("PageNumber", None)
        nxt.pop("Marker", None)
        return nxt
    marker = data.get("NextMarker") or data.get("Marker")
    if data.get("IsTruncated") and isinstance(marker, str) and marker:
        nxt = dict(params)
        nxt["Marker"] = marker
        return nxt
    total = _to_int(data.get("TotalCount"))
    if total is None:
        total = _to_int(data.get("TotalRecordCount"))
    size = _to_int(params.get("PageSize")) or _to_int(data.get("PageSize")) \
        or _to_int(data.get("PageRecordCount"))
    pnum = _to_int(data.get("PageNumber")) or _to_int(params.get("PageNumber")) or 1
    if total is not None and size and pnum * size < total:
        nxt = dict(params)
        nxt["PageNumber"] = pnum + 1
        nxt["PageSize"] = size
        return nxt
    return None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Read-only Alibaba Cloud evidence collector.")
    p.add_argument("--version", action="version", version=f"collect_evidence.py {__version__}")
    p.add_argument("--profile", help="aliyun CLI profile (read-only RAM principal).")
    p.add_argument("--partition", choices=["china", "international"], default="international")
    p.add_argument("--regions", default="",
                   help="Comma-separated RegionIds, e.g. ap-southeast-1,cn-hangzhou")
    p.add_argument("--out", default="./alicloud-evidence", help="Output directory.")
    p.add_argument("--dry-run", action="store_true",
                   help="Write the planned read-only command list without calling the network.")
    p.add_argument("--include-rd-members", action="store_true",
                   help="Also list Resource Directory members / Config aggregators.")
    p.add_argument("--include-ram-user-detail", action="store_true",
                   help="Per-user ListAccessKeys / ListPoliciesForUser (bounded).")
    p.add_argument("--include-oss", action="store_true",
                   help="OSS inventory + security/cost controls via ossutil 2.x (read-only).")
    p.add_argument("--include-oss-acl", action="store_true",
                   help="Deprecated compatibility alias for --include-oss.")
    p.add_argument("--all-regions", action="store_true",
                   help="Discover enabled regions via DescribeRegions when --regions is omitted.")
    p.add_argument("--rd-assess-members", action="store_true",
                   help="Assess EVERY Resource Directory member account via AssumeRole "
                        "(implies --include-rd-members). Needs management/delegated-admin creds.")
    p.add_argument("--assume-role-name", default=DEFAULT_RD_ROLE,
                   help=f"Cross-account role to assume in each member (default {DEFAULT_RD_ROLE}; "
                        "prefer a dedicated read-only role).")
    p.add_argument("--role-session-name", default="alicloud-assess",
                   help="RoleSessionName for the AssumeRole audit trail.")
    p.add_argument("--max-rd-accounts", type=int, default=200,
                   help="Max member accounts to assess with --rd-assess-members.")
    p.add_argument("--max-ram-users", type=int, default=50)
    p.add_argument("--max-ram-roles", type=int, default=200,
                   help="Max RAM roles to fetch attached policies for (entitlement analysis).")
    p.add_argument("--max-custom-policies", type=int, default=200,
                   help="Max custom RAM policies to fetch documents for (wildcard-admin detection).")
    p.add_argument("--max-ram-groups", type=int, default=200,
                   help="Max RAM groups to fetch attached policies for (admin-group blast-radius).")
    p.add_argument("--max-folders", type=int, default=100)
    p.add_argument("--max-cp-targets", type=int, default=200,
                   help="Max folders/accounts to fetch Control Policy attachments for.")
    p.add_argument("--max-sg-attributes", type=int, default=100)
    p.add_argument("--max-db-instances", type=int, default=100,
                   help="Max RDS/Redis instances to fetch IP whitelists for (public-DB detection).")
    p.add_argument("--max-kms-keys", type=int, default=200,
                   help="Max KMS CMKs to fetch metadata for (rotation/KeyState detection).")
    p.add_argument("--max-oss-buckets", type=int, default=100)
    p.add_argument("--max-pages", type=int, default=20,
                   help="Max pages to follow per list call (completeness vs. cost).")
    p.add_argument("--max-retries", type=int, default=3,
                   help="Retries for transient throttling/5xx (read-only, safe).")
    p.add_argument("--timeout", type=int, default=READ_TIMEOUT_SECONDS)
    p.add_argument("--fail-on-coverage-gap", action="store_true",
                   help="After writing all artifacts, exit 2 when any coverage gap exists (CI gate).")
    args = p.parse_args(argv)

    args.regions = [r.strip() for r in args.regions.split(",") if r.strip()]
    for region in args.regions:
        if not REGION_RE.match(region):
            p.error(f"invalid region id: {region!r}")
    if args.include_oss_acl:
        args.include_oss = True
    if args.rd_assess_members:
        args.include_rd_members = True  # need the member list to iterate
    if not ROLE_NAME_RE.fullmatch(args.assume_role_name):
        p.error(f"invalid --assume-role-name: {args.assume_role_name!r}")
    if not ROLE_SESSION_NAME_RE.fullmatch(args.role_session_name):
        p.error(f"invalid --role-session-name: {args.role_session_name!r}")
    if args.max_pages < 1:
        p.error("--max-pages must be >= 1")
    if args.max_retries < 0:
        p.error("--max-retries must be >= 0")
    if args.max_rd_accounts < 1:
        p.error("--max-rd-accounts must be >= 1")
    if args.max_cp_targets < 1:
        p.error("--max-cp-targets must be >= 1")
    if args.max_db_instances < 1:
        p.error("--max-db-instances must be >= 1")
    if args.max_kms_keys < 1:
        p.error("--max-kms-keys must be >= 1")
    for name in ("max_ram_users", "max_ram_roles", "max_custom_policies", "max_ram_groups",
                 "max_folders", "max_sg_attributes", "max_oss_buckets", "timeout"):
        if getattr(args, name) < 1:
            p.error(f"--{name.replace('_', '-')} must be >= 1")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    collector = Collector(args)
    collector.collect()
    where = collector.out
    for advisory in collector.advisories:
        print(f"[advisory] {advisory}", file=sys.stderr)
    if collector.coverage_gaps:
        print(f"[coverage] {len(collector.coverage_gaps)} gap(s) recorded — see manifest.json "
              "coverageGaps; do NOT read missing data as 'no problem'.", file=sys.stderr)
    if args.dry_run:
        print(f"[dry-run] read-only command plan written to {where}")
    else:
        print(f"evidence written to {where} "
              f"({len(collector.commands)} commands, {len(collector.errors)} errors)")
    if args.fail_on_coverage_gap and collector.coverage_gaps:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
