#!/usr/bin/env python3
"""Read-only Alibaba Cloud (Aliyun) configuration evidence collector.

The script shells out to the Alibaba Cloud CLI (``aliyun``) and, optionally,
``ossutil`` for OSS, and writes JSON evidence files. It NEVER calls anything
outside read-only API actions (``Describe*`` / ``List*`` / ``Get*`` /
``Query*`` / ``Head*``). The read-only allow-list is enforced both for the
static collection registry (validated at startup, even in --dry-run) and for
every individual call.

It does not modify any cloud resource, does not pass credentials on the command
line (it relies on an ``aliyun`` CLI profile), and never echoes AccessKey
material it might read.

Usage:
    # show the read-only command plan without touching the network
    python3 collect_evidence.py --profile ro --partition international \
        --regions ap-southeast-1,cn-hangzhou --out ./evidence --dry-run

    # collect after approval
    python3 collect_evidence.py --profile ro --partition international \
        --regions ap-southeast-1,cn-hangzhou --out ./evidence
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
from typing import Any

READ_ONLY_PREFIXES = ("Describe", "List", "Get", "Query", "Head")
READ_TIMEOUT_SECONDS = 90
REGION_RE = re.compile(r"^[a-z]{2,}-[a-z0-9-]+$")
# ossutil read-only subcommands we are willing to run.
OSSUTIL_READONLY = {"ls", "stat", "bucket-policy"}


def is_read_only_action(action: str) -> bool:
    return action.startswith(READ_ONLY_PREFIXES)


def safe_path_part(part: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", part)
    return cleaned or "x"


# --------------------------------------------------------------------------
# Static collection registry. Every entry is a read-only call.
# scope: "global" (no RegionId) or "regional" (RegionId injected per region).
# Dynamic per-resource expansions (security group rules, per-user access keys,
# OSS bucket stat) are handled separately after the relevant list call.
# --------------------------------------------------------------------------
GLOBAL_STEPS: list[dict[str, Any]] = [
    {"label": "identity/caller-identity", "product": "sts", "action": "GetCallerIdentity"},
    {"label": "ram/users", "product": "ram", "action": "ListUsers"},
    {"label": "ram/groups", "product": "ram", "action": "ListGroups"},
    {"label": "ram/password-policy", "product": "ram", "action": "GetPasswordPolicy"},
    {"label": "ram/policies-system", "product": "ram", "action": "ListPolicies",
     "params": {"PolicyType": "System"}},
    {"label": "ram/policies-custom", "product": "ram", "action": "ListPolicies",
     "params": {"PolicyType": "Custom"}},
    {"label": "resourcedirectory/get", "product": "resourcemanager", "action": "GetResourceDirectory"},
    {"label": "resourcedirectory/control-policies-custom", "product": "resourcemanager",
     "action": "ListControlPolicies", "params": {"PolicyType": "Custom"}},
]

# Steps that need the resource directory to be enabled (added only if RD present
# and --include-rd-members is set).
RD_MEMBER_STEPS: list[dict[str, Any]] = [
    {"label": "resourcedirectory/accounts", "product": "resourcemanager", "action": "ListAccounts"},
    {"label": "config/aggregators", "product": "config", "action": "ListAggregators"},
]

# PageSize/MaxResults raise the default page (often 10) toward the documented max.
# These are first-page snapshots; see _finalize() coverageNote for the truncation caveat.
REGIONAL_STEPS: list[dict[str, Any]] = [
    {"label": "ecs/instances", "product": "ecs", "action": "DescribeInstances", "params": {"PageSize": 100}},
    {"label": "ecs/security-groups", "product": "ecs", "action": "DescribeSecurityGroups", "params": {"PageSize": 100}},
    {"label": "ecs/disks", "product": "ecs", "action": "DescribeDisks", "params": {"PageSize": 100}},
    {"label": "vpc/vpcs", "product": "vpc", "action": "DescribeVpcs", "params": {"PageSize": 50}},
    {"label": "vpc/eip-addresses", "product": "vpc", "action": "DescribeEipAddresses", "params": {"PageSize": 100}},
    {"label": "vpc/nat-gateways", "product": "vpc", "action": "DescribeNatGateways", "params": {"PageSize": 50}},
    {"label": "slb/load-balancers", "product": "slb", "action": "DescribeLoadBalancers"},
    {"label": "alb/load-balancers", "product": "alb", "action": "ListLoadBalancers", "params": {"MaxResults": 100}},
    {"label": "rds/db-instances", "product": "rds", "action": "DescribeDBInstances", "params": {"PageSize": 100}},
    {"label": "redis/instances", "product": "r-kvstore", "action": "DescribeInstances", "params": {"PageSize": 100}},
    {"label": "kms/keys", "product": "kms", "action": "ListKeys", "params": {"PageSize": 100}},
    {"label": "config/rules", "product": "config", "action": "ListConfigRules", "params": {"MaxResults": 100}},
]


class Collector:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.out = pathlib.Path(args.out).expanduser().resolve()
        self.raw = self.out / "raw"
        self.errors: list[dict[str, Any]] = []
        self.commands: list[dict[str, Any]] = []
        self.cli_version: str | None = None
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
        parts = [safe_path_part(p) for p in label.split("/") if p] or ["command"]
        return self.raw.joinpath(*parts[:-1], f"{parts[-1]}.json")

    # ----- command execution ---------------------------------------------
    def run_aliyun(self, label: str, product: str, action: str,
                   params: dict[str, Any] | None = None, region: str | None = None) -> Any:
        if not is_read_only_action(action):
            raise ValueError(f"refusing non-read-only action: {product} {action}")
        params = dict(params or {})
        if region:
            params.setdefault("RegionId", region)

        cmd = ["aliyun", product, action]
        for key, value in params.items():
            cmd += [f"--{key}", str(value)]
        if self.args.profile:
            cmd += ["--profile", self.args.profile]

        record: dict[str, Any] = {
            "label": label, "product": product, "action": action,
            "region": region, "cmd": cmd,
            "started": dt.datetime.now(dt.timezone.utc).isoformat(),
        }

        if self.args.dry_run:
            record.update({"dryRun": True, "ok": None})
            self.commands.append({"label": label, "cmd": cmd, "region": region, "dryRun": True})
            self.save(str(self.raw_path_for(label).relative_to(self.out)), record)
            return None

        env = os.environ.copy()
        try:
            proc = subprocess.run(
                cmd, check=False, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=self.args.timeout, env=env,
            )
        except subprocess.TimeoutExpired:
            record.update({"ok": False, "error": "timeout", "timeoutSeconds": self.args.timeout})
            self._record_error(label, record)
            return None
        except FileNotFoundError:
            record.update({"ok": False, "error": "aliyun CLI not found on PATH"})
            self._record_error(label, record)
            return None

        record["returncode"] = proc.returncode
        record["stderr"] = (proc.stderr or "").strip()[:4000]
        record["ok"] = proc.returncode == 0

        data: Any = {}
        if proc.stdout.strip():
            try:
                data = json.loads(proc.stdout)
            except json.JSONDecodeError:
                data = {"rawStdout": proc.stdout[:20000]}
        record["data"] = data

        self.commands.append({"label": label, "cmd": cmd, "region": region,
                              "returncode": proc.returncode, "ok": record["ok"]})
        if not record["ok"]:
            self.errors.append({k: record[k] for k in ("label", "product", "action", "region", "stderr")})
        self.save(str(self.raw_path_for(label).relative_to(self.out)), record)
        return data

    def _record_error(self, label: str, record: dict[str, Any]) -> None:
        self.commands.append({"label": label, "cmd": record["cmd"], "region": record.get("region"),
                              "ok": False, "error": record.get("error")})
        self.errors.append({"label": label, "error": record.get("error"), "cmd": record["cmd"]})
        self.save(str(self.raw_path_for(label).relative_to(self.out)), record)

    # ----- collection flow ------------------------------------------------
    def collect(self) -> None:
        self._validate_registry()
        self._capture_cli_meta()

        for step in GLOBAL_STEPS:
            self.run_aliyun(step["label"], step["product"], step["action"], step.get("params"))

        if self.args.include_rd_members:
            for step in RD_MEMBER_STEPS:
                self.run_aliyun(step["label"], step["product"], step["action"], step.get("params"))
        self._expand_resource_directory()

        # per-user RAM detail (bounded). Only when we actually have data.
        if not self.args.dry_run:
            self._expand_ram_users()
        elif self.args.include_ram_user_detail:
            self.commands.append({"note": "dynamic: per-user ListAccessKeys/ListPoliciesForUser "
                                          "(depends on ram/users result, bounded by --max-ram-users)"})

        for region in self.args.regions:
            for step in REGIONAL_STEPS:
                data = self.run_aliyun(step["label"] + f"/{region}", step["product"],
                                       step["action"], step.get("params"), region=region)
                if (step["product"], step["action"]) == ("ecs", "DescribeSecurityGroups"):
                    if not self.args.dry_run:
                        self._expand_security_groups(region, data)
                    else:
                        self.commands.append({"note": f"dynamic: DescribeSecurityGroupAttribute per SG in {region} "
                                                      f"(bounded by --max-sg-attributes)"})

        # ActionTrail trails are account-wide; one regional call is enough.
        if self.args.regions:
            self.run_aliyun("actiontrail/trails", "actiontrail", "DescribeTrails", region=self.args.regions[0])

        if self.args.include_oss:
            self._collect_oss()

        self._finalize()

    def _validate_registry(self) -> None:
        bad = [f"{s['product']} {s['action']}"
               for s in (GLOBAL_STEPS + RD_MEMBER_STEPS + REGIONAL_STEPS)
               if not is_read_only_action(s["action"])]
        if bad:
            raise SystemExit("registry contains non-read-only actions: " + ", ".join(bad))

    def _expand_ram_users(self) -> None:
        if not self.args.include_ram_user_detail:
            return
        users = _dig(self._load_raw("ram/users"), "Users", "User") or []
        for user in users[: self.args.max_ram_users]:
            name = user.get("UserName") if isinstance(user, dict) else None
            if not name:
                continue
            self.run_aliyun(f"ram/access-keys/{name}", "ram", "ListAccessKeys", {"UserName": name})
            self.run_aliyun(f"ram/policies-for-user/{name}", "ram", "ListPoliciesForUser", {"UserName": name})

    def _expand_security_groups(self, region: str, data: Any) -> None:
        groups = _dig(data, "SecurityGroups", "SecurityGroup") or []
        for group in groups[: self.args.max_sg_attributes]:
            sg_id = group.get("SecurityGroupId") if isinstance(group, dict) else None
            if not sg_id:
                continue
            self.run_aliyun(f"ecs/sg-attribute/{region}/{sg_id}", "ecs",
                            "DescribeSecurityGroupAttribute",
                            {"SecurityGroupId": sg_id}, region=region)

    def _capture_cli_meta(self) -> None:
        if self.args.dry_run or shutil.which("aliyun") is None:
            return
        try:
            proc = subprocess.run(["aliyun", "version"], text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=15)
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
        seen: set[str] = set()
        queue: list[str] = [root]
        count = 0
        while queue and count < self.args.max_folders:
            parent = queue.pop(0)
            if parent in seen:
                continue
            seen.add(parent)
            count += 1
            data = self.run_aliyun(f"resourcedirectory/folders/{parent}", "resourcemanager",
                                   "ListFoldersForParent", {"ParentFolderId": parent})
            for fd in (_dig(data, "Folders", "Folder") or []):
                fid = fd.get("FolderId") if isinstance(fd, dict) else None
                if fid:
                    queue.append(fid)

    def _load_raw(self, label: str) -> Any:
        path = self.raw_path_for(label)
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8")).get("data")
        except (json.JSONDecodeError, OSError):
            return None

    # ----- OSS (best-effort via ossutil, read-only only) ------------------
    def _collect_oss(self) -> None:
        note = {"tool": "ossutil", "readonlySubcommands": sorted(OSSUTIL_READONLY),
                "caveat": "Block Public Access status is NOT available via ossutil; "
                          "verify via OSS API GetBucketPublicAccessBlock."}
        if self.args.dry_run:
            note["plannedCommands"] = ["ossutil ls", "ossutil stat oss://<bucket> (per bucket)",
                                       "ossutil bucket-policy --method get oss://<bucket>"]
            self.save("raw/oss/_plan.json", note)
            return
        if shutil.which("ossutil") is None:
            note["status"] = "ossutil not found on PATH; OSS skipped"
            self.save("raw/oss/_plan.json", note)
            self.errors.append({"label": "oss", "error": "ossutil not found"})
            return
        listing = self._run_ossutil("oss/ls", ["ls", "-s"])
        note["status"] = "collected"
        self.save("raw/oss/_plan.json", note)
        buckets = re.findall(r"oss://([^\s/]+)", listing or "")
        for bucket in buckets[: self.args.max_oss_buckets]:
            self._run_ossutil(f"oss/stat/{bucket}", ["stat", f"oss://{bucket}"])
            if self.args.include_oss_acl:
                self._run_ossutil(f"oss/policy/{bucket}", ["bucket-policy", "--method", "get",
                                                            f"oss://{bucket}"])

    def _run_ossutil(self, label: str, ossutil_args: list[str]) -> str | None:
        if ossutil_args[0] not in OSSUTIL_READONLY:
            raise ValueError(f"refusing non-read-only ossutil subcommand: {ossutil_args[0]}")
        cmd = ["ossutil", *ossutil_args]
        record: dict[str, Any] = {"label": label, "cmd": cmd,
                                  "started": dt.datetime.now(dt.timezone.utc).isoformat()}
        try:
            proc = subprocess.run(cmd, check=False, text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=self.args.timeout)
        except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
            record.update({"ok": False, "error": str(exc)})
            self.save(str(self.raw_path_for(label).relative_to(self.out)), record)
            self.errors.append({"label": label, "error": str(exc)})
            return None
        record.update({"returncode": proc.returncode, "ok": proc.returncode == 0,
                       "stdout": proc.stdout[:20000], "stderr": (proc.stderr or "").strip()[:2000]})
        self.save(str(self.raw_path_for(label).relative_to(self.out)), record)
        if proc.returncode != 0:
            self.errors.append({"label": label, "stderr": record["stderr"]})
        return proc.stdout

    # ----- finalize -------------------------------------------------------
    def _finalize(self) -> None:
        self.save("manifest.json", {
            "generatedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
            "partition": self.args.partition,
            "regions": self.args.regions,
            "profile": self.args.profile,
            "cliVersion": self.cli_version,
            "dryRun": self.args.dry_run,
            "coverageNote": "List calls fetch a single bounded page (PageSize<=100 / MaxResults<=100). "
                            "Large estates may be truncated. Paginate, or cross-check with Cloud Config / "
                            "Resource Center, and record any gaps as EVIDENCE-* findings.",
            "commandCount": len(self.commands),
            "commands": self.commands,
        })
        self.save("errors.json", self.errors)
        readme = (
            "Alibaba Cloud read-only evidence collection.\n"
            "All calls are Describe/List/Get/Query/Head only. No resource was modified.\n"
            "SENSITIVE: raw/ may contain account UID, RAM names, IPs, resource IDs.\n"
            "Mask these before any external/public sharing.\n"
            "Block Public Access (OSS) is NOT collected by ossutil; verify via OSS API.\n"
            "COVERAGE: list results are a single bounded page (<=100); verify completeness for large accounts.\n"
        )
        (self.out / "README.txt").write_text(readme, encoding="utf-8")


def _dig(data: Any, *keys: str) -> Any:
    cur = data
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    return cur


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Read-only Alibaba Cloud evidence collector.")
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
                   help="Best-effort OSS inventory via ossutil (read-only).")
    p.add_argument("--include-oss-acl", action="store_true",
                   help="Also fetch per-bucket policy (implies --include-oss).")
    p.add_argument("--max-ram-users", type=int, default=50)
    p.add_argument("--max-folders", type=int, default=100)
    p.add_argument("--max-sg-attributes", type=int, default=100)
    p.add_argument("--max-oss-buckets", type=int, default=100)
    p.add_argument("--timeout", type=int, default=READ_TIMEOUT_SECONDS)
    args = p.parse_args(argv)

    args.regions = [r.strip() for r in args.regions.split(",") if r.strip()]
    for region in args.regions:
        if not REGION_RE.match(region):
            p.error(f"invalid region id: {region!r}")
    if args.include_oss_acl:
        args.include_oss = True
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    collector = Collector(args)
    collector.collect()
    where = collector.out
    if args.dry_run:
        print(f"[dry-run] read-only command plan written to {where}")
    else:
        print(f"evidence written to {where} "
              f"({len(collector.commands)} commands, {len(collector.errors)} errors)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
