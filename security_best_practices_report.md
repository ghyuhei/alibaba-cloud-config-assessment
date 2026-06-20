# Enterprise Security and Quality Review

Review date: 2026-06-20

## Executive Summary

The assessment tool was reviewed across evidence integrity, cross-account
coverage, command safety, credential handling, report security, data contracts,
Terraform deployment, CI supply-chain controls, usability, and business-value
reporting.

All Critical/High/Medium code findings identified in this review were remediated.
The remaining items are operational validation requirements that cannot be
proven without the target Alibaba Cloud tenant, credentials, billing data, and
organization-specific policy.

## Remediated Findings

### SEC-001 - High - Failed reads could look like empty evidence

- Location: `scripts/collect_evidence.py:307`
- Impact: API errors, empty output, timeout, or a missing CLI could create a
  false-negative assessment.
- Fix: force JSON output; return no evidence on failure; record scoped coverage
  gaps for API, execution, timeout, permission, and output-format failures.
- Verification: self-tests cover generic API failure, empty success output,
  permission denial, timeout-class execution failure, and deterministic output.

### SEC-002 - High - ossutil command guard was too broad

- Location: `scripts/collect_evidence.py:130`, `scripts/collect_evidence.py:1105`
- Impact: validating only a subcommand name could admit a mutating method such
  as a bucket-policy write if a future call site passed unsafe arguments.
- Fix: allow only exact read-only argument shapes and validated OSS bucket names.
  All execution failures and skipped buckets become coverage gaps.

### SEC-003 - High - Presentational masking had disclosure paths

- Location: `scripts/render_report.py:675`, `scripts/render_report.py:1055`
- Impact: account IDs, public IPs, finding IDs, review owner/comment values,
  output names, and copied links could remain visible after enabling masking.
- Fix: redraw every sensitive view, make review fields read-only while masked,
  disable raw finding-link copy, and keep Python/browser masking in parity.
- Verification: jsdom asserts masked title, metadata, account tags/options,
  review fields, link controls, and unmask restoration.

### SEC-004 - High - Browser report hardening gaps

- Location: `scripts/render_report.py:452`, `scripts/render_report.py:1029`,
  `scripts/render_report.py:1074`
- Impact: an inline-script CSP exception, malformed imported state, and
  whitespace-prefixed spreadsheet formulas increased the report attack surface.
- Fix: pin the executable script with a generated SHA-256 CSP hash; retain
  `textContent` rendering; cap imports at 5 MiB; accept known finding IDs only;
  confirm report-ID mismatch; neutralize formula prefixes after whitespace.
- Verification: CSP hash is recomputed in self-test; no external loader, dynamic
  code execution, HTML injection sink, or network API is present.

### SEC-005 - High - Member OSS collection used an unproven CLI contract

- Location: `scripts/collect_evidence.py:94`,
  `scripts/collect_evidence.py:965`, `scripts/collect_evidence.py:1105`
- Impact: treating the legacy `aliyun oss` bridge as ossutil 2.x and passing
  `ALIBABA_CLOUD_*` variables could silently assess the wrong account or miss
  public buckets while claiming complete cross-account coverage.
- Fix: invoke ossutil 2.x directly; use API-level read commands for policy,
  account/bucket Block Public Access, encryption, logging, versioning, and
  lifecycle; and map the identity-verified AssumeRole session to documented `OSS_ACCESS_KEY_ID`,
  `OSS_ACCESS_KEY_SECRET`, and `OSS_SESSION_TOKEN` variables. Keep credentials
  off the command line and scrub saved process output.
- Verification: self-tests assert the exact read-only command, official
  environment mapping, member-scoped evidence path, and secret/token removal.

### REL-001 - High - Incomplete estate coverage could be understated

- Location: `scripts/collect_evidence.py:466`, `scripts/collect_evidence.py:602`
- Impact: pagination stalls, RDS token pagination, invited members, account
  limits, transient member status, or malformed IDs could omit risky resources.
- Fix: support NextToken, Marker/NextMarker, TotalCount/TotalRecordCount;
  detect cursor stalls; include `InviteSuccess`; explicitly record every
  unassessed member and limit.
- Note: `ListAccounts` returns members, not the management account. A directory
  with zero members is now treated as valid, while a malformed response is a gap.

### REL-002 - Medium - Report input contract was under-validated

- Location: `scripts/render_report.py:165`,
  `references/findings.schema.json:71`
- Impact: duplicate/unsafe IDs, malformed arrays, negative/non-finite savings,
  or invalid coverage counts could break workflows or misstate business value.
- Fix: align runtime checks and JSON Schema; reject non-standard JSON
  `NaN`/`Infinity`; enforce finite non-negative savings and bounded IDs.

### REL-003 - High - MFA evidence could truncate or rely on inference

- Location: `scripts/collect_evidence.py:185`
- Impact: a single unpaginated MFA-device response can omit users after the
  first 100 entries. Inferring root MFA, root AccessKeys, or account-wide MFA
  policy from RAM user lists can also produce false assurance.
- Fix: collect official IMS account MFA, security preference, account summary,
  and security-practice report APIs. Page `ListVirtualMFADevices` with
  `MaxItems=100` and Marker/IsTruncated until complete.
- Verification: registry self-tests enforce the IMS product, item path,
  page-size parameter, and required account-level actions.

### FIN-001 - Medium - Stopped ECS cost leakage was not surfaced

- Location: `scripts/collect_evidence.py:1213`,
  `scripts/collect_evidence.py:1383`
- Impact: stopped subscription instances can consume paid commitment or renew
  unused capacity, while PAYG instances in `KeepCharging` mode continue billing,
  without appearing in the automated optimization candidate set.
- Fix: aggregate `stoppedBilledEcs` by account and region, while explicitly
  treating it as a review candidate rather than proof that deletion is safe.
- Verification: tests distinguish PrePaid, PAYG KeepCharging, PAYG
  StopCharging, and running instances.

### REL-004 - High - Empty ECS inventory could hide denied access

- Location: `scripts/collect_evidence.py:323`,
  `scripts/collect_evidence.py:463`, `scripts/collect_evidence.py:611`
- Impact: Alibaba Cloud documents that `DescribeInstances` can return an empty
  list when the RAM user or role lacks permission. Treating that response as a
  valid zero-instance account creates a false-negative exposure and cost review.
- Fix: when the inventory is empty, run the documented `DryRun=true`
  authorization probe. Accept `DryRunOperation` as positive authorization
  evidence; record every other failure as a coverage gap.
- Verification: the self-test simulates the CLI error contract and asserts that
  only `DryRunOperation` is accepted without an error or coverage gap.

### REL-005 - Medium - Zero-candidate runs could retain stale cost evidence

- Location: `scripts/collect_evidence.py:1184`,
  `scripts/collect_evidence.py:1251`
- Impact: reusing an output directory after resources were remediated could
  leave the prior non-zero `cost-candidates.json`, overstating savings and
  directing operators to resources that are no longer candidates.
- Fix: always overwrite the artifact with current totals, including all-zero
  results.
- Verification: the self-test seeds a stale artifact and confirms that a
  zero-candidate run replaces it.

### IAC-001 - High - Deployment defaults could expand blast radius

- Location: `deploy/assessment-role.tf:19`, `deploy/assessment-role.tf:75`
- Impact: whole-account trust, forceful destroy behavior, unvalidated inputs,
  and deprecated provider attributes weaken least privilege and predictability.
- Fix: trust a dedicated principal, validate UID/principal/role names, remove
  force deletion, use current provider attributes, constrain the provider major,
  and commit signed multi-platform provider checksums.

### SUP-001 - Medium - CI dependencies were not reproducibly pinned

- Location: `.github/workflows/ci.yml:15`
- Impact: mutable action tags and unbounded tool packages allow unexpected
  supply-chain changes.
- Fix: pin GitHub Actions by commit SHA and ruff, bandit, jsdom, Terraform, and
  the Alibaba provider by version/checksum. Test Python 3.9 through 3.14.

### UX-001 - Medium - Annotated HTML could lose restored state

- Location: `scripts/render_report.py:621`, `scripts/dom_test.js:102`
- Impact: exported status, owner, and comments could fail to load when the
  annotated report was reopened.
- Fix: place the initial state before executable code, sanitize known entries,
  bake state into export, and reload the serialized report in the DOM test.

## Residual Operational Requirements

1. Run a credentialed canary against a non-production Alibaba Cloud tenant and
   compare selected counts with Cloud Config/Resource Center. This review
   environment had no `aliyun`/`ossutil` credentials.
2. Replace broad system `ReadOnlyAccess` with organization-specific service
   read policies where feasible. The shipped role is read-only, not minimum
   scope for every tenant.
3. Use `--fail-on-coverage-gap` in scheduled/CI collection and treat exit code 2
   as an incomplete assessment, never as a clean result.
4. Validate `estimatedMonthlySavings` against BSS bills, contracts, reservations,
   and owner-approved deletion plans before executive reporting.
5. If the HTML is served over HTTP rather than opened offline, add response
   headers such as `frame-ancestors`; meta CSP cannot provide that directive.

## Verification Evidence

- Offline self-test: 277 checks passed with jsdom real-DOM execution, including
  the new ECS authorization-probe, stale cost-artifact, and RDS TDE
  encryption-at-rest paths. CI remains the required jsdom-backed execution gate.
- `ruff check scripts/`: passed.
- `bandit -r scripts/ -ll`: no Medium/High findings.
- Python byte compilation and JavaScript syntax check: passed.
- Terraform formatting: passed.
- Terraform provider 1.282.0 schema was inspected; deprecated RAM role
  attributes were replaced. CI performs fresh `terraform init` and `validate`.
- JSON Schema parse and `git diff --check`: passed.

## Primary Sources

- RAM ListUsers pagination:
  <https://www.alibabacloud.com/help/en/ram/developer-reference/api-ram-2015-05-01-listusers>
- Resource Manager ListAccounts:
  <https://www.alibabacloud.com/help/en/resource-management/resource-directory/developer-reference/api-resourcemanager-2020-03-31-listaccounts>
- RDS DescribeDBInstances:
  <https://www.alibabacloud.com/help/en/rds/developer-reference/api-rds-2014-08-15-describedbinstances>
- STS AssumeRole:
  <https://www.alibabacloud.com/help/en/ram/developer-reference/api-sts-2015-04-01-assumerole>
- RAM CreateRole:
  <https://www.alibabacloud.com/help/en/ram/developer-reference/api-ram-2015-05-01-createrole>
- OSSUtil 2.0 configuration and STS environment variables:
  <https://www.alibabacloud.com/help/en/oss/developer-reference/ossutil-overview/>
- Alibaba Cloud CLI OSS command registration (legacy `oss` vs new `ossutil`):
  <https://github.com/aliyun/aliyun-cli/blob/master/main/main.go>
