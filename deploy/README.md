# Cross-account read-only assessment role

`--rd-assess-members` evaluates every Resource Directory member by `AssumeRole`-ing
a **read-only** role in each member account. This directory provisions that role.

- **`assessment-role.tf`** — Terraform (alicloud provider): creates the role, trusts
  only your assessment principal, attaches the system `ReadOnlyAccess` policy.
- **`trust-policy.json`** — the same trust policy as plain JSON, for manual/CLI/console creation.

The assessment itself stays read-only; this provisioning step is the only write,
and you run it deliberately in your own accounts.

## What gets created (per member account)

- A RAM role (default name `ReadOnlyAuditRole`) that **only** the assessment
  principal in your management/security account may assume. The Terraform default
  trusts `role/AssessmentRunner`, not the whole account.
- Attachment of `ReadOnlyAccess` (read-all, no write/delete). Scope further with
  `Aliyun*ReadOnlyAccess` policies if you prefer.

> **Least privilege**: trust a specific user/role (`assessment_principal =
> "role/AssessmentRunner"`) instead of the whole account, and a read-only system
> policy over `AdministratorAccess`. Do **not** reuse the broad
> `ResourceDirectoryAccountAccessRole` (AdministratorAccess) for assessment.

## Deploy with Terraform (one member)

```bash
cd deploy
terraform init
terraform apply \
  -var 'assessment_account_uid=<your-management-or-security-account-uid>' \
  -var 'assessment_principal=role/AssessmentRunner' \
  -var 'role_name=ReadOnlyAuditRole'
```

Repeat per member account (provider aliases / a CI matrix / workspaces), or fold
into your account-factory / landing-zone pipeline so new members get the role
automatically.

Inputs are validated before apply. The provider is constrained to the current
RAM-role schema (`>= 1.252.0`) within the `1.x` major line, and role deletion
does not force-remove unrelated bindings. The committed `.terraform.lock.hcl`
pins the signed provider checksums for Linux, macOS, and Windows; review lock
updates as supply-chain changes.

## Deploy with the CLI (one member) — for reference

`CreateRole`/`AttachPolicyToRole` are **write** actions; run them yourself in the
member account (the collector never does):

```bash
aliyun ram CreateRole --RoleName ReadOnlyAuditRole \
  --AssumeRolePolicyDocument "$(sed -e 's/<ASSESSMENT_ACCOUNT_UID>/<uid>/' \
    -e 's#<ASSESSMENT_PRINCIPAL>#role/AssessmentRunner#' trust-policy.json)"
aliyun ram AttachPolicyToRole --PolicyType System --PolicyName ReadOnlyAccess \
  --RoleName ReadOnlyAuditRole
```

## Then assess the whole Resource Directory

From the management/delegated account (read-only creds), with the role deployed:

```bash
python3 ../scripts/collect_evidence.py \
  --profile mgmt-ro --partition international --all-regions \
  --rd-assess-members --assume-role-name ReadOnlyAuditRole \
  --include-oss --out ./alicloud-evidence
```

Members where the role is missing or not yet propagated are recorded as coverage
gaps (`manifest.json` → `coverageGaps` / `memberAccounts`), **never** as "clean".

## Notes / caveats

- Verify the alicloud provider version and the exact system policy name for **your
  partition** (China `aliyun.com` vs International `alibabacloud.com`) before apply.
- `max_session_duration` is 3600s; raise if a very large estate needs longer
  sessions (the collector re-assumes per account, so this is rarely needed).
- This grants read access to the member account's configuration metadata. Treat
  the assessment principal's credentials accordingly.
