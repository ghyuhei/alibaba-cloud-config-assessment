# Source Map

Last reviewed: 2026-06-20

このSkillが前提にするAlibaba Cloud / Claude公式ドキュメント。Action名・パラメータ・最新仕様は、実行時に **API Explorer / OpenAPI Portal** で再確認すること(中国 `https://api.aliyun.com/`、国際 `https://api.alibabacloud.com/`)。partition(中国/国際)でドキュメント・可用性が異なる点に注意。

## Claude Code / Skill

- Claude Code Skills: https://code.claude.com/docs/en/skills
- Claude Agent SDK Skills: https://code.claude.com/docs/en/agent-sdk/skills

## Alibaba Cloud CLI

- Quick start (install & call OpenAPI): https://www.alibabacloud.com/help/en/cli/quickly-start-using-alibaba-cloud-cli
- Command-line options: https://www.alibabacloud.com/help/en/cli/command-line-options
- Configure credentials: https://www.alibabacloud.com/help/en/cli/configure-credentials/
- Multiple credential profiles: https://www.alibabacloud.com/help/en/cli/other-configure-command-operations
- Use CLI with CloudSSO: https://www.alibabacloud.com/help/en/cloudsso/user-guide/use-alibaba-cloud-cli-to-access-cloudsso-and-alibaba-cloud-resources

## RAM / アイデンティティ

- Security settings overview (password/MFA/AccessKey): https://www.alibabacloud.com/help/en/ram/user-guide/overview-of-security-settings
- RAM security best practices: https://www.alibabacloud.com/help/en/ram/use-cases/ensure-security-of-alibaba-cloud-resources
- Identity & access control best practices: https://www.alibabacloud.com/help/en/ram/product-overview/best-practices-for-identity-and-access-control
- Manage security settings of RAM users (MFA mandate): https://www.alibabacloud.com/help/en/ram/user-guide/manage-security-settings-of-ram-users
- ListUsers API (Marker / IsTruncated): https://www.alibabacloud.com/help/en/ram/developer-reference/api-ram-2015-05-01-listusers
- GetAccountMFAInfo API: https://www.alibabacloud.com/help/en/ram/developer-reference/api-ims-2019-08-15-getaccountmfainfo
- GetSecurityPreference API: https://www.alibabacloud.com/help/en/ram/developer-reference/api-ims-2019-08-15-getsecuritypreference
- GetAccountSummary API: https://www.alibabacloud.com/help/en/ram/developer-reference/api-ims-2019-08-15-getaccountsummary
- GetAccountSecurityPracticeReport API: https://www.alibabacloud.com/help/en/ram/developer-reference/api-ims-2019-08-15-getaccountsecuritypracticereport
- ListVirtualMFADevices API (Marker / IsTruncated): https://www.alibabacloud.com/help/en/ram/developer-reference/api-ims-2019-08-15-listvirtualmfadevices
- STS AssumeRole API (RoleArn / RoleSessionName): https://www.alibabacloud.com/help/en/ram/developer-reference/api-sts-2015-04-01-assumerole
- CreateRole API (RAM role-name constraints): https://www.alibabacloud.com/help/en/ram/developer-reference/api-ram-2015-05-01-createrole

## Resource Directory / Control Policy（マルチアカウント統制）

- What is Resource Management / Resource Directory: https://www.alibabacloud.com/help/en/resource-management/product-overview/what-is-resource-management
- Resource Directory overview: https://www.alibabacloud.com/help/en/resource-management/resource-directory/product-overview/resource-directory-overview
- Control Policy overview: https://www.alibabacloud.com/help/en/resource-management/user-guide/control-policy-overview
- Enable Control Policy feature: https://www.alibabacloud.com/help/en/resource-management/user-guide/enable-the-control-policy-feature
- Languages/syntax of access control policies: https://www.alibabacloud.com/help/en/resource-management/resource-directory/user-guide/languages-of-access-control-policies
- GetResourceDirectory API: https://www.alibabacloud.com/help/en/resource-management/developer-reference/api-resourcemanager-2020-03-31-getresourcedirectory
- ListAccounts API (member-only response / status values): https://www.alibabacloud.com/help/en/resource-management/resource-directory/developer-reference/api-resourcemanager-2020-03-31-listaccounts
- ListControlPolicies API: https://www.alibabacloud.com/help/en/resource-management/api-listcontrolpolicies

## OSS（外部公開・暗号化）

- Block Public Access (user guide): https://www.alibabacloud.com/help/en/oss/user-guide/block-public-access
- GetBucketPublicAccessBlock API: https://www.alibabacloud.com/help/en/oss/developer-reference/getbucketpublicaccessblock
- Bucket ACL: https://www.alibabacloud.com/help/en/oss/user-guide/oss-bucket-acl
- GetBucketAcl API: https://www.alibabacloud.com/help/en/oss/developer-reference/getbucketacl
- Bucket policies (restrict access over internet): https://www.alibabacloud.com/help/en/oss/user-guide/tutorial-use-bucket-policies-to-restrict-access-to-oss-over-the-internet
- ossutil stat (bucket/object metadata incl. ACL): https://www.alibabacloud.com/help/en/oss/developer-reference/stat
- ossutil 2.0 overview and STS environment variables: https://www.alibabacloud.com/help/en/oss/developer-reference/ossutil-overview/
- ossutil get-bucket-policy: https://www.alibabacloud.com/help/en/oss/developer-reference/get-bucket-policy
- ossutil get-bucket-encryption: https://www.alibabacloud.com/help/en/oss/developer-reference/get-bucket-encryption
- ossutil get-bucket-logging: https://www.alibabacloud.com/help/en/oss/developer-reference/get-bucket-logging
- ossutil get-bucket-versioning: https://www.alibabacloud.com/help/en/oss/developer-reference/get-bucket-versioning
- ossutil get-bucket-lifecycle: https://www.alibabacloud.com/help/en/oss/developer-reference/get-bucket-lifecycle
- OSS GetPublicAccessBlock: https://www.alibabacloud.com/help/en/oss/developer-reference/getpublicaccessblock
- OSS GetBucketPublicAccessBlock: https://www.alibabacloud.com/help/en/oss/developer-reference/getbucketpublicaccessblock

## ネットワーク露出（ECS/SLB/EIP）

- ECS DescribeInstances (MaxResults / NextToken / StoppedMode):
  https://www.alibabacloud.com/help/en/ecs/developer-reference/api-ecs-2014-05-26-describeinstances
- ECS economical mode for PAYG/spot instances (StopCharging / KeepCharging):
  https://www.alibabacloud.com/help/en/ecs/user-guide/economical-mode
- Security group rules: https://www.alibabacloud.com/help/en/ecs/user-guide/security-group-rules
- Security groups for different use cases: https://www.alibabacloud.com/help/en/ecs/user-guide/security-groups-for-different-use-cases
- CLB DescribeLoadBalancers API (AddressType): https://www.alibabacloud.com/help/en/slb/classic-load-balancer/developer-reference/api-slb-2014-05-15-describeloadbalancers
- ALB ListLoadBalancers API: https://www.alibabacloud.com/help/en/slb/application-load-balancer/developer-reference/api-alb-2020-06-16-listloadbalancers
- Manage idle EIPs: https://www.alibabacloud.com/help/en/eip/operation-and-maintenance-management

## データベース（公開・暗号化）

- RDS data security best practices: https://www.alibabacloud.com/help/en/rds/apsaradb-rds-for-mysql/best-practices-for-data-security
- RDS DescribeDBInstances API (MaxResults / NextToken): https://www.alibabacloud.com/help/en/rds/developer-reference/api-rds-2014-08-15-describedbinstances
- RDS IP whitelist (MySQL): https://www.alibabacloud.com/help/en/rds/apsaradb-rds-for-mysql/configure-an-ip-address-whitelist-for-an-apsaradb-rds-for-mysql-instance
- RDS public endpoint apply/release: https://www.alibabacloud.com/help/en/rds/apsaradb-rds-for-mysql/apply-for-or-release-a-public-endpoint-for-an-apsaradb-rds-for-mysql-instance
- RDS data encryption overview (TDE/disk): https://www.alibabacloud.com/help/en/rds/support/data-encryption

## 監査・検知・コンプライアンス

- ActionTrail multi-account trail: https://www.alibabacloud.com/help/en/actiontrail/user-guide/create-a-multi-account-trail
- ActionTrail DescribeTrails API: https://www.alibabacloud.com/help/en/actiontrail/developer-reference/api-actiontrail-2020-07-06-describetrails
- Security Center CSPM: https://www.alibabacloud.com/help/en/security-center/user-guide/cspm
- Security Center cloud platform configuration assessment: https://www.alibabacloud.com/help/en/security-center/latest/cloud-platform-configuration-assessment-overview
- Cloud Config — what is it: https://www.alibabacloud.com/help/en/cloud-config/latest/what-is-cloud-config
- Cloud Config account groups overview: https://www.alibabacloud.com/help/en/cloud-config/latest/account-groups-overview
- GetAggregateConfigRuleSummaryByRiskLevel API: https://www.alibabacloud.com/help/en/cloud-config/latest/api-config-2020-09-07-getaggregateconfigrulesummarybyrisklevel

## 暗号化 / KMS

- What is KMS: https://www.alibabacloud.com/help/en/kms/key-management-service/product-overview/what-is-key-management-service-1
- Key management types & crypto APIs: https://www.alibabacloud.com/help/en/kms/key-management-service/user-guide/overview-of-key-management

## コスト

- Savings plans: https://www.alibabacloud.com/help/en/user-center/savings-plans
- Why choose a savings plan: https://www.alibabacloud.com/help/en/user-center/why-choose-a-savings-plan
- Reserved Instances (blog): https://www.alibabacloud.com/blog/optimizing-costs-with-alibaba-cloud-reserved-instances_600535
- BSS OpenAPI (BOA) overview: https://www.alibabacloud.com/help/en/bss-openapi
- DescribeInstanceBill API: https://www.alibabacloud.com/help/en/boa/latest/api-bssopenapi-2017-12-14-describeinstancebill
- Reduce snapshot fees: https://www.alibabacloud.com/help/en/ecs/user-guide/reduce-snapshot-fees

## Well-Architected / ベストプラクティス

- Alibaba Cloud Well-Architected — default configuration risk detection: https://www.alibabacloud.com/help/en/well-architected/latest/best-practices-for-risk-detection-of-default-configurations-on-cloud

> これらはアンカー。サービス固有の最新機能やAction名は、評価時にAPI Explorer / 該当サービスページで再確認すること。CIS Alibaba Cloud Foundation Benchmark、等保2.0(MLPS)等の準拠要件は、対象組織の版・適用範囲に合わせて確認する。
