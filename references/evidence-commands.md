# Evidence Commands（読み取り専用）

すべて**読み取り専用**で使う。実行前に対象profile・アカウント(UID)・partition・region・出力先をユーザーに確認する。
`aliyun` CLIは `--profile` でプロファイルを、API引数 `--RegionId <region>` でregionを指定する(CLIオプション `--region` でも既定RegionIdを設定できる)。
出力はAPIのJSONがそのまま返る。

> **重要(ハルシネーション防止)**: 以下のうち「確認済」はこのSkill作成時に公式ドキュメントで確認したAction名。`要確認` は未確認のため、実行前に必ず **OpenAPI Portal / API Explorer**(`https://api.alibabacloud.com/` 中国は `https://api.aliyun.com/`)で正式なAction名・パラメータを確認すること。確認できないものは finding に `要API Explorer確認` と明記し、事実として断定しない。
>
> **読み取り専用の判定**: Action名の接頭辞が `Describe` / `List` / `Get` / `Query` / `Head` のものだけを使う。`Create`/`Delete`/`Modify`/`Set`/`Update`/`Put`/`Add`/`Remove`/`Attach`/`Detach`/`Authorize`/`Revoke`/`Enable`/`Disable`/`Start`/`Stop`/`Reset` 等は実行しない。

## 0. Preflight

```bash
aliyun version                                   # CLIバージョン(機能差の証跡)
aliyun configure list                            # プロファイル一覧(機微値は表示しない方針で)
aliyun sts GetCallerIdentity                     # 実行中のアカウントUID/ARN/プリンシパル(確認済: STS)
aliyun ecs DescribeRegions --RegionId cn-hangzhou  # 利用可能region(確認済: ECS)
```

確認:

- 実行プリンシパルが「読み取り専用RAMユーザー/ロール」か。権限は `Aliyun*ReadOnlyAccess` 系 + 必要に応じ監査系read権限。
- partition(中国/国際)とアカウントUID。中国サイトと国際サイトはアカウントが別。
- `Forbidden.RAM` / `NoPermission` は「設定なし」ではなく「この権限主体では見えない」可能性として扱う(`EVIDENCE-*`)。

## 1. RAM / アイデンティティ（グローバル）

> 注: 新しいアイデンティティ系Actionは RAM(`ram`, 2015-05-01)と IMS(`ims`, 2019-08-15)に分かれる場合がある。`ram` を主に使い、見つからないものは `ims` とAPI Explorerで確認する。

```bash
aliyun ram ListUsers                             # 確認済(RAM)
aliyun ram GetUser --UserName <name>             # 確認済
aliyun ram ListAccessKeys --UserName <name>      # 確認済: AK一覧(作成日/状態)
aliyun ram ListGroups                            # 確認済
aliyun ram ListPoliciesForUser --UserName <name> # 確認済
aliyun ram ListPolicies --PolicyType System      # 確認済(System/Custom)
aliyun ram GetPolicy --PolicyType Custom --PolicyName <name>   # 確認済
aliyun ram GetPasswordPolicy                     # 確認済
aliyun ims GetAccountMFAInfo                     # 確認済: Alibaba Cloudアカウント/root MFA
aliyun ims GetSecurityPreference                 # 確認済: MFA必須化・AK自己管理・ログオン制御
aliyun ims GetAccountSummary                     # 確認済: RAMユーザー/MFAデバイス等の集計
aliyun ims GetAccountSecurityPracticeReport      # 確認済: root AK・未使用/古いAK・MFA被覆・score
aliyun ims ListVirtualMFADevices --MaxItems 100  # 確認済: Markerページング、binding先ユーザー
# AK単位の最終使用日時は GetAccessKeyLastUsed。必要ならAPI Explorerで対象AKごとに確認する。
```

読み解き:

- **root(主账号)のAccessKey有無**は最重要。RAMのユーザー一覧には現れない(rootは別)。コンソールのセキュリティ設定/IMS APIで確認し、取得不能なら `EVIDENCE-RAM-*`。
- `GetAccountSecurityPracticeReport` の `RootWithAccessKey`、`BindMfa`、
  `SubUserBindMfa`、`SubUserWithUnusedAccessKey` を一次証跡として扱う。
- MFA一覧は100件を超え得るため、`Marker` / `IsTruncated` を最後まで追う。コレクタは自動ページングする。
- システムポリシー `AdministratorAccess` / `Aliyun*FullAccess` の付与先(ユーザー/グループ/ロール)を集計する。
- AKの作成日・最終使用で「長期未ローテーション」「未使用」を判定する。

## 2. Resource Directory / Control Policy（グローバル, product `resourcemanager`）

```bash
aliyun resourcemanager GetResourceDirectory                       # 確認済: RD有無/管理アカウント
aliyun resourcemanager GetControlPolicyEnablementStatus           # 確認済(コレクタが収集): CP機能の有効/無効
aliyun resourcemanager ListAccounts                               # 確認済: 全メンバー
aliyun resourcemanager ListFoldersForParent --ParentFolderId <r-id>  # 確認済: folder階層(rootから再帰)
aliyun resourcemanager GetFolder --FolderId <fd-id>               # 確認済
aliyun resourcemanager ListControlPolicies --PolicyType System    # 確認済(コレクタが System/Custom 両方収集)
aliyun resourcemanager ListControlPolicies --PolicyType Custom    # 確認済
aliyun resourcemanager GetControlPolicy --PolicyId <cp-id>        # 確認済: ポリシー文書(本文)
aliyun resourcemanager ListControlPolicyAttachmentsForTarget --TargetId <id>  # 確認済(コレクタが folder/account ごとに収集): どこに付いているか
aliyun resourcemanager ListDelegatedAdministrators                # 確認済(コレクタが収集): 委任管理アカウント
aliyun resourcemanager ListDelegatedServicesForAccount --AccountId <id>  # 要確認: アカウント別の委任サービス
```

読み解き:

- **Control Policyは権限を付与しない**(上限=境界)。`Allow` だけを見て権限ありと判断しない。
- folder付与のControl Policyは配下に継承される。`ListControlPolicyAttachmentsForTarget`(コレクタが root/folder/各アカウントで収集)で**実際にどこに付いているか**を確認し、継承込みで有効上限を評価する。**機能が無効(`GetControlPolicyEnablementStatus`)なら、いくらポリシーがあってもガードレールは効いていない。**
- 管理アカウントにはControl Policyが効かない前提で抜け道を見る。委任管理(`ListDelegatedAdministrators`)が監査/セキュリティアカウントに寄っているか、管理アカウント依存になっていないかを見る。

### クロスアカウント収集（メンバーの実設定を見る）

RD構造だけでなく**各メンバーの実際の設定**を評価するには、管理/委任アカウントの認証から各メンバーへ `AssumeRole` する。`collect_evidence.py --rd-assess-members` が自動化する(`raw/accounts/<uid>/`)。手動なら:

```bash
# 1) メンバー一覧(確認済)
aliyun resourcemanager ListAccounts
# 2) 各メンバーへ読み取りロールをAssumeRole(認証。確認済: STS AssumeRole)
aliyun sts AssumeRole --RoleArn acs:ram::<member-uid>:role/<readonly-role> --RoleSessionName alicloud-assess
# 3) 返ってきた一時認証情報を環境変数に入れて、当該メンバーで読み取り専用収集
export ALIBABA_CLOUD_ACCESS_KEY_ID=...      # AssumeRole応答のAccessKeyId
export ALIBABA_CLOUD_ACCESS_KEY_SECRET=...  # 〃 AccessKeySecret（ログ/履歴に残さない）
export ALIBABA_CLOUD_SECURITY_TOKEN=...     # 〃 SecurityToken
aliyun sts GetCallerIdentity                # ★必ず想定アカウントに解決するか検証(誤帰属防止)
aliyun ecs DescribeSecurityGroups --RegionId <r>   # 以降は通常の読み取り専用収集
```

読み解き / 注意:

- **AssumeRoleは認証であり変更操作ではない**。assume後も収集は `Describe/List/Get/Query/Head` に限定する。
- 一時認証情報は**環境変数**で渡し、コマンドライン・履歴・ファイルに残さない。`unset` で後始末する。
- **identityを必ず検証**する。env認証が効かず既定プロファイル(管理アカウント)で動くと、別アカウントのデータを誤って当該メンバーに帰属させる。`GetCallerIdentity` の `AccountId` が一致しなければそのメンバーは未評価扱い(`EVIDENCE-*`)。
- assume できないメンバー(ロール未展開/権限不足)は「問題なし」ではなく**未評価**(`EVIDENCE-*`)。
- 評価ロールは**最小権限の読み取り専用**にし、assume 可能元を評価アカウントに限定する。`ResourceDirectoryAccountAccessRole` は AdministratorAccess なので、可能なら専用の読み取りロールを使う。

## 3. ネットワーク露出（regionごと, product `ecs`/`vpc`/`slb`/`alb`/`nlb`/`eipanycast`）

```bash
# 安全组
aliyun ecs DescribeSecurityGroups --RegionId <r>                              # 確認済
aliyun ecs DescribeSecurityGroupAttribute --SecurityGroupId <sg-id> --RegionId <r>  # 確認済: Permissions(ルール)
# 公網IP / EIP
aliyun ecs DescribeInstances --RegionId <r> --MaxResults 100                  # 確認済: NextToken、StoppedMode等
aliyun vpc DescribeEipAddresses --RegionId <r>                                # 確認済(EIPはVPC product)
# ロードバランサ
aliyun slb DescribeLoadBalancers --RegionId <r>                               # 確認済: AddressType(internet/intranet)
aliyun alb ListLoadBalancers --RegionId <r>                                   # 確認済(ALB)
aliyun nlb ListLoadBalancers --RegionId <r>                                   # 要確認(NLB)
# VPC構造
aliyun vpc DescribeVpcs --RegionId <r>                                        # 確認済
aliyun vpc DescribeVSwitches --RegionId <r>                                   # 確認済
aliyun vpc DescribeNatGateways --RegionId <r>                                 # 確認済
```

読み解き:

- 安全组ルールの `SourceCidrIp = 0.0.0.0/0`(IPv6は `Ipv6SourceCidrIp = ::/0`)+ `Policy = Accept` を機微ポートと突き合わせる(`external-exposure.md`)。
- `DescribeEipAddresses` はEIP product上はVPC(`vpc`)で取得する(旧 `ecs DescribeEipAddresses` は非推奨)。
- LBは `AddressType = internet` を抽出し、リスナ/バックエンドの公開内容を確認する。

## 4. データベース・ストレージ

```bash
# RDS
aliyun rds DescribeDBInstances --RegionId <r>                                 # 確認済
aliyun rds DescribeDBInstanceIPArrayList --DBInstanceId <id>                  # 確認済(コレクタが各RDSで収集): ホワイトリスト Items.DBInstanceIPArray[].SecurityIPList(0.0.0.0/0検出)
aliyun rds DescribeDBInstanceNetInfo --DBInstanceId <id>                      # 要確認: 公網/内網エンドポイント
aliyun rds DescribeDBInstanceSSL --DBInstanceId <id>                          # 要確認: SSL/TLS(in-transit暗号化)
aliyun rds DescribeDBInstanceTDE --DBInstanceId <id>                          # 確認済(コレクタが各RDSで収集): TDEStatus=Enabled/Disabled(保管時暗号化)
# Redis / Tair
aliyun r-kvstore DescribeInstances --RegionId <r>                             # 確認済
aliyun r-kvstore DescribeSecurityIps --InstanceId <id>                        # 確認済(コレクタが各Redisで収集): ホワイトリスト SecurityIPList(0.0.0.0/0検出)
aliyun r-kvstore DescribeDBInstanceNetInfo --InstanceId <id>                  # 要確認: 公網接続
# KMS
aliyun kms ListKeys --RegionId <r>                                            # 確認済
aliyun kms DescribeKey --KeyId <id> --RegionId <r>                            # 確認済
aliyun kms GetKeyRotationStatus --KeyId <id> --RegionId <r>                   # 要確認: ローテーション
```

### OSS（ossutil / OSS API。RPCの Describe/List とは別系統）

OSSは `aliyun <product>` のRPC形式ではなく、`ossutil` 2.xで確認する。**読み取り専用コマンドだけ使う。** コレクタは管理アカウントでは既存のossutil設定を使い、メンバーアカウント(`--rd-assess-members`)ではAssumeRole応答を公式の `OSS_ACCESS_KEY_ID` / `OSS_ACCESS_KEY_SECRET` / `OSS_SESSION_TOKEN` 環境変数へ一時的に渡す。秘密を引数や設定ファイルへ書かない。

```bash
ossutil version                                     # コレクタは2.2.1以上・3.0未満を要求
ossutil ls                                          # バケット一覧(確認済)
ossutil stat oss://<bucket>                         # バケットメタデータ(ACL含む。確認済: stat)
ossutil api get-public-access-block --output-format json
ossutil api get-bucket-policy --bucket <bucket> --output-format json
ossutil api get-bucket-public-access-block --bucket <bucket> --output-format json
ossutil api get-bucket-encryption --bucket <bucket> --output-format json
ossutil api get-bucket-logging --bucket <bucket> --output-format json
ossutil api get-bucket-versioning --bucket <bucket> --output-format json
ossutil api get-bucket-lifecycle --bucket <bucket> --output-format json
```

読み解き:

- ACL `public-read` / `public-read-write` を最優先で抽出する。`public-read-write` は匿名書き込み可で常にCritical。
- BPAとbucket policyはossutil 2.xのAPI-level read commandで取得する。権限・CLI版・endpoint起因で取得不能なら `EVIDENCE-EXPOSURE-*`。
- **2025-10-13以降の新規バケットはBPA既定有効・ACL既定private**。作成日と突き合わせ、古いバケットを重点確認。

## 5. 監査・検知・コンプライアンス

```bash
# ActionTrail（操作監査ログ）
aliyun actiontrail DescribeTrails --IncludeOrganizationTrail true   # 確認済(コレクタ収集): trail一覧/Status/EventRW/TrailRegion/配信先 + RDのマルチアカウントtrail
aliyun actiontrail GetTrailStatus --Name <trail>                    # 確認済(コレクタが各trailで収集): IsLogging/LatestDeliveryTime/LatestDeliveryError(設定済でも実際に配信しているか)
# Cloud Config (config-2020-09-07)
aliyun config ListConfigRules                              # 確認済
aliyun config GetConfigRule --ConfigRuleId <id>            # 要確認
aliyun config ListAggregators                              # 確認済: アカウントグループ(マルチアカウント)
aliyun config GetAggregateConfigRuleSummaryByRiskLevel --AggregatorId <id>  # 確認済
aliyun config ListCompliancePacks                          # 要確認: コンプライアンスパック(等保2.0/CIS)
# Security Center (sas) — Action名は要API Explorer確認
#   設定検査(云平台配置检查)/ベースライン/脆弱性/アラートの取得APIは product 'sas'。
#   例: DescribeCheckWarningSummary / DescribeFieldStatistics 等は 要API Explorer確認
```

読み解き:

- ActionTrailは `Status` が有効か、全region(`TrailRegion=All`)とグローバルイベントを捕捉するか、書き込みイベント(`EventRW=Write/All`)を含むか、RDではマルチアカウントtrail(`IncludeOrganizationTrail`)で中央集約されているかを見る。
- **設定だけでなく実配信を確認する**: `GetTrailStatus` の `IsLogging=false`・`LatestDeliveryError`・古い `LatestDeliveryTime` は、trailが存在しても監査ログが実際には溜まっていない(誤った安心感)状態。`Status=Enable` でも配信停止/失敗があり得る。
- Cloud Configはアカウントグループ(`ListAggregators`)で多アカウント集約評価しているか、コンプライアンスパックの非準拠が運用されているかを見る。

## 6. コスト（読み取り専用, product `bssopenapi` / `cms`）

```bash
aliyun bssopenapi QueryBillOverview --BillingCycle <YYYY-MM>     # 要確認: 請求概要
aliyun bssopenapi DescribeInstanceBill --BillingCycle <YYYY-MM>  # 確認済(BSS OpenAPI)
aliyun bssopenapi QueryAccountBalance                            # 要確認: 残高
aliyun cms DescribeMetricList --Namespace acs_ecs_dashboard --MetricName CPUUtilization  # 要確認: 使用率(ライトサイジング根拠)
```

> BSS OpenAPIのエンドポイントはpartitionで異なる(中国/国際)。エンドポイント・Action名はAPI Explorerで確認する。

## エンドポイント / partition の注意

- 中国サイト: region `cn-hangzhou` 等、コンソール `aliyun.com`、API Explorer `api.aliyun.com`。
- 国際サイト: region `ap-southeast-1`(シンガポール)等、コンソール `alibabacloud.com`、API Explorer `api.alibabacloud.com`。
- グローバル系(RAM/Resource Directory/ActionTrailの一部)はregion非依存だが、CLIがregion指定を要求する場合は代表regionを渡す。
- 同じActionでもpartitionで可用性が違うことがある。「未提供」と「未有効」を区別する。

## ページング（網羅性）

Alibaba CloudのRPCリスト系API(`Describe*`/`List*`)は既定の取得件数が小さい(多くは10件)。`collect_evidence.py` は3方式のページング(`PageNumber`/`PageSize`+`TotalCount`/`TotalRecordCount`、`Marker`/`NextMarker`+`IsTruncated`、`NextToken`)を**自動でたどり全件マージ**する。各ページは `raw/<label>.pNN.json` に、統合結果は `raw/<label>.json`(`coverageComplete` 付き)に保存する。cursorが同じ値を返し続けた場合も `pagination-stalled` coverage gapで停止する。

- 既定で1リスト最大 `--max-pages`(=20)ページまで。これを超えた場合は `manifest.json` の `coverageGaps` に `page-limit` として記録され、`README.txt` の `COVERAGE:` 行が `GAP(S)` を示す。**打ち切りを「評価済み」と扱わない**。
- 安全组ルール展開(`DescribeSecurityGroupAttribute`)は安全组 `--max-sg-attributes`(=100)件まで。超過時は `sg-attr-limit` gapを記録(未展開の安全组に `0.0.0.0/0` があれば見落とす)。
- 巨大環境では `--max-pages` / `--max-sg-attributes` / `--max-oss-buckets` を上げる、または **Cloud Config / Resource Center(资源中心)** の集約一覧と突き合わせる。
- `coverageGaps` が空でない限り、その範囲は `EVIDENCE-*` finding にして網羅性を明示する。手動で確認するなら以下:

```bash
# NextToken方式(ECS)。空一覧時はDryRunOperationが返ることを権限プローブにする
aliyun ecs DescribeInstances --RegionId <r> --MaxResults 100 --NextToken <token>
aliyun ecs DescribeInstances --RegionId <r> --MaxResults 1 --DryRun true
# NextToken方式(ALB/NLB/RDS/Config/ResourceManager): 応答のNextTokenを渡す
aliyun alb ListLoadBalancers --RegionId <r> --MaxResults 100 --NextToken <token>
aliyun rds DescribeDBInstances --RegionId <r> --MaxResults 100 --NextToken <token>
# PageNumber方式(VPC/SLB/Redis/KMS等): TotalCountまでPageNumberを増やす
aliyun vpc DescribeEipAddresses --RegionId <r> --PageSize 100 --PageNumber 2
# Marker 方式(RAM/IMS): IsTruncated=true の間 Marker を渡す
aliyun ram ListUsers --Marker <marker>
```

## 失敗時の扱い

- `Forbidden.RAM` / `NoPermission` / `Forbidden`: 権限不足。必要な読み取りポリシー/アカウントを明記し `EVIDENCE-*`。「問題なし」と読み替えない。**コレクタは権限不足の読み取りを scope ごとに `manifest.json` の `coverageGaps`(`permission-denied`)として自動記録し、`coverageComplete` を false にする**(権限で塞がれた範囲を「完全」と言わない)。`EntityNotExist` 等(サービス未有効)とは区別する。
- `InvalidRegionId` / エンドポイント解決失敗: region/partition違い、または当該regionでサービス未提供。
- `<Action> not found` / `unknown` : CLIメタデータ未対応 or Action名違い → API Explorerで正名確認。CLIバージョンを証跡化。
- `EntityNotExist.*` / `ResourceNotFound`: サービス未有効 or ID違い。未有効と未提供を分ける。

評価不能の扱い:

- root AK有無が確認できない → RAM評価を完了扱いにせず `EVIDENCE-RAM-*`。
- 安全组ルール / bucket ACL / BPA が取得できない → 外部公開評価を暫定扱いにし `EVIDENCE-EXPOSURE-*`。
- マルチアカウントで管理アカウント権限がない → RD/Control Policy/集約評価を暫定扱いにする。
