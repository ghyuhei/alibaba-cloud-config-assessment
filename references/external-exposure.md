# External Exposure（外部公開）点検 — 最優先

エンタープライズ評価では**外部公開(インターネット露出)を最優先のリスク**として扱う。
このファイルは、Alibaba Cloudで「意図せず公網からアクセス可能になっている」状態を網羅的に洗い出すためのチェックリストである。

各ベクタは次の形で評価する: **検知(読み取り専用の確認方法/フィールド) → あるべき状態(Expected) → よくある誤設定 → severity指針**。
findingは必ず `Current/Expected/Gap/Risk/Remediation/Validation` に落とす。prefixは原則 `EXPOSURE-`(該当ドメインを併記)。

## 評価の大原則

- **公開は「意図」と「認証/制限」の有無で判断する**。443でWebを公開するLBは正常。問題は「意図しない公開」「認証なし公開」「管理/データポートの公開」「`0.0.0.0/0` の安易な許可」。
- **多層で確認する**。1つのリソースが「安全组 + EIP + LBリスナ + DB public接続 + ホワイトリスト」のように複数経路で露出し得る。1層だけ見て安全と判断しない。
- **partitionに注意**。中国regionと国際regionで対象リソースが分かれる。両方を対象に含める。
- **証跡が取れない部分は `EVIDENCE-*`**。権限不足で安全组ルールやbucket ACLを取得できないなら「公開なし」とは言えない。

---

## 1. OSS（对象存储）— 最重要

OSSの公開はデータ漏えいに直結する。次を多層で確認する。

### 1.1 バケット/オブジェクトACL
- 検知: バケットACLが `public-read` または `public-read-write`(`GetBucketAcl` / `ossutil stat`)。オブジェクト単位ACLの公開。
- Expected: 既定は `private`。公開が必要なのは静的Webホスティング等の明確な用途のみ。
- 誤設定: 全社データバケットが `public-read`、ログ/バックアップバケットが公開。
- severity: 機微データなら **Critical**。空/非機微でも **High**(誤用リスク)。`public-read-write`(匿名書き込み可)は常に **Critical**。

### 1.2 Block Public Access（公共访问拦截）
- 検知: アカウントレベル/バケットレベルのBlock Public Access(BPA)設定(`GetBucketPublicAccessBlock`)。**注: BPA状態は `ossutil` では取得不可。OSS API(`GetBucketPublicAccessBlock`)または SDK/`aliyun oss api` で確認する。**
- Expected: 公開が不要なら**アカウント全体でBPAを有効**にし、public ACL/policyを無効化する。
- 重要(recency): **2025-10-13以降に作成された新規バケットはBPAが既定で有効、ACL既定もprivate**。リスクは**それ以前から存在する古いバケット**や、明示的に公開設定したバケットに集中する。作成日とBPA設定を突き合わせる。
- severity: 機微データバケットでBPA無効かつpublic設定可能 → **High**。

### 1.3 バケットポリシー（bucket policy）
- 検知: bucket policyに匿名(`Principal: *` 相当)や全RAM/外部アカウントへの広範な `Allow`(`GetBucketPolicy` / `ossutil bucket-policy --method get`)。
- Expected: 最小権限。匿名Allowは静的公開用途等に限定し、対象prefix/操作を絞る。
- 誤設定: `oss:GetObject` を匿名に全バケット許可、cross-accountに広範Allow。
- severity: 匿名read広範 → **High〜Critical**、匿名write → **Critical**。

### 1.4 その他OSS露出
- 静的Webホスティング有効 + 機微オブジェクト、Referer制限なし。
- ログ取得(`GetBucketLogging`)・バージョニング・暗号化(`GetBucketEncryption`)の有無は外部公開とは別だが、公開バケットでこれらが無い場合は被害把握が困難になる点を併記。
- cross-region replication先のバケットが公開、という二次露出。

---

## 2. ECS 安全组（セキュリティグループ）

### 2.1 `0.0.0.0/0` インバウンド
- 検知: 安全组ルールの `SourceCidrIp = 0.0.0.0/0`(IPv6は `::/0`)で `Accept`(`DescribeSecurityGroups` → `DescribeSecurityGroupAttribute`)。`Ipv6SourceCidrIp` も確認。
- Expected: 公網からの到達は最小限。管理ポートは踏み台/VPN/特定IPに限定。
- **機微ポート(公網開放は原則NG)**: 22(SSH)、3389(RDP)、3306(MySQL)、5432(PostgreSQL)、6379(Redis)、27017(MongoDB)、1433(MSSQL)、9200/9300(Elasticsearch)、5601(Kibana)、2375/2376(Docker)、6443(k8s API)、8080/8888等の管理UI、全ポート(`-1/-1` or `1/65535`)。
- severity: 機微ポート×`0.0.0.0/0` → **Critical/High**。全ポート開放 → **Critical**。443/80のWeb公開で意図的かつWAF/認証あり → Info〜Low。

### 2.2 構造的な弱点
- 既定の安全组に広範ルール、未使用安全组の放置、ルールの優先度/Direction誤り。
- 「とりあえず全許可」安全组が複数インスタンスにアタッチ。

---

## 3. 公網IP / EIP

- 検知: 公網IPを持つECS、関連付けられたEIP(`DescribeEipAddresses`、ECSの `PublicIpAddress`)。
- Expected: 公網IPは本当に公開が必要な資産だけ。内部資産はprivate + NAT/踏み台経由。
- 誤設定: DBサーバー/内部APIに公網IP、不要EIPが多数(コストにも影響 → `cost-optimization.md`)。
- severity: 機微サーバーに公網IP + 緩い安全组 → **High**。

---

## 4. ロードバランサ（SLB / CLB / ALB / NLB）

- 検知: `AddressType = internet`(internet向け)のLB(`DescribeLoadBalancers`(CLB)、`ListLoadBalancers`(ALB))とそのリスナ/ポート/バックエンド。
- Expected: internet向けLBは公開が前提のサービス(Web/API)に限定。管理コンソール/DB/内部APIをinternet LBで公開しない。HTTPS終端・証明書・WAF連携・アクセスログ。
- 誤設定: internet LBで管理画面や内部サービスを公開、平文HTTP、認証なし。
- severity: internet LB→管理/データサービス → **High〜Critical**。

---

## 5. データベース・ミドルウェアの公開接続

### 5.1 RDS / PolarDB
- 検知: **公網接続(public endpoint)の有無**、IPホワイトリストに `0.0.0.0/0`(全許可)(`DescribeDBInstanceIPArrayList` の `Items.DBInstanceIPArray[].SecurityIPList`。**コレクタが各RDSで自動収集**。`DescribeDBInstanceNetInfo` 相当は `要API Explorer確認`)、SSL/TLSの有無。
- Expected: 原則private(VPC内)接続のみ。公網接続は必要時のみで、ホワイトリストを特定IPに絞り、SSL必須。
- 誤設定: 公網接続有効 + ホワイトリスト `0.0.0.0/0` + SSL無効 → 事実上インターネットに開いたDB。
- severity: `0.0.0.0/0` ホワイトリスト + 公網接続 → **Critical**。

### 5.2 Redis（云数据库Redis / Tair）/ MongoDB / その他
- 検知: 公網接続、ホワイトリスト `0.0.0.0/0`、認証(免密/パスワード)設定。
- Expected: private接続、ホワイトリスト最小、認証必須。`0.0.0.0/0` は禁止。
- 誤設定: Redis公網 + `0.0.0.0/0` + 免密(パスワードなし) → **Critical**(ランサム/データ消去事例が多い)。

---

## 6. コンテナ・API・レジストリ

### 6.1 ACK（Kubernetes）
- 検知: APIサーバーの**public endpoint**有効、`0.0.0.0/0` からの到達、認証/RBAC、公開アドオン。
- Expected: APIサーバーはprivate、またはpublicでも到達元IPを制限。RBAC最小権限。
- severity: public API server + 制限なし → **High〜Critical**。

### 6.2 API Gateway
- 検知: 公開API、認証(App Key/JWT/署名)の有無、無認証エンドポイント。
- Expected: 公開APIは認証・スロットリング必須。
- severity: 無認証で機微データ/操作を公開 → **High〜Critical**。

### 6.3 Container Registry（ACR）
- 検知: publicなnamespace/repo、認証なしpull可能。
- Expected: privateリポジトリ、認証必須。公開は意図的なOSS配布等に限定。
- severity: 内部イメージがpublic → **High**(認証情報・ソース混入リスク)。

---

## 7. イメージ・スナップショットの共有

- 検知: 自定义镜像(custom image)の共有設定(他アカウントへ共有/公開)、スナップショットの共有。**コレクタは `DescribeImages --ImageOwnerAlias self` を各regionで収集**し、各イメージの `IsPublic`(公開)・`IsSelfShared`(他アカウント共有)を捕捉する。共有先アカウントの詳細は `DescribeImageSharePermission --ImageId <id>`(確認済・読み取り専用)。スナップショット共有(`DescribeSnapshot*`)は `要API Explorer確認`。
- Expected: 共有は必要なアカウントに限定。public共有は原則禁止。
- 誤設定: 機微データを含むイメージ/スナップショットをpublicまたは広範cross-account共有。
- severity: public共有 → **High〜Critical**。

---

## 8. その他の露出面（環境に応じて）

- **NAS / CPFS**: マウントターゲットの到達範囲、権限グループ。
- **CDN / DCDN**: オリジン保護(直アクセス可否)、不要な公開ドメイン。
- **Global Accelerator(GA)**: 公開エンドポイント経由の内部サービス露出。
- **Function Compute / SAE**: HTTPトリガの認証、公開URL。
- **MaxCompute / DataWorks**: 外部公開・共有設定。
- **メッセージ/キュー(MNS/RocketMQ)・MQTT**: 公開エンドポイントと認証。
- **DNS(云解析)**: 内部ホスト名/IPの公開レコードによる情報漏えい(偵察容易化)。

不明なサービスがあっても「対象外」で片付けず、公開エンドポイントと認証の有無を確認する。確認できなければ `EVIDENCE-*`。

---

## 優先度マトリクス（`0.0.0.0/0` × ポート/サービス）

| 対象 | 公網到達 | 認証/暗号化 | severity目安 |
| --- | --- | --- | --- |
| OSS `public-read-write`（匿名書き込み） | あり | なし | **Critical** |
| RDS/Redis 公網接続 + `0.0.0.0/0` ホワイトリスト | あり | 弱/なし | **Critical** |
| Redis 公網 + `0.0.0.0/0` + 免密 | あり | なし | **Critical** |
| 安全组 全ポート `0.0.0.0/0` | あり | 不問 | **Critical** |
| 安全组 機微ポート(22/3389/3306/6379…) `0.0.0.0/0` | あり | — | **High/Critical** |
| OSS `public-read`（機微データ） | あり | なし | **Critical** |
| OSS `public-read`（非機微・用途不明） | あり | なし | **High** |
| internet LB → 管理/内部サービス | あり | 弱 | **High/Critical** |
| public ACK API server（制限なし） | あり | RBAC次第 | **High/Critical** |
| 公開イメージ/スナップショット（機微） | あり | — | **High/Critical** |
| 内部サーバーに公網IP + 緩い安全组 | あり | — | **High** |
| 443/80 Web公開（意図的・WAF/認証あり） | あり | あり | **Info/Low** |

## 報告のしかた

- HTMLレポートの**「外部公開サマリ」**(先頭)に、検知した公開資産の件数・severity内訳・代表例を必ず出す。
- 各findingで「どの経路で・誰から・何に到達できるか」を具体化する(例: 「公網 → internet CLB:6379 → Redis(免密) → 全データ読み書き可能」)。
- 「意図的な公開」と「意図しない公開」を分け、意図的でも認証/WAF/ログの有無を評価する。
- 公開レポート用には、公網IP・ドメイン・アカウントUID・bucket名をマスクする(`report-template.md`、HTMLの公開用マスク)。
