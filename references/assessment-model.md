# Alibaba Cloud Assessment Model

このファイルは、Alibaba Cloud設定を**セキュリティ・コスト効率・ベストプラクティス**の3観点で評価するときの判断軸である。
すべてを一律に「準拠/非準拠」で処理しない。環境規模、partition(中国/国際)、規制要件(等保2.0/PCI/ISO等)、運用成熟度、例外理由、移行段階を踏まえて判断する。

外部公開の詳細軸は `external-exposure.md`、コストの詳細軸は `cost-optimization.md`、**複数の弱点が連鎖する経路(複合リスク/attack path)は `attack-paths.md`** に分離する。本ファイルはそれ以外の全ドメインと、3観点の横串を扱う。単発の評価が終わったら、必ず `attack-paths.md` で連鎖を見て、到達 → 資格情報 → 横展開 → 結果が繋がるものはseverityを引き上げる。

## 評価原則

- **証跡主導**: 設計意図ではなく現在の有効設定を優先する。IaC(Terraform/ROS)と実環境が矛盾する場合はdrift findingにする。
- **差分評価**: 各論点は必ず `Current / Expected / Gap` に分ける。「有効/無効」や「ベストプラクティス違反」だけで終わらせない。
- **blast radius優先**: rootアカウント、管理アカウント(Resource Directory)、全folderに効くControl Policy、監査ログ基盤、外部公開を最初に見る。
- **運用品質も評価対象**: 有効化されているだけでは不十分。通知、triage、例外、SLA、再発防止、owner到達まで見る。
- **サービス境界を尊重**: Control Policy、Cloud Config、Security Center、各サービスのコンソール設定は変更経路が違う。誤った面から変更するとdriftや統制破壊になる。
- **partitionを混同しない**: 中国region(`cn-*`)と国際region、`aliyun.com` と `alibabacloud.com` はアカウント・コンソール・利用可能サービス・準拠フレームが異なる。エビデンスのpartitionを明記する。
- **ベストプラクティスは根拠で扱う**: Alibaba Cloud公式ドキュメント、Well-Architected、CIS、等保2.0を優先し、組織固有要件は別枠にする。

## あるべき設定の決め方

Expected stateは次の優先順位で決める。

1. ユーザー/組織が明示した要件・規制(等保2.0/MLPS、PCI DSS、ISO 27001、GDPR、業界規制)・内部標準。
2. 現行IaC(Terraform alicloud / ROS)・設計書・runbook・ADR。ただし実環境と違えばdriftとして扱う。
3. Alibaba Cloud公式仕様・サービス制約・サービスの管理境界。
4. Alibaba Cloud Well-Architected Framework、CIS Alibaba Cloud Foundation Benchmark、各サービスのセキュリティベストプラクティス。
5. 運用成熟度に応じた現実的な段階目標。

Expected stateが確定できない場合は、findingではなく `Assumption` または `EVIDENCE-*` として扱い、必要な追加証跡を明記する。

---

## RAM / アイデンティティ (prefix: `RAM-`)

### RAM-01: rootアカウント(主账号)とAccessKey

確認すること:

- rootアカウントに**AccessKeyが存在しないか**。root AccessKeyは無制限の権限を持つ最大リスク。Alibaba Cloud公式も「rootのAccessKeyは作成・使用しない」を推奨。
- rootに仮想MFAが設定されているか。
- rootアカウントの日常運用(コンソールログオン、デプロイ、API)が行われていないか。
- 連絡先(セキュリティ/財務/技術)とログオン保護設定。

問題例:

- root AccessKeyが存在し、CI/CDやスクリプトで使われている → Critical。
- rootにMFAがない。
- rootで日常作業している。

### RAM-02: RAMユーザーとAccessKey衛生

確認すること:

- RAMユーザーごとのAccessKey数(1ユーザーに複数の有効AK)、**作成日からの経過(ローテーション)**、最終使用日時(`LastUsed`)、未使用AKの放置。
- コンソール専用ユーザーにAKが付いていないか(用途分離)。
- AKがコード/IaC/イメージ/環境変数に埋め込まれていないか(証跡があれば)。
- 人間はSSO/MFA付きコンソール、機械はSTS/RAMロール(`EcsRamRole`/`RamRoleArn`)を使えているか。

問題例:

- 長期AK(例: 180日以上未ローテーション)、未使用AKの放置。
- 1つのAKを複数システムで共用(ローテーション・失効が困難)。
- アプリがAK埋め込みで、RAMロール(インスタンスRAMロール)を使っていない。

### RAM-03: MFA・パスワードポリシー・Security Preference

確認すること:

- パスワードポリシー(最小長、複雑性、有効期限、再利用禁止、ログオン試行ロック)。
- MFA: 特に `AdministratorAccess` 等の高権限ユーザー。**2025-03-28以降、AdministratorAccess付与RAMユーザーはコンソールログオン時にMFA必須**。これを満たさない運用や、MFA迂回がないか。
- Security Preference(ユーザーによるAK自己管理可否、MFA自己管理、パスワード変更可否)。
- ネットワークアクセス制御(ログオン元IP/VPCの制限)。

問題例:

- パスワードポリシーが弱い/未設定。
- 高権限ユーザーにMFAがない。
- 全RAMユーザーがAKを自由に作成できる(Security Preferenceが緩い)。

### RAM-04: 権限設計(policy)

確認すること:

- システムポリシー(`Aliyun*FullAccess` / `Aliyun*ReadOnlyAccess`)とカスタムポリシーの使い分け。
- `AdministratorAccess` の付与範囲(人数・グループ・ロール)。
- 最小権限か。ワイルドカード(`*:*` / `acs:*`)の多用、未使用の広範権限。
- ロールの信頼ポリシー(誰がassumeできるか。外部アカウント/未知のRAM/サービスへの過剰信頼)。
- リソースグループによる権限境界の活用。

問題例:

- 多数ユーザーに `AdministratorAccess` 直付け。
- カスタムポリシーで `acs:*` 相当を付与。
- ロールの信頼関係が広すぎる(任意アカウントからassume可能)。

---

## Resource Directory / マルチアカウント統制 (prefix: `RD-`, `CP-`)

### RD-01: Resource Directory構造

確認すること:

- Resource Directory(资源目录)が有効か(`GetResourceDirectory`)。管理アカウント(management account)はどれか。
- folder階層が業務境界/環境境界/統制境界を表しているか(本番/非本番、規制対象/非対象、外部公開/内部限定)。
- 管理アカウントに通常ワークロードが載っていないか(管理アカウントは統制専用にする)。
- メンバーアカウントの招待/作成・解約・owner・メールアドレス管理の運用。

問題例:

- RD未有効で、アカウントが個別に乱立(統制・例外管理不能)。
- 管理アカウントで本番ワークロードや日常運用を実施。
- folderが平坦で、Control Policyや集約の単位にできない。

### RD-02: 委任管理(delegated administrator)と信頼サービス

確認すること:

- ActionTrail、Cloud Config、Security Centerなどが適切なメンバー(セキュリティ/監査アカウント)へ委任管理されているか。
- 管理アカウント依存が最小化されているか。
- 不要な信頼サービスや退役済み委任が残っていないか。

注: 委任管理一覧は `ListDelegatedAdministrators`(コレクタが収集)。`RegisterDelegatedAdministrator`(書き込み)は実行しない。

### RD-04: クロスアカウントのアクセスロール（評価経路でもある）

確認すること:

- 各メンバーに存在する**管理アカウントから assume 可能なロール**(RD作成アカウントの既定 `ResourceDirectoryAccountAccessRole` は AdministratorAccess)。trust元が管理アカウントだけか、広すぎないか。
- この経路自体が attack path(`attack-paths.md` AP-8: 管理/委任アカウント侵害 → 全メンバー掌握)。評価のために配るロールも**最小権限の読み取り専用**にし、assume 可能元を評価アカウントに限定する。
- マルチアカウント評価では、各メンバーの所見に `account` を付け、未評価メンバー(AssumeRole不能)を `EVIDENCE-*` として残す(`coverageGaps`/`manifest.json` の `memberAccounts[]`)。

問題例:

- 全メンバーに AdministratorAccess の広trustロールが残存し、管理アカウント侵害が直ちに全環境侵害になる。
- 一部メンバーが評価不能(ロール未展開)なのに「問題なし」と報告されている。

### RD-03: 人のアクセス（CloudSSO / 多账号 SSO）

確認すること:

- マルチアカウント環境で人がアクセスする経路。CloudSSO(または外部IdPフェデレーション)で一元化されているか、各アカウントに個別RAMユーザーが乱立していないか。
- アクセス構成(権限セット相当)が最小権限・職務分離になっているか。管理アカウント/監査アカウントへの強権限が常用者に付いていないか。
- MFA必須、ログオン元制限、セッション時間、break-glass経路の分離と記録。

問題例:

- 各メンバーアカウントに長期AccessKey付きRAMユーザーが多数存在し、棚卸し不能。
- 全員が広範権限でSSOログオンでき、職務分離がない。

### CP-01: Control Policy(访问控制策略)

確認すること:

- Control Policy機能が有効か。**Control Policyは権限を付与しない**(権限境界=上限を定義する)。`Allow` だけのControl Policyを見て「権限付与済み」と判断しない。
- folderに付いたControl Policyは配下のサブfolder・メンバーに継承される。継承を踏まえて有効上限を評価する。
- 管理アカウントにはControl Policyが効かない前提で抜け道を評価する。
- 強く効かせるべき領域: 未承認regionの利用、ActionTrail/Cloud Config/Security Centerの無効化、監査用OSS/SLSの改変、root操作、AKの外部共有、public化(OSS/イメージ/スナップショット)、RD離脱。
- テスト用folder(検証)、rollback手順、break-glassの設計。

問題例:

- Control Policy未有効で、メンバーアカウントに予防的ガードレールがない。
- 監査・検知サービスの無効化を防ぐControl Policyがない。
- 広範deny Control Policyをテストなしで全folderに適用し、運用破壊リスク。

---

## 監査・ログ (prefix: `AUDIT-`)

### AUDIT-01: ActionTrail

確認すること:

- trailが存在し**有効**か(`DescribeTrails` の `Status`)。全region(グローバルイベント含む)を捕捉しているか。
- **設定済みだけでなく実際に配信されているか**(`GetTrailStatus` の `IsLogging`、`LatestDeliveryTime`、`LatestDeliveryError`)。`Status=Enable` でも `IsLogging=false` や配信エラーなら監査ログは溜まっておらず、証跡欠落と同等。
- RD環境では**マルチアカウントtrail**で全メンバーのイベントを中央(セキュリティ/ログアカウントのSLS/OSS)に集約しているか(`DescribeTrails --IncludeOrganizationTrail`)。
- 配信先(SLS Logstore / OSS bucket)と、その**ログ自体の保護**(改変・削除防止、bucket policy、ライフサイクル、暗号化)。
- グローバルイベントはtrailのホームregionへ、リージョンイベントは各regionへ配信される点を理解しているか。
- 配信先OSS bucket自体がpublicになっていないか(外部公開と二重チェック)。

問題例:

- trail未設定/無効、または `IsLogging=false`/配信失敗で、操作監査の証跡が欠落 → 高〜Critical。
- メンバーアカウントのイベントが中央集約されておらず、管理アカウントのEvent Query画面でも見えない。
- 配信先OSS bucketがpublic-read、または誰でも削除できる。

### AUDIT-02: SLS(Simple Log Service)

確認すること:

- 重要ログ(ActionTrail、各サービスログ、フローログ)のSLS集約と保持期間。
- SLS projectのアクセス制御、暗号化。
- 過剰保持によるコスト(`cost-optimization.md` と連携)。

---

## 検知・コンプライアンス (prefix: `CSPM-`, `CONFIG-`)

### CSPM-01: Security Center(云安全中心)

確認すること:

- Security Centerの版(免费版/防病毒/高级/企业/旗舰)とカバレッジ(保護対象資産割合、エージェント導入率)。
- **云平台配置检查(Cloud Platform Configuration Assessment)**: クラウドプロダクト設定リスクの検査が有効か、結果がtriageされているか(アイデンティティ・権限/ベストプラクティス/コンプライアンスの3観点)。
- ベースラインチェック、脆弱性、アラートの運用(owner、SLA、対応状況)。
- 多くのチェック項目は無料で結果確認できる点を活かしているか。

注: Security CenterのチェックAPI(例: 設定検査結果の取得)Action名は `要API Explorer確認`(product code `sas`)。

問題例:

- Security Centerが免费版のみで、設定検査・ベースラインを活用していない。
- 設定リスクが大量に検出されたまま放置(owner/期限なし)。

### CONFIG-01: Cloud Config(配置审计)

確認すること:

- Configレコーダ/ルールが有効か、リソース設定の継続評価ができているか(`ListConfigRules`)。
- RD環境では**アカウントグループ(account group)**で複数アカウントを集約コンプライアンス評価しているか(`ListAggregators`、`GetAggregateConfigRuleSummaryByRiskLevel`)。
- **コンプライアンスパック**(等保2.0/MLPS、CISなど)の適用と非準拠の運用。
- 非準拠リソースのowner到達、修復、例外管理。

問題例:

- Cloud Config未使用で、設定の継続的コンプライアンス保証がない。
- 等保2.0対象なのにコンプライアンスパック未適用。
- 非準拠が大量に残り、誰も対応していない。

---

## 暗号化・鍵管理 (prefix: `KMS-`, `DATA-`)

### KMS-01: KMS

確認すること:

- CMK(顾客主密钥)の棚卸し、用途、鍵ポリシー/権限。
- **鍵ローテーション**(KMSは新バージョンを生成する非破壊ローテーション。旧バージョンは復号用に残る)。自動ローテーションの有無と周期。
- サービスキー vs CMK vs ソフトウェア/ハードウェア保護鍵の使い分け。
- Secrets管理(Secrets Manager相当)でAK/パスワードをハードコードせず管理しているか。

### DATA-01: 保管時暗号化

確認すること(外部公開とは別に、暗号化観点):

- **ディスク(云盘)暗号化**: システム/データディスク、スナップショットの暗号化。
- **OSSサーバー側暗号化**(SSE。`GetBucketEncryption`)。KMS管理鍵かOSS管理鍵か。
- **RDS**: TDE(透明数据加密)とディスク暗号化。バックアップの暗号化。
- 規制(等保2.0等)が要求する暗号化要件との突合。

問題例:

- 機微データを扱うディスク/バケット/DBが未暗号化。
- バックアップ・スナップショットが未暗号化。

---

## ネットワーク posture (prefix: `NET-`)

外部公開そのものは `external-exposure.md`。ここではネットワーク設計・防御の観点。

確認すること:

- VPCセグメンテーション(本番/非本番/管理の分離、サブネット設計)。
- 既定の安全组(default security group)の状態と利用。
- NATゲートウェイ/ルートテーブルの設計、不要な外向き経路。
- **Cloud Firewall(云防火墙)**: 有効か、東西/南北トラフィック制御、ログ。
- **WAF**: 公開Webアプリの保護。
- **Anti-DDoS**: 重要公開資産の保護(Basic/Pro/Premium)。
- フローログ(VPC Flow Log)の取得とSLS集約。

問題例:

- 本番と管理が同一VPC/サブネットで境界がない。
- 公開WebがWAF/Anti-DDoS未保護。
- 外向きトラフィックが無制限で、データ持ち出し経路が広い。

---

## コンピュート (prefix: `NET-`/`DATA-`/`OPS-` に応じて)

確認すること:

- **ECSメタデータ**: セキュリティ強化モード(加固模式、トークン必須=IMDSv2相当)が有効か。通常モードはSSRFでメタデータ/一時認証情報を抜かれるリスク。
- インスタンスRAMロールの利用とスコープ(過剰権限ロールのアタッチ)。
- イメージ(自定义镜像)の出所・共有設定(外部公開は `external-exposure.md`)。
- ACK(Kubernetes): APIサーバー公開、RBAC、ノード/Podセキュリティ(詳細は外部公開+別途)。

---

## 運用・ベストプラクティス (prefix: `OPS-`)

確認すること:

- **タグ/リソースグループ**: owner・環境・コストセンターのタグ付け、リソースグループによる整理。
- **CloudMonitor(云监控)**: 重要メトリクスのアラート、通知到達。
- **可用性/DR**: マルチAZ、バックアップ、復旧手順とテスト。
- 命名規約、ドキュメント、runbook。
- IaC管理(Terraform/ROS)と手動変更のdrift。

---

## China / International の主な差分(評価時の注意)

- **Region/エンドポイント**: `cn-*`(中国)と国際region(`ap-southeast-1` 等)で利用可能サービス・エンドポイントが異なる。証跡のpartitionを明記する。
- **準拠フレーム**: 中国は等保2.0(MLPS)・ICP備案の文脈。国際はISO/SOC/PCI/GDPR等。Expected stateの根拠を取り違えない。
- **サービス可用性**: 一部サービス/機能はpartitionで提供差がある。「未有効」か「未提供」かを区別する(`EVIDENCE-*`)。
- **アカウント分離**: 中国サイトと国際サイトはアカウントが別。RD/統制も別管理になり得る。

## 出力時の判断基準

severityは `finding-taxonomy.md` に従う。特に次はHigh以上を検討する。

- 外部公開(OSS public、安全组 `0.0.0.0/0` の機微ポート、internet向けDB、public ACK API server 等)。
- root AccessKeyの存在・使用。
- ActionTrail/Cloud Config/Security Centerの広範な無効化、または監査ログ基盤の改変可能性。
- 管理アカウントや全folderに効くControl Policy/権限が証跡なしに運用されている。
- 暗号化されていない機微データ資産が外部到達可能。
