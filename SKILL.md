---
name: alibaba-cloud-config-assessment
description: >-
  Alibaba Cloud (阿里云 / Aliyun) の現状設定を証跡化し、セキュリティ・コスト効率・ベストプラクティスの3観点で
  あるべき設定との差分を評価するSkill。RAM、Resource Directory/Control Policy、OSS、ECS/VPC/安全组、SLB/ALB、
  RDS/Redis、ActionTrail、Cloud Config、Security Center(CSPM)、KMS、課金を対象にし、特に外部公開
  (公网公開 / public ACL / 0.0.0.0/0) を最優先で点検する。最後に対話可能なHTMLレポート (ステータス・コメント入力可) を出力する。
when_to_use: >-
  Alibaba Cloud / 阿里云 / Aliyun のアカウント設定レビュー、セキュリティ評価、外部公開点検、コスト最適化、
  マルチアカウント(Resource Directory)統制、CSPM、等保2.0(MLPS)/CIS準拠確認、Well-Architectedレビュー、
  HTML評価レポート作成を依頼されたとき。
effort: high
---

# Alibaba Cloud 設定評価 Skill

Alibaba Cloud (阿里云 / Aliyun) のアカウント設定を、**セキュリティ**・**コスト効率**・**ベストプラクティス**の3観点で評価する。
単なる「ベストプラクティス一覧」ではなく、**現状(Current)・あるべき設定(Expected)・差分(Gap)・リスク・実害・改善順序**まで出す。
このSkillはエンタープライズ利用を前提とし、**外部公開(インターネット露出)を最優先のリスク**として扱う。

評価が終わったら、`findings.json` を作り、`scripts/render_report.py` で**単一ファイルの対話型HTMLレポート**を出力する。
HTMLレポートは各findingに**対応ステータス**と**コメント**を入力でき、ローカル保存/JSON書き出し/公開用マスクができる。

## 絶対ルール

- 既定は**読み取り専用評価**。設定変更、削除、`oss cp`/`rm`、RAM変更、修復系API実行は、ユーザーが明示依頼しない限り**絶対に行わない**。CLIの書き込み系verb (`Create*`/`Delete*`/`Modify*`/`Set*`/`Update*`/`Put*`/`Add*`/`Remove*`/`Attach*`/`Detach*`/`Authorize*`/`Revoke*`/`Enable*`/`Disable*`/`Start*`/`Stop*`/`Reset*`) は実行しない。
- `aliyun` / `ossutil` / クラウドAPI / ネットワーク / package install / ラッパースクリプト実行は、**実行前に**「対象profile、対象アカウント(UID)/Resource Directory、partition(中国 `aliyun.com` か国際 `alibabacloud.com` か)、対象region、実行する読み取り専用Action種別、保存先、想定される機微情報」を短く説明し、ユーザー承認を得る。
- 次は機微情報として扱う: アカウントUID、AccessKey ID/Secret (`LTAI...`)、RAMユーザー名/ログオン名、メールアドレス、公網IP/EIP、ドメイン、リソースID、内部命名、SLS/OSSのパス。最終報告では必要最小限にし、公開用にはマスキングする(HTMLレポートの「公開用マスク」または `--mask` を使う)。
- サブエージェントはユーザーが明示しない限り使わない。
- 不明点を推測で埋めない。**証跡で確認できた事実・Alibaba Cloud公式仕様・こちらの推論**を明確に分ける。API/Action名が確定できない場合は `要API Explorer確認` と明記する。
- 権限不足 (`Forbidden.RAM` / `NoPermission`)、partition違い、region違い、CLI機能不足で評価できない領域は握りつぶさず、`EVIDENCE-*` finding として扱う。**権限不足を「問題なし」と読み替えない。**
- 各findingは必ず `Current / Expected / Gap / Risk / Remediation / Validation` の形に落とす(`references/finding-taxonomy.md`)。
- **外部公開は最優先**。OSSのpublic ACL/policy、安全组の `0.0.0.0/0`、internet向けLB、RDS/Redis等のpublic接続+`0.0.0.0/0`ホワイトリスト、ACK public API server、公開イメージ/スナップショットは、検知したら必ず先頭で報告する。

## まず分類する

ユーザー依頼を次のどれかに分類する。

- **Artifact review**: Terraform (alicloud provider) / ROS テンプレート / Config export / 設計書などローカル成果物だけで評価する。
- **Read-only live assessment**: 読み取り専用のRAM認証情報 (`Aliyun*ReadOnlyAccess` 等) で `aliyun`/`ossutil` から証跡を集める。
- **Delta review**: 以前のレポートや差分だけを再評価する。
- **Remediation planning**: 設定変更は実行せず、修正順序・影響範囲(blast radius)・検証手順を作る。

あわせて次の2軸を必ず固定する。

- **Partition**: 中国サイト(`cn-*` region、`aliyun.com`、ICP/等保2.0の文脈)か、国際サイト(`alibabacloud.com`、`ap-southeast-1` 等)か。利用可能サービス・エンドポイント・準拠フレームが変わる。
- **Scope**: 単一アカウントか、Resource Directory(资源目录、マルチアカウント)か。RDなら管理アカウント/委任管理(delegated admin)/メンバーアカウントの視点を混同しない。

情報が不足しても作業を止めない。まず利用可能な成果物を読む。live assessmentが必要なときだけ、profile/partition/region/scopeを確認する。

## 評価の流れ

1. **境界を固定する** — 対象アカウント/RD、partition、対象region、scope、出力形式、公開/内部利用の別を確認する。
2. **証跡を集める** — Artifact reviewなら該当ファイルを読む。live assessmentなら `scripts/collect_evidence.py`(まず `--dry-run`)または `references/evidence-commands.md` の読み取り専用コマンドを使う。**Resource Directory全体を評価するなら `--rd-assess-members`**(管理/委任アカウントの読み取り認証で全メンバーをAssumeRoleし `raw/accounts/<uid>/` に横断収集)。各findingには `account` を付ける。失敗したAPIは「権限不足」「サービス未有効」「region違い」「partition違い」「CLI未対応」を分けて記録する。
3. **あるべき設定を固定する** — 優先順位は、ユーザー/組織の明示要件・規制(等保2.0/PCI/ISO等)→ 既存IaC/設計 → Alibaba Cloud公式仕様 → Alibaba Cloud Well-Architected / CIS / セキュリティベストプラクティス → 運用成熟度。未確定ならfindingではなく `Assumption` か `EVIDENCE-*` にし、`Confidence` を下げる。
4. **構造を描く** — RAM(root/ユーザー/AK/MFA/policy)、Resource Directory(folder/Control Policy/委任管理)、ネットワーク(VPC/安全组/EIP/LB)、データ(OSS/RDS/Redis/KMS)、監査(ActionTrail/SLS/Cloud Config)、検知(Security Center)。
5. **自動トリアージを先に走らせる** — 収集済み証跡に対し **必ず最初に** `scripts/triage_findings.py` を実行する(完全オフライン・読み取り専用。証跡ディレクトリのファイルしか読まない):

   ```bash
   python3 "${CLAUDE_SKILL_DIR}/scripts/triage_findings.py" ./alicloud-evidence-YYYYMMDD -o findings.json
   ```

   これが「本当にやばいリスク」を決定論的に `findings.json` へ出力する。単なるルール一致ではなく**到達可能性でseverityを補正する**: 安全组 `0.0.0.0/0` は、アタッチ先インスタンスの公網IP/EIP保有で昇格(公網到達=Critical)/降格し、ECSインベントリ未取得のときは降格せず基準を維持(fail closed)。RDS/Redisの `0.0.0.0/0` ホワイトリストはエンドポイント種別(Internet=Critical / Intranet=High)と Redis免密(`VpcAuthMode=Close`)で補正。あわせて OSS public ACL/匿名policy、root AccessKey / root MFA未設定、`AdministratorAccess`×MFAなし + 長期AK(AP-3)、公開カスタムイメージ(AP-7)、ActionTrail欠落、Control Policy未有効、TDE無効、そして coverageGaps由来の `EVIDENCE-*`(未取得を「問題なし」にしない)を出力する。CIゲート化するなら `--fail-on critical|high`(該当があれば終了コード2)。**自動トリアージの結果は起点であって完成ではない**: 到達性・意図・機微度を証跡で確認して severity を確定し、取りこぼし領域(下の「評価で特に見る論点」)を人手で補完する。自動生成findingを消すときは理由を明記する。
6. **差分を評価する** — `references/assessment-model.md`(全観点)、`references/external-exposure.md`(外部公開、最優先)、`references/cost-optimization.md`(コスト)を読む。findingの粒度・severity・confidenceは `references/finding-taxonomy.md` に合わせる。**複数の弱点が連鎖する経路は `references/attack-paths.md`(複合リスク/toxic combination)で評価し、`relatedTo` で繋いで連鎖severityに引き上げる。**
7. **報告する(HTML)** — `references/report-template.md` のナラティブを作りつつ、`references/findings-schema.md` に従って `findings.json` を仕上げる(トリアージ出力に人手評価分を追記・修正)。**マルチアカウントでは、各findingに `account` を付け、`evidence/accounts-index.json`(コレクタ出力)の `reportCoverageHint` から `coverage` ブロックを埋める**(未評価アカウントを先頭バナーに出して部分スキャンを完全と誤認させない。トリアージは自動で埋める)。その後:

   ```bash
   python3 "${CLAUDE_SKILL_DIR}/scripts/render_report.py" findings.json -o alibaba-cloud-assessment-YYYYMMDD.html
   ```

   生成されるHTMLは単一ファイル・完全オフライン(外部CDN/フォント/解析を一切呼ばない)で、各findingに**ステータス**(未対応/トリアージ中/対応中/リスク受容/対応済み/対象外)と**コメント**を入力できる。入力はブラウザのlocalStorageに自動保存され、JSON書き出し/読込、公開用マスク、印刷(PDF)に対応する。

## 評価で特に見る論点(3観点)

### セキュリティ(外部公開を最優先)

- **外部公開**: OSS public ACL/bucket policy、Block Public Access未設定、安全组の `0.0.0.0/0`(特に22/3389/3306/6379/5432/27017/1433/9200)、internet向けSLB/ALB/NLB、RDS/Redis/MongoDB/PolarDBのpublic接続+`0.0.0.0/0`ホワイトリスト、ACK public API server、API Gateway未認証、公開/越権共有のイメージ・スナップショット、ACR public repo。→ `external-exposure.md`。
- **アイデンティティ(RAM)**: rootアカウント/root AccessKeyの常用、長期AccessKeyの放置・未ローテーション・未使用、MFA(特に `AdministratorAccess` 付与ユーザーは2025-03-28以降MFA必須)、パスワードポリシー、Security Preference、ネットワークアクセス制御、ロールではなくユーザー多用、`Aliyun*FullAccess` の過剰付与。
- **マルチアカウント統制**: Resource Directory有効化、folder設計、Control Policy(権限境界。権限付与ではない)、委任管理(delegated admin)、管理アカウントの常用回避。
- **監査・ログ**: ActionTrail(単一+マルチアカウントtrail)、SLS/OSSへの配信、グローバル+リージョンイベント、ログ改変防止、保持期間。
- **検知(CSPM)**: Security Centerの版/カバレッジ、云平台配置检查、ベースライン、アラート運用。Cloud Configルール/コンプライアンスパック(等保2.0/CIS)とアカウントグループ集約。
- **暗号化**: KMS CMK・ローテーション、ディスク暗号化、OSSサーバー側暗号化、RDS TDE/ディスク暗号化。

### コスト効率

- アイドルEIP/NAT/SLB、未アタッチ・アイドルなディスク、孤立/過剰なスナップショット、停止中のsubscription ECSとPAYG標準停止(`KeepCharging`)、過剰スペック(CloudMonitor低使用率)、Savings Plan/予約インスタンス(RI)の適用率、OSSストレージクラス/ライフサイクル、SLS保持過多、公網帯域課金方式、予算/コスト異常、タグによるコスト配賦。→ `cost-optimization.md`。

### ベストプラクティス(Well-Architected)

- マルチAZ/DR、バックアップ、タグ運用とリソースグループ、CloudMonitor、命名・owner・ドキュメント、サービス境界の尊重(Control Policy・Cloud Config・Security Centerは変更経路が違う)。

## 補助スクリプト

live assessmentでユーザー承認がある場合だけ使う。承認前にコマンド計画(`--dry-run`)だけ見せる。

```bash
# 読み取り専用の収集計画を確認(ネットワークにアクセスしない)
python3 "${CLAUDE_SKILL_DIR}/scripts/collect_evidence.py" \
  --profile <ram-readonly-profile> --partition international \
  --regions ap-southeast-1,cn-hangzhou --out ./alicloud-evidence-YYYYMMDD --dry-run

# 承認後に証跡を取得(Describe/List/Get/Query/Head のみ実行)
python3 "${CLAUDE_SKILL_DIR}/scripts/collect_evidence.py" \
  --profile <ram-readonly-profile> --partition international \
  --regions ap-southeast-1,cn-hangzhou --out ./alicloud-evidence-YYYYMMDD

# Resource Directory全体(全メンバーをAssumeRoleで横断評価)
python3 "${CLAUDE_SKILL_DIR}/scripts/collect_evidence.py" \
  --profile <mgmt-readonly-profile> --partition international --all-regions \
  --rd-assess-members --assume-role-name <readonly-role> --out ./alicloud-evidence-YYYYMMDD
```

`triage_findings.py` は収集済み証跡ディレクトリだけを入力に、危険パターンを決定論的に `findings.json` へ抽出する(ネットワーク・クラウドAPIには一切触れない。承認不要のオフライン処理):

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/triage_findings.py" ./alicloud-evidence-YYYYMMDD -o findings.json
python3 "${CLAUDE_SKILL_DIR}/scripts/render_report.py" findings.json -o report.html
```

`collect_evidence.py` は読み取り専用verb(`Describe*`/`List*`/`Get*`/`Query*`/`Head*`)以外を拒否する。リスト系は3方式(PageNumber/Marker/NextToken)を自動でページングし全件マージする。大規模環境では `--include-rd-members` / `--include-oss-acl` / `--max-pages` / `--max-*` を、region未指定で全regionを見るなら `--all-regions` を使う。
**収集後は必ず `manifest.json` の `coverageGaps`・`advisories`・`assessedAccountId`/`assessedArn` と `README.txt` の `COVERAGE:` 行を見る。** page-limit / sg-attr-limit / no-regions / 権限不足などの未取得範囲は「問題なし」と読み替えず、`EVIDENCE-*` finding にする(外部公開・rootアカウント・監査に関わるならMedium以上)。`advisories` は root主账号での実行や partition/region不一致を警告する。`assessedAccountId` で**意図したアカウントを評価したか**必ず確認する(別アカウントを評価していないか)。
`render_report.py` は `findings.json` を入力に、外部依存ゼロの対話型HTMLを生成する(標準ライブラリのみ)。

## 参照ファイル

- `references/assessment-model.md` — 3観点 × ドメインの評価軸と合格基準。China/Intlの差分。
- `references/external-exposure.md` — 外部公開ベクタの総点検(最優先)。検知・あるべき状態・severity指針。
- `references/attack-paths.md` — 複合リスク(toxic combination)/attack pathの評価とseverityエスカレーション。`relatedTo` の使い方。
- `references/cost-optimization.md` — コスト最適化の検出・影響・検証・注意。
- `references/evidence-commands.md` — 読み取り専用 `aliyun`/`ossutil` コマンド、preflight、エンドポイント、失敗時の読み解き。
- `references/finding-taxonomy.md` — finding ID、severity、confidence、出力粒度、アンチパターン。
- `references/findings-schema.md` — `findings.json` のスキーマ(評価 → HTMLレンダラの契約)。
- `references/report-template.md` — 日本語ナラティブ・レポートテンプレートとマスキング規則。
- `references/source-map.md` — 前提にするAlibaba Cloud公式ドキュメント。
