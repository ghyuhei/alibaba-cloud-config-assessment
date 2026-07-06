# Alibaba Cloud 設定評価 Skill

Alibaba Cloud (阿里云 / Aliyun) のアカウント設定を、**セキュリティ・コスト効率・ベストプラクティス**の3観点で評価し、
最後に**対話型HTMLレポート**(ステータス・コメント入力可)を出力する Claude Code Skill。

エンタープライズ利用を前提とし、**外部公開(インターネット露出)を最優先のリスク**として扱う。
読み取り専用が既定で、設定変更は一切行わない。マルチアカウント(Resource Directory / 资源目录)に対応する。

---

## インストール

```bash
# Claude Code のスキルとして使う(推奨): スキルディレクトリ配下に置く
git clone https://github.com/ghyuhei/alibaba-cloud-config-assessment.git \
  ~/.claude/skills/alibaba-cloud-config-assessment
```

`~/.claude/skills/` 配下に置くと Claude Code が自動認識する(`SKILL.md` の `when_to_use` で起動)。
補助スクリプトは **Python 3.9+ 標準ライブラリのみ**で追加インストール不要。動作確認は `python3 scripts/selftest.py`。

> セキュリティ注記: このリポジトリには実アカウントの値は含まれない(generic guidance + scripts + プレースホルダの example のみ)。実運用で生成する証跡(`raw/`)・`findings.json`・未マスクHTMLは**コミットしない**(同梱の `.gitignore` で除外済み)。

## これは何をするか（価値）

- **外部公開の総点検**: OSS public ACL / Block Public Access、安全组の `0.0.0.0/0`、internet向けLB、RDS/Redis等のpublic接続+全許可ホワイトリスト、ACK public API server、公開イメージ/スナップショットなどを横断で検出。
- **アイデンティティ統制**: IMSの直接証跡でroot MFA/root AccessKey、RAMユーザーのMFA被覆・AK衛生、Security Preference、パスワードポリシー、過剰権限、Resource Directory / Control Policy、委任管理を評価。
- **監査・検知**: ActionTrail(マルチアカウントtrail)、Cloud Config(等保2.0/CIS、アカウントグループ集約)、Security Center CSPM(云平台配置检查)。
- **暗号化**: KMS鍵ローテーション、ディスク/OSS/RDSの暗号化。
- **コスト効率**: アイドルEIP/ディスク/SLB、停止課金、スナップショット、Savings Plan/RI、OSSストレージクラス、SLS保持、予算/タグ配賦。削減額は月額・年換算で経営報告に載せられる形にする。
- **成果物**: 各findingを `Current/Expected/Gap/Risk/BusinessImpact/PriorityReason/Remediation/Validation` で出し、**追跡可能なHTMLレポート**(ステータス・コメント・owner、JSON書き出し/読込、公開用マスク、印刷/PDF)を生成。

構成は「決定論 + 解釈」の2段構え。**危険が明白なパターン**(公開OSS、`0.0.0.0/0`、公開DB、root AccessKey、admin×MFAなし、公開イメージ、監査欠落、証跡未取得)は `triage_findings.py` が**決定論的に必ず検出**し、到達性・意図・機微度など判断が要る部分をClaudeが証跡から評価して補完する。見落としやすい重大リスクが人/LLMの読み方に依存しない。

トリアージは単なるルール一致ではなく**到達可能性でseverityを補正する**: 安全组 `0.0.0.0/0` はアタッチ先の公網IP保有で昇格/降格し、DBの `0.0.0.0/0` ホワイトリストはエンドポイント種別(Internet/Intranet)とRedis免密で重み付けする。到達性の証跡が無い場合は**降格せず保守側(fail closed)**に倒す。CIでは `--fail-on critical|high` で終了コードゲートにできる。

### 自動トリアージが決定論的に検出するもの（`triage_findings.py`）

| 領域 | 検出（findingType） |
| --- | --- |
| 外部公開 | OSS `public-read-write`/`public-read`/匿名bucket policy(BPA優先順位を考慮)、安全组 `0.0.0.0/0`(公網IP保有インスタンスへのアタッチで昇格)、RDS/Redis `0.0.0.0/0` ホワイトリスト(エンドポイント種別+Redis免密で重み付け)、internet向けLB、公開/他アカウント共有カスタムイメージ、公網IP露出面インベントリ |
| アイデンティティ / CIEM | root AccessKey・root MFA未設定、`AdministratorAccess`×MFAなし(+長期AK)、未使用AK、弱パスワードポリシー・コンソールMFA未強制、**任意/ECS/外部からassume可能なロール(権限と突き合わせ)**、**ワイルドカード(`*:*`)カスタムポリシー**、**管理者/広範権限が付いたRAMグループ(全メンバーに波及)**、**管理者グループのメンバーで仮想MFA未バインド(グループ継承経路のAP-3)** |
| データ保護 | 未暗号化ディスク、RDS TDE無効、**KMS 鍵の削除予定/自動ローテーション無効**、公開バケットのバージョニング/アクセスログ欠如 |
| 監査・検知 | ActionTrail 欠落/組織trail不在/全リージョン非対応/部分イベント、**監査ログ配信先バケットの公開(Critical)**、Cloud Config ルール/集約なし |
| 統制 | Control Policy 未有効、委任管理不在、root実行 |
| attack path | AP-1(公開ECS→インスタンスロール→乗っ取り)、AP-2(公開LB→内部DB)、AP-3(漏えいAK→MFAなし→管理権限)、AP-5(公開OSS×監査欠落)、AP-8(管理/委任アカウント→RD全体)を `relatedTo` で相互リンク・自動エスカレーション |
| 網羅性 / コスト | coverageGaps → `EVIDENCE-*`(未取得を「問題なし」にしない)、アイドルEIP/ディスク/停止課金ECS → `COST-*` |

到達性・意図・機微度など判断が要る領域(ACK public API server、ACR public repo、API Gateway 無認証等、正式なread-only API名の確認が要るもの)は Claude が証跡+`references/` で評価して補完する。**確認できないAPIは `要API Explorer確認` と明記し、事実として断定しない。**

---

## 使い方（クイックスタート）

Claudeに自然文で依頼するだけでよい。例:

> 「このAlibaba Cloud(国際サイト、Resource Directory)をセキュリティ・コスト・ベストプラクティスで評価して、外部公開を最優先で見て、HTMLレポートにして」

Claudeは `alibaba-cloud-config-assessment` Skillを使い、次の流れで進める。

1. **分類と境界確認**: Artifact review か Live assessment か、partition(中国/国際)、scope(単一/Resource Directory)、対象region。
2. **証跡収集(読み取り専用)**: 承認後、`scripts/collect_evidence.py` または `references/evidence-commands.md` のコマンドで収集。
3. **自動トリアージ**: `scripts/triage_findings.py` が収集済み証跡から**本当に危険なパターンを決定論的に一発抽出**する(公開OSS、`0.0.0.0/0`、公開DB、root AccessKey、監査欠落など。完全オフライン)。
4. **差分評価**: トリアージ結果を起点に、`references/` の評価軸で `Current/Expected/Gap/Risk/Remediation/Validation` を確定・補完。
5. **HTML出力**: `findings.json` を `scripts/render_report.py` で対話型HTMLにする。

### 補助スクリプトを手動で動かす場合

```bash
SKILL=~/.claude/skills/alibaba-cloud-config-assessment

# 1) 収集計画の確認（ネットワークにアクセスしない）
python3 "$SKILL/scripts/collect_evidence.py" \
  --profile ro --partition international \
  --regions ap-southeast-1,cn-hangzhou \
  --include-rd-members --out ./alicloud-evidence --dry-run

# 2) 承認後の収集（Describe/List/Get/Query/Head のみ実行）
python3 "$SKILL/scripts/collect_evidence.py" \
  --profile ro --partition international \
  --regions ap-southeast-1,cn-hangzhou \
  --include-rd-members --include-ram-user-detail --out ./alicloud-evidence

# 3) 収集済み証跡から危険パターンを自動トリアージ（完全オフライン。ネットワーク不要）
#    公開OSS / 0.0.0.0/0 / 公開DB / root AK / 監査欠落 / coverage gap を findings.json に一発抽出
python3 "$SKILL/scripts/triage_findings.py" ./alicloud-evidence -o findings.json

# 4) findings.json から HTML レポートを生成
python3 "$SKILL/scripts/render_report.py" findings.json -o alicloud-assessment-$(date +%Y%m%d).html

# 公開・外部提出用に機微情報をマスクして生成
python3 "$SKILL/scripts/render_report.py" findings.json --mask -o alicloud-assessment.public.html
```

### サンプルで動作確認

```bash
python3 "$SKILL/scripts/render_report.py" "$SKILL/examples/findings.example.json" -o /tmp/sample.html
# /tmp/sample.html をブラウザで開く（完全オフライン）
```

---

## 前提条件

- **Alibaba Cloud CLI (`aliyun`)**: [インストール](https://www.alibabacloud.com/help/en/cli/quickly-start-using-alibaba-cloud-cli)。`aliyun configure --profile ro` で読み取り専用RAMユーザーのプロファイルを作成し、既定regionを設定しておく。
- **OSSを収集する場合は `ossutil` 2.2.1以上・3.0未満**(任意): 管理アカウントは既存のossutil設定、メンバーアカウント(`--rd-assess-members`)はAssumeRoleの一時資格情報を公式の `OSS_ACCESS_KEY_ID` / `OSS_ACCESS_KEY_SECRET` / `OSS_SESSION_TOKEN` 環境変数で渡す。`--include-oss` で版を検証し、ACL、bucket policy、アカウント/バケットのBlock Public Access、暗号化、ログ、versioning、lifecycleまで取得する。
- **Python 3.9+**: 補助スクリプトは標準ライブラリのみ。追加インストール不要。
- **権限**: 下記の読み取り専用RAM権限。

### 推奨する読み取り専用RAM権限

人間ではなく**評価専用のRAMユーザー/ロール**を用意し、最小権限の読み取りだけを与える。最も簡単なのはシステムポリシー **`ReadOnlyAccess`** の付与(全サービスの読み取り)。
さらに絞るなら、対象サービスの `Aliyun*ReadOnlyAccess`(例: `AliyunECSReadOnlyAccess`, `AliyunVPCReadOnlyAccess`, `AliyunRDSReadOnlyAccess`, `AliyunOSSReadOnlyAccess`, `AliyunRAMReadOnlyAccess`, `AliyunActionTrailReadOnlyAccess`, `AliyunYundunSASReadOnlyAccess`(Security Center), `AliyunConfigReadOnlyAccess`, `AliyunResourceDirectoryReadOnlyAccess` 等)を組み合わせる。
※ ポリシー名はpartition・時期で差があるため、付与前にRAMコンソール/API Explorerで正式名を確認すること。

- 評価用ユーザーには**AccessKeyのみ**(コンソールログオン不要)、または短期STS/ロールを推奨。
- root AccessKeyは使わない。
- Resource Directory全体を評価するなら、**管理アカウントまたは委任管理アカウント**の読み取り権限が必要。

---

## マルチアカウント（Resource Directory / 资源目录）

Resource Directoryが有効な環境では、Claudeは次を区別して評価する。

- **管理アカウント vs メンバーアカウント**の視点。管理アカウントの常用は避けるべき。
- **Control Policy(访问控制策略)**: 権限の上限(境界)。folderに付けると配下に継承。権限付与ではない。**機能が有効か**(`GetControlPolicyEnablementStatus`)と**どこに付いているか**(`ListControlPolicyAttachmentsForTarget`)まで見る。
- **委任管理(delegated admin)**: ActionTrail / Cloud Config / Security Center をセキュリティ/監査アカウントへ委任しているか(`ListDelegatedAdministrators`)。
- **集約**: ActionTrailのマルチアカウントtrail、Cloud Configのアカウントグループ(account group)による集約コンプライアンス。

### 全アカウントの実設定を評価する（`--rd-assess-members`）

`--include-rd-members` は**RDの構造**(メンバー一覧・folder・Control Policy・委任・集約)を収集する。
**各メンバーの実際のセキュリティ設定**(外部公開・RAM・暗号化など)まで評価するには `--rd-assess-members` を使う。

```bash
# 管理/委任アカウントの読み取り認証で、全メンバーをAssumeRoleして横断収集
python3 "$SKILL/scripts/collect_evidence.py" \
  --profile mgmt-ro --partition international --all-regions \
  --rd-assess-members --assume-role-name ReadOnlyAuditRole \
  --include-oss --out ./alicloud-evidence
```

- 各メンバーに `sts AssumeRole` し、`raw/accounts/<uid>/` 配下に読み取り専用で収集する。**AssumeRoleは認証であり、収集する各APIは引き続き読み取り専用に限定**される。`--include-oss` では、検証済みの一時資格情報をossutil 2.xの公式 `OSS_*` 環境変数へ渡し、OSSもメンバーごとに収集する。収集不能時はcoverage gapとなり、全アカウントを収集できた場合だけOSS公開バケットの横断評価を完了扱いにできる。
- 一時認証情報は**環境変数経由**で渡し、コマンドラインにもディスクにも残さない(AssumeRole応答は保存時にマスク)。
- AssumeRole先の identity を**毎回検証**し、想定アカウントに解決しない場合はデータ誤帰属を避けてスキップ+coverage gap化する。
- 評価できなかったメンバー(AssumeRole失敗・権限不足)は `coverageGaps` に記録され、**「問題なし」とは扱わない**。`manifest.json` の `memberAccounts[]` に各アカウントの結果が出る。
- コスト候補(`cost-candidates.json`)は、アイドルEIP、未アタッチディスク、停止中でも課金対象のECSを、管理/現在アカウントだけでなく評価済みメンバーの `raw/accounts/<uid>/` からも `byScope` / `byRegion` に横断集計する。

**必要なRBAC**: 管理アカウントまたは委任管理アカウントの**読み取り権限** + 各メンバーに assume できる**読み取り専用ロール**。RD内で**作成**したアカウントには既定で `ResourceDirectoryAccountAccessRole`(管理アカウントから assume 可、ただしAdministratorAccess)が存在するが、**評価には最小権限の読み取り専用ロールを各アカウントへ展開し `--assume-role-name` で指定することを推奨**する。**招待**で参加したアカウントには既定ロールが無いため、読み取りロールの用意が必要。

その読み取りロールは [`deploy/`](deploy/) に用意してある(Terraform / 信頼ポリシーJSON + 展開手順)。各メンバーに適用すれば、評価専用の最小権限ロールがワンステップで整う。

レポート側では各findingに `account` を付ければ、アカウントのタグ・絞り込み・件数集計ができる(「HTMLレポートの使い方」参照)。

---

## HTMLレポートの使い方

`render_report.py` が生成するHTMLは**単一ファイル・完全オフライン**(外部CDN/フォント/解析/ネットワークを一切呼ばない)。ブラウザで開くだけ。

- **ダッシュボード**: severity別・ステータス別の件数、**カバレッジバナー**(マルチアカウントで未評価があると先頭に警告)、**外部公開バナー**(最優先)、**コスト削減バナー**(各findingの `estimatedMonthlySavings` を合算した「推定削減額/月」と年換算)、対応進捗。
- **finding単位の入力**:
  - **ステータス**: 未対応 / トリアージ中 / 対応中 / リスク受容 / 対応済み / 対象外。
  - **コメント / 対応メモ**、**Owner上書き**。
- **保存と共有**:
  - 入力はブラウザの **localStorage に自動保存**(report id 単位)。
  - **「レビュー状態を保存 (JSON)」**: ステータス・コメントをJSONで書き出し(チーム共有・Git管理・再取り込み用)。
  - **「レビュー状態を読込 (JSON)」**: 保存したJSONを取り込み。
  - **「注釈付きHTMLを保存」**: 現在の入力を埋め込んだ共有用HTMLを書き出し(メール添付等。受け取った人も編集可)。
  - **「CSVエクスポート」**: 全findingをCSVで書き出し(Excel/チケット連携)。**数式インジェクション対策済み**(`=`/`+`/`-`/`@` 始まりのセルを無害化)。マスクON時はマスク済みで出力。
- **finding単位のアクション**: **Markdownコピー**(チケット/Slack貼り付け用)、**リンクをコピー**(`#f-<id>` 直リンク。URLを開くと該当findingへスクロール)。
- **複合リスク / attack path**: `relatedTo` を持つfindingは関連findingへの相互リンクを表示(外部公開×過剰権限などの組み合わせを追跡)。
- **フィルタ/並び替え**: severity、pillar、**アカウント**(マルチアカウント時のみ表示)、ステータス、外部公開のみ、**「要対応のみ」(Critical/High×未着手)**、**条件クリア**、検索、並び替え(severity/ステータス/ID)。
- **マルチアカウント(Resource Directory)**: findingに `account` を付けると、アカウントのタグ表示・アカウント絞り込み・対象アカウント数の集計ができる(Wiz風のアカウント横断ビュー)。アカウントUIDはマスク対象。
- **横断サマリ(影響アカウント数)**: findingに `findingType`(安定slug)を付けると、同一設定不備を複数アカウントでまとめ「この設定はNアカウントに影響」をダッシュボードに表示。クリックで該当findingを絞り込み(広く効く是正を優先するため)。
- **Pillar内訳**: セキュリティ/コスト/ベストプラクティスの件数をダッシュボードに表示。
- **公開用マスク**: 公網IP/AccessKey/UID/メールを表示上マスク(真の秘匿は `--mask`)。
- **印刷 / PDF**: 印刷用CSSで操作UIを隠し、全findingを展開。

### 機微情報の扱い（重要）

- HTMLの**「公開用マスク」は表示上のマスク**であり、HTMLファイル内には元データが残る。
- **真に秘匿して外部提出する場合は、`render_report.py --mask` で生成**する(埋め込み前にデータを実際に伏字化する)。
- 証跡(`raw/`)・`findings.json` にはアカウントUID・AccessKey・IP・リソースID等が含まれ得る。保管・共有時に注意。
- `raw/` 証跡・`findings.json`・未マスクHTMLは**バージョン管理(git)にコミットしない**。`.gitignore` で除外し、保管場所のアクセスを制限する。

#### マスクの対象と非対象（正確な契約）

外部提出時の意図に沿うよう、**外部に紐づく識別子だけ**を伏字化し、**所見そのもの**は残す。表示トグルと `--mask` は同一ロジック（selftestでparity検証済み）。

| 区分 | 対象 | 例 |
| --- | --- | --- |
| **マスクする** | 長期AccessKey ID / STS一時キーID | `LTAI…`→`LTAI****`, `STS.…`→`STS.****` |
| | アカウントUID (16–20桁) | `1234****3456` |
| | **公網(グローバル到達)IPv4/IPv6** = EIP/公網IP | `47.88.1.1`→`x.x.x.x`, `2400:…`→`xx:xx::xx` |
| | メールアドレス | `****@****` |
| **あえて残す** | `0.0.0.0/0` / `::/0`（**外部公開の所見そのもの**） | 伏字化すると最重要シグナルが消えるため |
| | 非到達アドレス: private(10/172.16/192.168), loopback, link-local, CGNAT, 文書用レンジ | 外部に紐づかず、内部topologyは所見の文脈 |

> 注: AccessKey **Secret** は固定prefixがなく正規表現で狙えない。読み取り専用の証跡には本来含まれない（`ListAccessKeys` はSecretを返さない）が、貼り付け等で混入させないこと。内部IP/ホスト名まで秘匿する社内規程がある場合は、提出前に別途確認すること。

---

## ファイル構成

```
alibaba-cloud-config-assessment/
├── SKILL.md                     # Skill本体(Claudeへの指示・絶対ルール・評価フロー)
├── README.md                    # このファイル(人間向け)
├── references/
│   ├── assessment-model.md      # 3観点×ドメインの評価軸(RAM/RD/監査/CSPM/KMS/ネットワーク)
│   ├── external-exposure.md     # 外部公開ベクタ総点検(最優先)
│   ├── attack-paths.md          # 複合リスク(toxic combination)/attack pathとseverityエスカレーション
│   ├── cost-optimization.md     # コスト最適化の検出・影響・検証
│   ├── evidence-commands.md     # 読み取り専用 aliyun/ossutil コマンド
│   ├── finding-taxonomy.md      # finding ID/severity/confidence/アンチパターン
│   ├── findings-schema.md       # findings.json スキーマ(評価→レンダラの契約)
│   ├── report-template.md       # 日本語ナラティブ・テンプレートとマスキング規則
│   └── source-map.md            # 公式ドキュメントのアンカー
├── scripts/
│   ├── collect_evidence.py      # 読み取り専用証跡コレクタ(--dry-run/マルチアカウント対応)
│   ├── triage_findings.py       # 証跡→危険パターン自動トリアージ(オフライン。findings.jsonを出力)
│   ├── render_report.py         # findings.json → 対話型HTML(標準ライブラリのみ)
│   └── selftest.py              # オフライン自己テスト
├── deploy/                      # クロスアカウント読み取りロール(Terraform/JSON + 手順)
│   ├── assessment-role.tf
│   ├── trust-policy.json
│   └── README.md
└── examples/
    └── findings.example.json    # サンプル(レンダラの動作確認用)
```

---

## 安全性の保証

- **読み取り専用**: コレクタは `Describe/List/Get/Query/Head` 以外のActionを拒否する(レジストリを起動時に検証)。ossutilは読み取りサブコマンドのみ。設定変更・削除は行わない。
- **決定論的なCLI出力**: `aliyun` 呼び出しは `--output json` を強制する。空stdout・非JSON・一般APIエラー・timeout・CLI欠落は `coverageGaps` に記録し、評価不能として扱う(失敗や空応答を「問題なし」と誤読しない)。Enterprise/CIでは `--fail-on-coverage-gap` を付けると証跡保存後に終了コード2となる。
- **オフライントリアージ**: `triage_findings.py` は証跡ディレクトリのファイルしか読まない。ネットワーク・クラウドAPIには一切アクセスせず、出力は `render_report.py --strict` を警告ゼロで通る契約(selftestで担保)。
- **オフラインHTML**: レポートは外部リソースを一切読み込まない。`<meta>` の Content-Security-Policy でネットワーク送信を抑止し、実行スクリプトは生成時のSHA-256 hashだけを許可する。
- **XSS安全**: finding文字列はJSONとして `<script type=application/json>` に埋め込み(`<`,`>`,`&` をエスケープ)、描画は `textContent` のみ。`innerHTML` は使わない。
- **資格情報**: コレクタはCLIプロファイル経由で認証し、AccessKeyをコマンドラインに渡さず、ログにも出さない。
- **OSS証跡の帰属注意**: 管理アカウントのOSS収集は `ossutil` の独立設定を参照し得るため、`raw/oss/_aliyun-caller-before-ossutil.json` とossutil設定を照合する。メンバーはidentity検証済みAssumeRoleセッションを公式 `OSS_*` 環境変数で渡し、資格情報を引数・ディスクへ出さない。

### テスト

```bash
python3 "$SKILL/scripts/selftest.py"     # オフライン回帰テスト(描画・マスク・読み取り専用強制など)
```

---

## トラブルシュート

| 症状 | 対処 |
| --- | --- |
| `aliyun: command not found` | Alibaba Cloud CLIを導入し、`aliyun configure` でプロファイル作成。 |
| `Forbidden.RAM` / `NoPermission` | 評価用RAMに読み取り権限が不足。`EVIDENCE-*` finding として扱われる(「問題なし」ではない)。 |
| `non-json-output` coverage gap | `aliyun` がJSON以外を返した。コレクタは `--output json` を付けるが、CLI/ラッパー/環境設定を確認し再実行。 |
| `empty-json-output` / `api-error` coverage gap | 応答が空、またはAPIが失敗したため評価不能。`errors.json` と該当raw記録のstderrを確認し、権限・region・サービス有効化・一時障害を解消して再実行。 |
| `InvalidRegionId` / エンドポイント解決失敗 | partition(中国/国際)とregionを確認。当該regionでサービス未提供の可能性。 |
| OSSのpolicy/BPAがcoverage gapになる | ossutil 2.xと `oss:GetBucketPolicy` / `oss:GetPublicAccessBlock` / `oss:GetBucketPublicAccessBlock` 権限を確認する。管理アカウントではossutilの認証アカウントも照合する。 |
| Action名が見つからない | CLIメタデータ未対応 or 名称差。API Explorer(`api.alibabacloud.com` / `api.aliyun.com`)で正式名を確認。 |
| レポートのレビュー入力が消えた | localStorageはブラウザ/プロファイル単位。共有・恒久保存は「JSON保存」か「注釈付きHTML保存」を使う。 |

---

## 注記

- 一部のAPI Action名は時期・partitionで差があるため、`references/evidence-commands.md` では未確認のものを `要API Explorer確認` と明記している。Claudeは確認できない事項を事実として断定しない。
- 準拠フレーム(等保2.0/MLPS、CIS、PCI、ISO等)は対象組織の版・適用範囲に合わせて確認すること。
- 公式ドキュメントのアンカーは `references/source-map.md`(Last reviewed 記載)。
- **ネイティブ機能との差分(誠実な立ち位置)**: 個々の検出の多くは Cloud Config マネージドルール / Security Center CSPM と重複する。本ツールの実質的な価値は「ネイティブ未有効でも read-only で動く」「ネイティブが整っているか自体を監査する」「オフライン証跡付きレポート」にある。事実確認付きの詳細比較は [`docs/native-feature-comparison.html`](docs/native-feature-comparison.html)。

---

## プロジェクト情報

- **バージョン**: 1.6.0(変更履歴は [`CHANGELOG.md`](CHANGELOG.md))。スクリプトは `--version` 対応。
- **ライセンス**: MIT([`LICENSE`](LICENSE))。
- **セキュリティ姿勢・脆弱性報告**: [`SECURITY.md`](SECURITY.md)(読み取り専用・オフライン・XSS/CSV対策・マスク仕様)。
- **貢献・設計上の不変条件**: [`CONTRIBUTING.md`](CONTRIBUTING.md)(標準ライブラリのみ/読み取り専用/オフラインHTML/マスクparity/スキーマ同期)。
- **品質ゲート**: `python3 scripts/selftest.py`(オフライン回帰テスト一式)、`render_report.py --strict`、`collect_evidence.py --fail-on-coverage-gap`、CI(ruff/bandit/py3.9–3.14/node/jsdom/Terraform fmt/init/validate)。
