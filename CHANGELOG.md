# Changelog

このプロジェクトのバージョニングは [Semantic Versioning](https://semver.org/lang/ja/) に準拠する。
`schemaVersion`(findings.json の契約)とツールバージョン(`__version__`)は別管理。

## [1.11.0] - 2026-07-07 — 管理者グループのMFA相関(AP-3 グループ継承経路)

### Added
- **管理者グループのメンバーで仮想MFA未バインドを検出**。従来 `admin-user-no-mfa` は
  ユーザーに**直接付与**された `AdministratorAccess` しか見ておらず、**グループ経由で
  管理者を継承するユーザー**のMFA欠如は盲点だった。コレクタは各グループの
  `ListUsersForGroup`(読み取り専用)も収集し、トリアージは管理者グループ(v1.10.0で検出)の
  メンバーを `ram/virtual-mfa-devices` と突き合わせ、仮想MFA未バインドのメンバーを
  **RAM High**(`admin-group-member-no-mfa`、group-admin 所見にリンク)として検出。
  MFAバインド済みメンバーは除外(誤検知なし)、広範グループ(非admin)では発火しない。
  仮想MFAの証跡ベースのため confidence=Medium(U2F/パスキーは ListVirtualMFADevices に
  現れない)。MFA相関ロジックを共有ヘルパ `_virtual_mfa_bound` に集約。回帰テスト3件追加
  (selftest 376→379 checks)。

## [1.10.0] - 2026-07-07 — RAM グループの権限波及検出(CIEM blast-radius)

### Added
- **RAM グループの管理者/広範権限検出**。コレクタは `--include-ram-user-detail` 時に
  各グループの `ListPoliciesForGroup`(読み取り専用、`--max-ram-groups`(既定200)、
  identifierガード、dry-run 計画にも明示)を展開。トリアージは
  `AdministratorAccess` が付いたグループを **RAM High**(全メンバーが管理者を継承)、
  広範な `*FullAccess` を **RAM Medium** として検出。ロールと同一の
  「AdministratorAccess=管理者 / *FullAccess=広範」判定を共有ヘルパ `_policies_privilege`
  に集約。scoped グループは誤検知しない。回帰テスト6件追加(selftest 370→376 checks)。
  - 狙い: グループはユーザー一覧から1段離れており棚卸し漏れしやすい。管理者権限が
    グループ経由で暗黙拡散する「blast-radius」を可視化する。

## [1.9.2] - 2026-07-07 — ActionTrail 解析の誤検知修正(TrailList ラッパー形状)

### Fixed
- **`DescribeTrails` が `{"TrailList": {"Trail": [...]}}` のラッパー形状を返した場合に、
  設定済みアカウントを「有効trailなし」と誤検知しうる問題を修正**。従来は
  `_as_list(TrailList) or _as_list(TrailList.Trail)` の順序評価により、ラッパーの
  dict 自体を Status を持たない偽の trail として1件包み込み、`actiontrail-missing`
  (High)+ AP-5 エスカレーションを誤って発火させる恐れがあった。`_as_list` の前に
  `Trail` をアンラップし、dict のみを trail として扱うよう修正。回帰テスト追加
  (selftest 369→370 checks)。売れる品質の要件である「狼少年を出さない」を担保。

## [1.9.1] - 2026-07-06 — 信頼ポリシー解析の盲点修正(Service: "*")

### Fixed
- **`Service: ["*"]` の信頼ポリシーが「任意プリンシパルからassume可能」として
  検出されない盲点を修正**。`_trust_principals` は `RAM:["*"]` / `Federated:["*"]` /
  `Principal:"*"` は開放境界として扱っていたが、`Service` 配下の裸の `"*"` を通常の
  サービスプリンシパルとして記録していたため、`role-assumable-by-anyone`(最大 Critical)
  の主力検出をすり抜けていた。`Service:"*"` も `anonymous` として扱うよう統一。
  回帰テストを追加(selftest 368→369 checks)。

## [1.9.0] - 2026-07-03 — RAM ロール権限分析(CIEM / attack path)

### Added
- **カスタムポリシーのワイルドカード管理者検出**: コレクタが `--include-ram-user-detail`
  時に各カスタムポリシーの `GetPolicy`(読み取り専用、`--max-custom-policies`、identifierガード)
  を収集。トリアージは `Action:*` かつ `Resource:*` の Allow を持つカスタムポリシーを
  「実質管理者権限(shadow admin)」として RAM High で検出(ポリシー名では分からない過剰権限)。

- **コレクタ: `ListRoles`(信頼ポリシー同梱)を常時収集**し、`--include-ram-user-detail`
  時に各ロールの `ListPoliciesForRole`(付与権限)を展開(`--max-ram-roles`、identifierガード)。
- **トリアージ: CIEM(entitlement)分析** — 信頼(誰がassume可能)× 権限(何ができる):
  - 任意プリンシパル(`Principal:*` / `RAM:["*"]`)からassume可能なロール → RAM High
    (付与ポリシーが管理者権限なら Critical)。
  - **ECS からassume可能かつ管理者/広範FullAccess のインスタンスロール → RAM High**。
    さらに**同一アカウントに公網到達可能なECS(reachable-public SG)が存在すると AP-1 として
    相互リンクし Critical へ自動エスカレーション**(公開ワークロード→ロール→乗っ取り)。
  - 現アカウント以外を信頼するロール(外部/クロスアカウント trust)→ RAM Medium(要確認)。
  - 信頼ポリシーは JSON文字列/dict 両対応、`Service`/`RAM`/`Federated`/`*` を解釈。

## [1.8.0] - 2026-07-03 — KMS 鍵ポスチャ(コレクタ + トリアージ)

### Added
- **コレクタ: CMKごとに `DescribeKey`(確認済・読み取り専用)を収集**。`ListKeys` は
  KeyId しか返さないため、ローテーション/KeyState が見えなかった。`_expand_kms_keys` は
  identifier ガード + `--max-kms-keys`(既定200)で境界化。dry-run 計画にも明示。
- **トリアージ: KMS 検出**:
  - 削除予定(`KeyState=PendingDeletion`)の CMK → KMS Medium(使用中なら暗号化データが
    復号不能になる恒久喪失リスク)。
  - 自動ローテーション無効の**対称・Aliyun_KMS由来** CMK → KMS Medium。EXTERNAL由来や
    非対称キー(ローテーション非対象)は誤検知しない。scope 単位で集約。

## [Unreleased] - トリアージ強化ラウンド(改善→Push反復)

### Added (収集済み証跡の追加活用)
- **カスタムイメージの他アカウント共有**(`IsSelfShared=true`)を EXPOSURE Medium で検出
  (public=High より狭いが、焼き込まれた資格情報/ソースが共有先に渡る=AP-7)。
- **ActionTrail の部分イベント捕捉**(`EventRW≠All`、フィールドが存在する場合のみ)を
  AUDIT Low で検出(Read または Write の一方が監査から漏れる)。

- **監査ログ配信先の公開 = Critical toxic combination**: 有効な ActionTrail が
  配信する OSS バケットが、detect_oss で公開判定されたバケットと一致する場合、
  「監査ログが第三者に読める(public-read-writeなら消去・改ざんも可)」を Critical で
  検出し、該当 OSS finding と相互リンク(AP-5の最悪形)。侵入者が自分のログを消せる。
- **ActionTrail 全リージョン非対応**(`TrailRegion≠All`、フィールドが存在する場合のみ)を
  Medium で検出(未監査regionを攻撃者が選ぶ穴)。フィールド不在の古い応答では発火しない。
- **Cloud Config 検知カバレッジ**: 読み取れた全リージョンでルール0件なら「設定
  コンプライアンス監視が未整備」を CONFIG Medium で検出(逸脱の継続検知が効かない)。
  最低1リージョンを実際に読めた場合のみ発火(未取得は coverage gap 扱いで clean-wash しない)。
  マルチアカウントでアカウントグループ(Aggregator)未構成なら CONFIG Medium。
- **未使用 AccessKey(アカウント診断metric)**: `GetAccountSecurityPracticeReport` の
  `SubUserWithUnusedAccessKey` から、未使用AKを持つRAMユーザーの存在を RAM Medium で
  検出。`--include-ram-user-detail` なしでも効く(鍵の年齢/ローテーションとは別軸のAP-3燃料)。
- **匿名書き込み可バケットのバージョニング欠如**: public-read-write かつ(BPA遮断なし)
  バケットで `get-bucket-versioning` が Status≠Enabled の場合、「匿名の上書き・削除から
  復旧できない」を DATA Medium で検出し、該当 EXPOSURE finding と相互リンク。
- **AP-2 レビューリンク**: 同一アカウントに internet向けLB と 公開/開放DB が併存する場合、
  SSRF/内部到達で刺さり得る経路として相互リンク+`要確認` note を付与(severityは上げない。
  バックエンド対応は証跡にないため誇張しない)。`_link` ヘルパで attack-path リンクを共通化。
- **エグゼクティブサマリの強化**: `topRisks` は**連鎖(toxic combination)している finding を
  優先**して先頭へ(最も到達の深いリスクを先に読ませる)。overview に複合リスク件数と
  「同一設定不備が最大Nアカウントに横断」を明示。`report.constraints` に coverageGaps 件数、
  中国partitionでは `expectedStateBasis` を等保2.0(MLPS)基調に切替。
- **公開バケットのアクセスログ欠如**: 公開バケットで `get-bucket-logging` が無効なら
  「持ち出しを追跡不能」を DATA Low で検出し EXPOSURE と相互リンク。OSS の
  バージョニング/ロギング判定を `_oss_public_hygiene` に集約。
- **堅牢性**: Alibaba が単一要素配列を bare string で返すケース(`PublicIpAddress.IpAddress`、
  `SecurityGroupIds.SecurityGroupId`)を `_str_list` で吸収。到達性補正が公網IP/安全组紐付けを
  取りこぼさない。単一ルールを bare object で返す安全组も処理(クラッシュしない)。

## [1.7.0] - 2026-07-03

### Added - 決定論的トリアージエンジン `scripts/triage_findings.py`
- 収集済み証跡(`raw/` + `manifest.json`)から「本当に危険なパターン」を
  **一発で** `findings.json`(schemaVersion 1.0)に自動抽出する。完全オフライン・
  標準ライブラリのみ・読み取り専用(証跡ディレクトリのファイル以外に触れない)。
  実行時は Critical/High を stderr に即時ランキング表示する。
- **到達可能性(reachability)でseverityを補正する**(`attack-paths.md` AP-1)。
  ルール単体ではなく「実際に公網から届くか」で判断する:
  - 安全组: `0.0.0.0/0`(`::/0` 含む)ingress を、まず全ポート(基準Critical)・
    機微ポート 22/3389/3306/5432/6379/27017/1433/9200/8080… (基準High/Critical)・
    Web 80/443のみ(Low=正常公開はノイズ化しない)・その他(Medium)に分類し、
    次に **アタッチ先インスタンスの公網IP/EIP保有で昇格/降格**する。公網IP保持
    インスタンスに付いていれば Critical へ昇格、公網IPなしなら降格、未アタッチが
    **証跡で確定**していれば更に降格。ECSインベントリが未取得のときは降格せず
    基準severityを維持(fail closed、confidence=Medium)。DescribeInstancesは
    無権限でも空を返すため、`DryRun` 権限プローブ成功時のみ空を信頼する。
  - RDS/Redis: IPホワイトリスト `0.0.0.0/0` を、**エンドポイント種別**で補正。
    `DBInstanceNetType=Internet` は Critical(High confidence)、`Intranet` は
    High(公網直達なし、SSRF/横展開の的=AP-2)、証跡なしは保守的にCritical
    (Medium confidence)。Redis `VpcAuthMode=Close`(免密)を検出し、公開時は
    Critical + `no-auth`、単独でも Medium(`redis-password-free`)。
  - OSS: `public-read-write`(Critical) / `public-read`(High) /
    bucket policy の匿名(`Principal:*`)Allow(write=Critical, read=High)。
    Block Public Access の有無を current に併記。
- アイデンティティ経路(`attack-paths.md` AP-3):
  - root AccessKey(Critical)、root MFA未設定(High)
    — `GetAccountSecurityPracticeReport` / `GetAccountMFAInfo` の直接証跡。
  - `AdministratorAccess` 付与ユーザー × 仮想MFA未バインド(High)、
    有効AKも保持なら「コンソールMFAはAPIに効かない」旨をriskに明記。
  - 90日超の未ローテーション有効AK(Medium)を集約。
    admin-no-MFA と同一ユーザーなら `relatedTo` で相互リンク。
  - 弱いパスワードポリシー(Medium)、コンソールMFA未強制(Medium)。
  - `--include-ram-user-detail` 未収集なら Info の `EVIDENCE-*` で「AP-3未評価」を明示。
- その他: 公開カスタムイメージ `IsPublic=true`(High、AP-7)、RDS TDE無効(Medium)、
  **暗号化なしクラウドディスク `Encrypted=false`(Medium、scope単位で集約)**、
  有効 ActionTrail 不在(High)、組織trail不在(High)、Control Policy 未有効(High)、
  **RD有効かつ委任管理不在(Medium、AP-8: 管理アカウント常用)**、
  internet向けLB(Low、観測)、公網IP保有インスタンス数(Info、露出面インベントリ)、
  root実行advisory(Medium)。
- **到達性補正が大規模(ページング)環境でも効くよう修正**: 複数ページのECS
  インベントリは `aggregated=true`(`ok` フィールドなし)で保存されるため、その
  形も受理する(修正前は大規模環境で安全组の到達性補正が無言で発火しなかった)。
  `(scope, region)` 単位でECSインベントリ相関をメモ化。
- **coverageGaps → `EVIDENCE-*` findings**(権限不足・打ち切り・region未指定は
  High/Medium)。未取得を「問題なし」と読み替えない設計をレポートまで貫通。
- cost-candidates → `COST-*`(金額は断定せずBSS裏取りを明記)。
- attack path 連鎖: 同一アカウントの公開OSS × ActionTrail欠落(AP-5)を
  `relatedTo` で相互リンクし、検知不能性をriskに明記。
- 出力IDはseverity順に安定採番。マルチアカウントでは各findingに `account` を
  付与し、`accounts-index.json` から `coverage` ブロック(未評価バナー)を自動生成。
- `--fail-on critical|high` でCIゲート化(該当severityがあれば終了コード2)。
- 出力は `render_report.py --strict` を警告ゼロで通る(selftestで担保)。
- selftest にトリアージ回帰スイート(危険パターン全種の検出、到達性による
  昇格/降格/fail-closed、クリーン資源の非検出=誤検知ゼロ、AP-3/AP-5リンク、
  EVIDENCE化、strict契約、`--fail-on`、空証跡)を追加(+42 checks)。

### Changed
- SKILL.md の評価フローに「自動トリアージを先に走らせる」ステップを追加。
  自動抽出は起点であり、到達性・意図・機微度の確定は人手評価で行う。

## [1.6.0] - 2026-06-20

### Added - Data protection (encryption at rest)
- 各RDSインスタンスで `DescribeDBInstanceTDE` を収集し、`TDEStatus=Disabled`
  (保管時暗号化が無効)を検出する。本番DBの暗号化欠如はコンプライアンス/
  情報漏えいリスクであり、`DATA-*` / `EXPOSURE-DB-*` finding の根拠にする。
  読み取り専用APIで、Redis等の非RDS DBには発行しない。

### Changed - Evidence integrity (false-negative prevention)
- `DescribeInstances` は権限不足でも空一覧を返し得る公式仕様のため、空一覧時に
  `DryRun=true` の権限プローブを実行する。`DryRunOperation`(認可成功の証跡)
  以外はcoverage gapとし、「ECSなし」と誤判定しない。
- `cost-candidates.json` は候補ゼロでも必ず上書きし、同じ出力先を再利用した際に
  前回の候補が残るstale artifact(削減額の過大表示)を防止する。

## [1.5.0] - 2026-06-20

### Added - IMS identity evidence
- `GetAccountMFAInfo`、`GetSecurityPreference`、`GetAccountSummary`、
  `GetAccountSecurityPracticeReport` を管理/メンバーの各アカウントで収集する。
- root MFA、root AccessKey、未使用/古いAccessKey、RAMユーザーMFA被覆、
  MFAログオン強制、AK自己管理、ログオンネットワーク/セッションを推測ではなく
  Alibaba Cloud公式IMS APIの直接証跡で評価できる。
- `ListVirtualMFADevices` は `MaxItems=100` と `Marker` / `IsTruncated` を使って
  全ページを統合し、100件超の大規模環境でもMFA欠落を「MFAなし」と誤判定しない。

### Added - Cost evidence
- 収集済みECSから、停止中でも課金対象となるsubscription(`PrePaid`)と
  PAYG標準停止(`StoppedMode=KeepCharging`)を `stoppedBilledEcs` 候補として
  `cost-candidates.json` のaccount/region別集計へ追加する。
- 候補は削除可能性の断定ではない。owner、DR/待機系、予約・返金条件、再起動要件、
  BSS請求額を確認してから `COST-*` finding と削減額を確定する。
- ECS一覧を非推奨のPageNumber方式から公式推奨の
  `MaxResults=100` / `NextToken` ページングへ変更した。

## [1.4.0] - 2026-06-20

### Added — メンバーアカウントのOSS被覆(業績直結のセキュリティ)
- **メンバーアカウントのOSSを収集**: 従来は `--rd-assess-members` でメンバーのOSSを未収集としていた。AssumeRoleで得た検証済み一時資格情報を、ossutil 2.xが公式対応する `OSS_ACCESS_KEY_ID` / `OSS_ACCESS_KEY_SECRET` / `OSS_SESSION_TOKEN` 環境変数へ写し、メンバーごとに `raw/accounts/<uid>/oss/` へ収集。
  - `aliyun oss` はAlibaba Cloud CLIソース上で削除予定の旧OSSコマンドであり、新しいossutil 2.xと同一視しない。外部契約は公式のossutilコマンドと環境変数に限定。
  - **ossutil 2.xの正式コマンドへ統一**: 公式配布の2.2.1以上・3.0未満を検証し、完全一致のread-only許可リストを適用。ACL、policy、アカウント/バケットBPA、暗号化、ログ、versioning、lifecycleを `--include-oss` だけで収集する。一時secret/tokenはcmdline・ディスクに出さず、保存出力はscrub済み。
  - 収集不能はcoverage gapとして残し、被覆を過大表示しない。自己テストでコマンド形、env写像、秘密非露出、保存先、scrubを検証。

## [1.3.1] - 2026-06-20

Enterprise運用での誤判定・誤共有・誤帰属を潰す安全側の修正。`schemaVersion` は `1.0` のまま後方互換。

### Fixed — Evidence Integrity
- **aliyun出力をJSON固定**: 全API呼び出しに `--output json` を付け、終了コード0でもJSONでないstdoutは `coverageGaps`(`non-json-output`) として評価不能にする。CLI既定のtable/text出力を空データとして「問題なし」と誤判定するfalse negativeを防止。
- **失敗読取を全面的にfail closed化**: 空stdout・一般APIエラー・timeout・CLI欠落・ページングcursor停止・OSS読取失敗を明示的なcoverage gapにする。`--fail-on-coverage-gap` は証跡を保存した後に終了コード2を返し、Enterprise/CIで不完全スキャンを止められる。
- **公式ページング契約へ追従**: RDS `DescribeDBInstances` は `MaxResults`/`NextToken` を使い、`TotalRecordCount`/`PageRecordCount` も解釈する。Resource Directoryの招待成功メンバー(`InviteSuccess`)を評価対象に含め、skip/上限超過/不正IDを未評価として明示する。
- **ossutil許可リストを引数列単位に限定**: `bucket-policy --method put` 等の副作用操作を、サブコマンド名だけでなく完全な引数形式で拒否する。
- **`--all-regions --dry-run` の計画漏れ修正**: dry-runでも `DescribeRegions` を計画に出し、実行時に全region展開されることをmanifestへ明示。計画レビューでregion収集が抜けて見える問題を解消。
- **クロスアカウント既定ロールを最小権限化**: `--assume-role-name` の既定を `ReadOnlyAuditRole` に変更。`ResourceDirectoryAccountAccessRole`(AdministratorAccess)は明示指定時だけ使う。

### Fixed — Sensitive Data Handling
- **マスクの完全性修正**: `--mask` が任意JSONキー内のUID/IP/AccessKey IDを伏字化するよう修正。valueだけ伏字化してkeyから漏れる問題を解消。
- **IPv6文書用レンジ判定修正**: `2001:db8::/32` だけを文書用として保持し、`2001:db80::/32` 等の実到達し得るIPv6を伏字化する。
- **ブラウザ表示マスクの漏れ修正**: title/metadata/account選択肢/finding ID/関連chip/owner/comment/出力名を再描画し、マスク中はレビュー入力を読み取り専用、IDリンクコピーを無効化する。注釈付きHTMLの初期状態配置も修正し、再読込で状態を確実に復元する。
- **CSV式注入と状態importを強化**: 空白後の数式prefixも無害化し、importを5MiB・既知finding ID・report ID確認に制限する。

### Added — Business / Cost
- **メンバー横断のコスト候補集計**: `cost-candidates.json` が管理/現在アカウントに加え、評価済みメンバーの `raw/accounts/<uid>/` も `byScope` / `byRegion` に合算。Resource Directory全体の削減余地を見落とさない。
- **年換算の削減額表示**: HTMLレポートのコストバナーが月額合計に加え年換算を表示。各findingに `businessImpact` / `priorityReason` を任意で持てるようにし、CSV/検索/Markdownにも出力。

### Added — Assurance
- **OSS証跡の帰属注意**: `ossutil` は `aliyun` CLIと別認証になり得るため、OSS収集前の `GetCallerIdentity` とadvisoryを保存し、誤アカウント証跡を検出しやすくした。
- **展開テンプレートの信頼既定を専用ロール化**: `deploy/` のTerraform/JSONは評価アカウント全体ではなく `role/AssessmentRunner` を信頼する既定に変更。
- **入力契約とIaC安全性**: finding必須項目・有限/非負削減額・coverage値を検証。TerraformはUID/principal/role名を検証し、provider majorを固定し、destroy時の強制関連解除を既定から除外。
- **非strict入力の安全な縮退**: 重複finding IDはレビュー状態の衝突を避けて一意IDへ補正し、不正な月額削減値は警告した上で表示・合算対象から除外する。
- **回帰検証を拡張**: jsdomでマスク時の表示漏れと注釈HTML再読込を検査。CIをPython 3.9–3.14、固定ruff/bandit/jsdom、Terraform fmt/init/validateへ拡張。
- **CSPと供給網を強化**: HTML実行スクリプトを生成時SHA-256 hashで固定し、`script-src 'unsafe-inline'` を除去。GitHub Actionsをcommit SHAで固定し、署名検証済みAlibaba provider lockを複数OS checksum付きで追跡する。
- **空のResource Directoryを正しく扱う**: `ListAccounts` は管理アカウントを返さないため、メンバー0件を正常完了として扱う。応答形状欠落は別途coverage gapにする。

## [1.3.0] - 2026-06-19

業績に直結する**セキュリティ強化**と**コスト削減**。`schemaVersion` は `1.0` のまま後方互換。

### Added — Security（公開リソースの検出強化）
- **公開データベース検出**: RDS/Redis をリストするだけでなく、各インスタンスの**IPホワイトリスト**(`DescribeDBInstanceIPArrayList` → `Items.DBInstanceIPArray[].SecurityIPList` / `DescribeSecurityIps` → `SecurityIPList`)を収集。**`0.0.0.0/0` の公開DBはここにしか出ない**ため、従来は見えていなかった侵害直結リスクを検出可能に。API仕様は公式ドキュメントで確認済(ハルシネーション無し)。`--max-db-instances`、打ち切りは coverage gap。
- **公開/共有イメージ検出**: `DescribeImages --ImageOwnerAlias self` を各regionで収集し、`IsPublic`(公開)・`IsSelfShared`(他アカウント共有)を捕捉。共有先詳細は `DescribeImageSharePermission`(確認済)。

### Added — Cost（削減額の可視化）
- **推定削減額の合算表示**: 数値 `estimatedMonthlySavings` + `report.currency` を導入し、レポート先頭に **「推定削減額(合計): ¥X/月」** バナーを表示(経営報告で「いくら削れるか」が一目で分かる)。CSVにも列追加。
- **アイドル資源の自動抽出**: コレクタが収集済みデータから idle EIP(`Available`)・未アタッチディスクを `cost-candidates.json` に自動集計し、`COST-*` finding 作成の起点に。

### Tooling
- 自己テスト 204 → 213。

## [1.2.1] - 2026-06-19

### Fixed
- **潜在クラッシュ修正**: Alibaba のリスト系APIが単一要素を**配列ではなく素のオブジェクト**で返す場合、`_dig(...) or []` をリストとしてスライス/反復していたため、`_expand_ram_users` で `dict[:n]` が `TypeError` でクラッシュ、folder/メンバー/安全组などでは単一要素を**取りこぼし**ていた。`_as_list()`(dict→[dict] / list→list / その他→[])を全7箇所(ページャ統合・RAMユーザー・folder再帰・RDメンバー・Control Policy対象・region探索・accounts-index)に適用。

### Added (test/quality)
- **実DOMスモークテスト**(`scripts/dom_test.js`, jsdom): レンダリング済みレポートを実DOMで実行し、**読み込み時＋全操作(フィルタ/マスク/ステータス変更等)で例外ゼロ**を検証。selftest は jsdom があれば自動実行、無ければスキップ。CIは jsdom を導入して実行。
- 自己テスト 193 → 201。

## [1.2.0] - 2026-06-19

Resource Directory（マルチアカウント）を一級市民に。`schemaVersion` は `1.0` のまま後方互換（`account` は任意フィールド追加）。

### Added — マルチアカウント収集（最大の機能追加）
- **`--rd-assess-members`**: RDの全メンバーアカウントを `AssumeRole` で横断し、各メンバーの実設定(外部公開・RAM・regional posture)を `raw/accounts/<uid>/` に読み取り専用で収集。従来は管理アカウント自身の設定しか見えていなかった。
  - **AssumeRole は非変更の認証操作**として明示的に許可し、assume後の各APIは引き続き読み取り専用ガードの対象。
  - 一時認証情報は**環境変数経由**でのみ渡し、コマンドライン・ログ・ディスクに残さない(AssumeRole応答は保存時にマスク)。
  - assume先の **identity を毎回検証**し、想定アカウントに解決しない場合はデータ誤帰属を避けてスキップ+coverage gap化。
  - 評価不能なメンバーは `coverageGaps` と `manifest.json` の `memberAccounts[]` に記録(「問題なし」と扱わない)。
  - `--assume-role-name`(既定 `ResourceDirectoryAccountAccessRole`／最小権限の読み取りロール推奨)、`--role-session-name`、`--max-rd-accounts`。
- **Control Policy ガードレールの可視化**: `GetControlPolicyEnablementStatus`(有効/無効)、System+Custom ポリシー、`ListControlPolicyAttachmentsForTarget`(root/folder/各アカウントのアタッチ=どこに効くか)、`ListDelegatedAdministrators`(委任管理)を収集。`--max-cp-targets`。
- **レポートのアカウント次元**: finding の `account` でアカウントのタグ・絞り込み・件数集計(Wiz風のアカウント横断ビュー)。CSV/検索/Markdown/マスクに反映。
- `references/attack-paths.md` に **AP-8(管理/委任アカウント侵害 → RD全体掌握)** を追加。

### Added — マルチアカウントの仕上げ
- **保存出力の秘匿強化**: stderr/stdout から現在の assumed-session secret/token を**完全一致で除去**(誤って評価対象の AccessKey ID を消さない)。`MasterAccountId` の nested/flat 両対応バグ修正。
- **カバレッジバナー**: `findings.json` の `coverage`(評価済み/全アカウント・未評価一覧)をレポート先頭に警告表示。**部分スキャンを完全と誤認させない**。
- **`deploy/`**: クロスアカウント読み取りロールの Terraform(alicloud)+ 信頼ポリシーJSON + 展開手順。`--rd-assess-members` の前提ロールをワンステップで用意(最小権限の読み取り専用、AdministratorAccess不要)。
- **`accounts-index.json`**: コレクタ→レポートの橋渡し。各メンバーの結果・raw配置・`coverage` への転記ヒントを出力。各 finding を `account` でタグ付けする運用を SKILL に明記。
- **権限不足=カバレッジgap(正直さ修正)**: `Forbidden`/`NoPermission` の読み取りを scope ごとに `coverageGaps`(`permission-denied`)として記録し `coverageComplete` を false に。`EntityNotExist`(サービス未有効)とは区別。権限で塞がれた範囲を「完全」と言わない。
- **横断サマリ(影響アカウント数)**: `findingType` で同一設定不備を複数アカウント集約し「Nアカウントに影響」を表示・クリック絞り込み(広く効く是正を優先)。

### Tooling
- 自己テスト 143 → 193(AssumeRole の secret-never-on-disk、メンバー反復(skip/assume-fail/identity-mismatch/per-member-error隔離)、secret scrub、Control Policy attachment、account次元、coverage、deployテンプレート、accounts-index)。CIの dry-run ゲートを `--rd-assess-members` に拡張。スクリプト `__version__` 1.2.0。

## [1.1.0] - 2026-06-18

シニアセキュリティレビューに基づく機能・非機能の全面強化。`schemaVersion` は `1.0` のまま後方互換。

### Security（最重要）
- **`--mask` の重大な欠陥を修正**: `0.0.0.0/0` が `x.x.x.x/0` に化けて外部公開の最重要シグナルが消える問題を解消。公網IPv6/EIP・STS一時キーIDの漏れも修正。
  外部に紐づく識別子(LTAI/STS キーID・UID・**公網**IPv4/IPv6・メール)だけを伏字化し、`0.0.0.0/0`・private・loopback等のセンチネルは保持する契約に変更。
  Python(`--mask`、正)とブラウザ内トグルは同一ロジックで、Node連携のparityテストで継続検証。

### Added
- 収集の**自動ページング**(PageNumber/Marker/NextToken の3方式)で、リスト打ち切りによる外部公開の見落とし(false negative)を排除。
- **coverageGaps を一級市民化**: page-limit / sg-attr-limit / no-regions / 権限不足を `manifest.json` と `README.txt` に明示。`--all-regions`、throttling リトライ、`assessedAccountId`/`assessedArn` 自己記述、root主账号・partition不一致の advisory。
- レポートに **CSVエクスポート(数式インジェクション対策済み)**、finding単位の **Markdown/リンクコピー**、`#f-<id>` ディープリンク、**`relatedTo` 相互リンク(attack path)**、`要対応のみ` プリセット、Pillar内訳。
- `references/attack-paths.md`(複合リスク/toxic combination の評価とseverityエスカレーション)。
- 機械可読な `references/findings.schema.json`(JSON Schema draft-07)と、`render_report.py --strict`(警告で非ゼロ終了の品質ゲート)。

### Changed
- レポートIDを finding 件数に依存しない安定キー(title|generatedAt|target、`report.reportId` で固定可)に変更し、再生成してもレビュー注釈が残るように。
- 取り込み/localStorage のレビュー状態をサニタイズ(未知ステータスや非文字列を安全側に矯正)。印刷時は finding 操作ボタンを非表示。

### Tooling
- オフライン自己テストを 57 → 143 チェックに拡充(マスクparity・ページング・検証・スキーマ同期・レポートJS構文・CSVインジェクション)。

## [1.0.0] - 2026-06-17

- 初版。読み取り専用の証跡コレクタ、単一ファイル・完全オフラインの対話型HTMLレポート、3観点(セキュリティ/コスト/ベストプラクティス)評価モデル、外部公開最優先の方法論、`--mask`、selftest、CI。
