# Changelog

このプロジェクトのバージョニングは [Semantic Versioning](https://semver.org/lang/ja/) に準拠する。
`schemaVersion`(findings.json の契約)とツールバージョン(`__version__`)は別管理。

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
