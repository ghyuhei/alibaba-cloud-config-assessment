# Changelog

このプロジェクトのバージョニングは [Semantic Versioning](https://semver.org/lang/ja/) に準拠する。
`schemaVersion`(findings.json の契約)とツールバージョン(`__version__`)は別管理。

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
