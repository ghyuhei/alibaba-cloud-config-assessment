# Contributing

このリポジトリは Claude Code の **Skill**(`SKILL.md` + `references/` + `scripts/`)であり、
Alibaba Cloud 設定をセキュリティ・コスト・ベストプラクティスで評価し、対話型HTMLレポートにする。

## 設計上の不変条件（壊さないこと）

1. **補助スクリプトは Python 3.9+ 標準ライブラリのみ**。サードパーティ依存を追加しない(`pip install` 不要を維持)。
2. **コレクタは読み取り専用**。`Describe`/`List`/`Get`/`Query`/`Head` 以外のActionを追加しない。Action名は確認済みのみ採用し、未確認は `要API Explorer確認` と明記する(ハルシネーション防止)。
3. **HTMLレポートは単一ファイル・完全オフライン・XSS安全**。外部リソース読み込み(CDN/フォント/`fetch`/`XMLHttpRequest`/`<link>`/`<script src>`)を一切足さない。データは `<script type=application/json>` に埋め込み、描画は `textContent` のみ。
4. **マスクは Python(`--mask`)とブラウザ内トグルで同一ロジック**。`mask_value()` と `maskText()` を変えたら両方直し、parityを保つ。
5. **findings.json スキーマと `render_report.py` は一対**。フィールドを変えたら `references/findings-schema.md`・`references/findings.schema.json`・レンダラ・selftestをすべて更新する。

## 開発フロー

```bash
python3 -m py_compile scripts/*.py        # 構文
python3 scripts/selftest.py               # オフライン回帰テスト(必須・全PASS)
python3 scripts/render_report.py examples/findings.example.json -o /tmp/r.html  # スモーク
terraform fmt -check deploy/assessment-role.tf
terraform -chdir=deploy init -backend=false
terraform -chdir=deploy validate
```

- **変更には必ず selftest を追加/更新**する。マスク・ページング・検証・レポート構造はテストで固める。
- `node` があれば selftest はマスクparityとレポートJSの構文(`node --check`)も検証する。無ければ自動スキップ(必須にはしない)。
- `npm install jsdom` しておくと、selftest は**実DOMでレポートを実行**(読み込み+操作で例外ゼロ)まで検証する(`scripts/dom_test.js`)。jsdom が無ければ自動スキップ。CIは jsdom を入れて実行する。
- ユーザー機微データ(`raw/`・`findings.json`・未マスクHTML/CSV)を**コミットしない**(`.gitignore` で除外済み)。`examples/` のプレースホルダのみ追跡する。

## コードスタイル

- 既存コードに合わせる。型ヒント、簡潔なdocstring、防御的な入力検証。
- 失敗・未取得・権限不足は握りつぶさず、`coverageGaps` / `EVIDENCE-*` / 警告として可視化する(「取れなかった」を「問題なし」にしない)。
- Enterprise/CI実行では `collect_evidence.py --fail-on-coverage-gap` を使い、証跡欠落を終了コード2で品質ゲートにする。

## バージョニング

- [Semantic Versioning](https://semver.org/)。利用者影響のある変更は [`CHANGELOG.md`](CHANGELOG.md) に記載し、`scripts/*.py` の `__version__` を更新する。
- findings.json の契約を破壊的に変える場合のみ `schemaVersion` を上げる。
