# Security Policy

## このツール自身の安全姿勢

- **読み取り専用**: `collect_evidence.py` は `Describe`/`List`/`Get`/`Query`/`Head` 以外のActionを起動時レジストリ検証と各呼び出しの双方で拒否する。`ossutil` は読み取りサブコマンドのみ。クラウドリソースを変更しない。
- **資格情報を渡さない**: `aliyun` CLIプロファイル経由で認証し、AccessKeyをコマンドライン引数やログに出さない。
- **完全オフラインHTML**: レポートは外部リソース(CDN/フォント/解析/ネットワーク)を一切読み込まない。`<meta>` CSP(`default-src 'none'; connect-src 'none'`)で送信も抑止。`file://`・エアギャップで動作する。
- **XSS安全**: finding文字列は `<script type=application/json>` にユニコードエスケープして埋め込み、描画は `textContent` のみ(`innerHTML` 不使用)。
- **CSVインジェクション対策**: CSV出力時、`=`/`+`/`-`/`@`/TAB/CR で始まるセルを無害化する。
- **秘匿(`--mask`)**: 外部に紐づく識別子(AccessKey/STSキーID・UID・公網IP・メール)を実データから伏字化する。仕様は [`README.md`](README.md#機微情報の扱い重要) と [CHANGELOG](CHANGELOG.md) を参照。

## 機微データの取り扱い（利用者の責務）

- 収集した証跡(`raw/`)・`findings.json`・未マスクHTML/CSVは、アカウントUID・公網IP・リソースID等を含み得る。**バージョン管理にコミットしない**(同梱 `.gitignore` で除外)。
- 外部提出時は `render_report.py --mask` で生成する。ブラウザの「公開用マスク」は表示上のみで、HTML内に元データが残る。
- 評価には**専用の読み取り専用RAMユーザー/ロールまたは短期STS**を使い、root主账号は使わない(ツールも root 実行を advisory で警告する)。

## 脆弱性の報告

このツール(スクリプト/レポート生成)に脆弱性を見つけた場合は、公開Issueではなく、リポジトリ管理者へ非公開で連絡してください。再現手順・影響・想定環境を添えてください。クラウドアカウント側の設定不備は本ツールの対象外です。

## サポート対象

- Python 3.9+(標準ライブラリのみ。追加依存なし)。
- 最新のマイナーバージョン系列にセキュリティ修正を提供する。
