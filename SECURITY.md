# Security Policy

## このツール自身の安全姿勢

- **読み取り専用**: `collect_evidence.py` は `Describe`/`List`/`Get`/`Query`/`Head` 以外のActionを起動時レジストリ検証と各呼び出しの双方で拒否する。唯一の例外はクロスアカウント収集用の `AssumeRole`(リソースを変更しない**認証**操作)で、assume後の各APIは引き続き読み取り専用に限定される。`ossutil` は読み取りサブコマンドのみ。クラウドリソースを変更しない。
- **JSON固定・fail closed**: `aliyun` CLIは全呼び出しで `--output json` を強制する。空stdout・非JSON・一般APIエラー・timeout・CLI欠落は coverage gap として扱い、評価不能にする。CLI既定出力や失敗を「空で問題なし」と誤認しない。`--fail-on-coverage-gap` で終了コード2の品質ゲートにできる。
- **資格情報を渡さない / ディスクに残さない**: `aliyun` CLIプロファイル(または `--rd-assess-members` 時の assumed-role 一時認証情報を**環境変数経由**)で認証し、AccessKey/STSトークンをコマンドライン引数やログに出さない。AssumeRole応答(一時secret/token)は保存時に**マスク**され、ディスクに書かれない。さらに、保存する全ての出力(stderr/stdout)から**現在のassumed-sessionのsecret/tokenを完全一致で除去**する(万一エコーされても残さない)。評価対象として正当に現れるAccessKey **ID**(`LTAI…`)等の証跡は完全一致のみのため誤って消されない。
- **クロスアカウントの最小権限**: 横断評価に使う既定ロールは `ReadOnlyAuditRole`。`ResourceDirectoryAccountAccessRole` は一般にAdministratorAccessのため、明示指定した場合だけ使う。assume可能元は評価アカウント内の専用ロール/ユーザーに限定し、AssumeRole先の identity を毎回検証する。想定外アカウントに解決した場合はデータ誤帰属を避けてスキップする。
- **OSS証跡の誤帰属対策**: `ossutil` は `aliyun` CLIと別の認証設定を参照し得るため、OSS収集前の `aliyun sts GetCallerIdentity` を `raw/oss/_aliyun-caller-before-ossutil.json` に保存し、manifest advisory に照合要求を出す。照合できないOSS証跡は低信頼として扱う。
- **メンバーOSSの一時資格情報**: identity検証済みAssumeRoleセッションをossutil 2.x公式の `OSS_ACCESS_KEY_ID` / `OSS_ACCESS_KEY_SECRET` / `OSS_SESSION_TOKEN` へプロセス単位で渡す。秘密はコマンドライン・設定ファイル・保存stdout/stderrへ出さない。
- **完全オフラインHTML**: レポートは外部リソース(CDN/フォント/解析/ネットワーク)を一切読み込まない。`<meta>` CSP(`default-src 'none'; connect-src 'none'`)で送信を抑止し、`script-src` は生成時SHA-256 hashに固定する(`unsafe-inline`不使用)。`file://`・エアギャップで動作する。
- **XSS安全**: finding文字列は `<script type=application/json>` にユニコードエスケープして埋め込み、描画は `textContent` のみ(`innerHTML` 不使用)。
- **CSVインジェクション対策**: CSV出力時、空白を挟んで `=`/`+`/`-`/`@` で始まるセルも含めて無害化する。
- **秘匿(`--mask`)**: 外部に紐づく識別子(AccessKey/STSキーID・UID・公網IP・メール)を実データから伏字化する。任意JSONキー内のUID/IP/AKも伏字化する。仕様は [`README.md`](README.md#機微情報の扱い重要) と [CHANGELOG](CHANGELOG.md) を参照。
- **レビュー状態の境界**: importは5MiB以下・既知finding IDのみを受け入れ、別report IDは確認する。マスク中はowner/commentを読み取り専用にし、IDを含むリンクコピーを無効化する。
- **供給網の固定**: CI actionはcommit SHA、ruff/bandit/jsdomはversionで固定する。Terraform providerは署名検証済みlock fileを追跡し、複数OSのchecksumを保持する。

## 機微データの取り扱い（利用者の責務）

- 収集した証跡(`raw/`)・`findings.json`・未マスクHTML/CSVは、アカウントUID・公網IP・リソースID等を含み得る。**バージョン管理にコミットしない**(同梱 `.gitignore` で除外)。
- 外部提出時は `render_report.py --mask` で生成する。ブラウザの「公開用マスク」は表示上のみで、HTML内に元データが残る。
- 評価には**専用の読み取り専用RAMユーザー/ロールまたは短期STS**を使い、root主账号は使わない(ツールも root 実行を advisory で警告する)。

## 脆弱性の報告

このツール(スクリプト/レポート生成)に脆弱性を見つけた場合は、公開Issueではなく、リポジトリ管理者へ非公開で連絡してください。再現手順・影響・想定環境を添えてください。クラウドアカウント側の設定不備は本ツールの対象外です。

## サポート対象

- Python 3.9+(標準ライブラリのみ。追加依存なし)。
- 最新のマイナーバージョン系列にセキュリティ修正を提供する。
