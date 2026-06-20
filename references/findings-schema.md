# findings.json スキーマ（評価 → HTMLレンダラの契約）

評価が終わったら、この形式で `findings.json` を作る。`scripts/render_report.py` がこれを読み、対話型HTMLレポートを生成する。
**このスキーマと `render_report.py` は一対。フィールド名を変えるときは両方を直す。**

## トップレベル

```jsonc
{
  "schemaVersion": "1.0",          // 必須。現行 "1.0"
  "report": { ... },               // 必須。レポートのメタ情報
  "summary": { ... },              // 任意。エグゼクティブサマリ
  "findings": [ ... ]              // 必須。finding配列(0件以上)
}
```

## report（メタ情報, オブジェクト）

```jsonc
{
  "title": "Alibaba Cloud 設定評価レポート",   // 任意(既定あり)
  "generatedAt": "2026-06-17",                 // 任意。生成日
  "partition": "international",                 // 任意。"china" | "international"
  "scope": "resource-directory",               // 任意。"single-account" | "resource-directory"
  "assessmentType": "live",                    // 任意。"artifact" | "live" | "delta" | "remediation"
  "target": "<account UID / RD name>",         // 任意。対象(機微: マスク対象)
  "regions": ["ap-southeast-1", "cn-hangzhou"],// 任意。対象region
  "evidenceLocation": "./alicloud-evidence-20260617",  // 任意
  "expectedStateBasis": "等保2.0 + 社内標準 + CIS",     // 任意
  "constraints": "メンバーアカウントの一部は権限不足で未評価", // 任意
  "assessor": "<name/team>"                     // 任意
}
```

## summary（任意, オブジェクト）

```jsonc
{
  "overview": "総評(プレーンテキスト。改行可)",
  "topRisks": ["最大リスク1", "最大リスク2"],
  "immediateActions": ["即時対応1", "即時対応2"]
}
```

> すべてプレーンテキストとして安全に描画される(HTMLは解釈しない)。Markdownの見出し記法等は使わず、素の文章+改行で書く。

## coverage（任意, オブジェクト）— マルチアカウントの網羅性

```jsonc
{
  "accountsAssessed": 2,                 // 評価できたアカウント数
  "accountsTotal": 4,                    // 対象アカウント総数
  "unassessedAccounts": ["778899", "990011"], // 未評価アカウント(UID/表示名。マスク対象)
  "incomplete": true,                    // 任意。明示的に未完了とする
  "notes": "メンバー2件が権限不足で未評価 (EVIDENCE-001)" // 任意
}
```

`--rd-assess-members` の `manifest.json`(`memberAccounts[]` / `coverageGaps`)から埋める。**未評価があると、レポート先頭に警告バナーが出て「部分スキャンが完全に見える」事故を防ぐ**。`accountsAssessed < accountsTotal` か `unassessedAccounts` が非空か `incomplete:true` でバナー表示。

## findings（必須, 配列）

各要素:

```jsonc
{
  "id": "EXPOSURE-001",            // 必須。一意。prefixは finding-taxonomy.md に従う
  "severity": "Critical",          // 必須。"Critical"|"High"|"Medium"|"Low"|"Info"
  "pillar": "security",            // 必須。"security"|"cost"|"best-practice"
  "domain": "external-exposure",   // 任意。finding-taxonomy.md の domain
  "account": "1234567890123456",   // 任意。マルチアカウント(Resource Directory)時の対象アカウントUID/表示名。HTMLで絞り込み可
  "findingType": "oss-public-bucket", // 任意。横断集約用の安定slug。同一設定不備を複数アカウントでまとめ「影響Nアカウント」を表示
  "title": "OSSバケットが匿名書き込み可能", // 必須
  "scope": "acct 1234****:oss/<bucket>",   // 任意
  "evidence": "ossutil stat → ACL=public-read-write", // 任意
  "current": "バケットACLが public-read-write",        // 任意(推奨)
  "expected": "private + Block Public Access 有効",     // 任意(推奨)
  "gap": "匿名の読み書きが可能",                         // 任意(推奨)
  "risk": "データ改ざん・暗号化型攻撃・情報漏えい",       // 任意(推奨)
  "businessImpact": "顧客データ漏えい時の信用毀損・監査不備・緊急対応コスト", // 任意(推奨)
  "priorityReason": "外部公開かつ匿名書き込み可能。即時閉塞が最も効果的", // 任意(推奨)
  "remediation": "ACLをprivateへ。アカウントレベルBPAを有効化。bucket policyの匿名Allowを削除。", // 任意(推奨)
  "validation": "GetBucketPublicAccessBlock で BlockPublicAccess=true、GetBucketAcl=private", // 任意(推奨)
  "owner": "Platform/Storage",     // 任意
  "confidence": "High",            // 任意。"High"|"Medium"|"Low"
  "source": "OSS Block Public Access doc", // 任意
  "externalExposure": true,        // 任意(bool)。外部公開ベクタなら true → 先頭サマリに集約
  "estimatedSavings": "",          // 任意。costのみ。表示用テキスト。例 "¥約12,000/月"
  "estimatedMonthlySavings": 12000, // 任意。costのみ。0以上の有限数(月額)。レポートが合算し「推定削減額(合計)」と年換算を表示。report.currency が単位表示
  "tags": ["oss", "anonymous-write"], // 任意(文字列配列)
  "relatedTo": ["EXPOSURE-003", "CP-001"], // 任意。関連finding ID配列(複合リスク/attack path)。HTMLで相互リンク化
  "references": [                  // 任意。関連リンク(配列)
    { "label": "Block Public Access", "url": "https://www.alibabacloud.com/help/en/oss/user-guide/block-public-access" }
  ]
}
```

### レンダラが付与する「レビュー入力」（findings.json には書かない）

HTMLレポート上で各findingに付く、レビュアー編集用フィールド。これらは**入力時にブラウザのlocalStorageへ保存**され、JSONで書き出し/読込できる。`findings.json` には含めない。

- `status`: `未対応`(既定) / `トリアージ中` / `対応中` / `リスク受容` / `対応済み` / `対象外`
- `comment`: 自由記入
- `reviewOwner`: レビュー時のowner上書き(任意)

## 検証ルール（render_report.py が行うチェック）

- トップレベルに `findings`(配列)が必須。`report` は無ければ既定で補完。
- 各findingに `id`・`severity`・`title` が必須。`severity` は5種のいずれか(未知値は `Info` 扱い+警告)。
- `id` は重複不可、128文字以内、かつ `[A-Za-z0-9._:-]` 推奨(DOM id・`#f-<id>` ディープリンク・localStorageキーに使うため)。非strict時の重複は状態衝突を避けるため `-dupN` 付きに補正されるが、入力側で一意にする。
- `coverage.accountsAssessed` / `accountsTotal` と `estimatedMonthlySavings` は負数不可。`estimatedMonthlySavings` は `NaN` / `Infinity` も不可。
- `pillar`(security|cost|best-practice)・`confidence`(High|Medium|Low)は enum 検証(未知値は警告、confidenceは大文字小文字を正規化)。
- `externalExposure` は真偽値、`references` は各要素に `url` 必須、`relatedTo`/`tags` は文字列配列。`relatedTo` の参照先が存在しなければ「リンク切れ」警告。
- 文字列はすべてプレーンテキストとして扱い、HTMLとして解釈しない(XSS対策)。

### 機械可読スキーマと厳格モード

- 形式定義: [`findings.schema.json`](findings.schema.json)(JSON Schema draft-07)。外部の検証ツール(`ajv` 等)でも使える。enumはselftestで `render_report.py` と同期検証している。
- `python3 scripts/render_report.py findings.json --strict -o out.html` は、上記の警告が1件でもあれば**出力せず非ゼロ終了**する。CIや確定レポート生成前の品質ゲートに使う。

## 最小例

```json
{
  "schemaVersion": "1.0",
  "report": { "title": "Alibaba Cloud 設定評価", "partition": "international", "scope": "single-account", "generatedAt": "2026-06-17" },
  "summary": { "overview": "外部公開2件(うちCritical1件)を検出。", "topRisks": ["OSS匿名書き込み"], "immediateActions": ["OSS BPA有効化"] },
  "findings": [
    { "id": "EXPOSURE-001", "severity": "Critical", "pillar": "security", "domain": "external-exposure",
      "title": "OSSバケットが匿名書き込み可能", "current": "ACL=public-read-write", "expected": "private + BPA",
      "gap": "匿名read/write可", "risk": "情報漏えい/改ざん", "remediation": "ACL=private, BPA有効化",
      "validation": "GetBucketAcl=private", "confidence": "High", "externalExposure": true }
  ]
}
```
