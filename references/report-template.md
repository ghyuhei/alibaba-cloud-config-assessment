# Report Template（ナラティブ）

HTMLレポート(`render_report.py`)が主成果物だが、エグゼクティブサマリや判断のナラティブはこのテンプレートで整理し、`findings.json` の `summary` と各findingに落とし込む。
Markdownでの提出を求められたときもこの形を使う。

```markdown
# Alibaba Cloud 設定評価レポート

評価日: YYYY-MM-DD
Partition: 中国(cn-*) | 国際
Scope: 単一アカウント | Resource Directory(マルチアカウント)
評価種別: Artifact review | Read-only live assessment | Delta review | Remediation planning
対象: <アカウントUID / RD名 ※公開版はマスク>
対象region: <regions>
証跡場所: <path / command log>
評価制約: 権限不足/未確認region/未取得アカウント/古いexport など
Expected state根拠: ユーザー要件 / 規制(等保2.0/PCI/ISO) / IaC / Alibaba Cloud公式 / Well-Architected / CIS

## エグゼクティブサマリ

1. 総評:
2. 最大リスク:
3. 外部公開の状況(件数・最悪ケース):
4. 即時対応:
5. 30/60/90日の改善方針:

## 外部公開サマリ（最優先・先頭固定）

| Severity | ID | 公開資産 | 経路(誰から→何に到達) | 認証/暗号化 | Owner |
| --- | --- | --- | --- | --- | --- |
| Critical | EXPOSURE-001 | OSS <bucket> | 公網→匿名→read/write | なし | Storage |

- 意図的公開と意図しない公開を分ける。
- 「公網 → internet LB:port → サービス → 到達できるデータ/操作」を具体化する。

## Critical / High Findings

| Severity | ID | Pillar | Finding | Scope | Confidence | Owner |
| --- | --- | --- | --- | --- | --- | --- |
| Critical | EXPOSURE-001 | security | <summary> | <scope> | High | Storage |

## Findings（詳細）

### [Critical] EXPOSURE-001: タイトル
- Pillar / Domain:
- Scope:
- Evidence:
- Current:
- Expected:
- Gap:
- Risk:
- Remediation:
- Validation:
- Owner:
- Confidence:
- Source:

## セキュリティ評価

- 外部公開:
- RAM(root/AK/MFA/権限):
- Resource Directory / Control Policy:
- 監査(ActionTrail/SLS):
- 検知(Security Center / Cloud Config):
- 暗号化(KMS/ディスク/OSS/RDS):
- ネットワーク(VPC/FW/WAF/DDoS):

## コスト評価

- アイドル/未使用(EIP/ディスク/SLB/NAT/停止課金ECS):
- スナップショット/保持:
- Savings Plan / RI:
- ストレージクラス/ライフサイクル:
- 予算/異常検知/タグ配賦:
- 削減見込み合計(裏取り方法つき):

## ベストプラクティス評価

- 可用性/DR、バックアップ:
- タグ/リソースグループ/owner:
- 監視(CloudMonitor):
- IaC管理とdrift:

## 即時対応

1. 対応 / owner / 検証方法 / rollback note。

## 30/60/90日計画

### 30日
- 外部公開Criticalと監査基盤欠落を止血する。
- 証跡取得・owner・例外管理を固定する。

### 60日
- Control Policy / Cloud Configコンプライアンスパック / 例外プロセスを標準化する。
- High backlogを削減する。コスト削減の確定と実行。

### 90日
- 反応型から、アカウントライフサイクルと継続的保証(CSPM運用)へ移行する。

## 未確認事項

- Question / Why it matters / Who can answer。

## Appendix: Evidence
- Command / File / Relevant fields。
```

## マスキング規則（公開・外部提出版）

公開用・外部提出版では次をマスクする。**2層**で考える。

**(A) `--mask` / 「公開用マスク」トグルが自動で伏字化(正規表現で検出できるもの):**

- アカウントUID(例 `1234567890123456` → `1234****3456`)。
- AccessKey ID(`LTAI...`)・STS一時キーID(`STS....`)。
- 公網(グローバル到達)IP/EIP(IPv4/IPv6)。`0.0.0.0/0` 等のセンチネルは所見なので保持される。
- メールアドレス。

**(B) 自動検出できないため、findings作成時に手で伏字化が必要なもの:**

- AccessKey **Secret**(固定prefixがなく検出不能。**原文を絶対に出さない**。本来読み取り証跡にも現れない)。
- RAMユーザー/ログオン名、ドメイン、エンドポイントURL。
- OSSバケット名、SLS project/logstore名、リソースID。
- 内部命名(プロジェクト/システム名)。

> 注意: HTMLの「公開用マスク」トグルは**表示上のマスク**で、HTMLファイル内には元データが残る。真に秘匿するなら、(B)を伏字化した `findings.json` を作った上で `render_report.py --mask`(=(A)を実データから伏字化)で生成する。(A)は正規表現ベースのため、(B)の手作業を代替しない。

## Report quality bar

提出前に確認する:

- エグゼクティブサマリと外部公開サマリだけで意思決定できるか。
- 外部公開/Critical/Highが最初に来ているか。
- 各findingに証跡(Evidence)と検証方法(Validation)があるか。
- 「Alibaba Cloudが直すべき」ではなく、その環境で誰が何をどこで変えるかになっているか。
- root/管理アカウント/Control Policy/監査基盤の責務境界を崩していないか。
- 未確認・権限不足を `EVIDENCE-*` として誠実に出しているか(「問題なし」と混同しない)。
- 公開版にアカウントUID/AK/IP/バケット名を出しすぎていないか。
- Action名の不確実なものに `要API Explorer確認` が付いているか。
