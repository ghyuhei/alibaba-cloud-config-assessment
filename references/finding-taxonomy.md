# Finding Taxonomy

## Finding format

各findingはこの粒度で書く(`findings.json` のフィールドと対応)。

```markdown
### [SEVERITY] FINDING-ID: Title

- Pillar: security | cost | best-practice
- Domain: external-exposure | ram | rd | control-policy | audit | cspm | config | kms | data | network | compute | cost | ops | evidence
- Scope: 対象アカウント/region/リソース
- Evidence: ファイル/コマンド/パスと、該当フィールド・値
- Current: 証跡から観測した現状設定
- Expected: あるべき状態とその根拠
- Gap: CurrentとExpectedの差
- Risk: セキュリティ/コスト/運用上の実害
- BusinessImpact: 売上・コスト・監査・可用性・インシデント対応への影響
- PriorityReason: 外部公開、横断影響、年換算削減額、監査期限など、なぜこの順番で直すべきか
- Remediation: 具体的な変更経路(一般論ではなく、その環境で何をどこで変えるか)
- Validation: 是正を証明するコマンド/確認方法
- Owner: 想定owner(チーム/アカウント)
- Confidence: High | Medium | Low
- Source: Alibaba Cloud公式ドキュメント or 組織ポリシー(該当時)
- ExternalExposure: true/false（外部公開ベクタなら true。レポート先頭の外部公開サマリに集約）
- EstimatedSavings: 月額オーダーの削減見込み（costのみ）
- EstimatedMonthlySavings: 月額削減見込みの数値（costのみ。レポートで月額・年換算を合算）
- RelatedTo: 関連finding IDの配列（複合リスク/attack path。`attack-paths.md`。HTMLで相互リンク化）
```

証跡がない推論は `Confidence: Low` にし、追加確認を明記する。Expectedの根拠がユーザー要件ではなくAlibaba Cloud推奨/CISだけなら、それも明記する。

## Severity

### Critical
即時対応が必要。データ漏えい・アカウント乗っ取り・監査基盤破壊に直結する。

例:
- OSSバケットが `public-read-write`(匿名書き込み)または機微データが `public-read`。
- RDS/Redisが公網接続 + `0.0.0.0/0` ホワイトリスト(+ Redis免密)。
- 安全组が全ポート `0.0.0.0/0`、または機微ポート(22/3389/3306/6379等)を公網全開放。
- rootアカウントにAccessKeyが存在し使用されている。
- ActionTrailが無効/欠落で操作監査の証跡がない、または監査用OSS/SLSが改変可能。

### High
広範に統制が抜ける、または短期に悪用/監査不合格につながる。

例:
- internet向けLBで管理画面/内部サービスを公開。public ACK API server。
- 高権限RAMユーザーにMFAなし。`AdministratorAccess` の過剰付与。
- Control Policy未有効で予防ガードレールがない。委任管理が管理アカウント依存。
- Cloud Config/Security Centerの設定検査が広範に未活用、非準拠放置。
- 機微データ資産が未暗号化かつ外部到達経路あり。

### Medium
局所的、または運用成熟度の問題。放置するとHigh化する。

例:
- 長期未ローテーションAK、未使用AKの放置。
- Sandbox/検証folderの外部公開・region制限が弱い。
- SLS過剰保持、スナップショット過剰、Savings Plan/RI未活用(コスト)。
- タグ/owner欠落でコスト配賦・責任分解ができない。

### Low
改善余地。現在のリスクは限定的。

例:
- 命名・ドキュメント・runbookが古い。
- 一部の意図的公開(443 Web)でログ/監視が手薄。

### Info
観測事実、制約、前提、今後の検討。

## Finding ID prefixes

- `EXPOSURE-`: 外部公開(OSS public / 安全组0.0.0.0/0 / internet LB / public DB / ACK / 公開イメージ等)。**最優先**。
- `RAM-`: root/RAMユーザー/AccessKey/MFA/パスワードポリシー/権限。
- `RD-`: Resource Directory構造・委任管理。
- `CP-`: Control Policy(访问控制策略)。
- `AUDIT-`: ActionTrail / SLS / 監査ログ基盤。
- `CSPM-`: Security Center(云安全中心)/ 云平台配置检查。
- `CONFIG-`: Cloud Config(配置审计)/ コンプライアンスパック。
- `KMS-`: KMS / 鍵ローテーション。
- `DATA-`: 保管時暗号化(ディスク/OSS SSE/RDS TDE)・データ保護(公開以外)。
- `NET-`: ネットワーク設計・Cloud Firewall/WAF/Anti-DDoS。
- `COST-`: コスト最適化。
- `OPS-`: タグ/監視/可用性/DR/IaC drift/ベストプラクティス。
- `EVIDENCE-`: 評価不能・権限不足・証跡欠落。

`EVIDENCE-*` は単なる注意ではない。未評価範囲が外部公開・rootアカウント・管理アカウント・監査ログ基盤に関わる場合は、原則Medium以上。外部公開や監査の中核が評価不能ならHighを検討する。

## 複合リスク（attack path / toxic combination）

単発では Medium/High でも、**外部到達 → 資格情報奪取 → 横展開 → データ/統制破壊**まで連鎖するなら、起点findingを **High〜Critical** に引き上げる。連鎖を構成するfindingは互いに `relatedTo` で繋ぐ。判断軸と代表パターンは `attack-paths.md`。到達性・権限が証跡で確認できない部分は連鎖を誇張せず `EVIDENCE-*` と `confidence` 低下で示す。

## Confidence

- `High`: API/IaC/公式ドキュメントの直接証跡があり、解釈が明確。
- `Medium`: 複数証跡から整合するが、一部region/アカウント/運用手順が未確認。
- `Low`: 状況証拠または限定証跡。追加確認が必要。

## Anti-patterns（避ける出力）

- 「Security Centerが有効なので問題なし」だけで終わる。
- 「Control Policyで許可しているので権限がある」と書く(Control Policyは権限を付与しない)。
- 管理アカウントとメンバーアカウント、root(主账号)とRAMユーザーを混同する。
- 権限不足(`Forbidden.RAM`)を「公開なし/問題なし」と読み替える。
- 安全组の `0.0.0.0/0` を、関連付くインスタンス/ポート/到達可否を見ずに一律Criticalにする(逆に一律無視もしない)。意図と到達経路で判断する。
- Action名を確認せず断定する(`要API Explorer確認` を使う)。
- 中国partitionと国際partitionの設定・準拠フレームを混同する。
- コスト削減を、owner/用途/可用性影響を見ずに「削除可」と断定する。
