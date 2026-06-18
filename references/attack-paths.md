# Attack Paths / 複合リスク（Toxic Combinations）

単発のfindingを並べるだけでは「実際にどこまで侵害が進むか」が見えない。
このファイルは、**複数の弱点が連鎖して初めて重大化する経路(attack path)** を評価し、
個別severityより高く扱うための判断軸である。Wizでいう "toxic combination" に相当する。

## 原則

- **単発severityと連鎖severityを分ける**。個々はMedium/Highでも、**到達 → 認証情報奪取 → 横展開 → データ/統制破壊**まで繋がるならCriticalに引き上げる。
- **`relatedTo` で繋ぐ**。連鎖を構成する各findingに、相互の `id` を `relatedTo` 配列で入れる(HTMLレポートで相互リンク化される)。連鎖の「起点」finding(多くは外部公開)にchainの説明を書く。
- **到達可能性を必ず確認する**。理論上の組み合わせではなく、「公網から実際に到達できる経路」「そのprincipalが実際に持つ権限」を証跡で確認する。確認できない部分は `EVIDENCE-*` にして連鎖の確度(`confidence`)を下げる。
- **横展開の燃料は資格情報**。ECSインスタンスRAMロール、RAMユーザーAK、root AK、STS、メタデータが「次の一歩」の燃料になる。露出資産にどんな資格情報が紐づくかを必ず見る。

## エスカレーション規則(severityの引き上げ)

連鎖が次を満たすほど高く扱う。

1. **外部到達**(公網から認証なし/弱認証で到達できる入口がある)。
2. **資格情報/権限の取得**(到達先から AK・インスタンスRAMロール・STS・鍵を奪える)。
3. **横展開**(取得した権限で他リソース/他アカウントに広がる)。
4. **重大結果**(データ漏えい・暗号化型破壊・監査基盤の無効化・アカウント乗っ取り)。

目安: 1+2 が成立 → 起点findingを **High以上**。1+2+3 または 1+2+4 → **Critical**。

---

## 代表的なAlibaba Cloud attack path

### AP-1: 公開ECS → メタデータ/インスタンスRAMロール → 横展開
- 連鎖: 安全组が `0.0.0.0/0` で機微ポート公開(`EXPOSURE-`) → 侵入 or SSRF → **ECSメタデータが通常モード(加固模式=トークン必須でない)** → インスタンスRAMロールの一時認証情報を取得 → そのロールが**過剰権限**(`AdministratorAccess`/広範な `Aliyun*FullAccess`) → OSS/RDS/RAM等へ横展開。
- 見るもの: 安全组ルール、`PublicIpAddress`/EIP、ECSメタデータ強化モード、アタッチされたインスタンスRAMロールの権限。
- 評価: メタデータ通常モード × 過剰ロール × 公網到達 = **Critical**。`relatedTo` で 安全组finding ↔ ロール過剰権限finding ↔ メタデータfinding を繋ぐ。

### AP-2: 公開Web/LB → SSRF → 内部DB/Redis
- 連鎖: internet向けLB/ECSのWebアプリ(SSRF余地) → 内網の Redis(免密)/RDS(弱認証) へ到達 → データ奪取・破壊。
- 見るもの: internet LB/公網IP、内網のDB/Redis認証とホワイトリスト、同一VPC内の到達性。
- 評価: 内部DBが免密/弱認証で同一到達面 = **High〜Critical**。

### AP-3: 漏えいAccessKey → MFAなし → 管理権限
- 連鎖: 長期AK(コード/イメージ/ログに混入の疑い、`EXPOSURE-`/`RAM-`) → そのRAMユーザーが**MFA無し**かつ `AdministratorAccess` → API経由でアカウント全体を制御(コンソールMFAはAPIに効かない)。
- 見るもの: AKの作成日/最終使用/未ローテーション、ユーザーのMFA有無、付与ポリシー。
- 評価: 高権限ユーザーが長期AK × MFA無し = **High**(漏えい証跡があれば **Critical**)。**AdministratorAccess付与ユーザーは2025-03-28以降コンソールMFA必須だが、APIアクセスはAKだけで通る**点を明記。

### AP-4: root AccessKey → 全統制の上位
- 連鎖: root AK が存在・使用 → Control Policy も RAM境界も効かない最上位権限 → 監査無効化・public化・他アカウント操作。
- 評価: 単独でも **Critical**。Control Policy未整備(`CP-`)と繋げて「予防ガードレールの不在」を補強。

### AP-5: 公開OSS + 監査欠落 → 隠れたデータ持ち出し
- 連鎖: OSS public-read(機微) または public-read-write(`EXPOSURE-`) + ActionTrail/アクセスログ欠落(`AUDIT-`) → 漏えい・改ざんが**検知も追跡もできない**。
- 評価: 公開 × 監査欠落 = 影響と発覚不能性の双方でCriticalを検討。

### AP-6: メンバーアカウントのガードレール不在 → 統制すり抜け
- 連鎖: Control Policy未有効(`CP-`) + 委任管理が管理アカウント依存(`RD-`) + マルチアカウントtrail未構成(`AUDIT-`) → あるメンバーアカウントが監査無効化・public化・未承認region利用を実行でき、中央から見えない。
- 評価: 統制の構造的欠落。外部公開や監査の中核に関わるため **High以上**。

### AP-7: 公開イメージ/スナップショット → 資格情報・ソース流出
- 連鎖: custom image/snapshot を public または広範cross-account共有(`EXPOSURE-`) → イメージ内の AK・ソース・データが第三者に渡る → AP-3 へ接続。
- 評価: 機微を含む公開共有 = **High〜Critical**。

### AP-8: 管理/委任アカウント → Resource Directory 全体の掌握（クロスアカウント）
- 連鎖: 管理アカウント(または広範な委任管理アカウント)の侵害(root AK=AP-4、過剰権限ユーザー=AP-3) → 各メンバーへ `AssumeRole`(例: `ResourceDirectoryAccountAccessRole`=AdministratorAccess)→ **全メンバーアカウントを制御**。Control Policyは管理アカウントに効かないため歯止めにならない。
- 見るもの: 管理アカウントのroot AK/MFA/高権限ユーザー(`RAM-`)、各メンバーの広範trust(`ResourceDirectoryAccountAccessRole` 等の assume 可能元と権限)、委任管理の集中度(`RD-`)、Control Policy enablement とアタッチ(`CP-`)。
- 評価: 管理/委任アカウントの侵害は**RD全体に波及**するため、その経路上の弱点(root AK・MFA欠落・過剰委任・無効なControl Policy)は単発より高く、原則 **High〜Critical**。
- 補足: 評価用ロールも例外ではない。横断評価のために配るロールは**最小権限の読み取り専用**にし、assume 可能元を評価アカウントに限定する(広いtrustのadminロールを各メンバーに残さない)。

---

## レポートへの落とし込み

- 連鎖の**起点finding**(多くは外部公開)に、`risk` で「公網 → 入口 → 資格情報 → 横展開 → 結果」を1文で具体化する(例: 「公網 → CLB:6379 → Redis(免密) → 全データ読み書き、かつ同一ロールでOSSへ横展開」)。
- 連鎖を構成する各findingに `relatedTo` を相互に設定する。
- エグゼクティブサマリの `topRisks` には、単発ではなく**最も到達の深い連鎖**を優先して載せる。
- 到達性・権限が証跡で確認できない部分は `EVIDENCE-*` と `confidence` 低下で正直に示す(連鎖を誇張しない)。
