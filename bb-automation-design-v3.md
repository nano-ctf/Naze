# Bug Bounty Automation System v3 — Claude Code Skills 設計書

## 設計思想

```
v1: ツールが発見 → Claude がトリアージ
v2: Claude が仮説構築 → ツールが検証 (ただし複雑すぎて動かない)
v3: Claude が仮説構築 → ツールが検証 + 実運用に耐える堅牢性
```

v2 → v3 の変更点:
1. スキル数を 10 → 7 に統合 (bb-advanced → bb-scanner, bb-infra → bb-tracker に吸収)
2. コンテキストウィンドウ溢れ対策 (チャンク分割 + 段階的仮説構築)
3. チェックポイント/再開機構 (全スキル共通)
4. エラーリカバリ (IPバン, WAFブロック, ツールクラッシュ対応)
5. 仮説精度トラッキング (定量的フィードバックループ)
6. WebSocket/gRPC の実テスト追加 (発見だけで終わらない)
7. 差分監視フローの書き換え (nuclei優先 → 仮説優先)

---

## 1. アーキテクチャ概要

```
┌──────────────────────────────────────────────────────────┐
│                   Claude Code CLI                         │
│         エージェンティックな司令塔 + 実行状態管理             │
├──────────────────────────────────────────────────────────┤
│                                                          │
│  ◆ 仮説駆動レイヤー (核心)                                 │
│  ┌───────────────┐  ┌──────────────┐                     │
│  │ bb-hypothesis │←→│ bb-authtest  │                     │
│  │  推論エンジン   │  │ 認証済テスト  │                     │
│  └───────┬───────┘  └──────┬───────┘                     │
│          │                  │                             │
│  ◆ 偵察・攻撃レイヤー                                      │
│  ┌─────────┐ ┌────────────┐ ┌──────────┐                 │
│  │bb-recon │ │bb-discovery│ │bb-scanner│                 │
│  └─────────┘ └────────────┘ └──────────┘                 │
│                                                          │
│  ◆ 管理・出力レイヤー                                      │
│  ┌───────────┐ ┌─────────────┐                           │
│  │bb-tracker │ │bb-reporter  │                           │
│  └───────────┘ └─────────────┘                           │
│                                                          │
├──────────────────────────────────────────────────────────┤
│  ◆ 共通基盤 (全スキルに組み込み)                             │
│  ┌────────────┐ ┌──────────────┐ ┌──────────────────┐   │
│  │Checkpoint  │ │Error Recovery│ │Context Chunking  │   │
│  └────────────┘ └──────────────┘ └──────────────────┘   │
├──────────────────────────────────────────────────────────┤
│  MCP Servers                                             │
│  ┌──────┐ ┌──────┐ ┌──────┐ ┌────────┐ ┌──────────┐    │
│  │Slack │ │Gmail │ │GitHub│ │Calendar│ │Interactsh│    │
│  └──────┘ └──────┘ └──────┘ └────────┘ └──────────┘    │
├──────────────────────────────────────────────────────────┤
│  Persistent Storage                                      │
│  programs/ │ sessions/ │ hypotheses/ │ knowledge/        │
│  checkpoints/ │ metrics/                                 │
└──────────────────────────────────────────────────────────┘
```

### フロー全体像

```
[ターゲット登録]
      │
      ▼
[bb-recon] 偵察 ─→ [bb-discovery] 発見
      │                    │
      │   ┌────────────────┘
      ▼   ▼
[bb-hypothesis] ◀═══ Claude推論エンジン (チャンク分割処理)
  │  ホスト単位で段階的に仮説構築
  │  精度メトリクスに基づく優先度付け
  │
  ├──→ [bb-authtest]   認証済みテスト (IDOR, AuthZ, OAuth, WebSocket)
  ├──→ [bb-scanner]    パッシブ/アクティブ + 高度な攻撃 (Race, Cache, Smuggle)
  │         │
  │    結果フィードバック → 仮説更新 → 攻撃チェーン構築
  │         │
  ▼         ▼
[bb-reporter] レポート生成
      │
      └──→ [bb-tracker] 状態管理 + OOB基盤 + 差分監視 + 精度トラッキング
```

---

## 2. 共通基盤設計 (全スキルに適用)

v2で完全に欠落していた「実運用に耐える基盤」を定義する。
全スキルはこの基盤の上に構築される。

### 2.1 チェックポイント/再開機構

```
bb-common/
├── checkpoint.sh        # チェックポイント保存/読み込み
├── resume.sh            # セッション再開時のリカバリ
└── state_schema.md      # 実行状態のスキーマ定義
```

**設計原則**: 全てのスクリプトは「途中で止まっても、次回起動時に
続きから再開できる」ように設計する。

**チェックポイントの仕組み**:
```json
// checkpoints/<domain>/<skill_name>/state.json
{
  "skill": "bb-recon",
  "domain": "example.com",
  "started_at": "2026-03-14T10:00:00Z",
  "updated_at": "2026-03-14T10:15:00Z",
  "phase": "dns_resolve",
  "progress": {
    "subdomain_enum": "completed",
    "dns_resolve": "in_progress",
    "port_scan": "pending",
    "tech_detect": "pending",
    "cloud_enum": "pending",
    "git_dorking": "pending",
    "screenshot": "pending"
  },
  "partial_results": {
    "subdomains_found": 47,
    "dns_resolved": 23,
    "dns_remaining": ["sub24.example.com", "sub25.example.com"]
  },
  "errors": [
    {
      "phase": "dns_resolve",
      "host": "sub12.example.com",
      "error": "timeout",
      "retry_count": 2
    }
  ]
}
```

**再開ロジック**:
```markdown
1. スキル起動時、まず checkpoints/<domain>/<skill>/state.json を確認
2. 前回の実行が存在する場合:
   - 完了済みフェーズはスキップ
   - in_progress のフェーズは partial_results から再開
   - pending のフェーズは通常通り実行
3. Claude Code に「前回の続きから再開します。
   サブドメイン列挙は完了済み(47件)、DNS解決は23/47完了」と報告
4. 前回の部分結果をメモリにロードして続行
```

**チェックポイント保存タイミング**:
- 各フェーズの完了時
- 長時間フェーズでは 10件処理ごと
- エラー発生時 (エラー情報を含めて保存)
- ユーザーの明示的な中断時

### 2.2 エラーリカバリ

```
bb-common/
├── error_handler.sh     # エラー分類と対応の共通ロジック
├── rate_manager.sh      # 動的レートリミット管理
└── health_check.sh      # ツール・サーバーのヘルスチェック
```

**エラー分類と自動対応**:
```markdown
## レベル1: 一時的エラー (自動リトライ)
- ネットワークタイムアウト → 5秒待機 → リトライ (最大3回)
- DNS解決失敗 → 別のリゾルバで再試行
- ツールのセグフォ → プロセス再起動 → リトライ

## レベル2: レートリミット (自動減速)
- HTTP 429 検出 → リクエスト間隔を2倍に拡大
- HTTP 403 が連続 → WAF検出フラグを立てる
  → bb-scanner の WAF バイパスモジュールに引き継ぎ
  → バイパス不可の場合はそのホストをスキップして次へ
- Retry-After ヘッダー → 指定時間まで待機

## レベル3: IPバン (一時停止 + 通知)
- 全リクエストが拒否される → 以下の順序で対応:
  1. 異なるパスからのリクエストで確認 (本当にバンか)
  2. バン確定 → Slack通知 「example.com: IPバンされた可能性」
  3. チェックポイント保存 → 当該ホストを一時停止リストに追加
  4. 他のホスト/プログラムの作業に切り替え
  5. 1時間後に再チェック

## レベル4: ツール故障 (フォールバック)
- subfinder がクラッシュ → amass + assetfinder のみで続行
- nuclei がハング → プロセスキル → タイムアウト設定を緩めて再実行
- interactsh サーバー不到達 → ローカルログで代替検証
- sqlmap がハング → 30秒タイムアウトで強制終了 → 次のターゲットへ

## レベル5: 致命的エラー (停止 + 報告)
- ディスク容量不足 → 即座に停止 + Slack通知
- 認証トークン全失効 → 停止 + 再ログイン指示
- スコープ外アクセスの疑い → 即座に停止 + 全ログ保存
```

**動的レートリミット管理**:
```json
// config/rate_limits.json
{
  "default": {
    "requests_per_second": 10,
    "max_concurrent": 5,
    "backoff_multiplier": 2.0,
    "max_backoff_seconds": 60
  },
  "per_host_overrides": {
    "api.example.com": {
      "requests_per_second": 5,
      "reason": "429を頻繁に返すため減速",
      "updated_at": "2026-03-14T10:00:00Z"
    }
  },
  "adaptive": {
    "enabled": true,
    "target_error_rate": 0.05,
    "adjustment_interval_seconds": 30,
    "min_rps": 1,
    "max_rps": 20
  }
}
```

レートリミットは adaptive モードで自動調整する:
- エラー率が 5% を超えたら RPS を半減
- エラー率が 1% 未満なら RPS を 1.5倍
- 30秒ごとに評価・調整
- ホストごとの学習結果を rate_limits.json に永続化

### 2.3 コンテキストチャンク戦略

v2の最大の実装リスクだった「bb-hypothesis がコンテキストウィンドウを
溢れさせる問題」を解決する。

```markdown
## 原則: 全データを一度に渡さない

### データ量の現実的な見積もり
中規模ターゲットの場合:
- サブドメイン: 50件 → ~2KB
- 生存ホスト: 20件 → ~3KB
- ポート/テック情報: 20ホスト × ~500B → ~10KB
- エンドポイント: 500件 → ~50KB
- パラメータ: 1000件 → ~30KB
- JS解析結果: ~100KB
- API仕様書: ~200KB
- スクリーンショット情報: ~5KB (URL + 分析結果テキスト)

合計: ~400KB → ~100K tokens → コンテキストの大半を消費

### 解決策: 3段階チャンク処理

#### Stage 1: グローバルサマリー生成 (全体俯瞰)
入力: alive_hosts.json + tech_stack.json (合計 ~15KB)
Claude への指示: 「全ホストの概要を見て、アプリの種別を判定し、
どのホストが最も攻撃価値が高いか順位付けせよ」
出力: app_summary.json (~2KB)
  - アプリ種別: SaaS / EC / フィンテック etc.
  - ホスト優先順位リスト
  - 各ホストの一言メモ ("メインAPI", "管理パネル", "静的資産" etc.)

#### Stage 2: ホスト別仮説生成 (深掘り)
ホスト優先順位の上位から1つずつ処理:

入力 (1ホスト分のみ):
  - そのホストの endpoints.json (~5-10KB)
  - そのホストの parameters.json (~3-5KB)
  - そのホストの js_analysis.json (~10-20KB)
  - そのホストの api_spec.json (あれば ~20-50KB)
  - Stage 1 の app_summary.json (~2KB、コンテキスト用)

合計: ~40-90KB → ~10-22K tokens → コンテキスト内に余裕で収まる

Claude への指示: 「このホストのエンドポイントとパラメータを
分析し、攻撃仮説を生成せよ。アプリ全体の概要はapp_summaryを参照」

出力: hypotheses/<domain>/<host>/hypotheses.json

これを上位5-10ホストに対して繰り返す。

#### Stage 3: クロスホスト攻撃チェーン構築 (統合)
入力: 全ホストの仮説サマリー (タイトル + タイプ + 確信度のみ、各~200B)
合計: ~5-10KB

Claude への指示: 「異なるホストの仮説を横断的に見て、
組み合わせ可能な攻撃チェーンを特定せよ」

出力: chains.json

### チャンク処理の自動化
bb-hypothesis の SKILL.md に以下を明記:
「データ量が [閾値] を超える場合は必ずチャンク処理を行う。
全データを一度にコンテキストに入れることは禁止。」

閾値の目安:
- エンドポイント数 > 100 → Stage 2 を分割実行
- ホスト数 > 10 → Stage 1 でトップ10に絞る
- JS/APIスペック > 50KB → 要約してから投入
```

---

## 3. Skills 詳細設計

---

### 3.1 `bb-recon` — 偵察スキル

```
bb-recon/
├── SKILL.md
├── scripts/
│   ├── subdomain_enum.sh      # subfinder, amass, assetfinder
│   ├── dns_resolve.sh         # massdns / dnsx
│   ├── port_scan.sh           # nmap / masscan
│   ├── tech_detect.sh         # httpx + wappalyzer
│   ├── screenshot.sh          # gowitness
│   ├── wayback_fetch.sh       # waybackurls + gau
│   ├── cloud_enum.sh          # S3/Azure Blob/GCP bucket 列挙
│   └── git_dorking.sh         # GitHub/GitLab dork + .git漏洩チェック
├── references/
│   ├── tool_install.md
│   ├── scope_rules.md
│   └── cloud_patterns.md
└── assets/
    └── recon_report.hbs
```

**SKILL.md の核心ロジック**:
```markdown
## 共通基盤の適用
- 各フェーズ完了時に checkpoint 保存
- エラーは error_handler.sh に委譲
- rate_manager.sh でリクエスト量を自動調整

## ワークフロー

### 1. スコープ確認 + 前回チェックポイント確認
- checkpoints/<domain>/bb-recon/state.json を確認
- 前回の実行が存在すれば続きから再開
- スコープ外のホストが混入していないかフィルタリング

### 2. サブドメイン列挙 (並列・フォールバック付き)
- subfinder, amass, assetfinder を並列実行
- いずれかがクラッシュ → 残りのツールで続行 (レベル4フォールバック)
- 結果をマージ・ソート・重複排除
- checkpoint 保存

### 3. DNS解決 & HTTP(S) プロービング
- httpx で生存確認 + ステータスコード + タイトル + テック検出
- 10ホストごとに checkpoint 保存
- タイムアウト → リトライ → 3回失敗で skip + error記録

### 4. ポートスキャン
- 生存ホストに nmap -sV -sC --top-ports 1000
- 非標準HTTPポート、管理パネル、DB ポートをフラグ
- ホストごとに checkpoint 保存

### 5. クラウドリソース列挙
- ドメイン名から S3/Azure Blob/GCP bucket 名を推測
- 公開バケットをフラグ
- 403 のバケット → 存在はするがアクセス不可 → 別ルートで再調査

### 6. Git情報漏洩チェック
- /.git/HEAD, /.git/config の存在チェック
- GitHub/GitLab での organization 検索
- truffleHog でコミット履歴のシークレット漏洩

### 7. スクリーンショット + Claude視覚分析
- gowitness でキャプチャ
- Claude がUIを分析 (チャンク処理: 5枚ずつ):
  * ログインフォーム → bb-authtest 候補リストに追加
  * ファイルアップロード → SSRF/RCE 候補
  * API文書ページ → bb-discovery 優先対象
  * 管理パネル → 権限昇格テスト候補
  * エラーページ → 技術スタック推定

### 8. 成果物 + 次スキルへの引き渡し
- 全結果を programs/<domain>/recon/ に保存
- bb-tracker に資産登録
- bb-hypothesis に Stage 1 用データを送信
  (alive_hosts.json + tech_stack.json のみ。全データは送らない)
```

---

### 3.2 `bb-discovery` — コンテンツ発見スキル

```
bb-discovery/
├── SKILL.md
├── scripts/
│   ├── dir_bruteforce.sh      # feroxbuster / dirsearch
│   ├── param_mining.sh        # paramspider / arjun
│   ├── js_analysis.sh         # linkfinder / secretfinder + Claude解析
│   ├── api_discovery.sh       # kiterunner + OpenAPI/Swagger取得
│   ├── graphql_introspect.sh  # GraphQL スキーマ抽出
│   ├── api_version_diff.sh    # /v1/ vs /v2/ 差分検出
│   ├── websocket_discover.sh  # WebSocket + SSE + gRPC 検出
│   ├── fourohthree_bypass.sh  # 403 バイパステクニック集
│   └── wordlist_selector.sh   # テックスタック別Wordlist選択
├── references/
│   ├── wordlists.md
│   ├── api_patterns.md
│   ├── graphql_attacks.md
│   └── api_versioning.md
└── assets/
    └── custom_wordlists/
```

**SKILL.md の核心ロジック**:
```markdown
## 共通基盤の適用
- ホスト単位で checkpoint 保存
- 403/429 は rate_manager.sh で自動減速
- feroxbuster クラッシュ → dirsearch にフォールバック

## ワークフロー

### 1. テックスタック別戦略選択
bb-recon の tech_stack.json を読み込み、フレームワーク固有のパスを追加:
- WordPress → wp-scan用パス + wp-json API
- Laravel → .env, telescope, debug, horizon
- Node/Express → /api/, /graphql, /.well-known/
- Java/Spring → /actuator, /swagger-ui, /h2-console, /jolokia
- Python/Django → /admin/, /__debug__/, /silk/
- Ruby/Rails → /rails/info, /sidekiq

### 2. API仕様書の自動取得
- /swagger.json, /openapi.yaml, /api-docs を probe
- GraphQL introspection クエリ送信
- 取得成功 → 全エンドポイントを構造化記録
  (ここで得たデータは bb-hypothesis の Stage 2 入力になる)
- 取得失敗 → kiterunner + ディレクトリスキャンで推測

### 3. ディレクトリ・ファイル発見
- feroxbuster でスキャン (ツールクラッシュ時は dirsearch へフォールバック)
- 200, 301, 302, 403 を記録
- 50エンドポイントごとに checkpoint 保存

### 4. 403 バイパス (v3 強化)
403 を返したパスに対して以下を自動試行:
- パス末尾操作: /path → /path/, /path/., /path..;/, /path%20
- ヘッダー注入: X-Original-URL, X-Rewrite-URL, X-Forwarded-For: 127.0.0.1
- メソッド変更: GET → POST, PUT, PATCH, DELETE, OPTIONS
- プロトコルバージョン: HTTP/1.0 にダウングレード
- 大文字小文字: /Admin → /admin, /ADMIN
成功 (200返却) → finding として即座に記録

### 5. JavaScript 深層解析
- 全JSファイルをダウンロード
- linkfinder でエンドポイント抽出
- secretfinder でハードコード秘密情報を検索
- Claude がJSコードを読む (チャンク処理: 1ファイルずつ、大きいファイルは
  関数単位で分割):
  * フロントエンドルーティング → 隠れ画面
  * API呼び出しパターン → 認可チェックの推測
  * エラーハンドリング → 情報漏洩の候補
  * localStorage/sessionStorage → セッション管理の弱点

### 6. APIバージョン差異検出
- /api/v1/ と /api/v2/ の両方にリクエスト
- 旧バージョンに存在して新バージョンにない機能 → 認可チェック漏れの候補
- レスポンスフォーマットの差異 → 情報漏洩の候補

### 7. WebSocket / SSE / gRPC 発見
- wss:// エンドポイントの検出
- Server-Sent Events エンドポイントの検出
- gRPC reflection の probe (.proto 取得)
- 発見したエンドポイントは bb-authtest の
  WebSocket/gRPC テスト対象リストに追加 (v3: 発見だけで終わらない)

### 8. パラメータ発見 + リフレクションチェック
- Wayback/GAU の履歴URLからパラメータ抽出
- arjun でHiddenパラメータをブルートフォース
- パラメータ値がレスポンスに含まれるか確認 (反射点 → XSS候補)

### 9. 結果の構造化 + bb-hypothesis への引き渡し
- 全結果を programs/<domain>/discovery/ に保存
- ホスト単位で整理 (bb-hypothesis の Stage 2 チャンクに対応)
- 各ホストの discovery_summary.json を生成 (軽量サマリー)
```

---

### 3.3 `bb-hypothesis` — Claude推論エンジン (最重要スキル)

```
bb-hypothesis/
├── SKILL.md
├── scripts/
│   ├── context_builder.sh     # チャンク分割 + サマリー生成
│   ├── hypothesis_store.sh    # 仮説のCRUD + ステータス管理
│   ├── chain_analyzer.sh      # 攻撃チェーン自動構築
│   ├── accuracy_tracker.sh    # 仮説精度トラッキング (v3追加)
│   └── priority_calculator.sh # 精度メトリクス加味の優先度計算 (v3追加)
├── references/
│   ├── attack_patterns/
│   │   ├── idor_patterns.md
│   │   ├── authz_bypass_patterns.md
│   │   ├── business_logic_patterns.md
│   │   ├── race_condition_patterns.md
│   │   ├── ssrf_patterns.md
│   │   ├── injection_patterns.md
│   │   ├── oauth_patterns.md
│   │   ├── jwt_patterns.md
│   │   ├── graphql_patterns.md
│   │   ├── websocket_patterns.md
│   │   ├── cache_poison_patterns.md
│   │   ├── smuggling_patterns.md
│   │   └── cloud_misconfig_patterns.md
│   ├── app_archetypes/
│   │   ├── saas_multi_tenant.md
│   │   ├── ecommerce.md
│   │   ├── fintech.md
│   │   ├── social_platform.md
│   │   └── api_platform.md
│   └── chain_templates/
│       ├── info_leak_to_ato.md
│       ├── ssrf_to_rce.md
│       ├── xss_to_ato.md
│       ├── idor_to_data_breach.md
│       └── race_to_financial.md
└── assets/
    └── hypothesis_template.json
```

**SKILL.md の核心ロジック**:
```markdown
## 設計原則

1. 全データを一度にコンテキストに入れることは禁止。
   必ず 3段階チャンク処理を行う。
2. 仮説の確信度は「Claudeの勘」ではなく、過去の精度メトリクスに基づく。
3. 重複リスクの低い仮説を優先する。ツールで見つかるものは後回し。

## ワークフロー

### Stage 1: グローバルサマリー生成

入力 (軽量データのみ):
- alive_hosts.json (~3KB)
- tech_stack.json (~10KB)

処理:
1. 全ホストを俯瞰し、アプリの種別を判定
2. ホストを「攻撃価値」で順位付け:
   - メインAPI / 管理パネル / 認証サービス → 高
   - 静的アセット配信 / CDN → 低
3. app_archetypes/ から該当パターンを選択

出力: app_summary.json
```json
{
  "app_type": "saas_multi_tenant",
  "host_priority": [
    {"host": "api.example.com", "role": "main_api", "priority": 1,
     "note": "REST API, JWT認証, マルチテナント構造の推測"},
    {"host": "admin.example.com", "role": "admin_panel", "priority": 2,
     "note": "管理者画面, 権限昇格の主要対象"},
    {"host": "app.example.com", "role": "frontend", "priority": 3,
     "note": "React SPA, JS解析の主要対象"}
  ],
  "initial_observations": [
    "JWT認証 → alg confusion, kid injection の検証対象",
    "マルチテナント → テナント分離の欠陥がP1候補",
    "/api/v1/ と /api/v2/ が共存 → バージョン差異攻撃の候補"
  ]
}
```

### Stage 2: ホスト別仮説生成 (チャンク処理の核心)

Stage 1 の host_priority 上位から1ホストずつ処理。
**絶対に複数ホストのデータを同時にコンテキストに入れない。**

入力 (1ホスト分):
- endpoints.json (そのホスト分のみ, ~5-10KB)
- parameters.json (そのホスト分のみ, ~3-5KB)
- js_analysis.json (そのホスト分のみ, ~10-20KB)
- api_spec.json (あれば, ~20-50KB)
- app_summary.json (~2KB, コンテキスト用)
- 【v3追加】 accuracy_metrics.json (~1KB, 過去の精度)

エンドポイントが100件を超える場合の追加分割:
- 機能グループごとに分割 (/api/users/*, /api/orders/*, /api/admin/* 等)
- グループ単位で仮説生成 → 最後にマージ

処理:
各エンドポイントに対して以下の観点から仮説を生成:

#### a) IDOR / Broken Access Control
- URL/ボディのIDパラメータを特定
- ID形式 (数値/UUID/slug) に応じた攻撃可能性を評価
- 「このIDは他のレスポンスから漏洩するか?」を他のエンドポイントと照合

#### b) ビジネスロジック
- 状態変更を伴うエンドポイントを特定 (POST/PUT/PATCH/DELETE)
- 金銭・数量に関わる操作 → レースコンディション候補
- ワークフロー (登録→認証→操作→決済) の各ステップを跨ぐ攻撃

#### c) 認証フロー
- ログイン/パスワードリセット/MFA/OAuth のエンドポイントを特定
- トークン生成・検証ロジックの推測

#### d) SSRF / 外部リクエスト
- ユーザー入力がサーバーリクエストに使われる箇所を特定
- URL, callback, webhook, image_url, export 等のパラメータ

#### e) インジェクション
- リフレクションが確認されたパラメータ → XSS候補
- DB操作が推測されるパラメータ → SQLi候補
- テンプレートエンジン使用が推測される → SSTI候補

出力: hypotheses/<domain>/<host>/hypotheses.json
各仮説に priority_score を付与 (Stage 3 参照)

### Stage 3: 優先度計算 (v3: 精度メトリクス加味)

各仮説に以下の計算で priority_score を付与:

priority_score =
  confidence × 0.20
  + severity_estimate × 0.25
  + bounty_estimate × 0.15
  + (1 - duplication_risk) × 0.20
  + accuracy_adjustment × 0.20  ← v3 追加

accuracy_adjustment の計算:
  過去の同タイプ仮説の的中率 (confirmed / (confirmed + rejected))
  例: 過去のIDOR仮説が 40% の確率で confirmed
      → accuracy_adjustment = 0.40

  データが十分でない場合 (同タイプの仮説が10件未満):
      → accuracy_adjustment = 0.50 (ニュートラル)

重複リスクの評価基準:
- nuclei で検出可能 → 0.95 (ほぼ確実に重複)
- 標準スキャナーで検出可能 → 0.80
- 認証済みテストが必要 → 0.40
- ビジネスロジック理解が必要 → 0.20
- 攻撃チェーン組み合わせ → 0.10

### Stage 4: クロスホスト攻撃チェーン構築

入力 (軽量サマリーのみ):
  全ホストの仮説から {id, title, type, confidence, host} のみ抽出 (~5KB)

処理:
- chain_templates/ のパターンに照合
- 異なるホストの仮説を横断的に組み合わせ
- 例: host-A の情報漏洩 + host-B のパスワードリセット欠陥 → ATO

出力: chains.json

### Stage 5: テスト計画生成

priority_score 上位の仮説に対して具体的なテスト計画を生成:
- 使用するスキル (bb-authtest / bb-scanner)
- 具体的なHTTPリクエスト
- 成功判定条件
- 必要なセットアップ

テスト計画は hypotheses/<domain>/plan.json に保存。

### Stage 6: フィードバックループ

テスト結果を受けて:
1. confirmed → finding 記録 + 追加チェーン探索
2. rejected → 「なぜ外れたか」分析:
   - 防御メカニズムの存在 → バイパス仮説を新規生成
   - 仮説の前提が誤り → 分析ログに記録
3. partial → 条件を絞り込んで再テスト

【v3追加】accuracy_tracker.sh でメトリクス更新:
- その仮説タイプの confirmed/rejected カウントを更新
- 的中率が低下しているタイプ → 次回の confidence を下方修正
- 的中率が向上しているタイプ → 次回の confidence を上方修正
```

**仮説精度トラッキング (v3 新規)**:
```json
// metrics/hypothesis_accuracy.json
{
  "last_updated": "2026-03-14T12:00:00Z",
  "total_hypotheses": 156,
  "total_confirmed": 23,
  "total_rejected": 98,
  "total_partial": 12,
  "total_pending": 23,
  "overall_accuracy": 0.177,
  "by_type": {
    "idor": {
      "total": 42, "confirmed": 12, "rejected": 25,
      "partial": 3, "pending": 2,
      "accuracy": 0.320,
      "avg_predicted_confidence": 0.65,
      "calibration_gap": -0.33,
      "trend": "improving"
    },
    "business_logic": {
      "total": 18, "confirmed": 4, "rejected": 10,
      "partial": 2, "pending": 2,
      "accuracy": 0.250,
      "avg_predicted_confidence": 0.55,
      "calibration_gap": -0.30,
      "trend": "stable"
    },
    "xss": {
      "total": 35, "confirmed": 3, "rejected": 30,
      "partial": 1, "pending": 1,
      "accuracy": 0.091,
      "avg_predicted_confidence": 0.50,
      "calibration_gap": -0.41,
      "trend": "declining"
    },
    "race_condition": {
      "total": 8, "confirmed": 2, "rejected": 4,
      "partial": 1, "pending": 1,
      "accuracy": 0.286,
      "avg_predicted_confidence": 0.40,
      "calibration_gap": -0.11,
      "trend": "well_calibrated"
    }
  },
  "by_app_type": {
    "saas_multi_tenant": { "accuracy": 0.22 },
    "ecommerce": { "accuracy": 0.15 }
  },
  "insights": [
    "XSSの的中率が9%に低下。WAFの普及でブロックされている可能性。confident下方修正推奨",
    "IDORの的中率が32%で安定。マルチテナントSaaSでは特に有効",
    "Race conditionの予測精度が最も校正されている (gap=-0.11)"
  ]
}
```

精度メトリクスの活用:
- calibration_gap が大きい (例: XSS の -0.41) → confidence を下方修正
- trend が declining → そのタイプの仮説生成を減らす
- trend が improving → そのタイプにリソースを集中
- accuracy が高いタイプ × 重複リスクが低い → 最高優先度

---

### 3.4 `bb-authtest` — 認証済みテストスキル (v3: WebSocket/gRPC テスト追加)

```
bb-authtest/
├── SKILL.md
├── scripts/
│   ├── session_manager.sh     # 複数アカウントのセッション管理 + 自動リフレッシュ
│   ├── idor_prober.sh         # ID差し替えによるIDOR検証
│   ├── authz_checker.sh       # 権限昇格テスト (水平 + 垂直)
│   ├── role_mapper.sh         # ロール別エンドポイントアクセスマップ
│   ├── oauth_tester.sh        # OAuth/OIDC フロー検証
│   ├── jwt_analyzer.sh        # JWT 解析 + 攻撃テスト
│   ├── session_tester.sh      # セッション管理テスト
│   ├── password_reset_tester.sh # パスワードリセットフロー検証
│   ├── csrf_tester.sh         # 状態変更リクエストのCSRF検証
│   ├── websocket_auth_tester.sh  # WebSocket 認可テスト (v3追加)
│   └── grpc_auth_tester.sh       # gRPC 認可テスト (v3追加)
├── references/
│   ├── idor_methodology.md
│   ├── authz_testing.md
│   ├── oauth_attacks.md
│   ├── jwt_attacks.md
│   ├── session_attacks.md
│   └── realtime_protocol_attacks.md  # WebSocket/gRPC 攻撃手法 (v3追加)
└── assets/
    └── auth_test_report.hbs
```

**SKILL.md の核心ロジック**:
```markdown
## 共通基盤の適用
- セッショントークンの有効期限監視 + 自動リフレッシュ
  session_manager.sh が 5分ごとにトークンの有効性を確認
  失効を検出 → 自動再ログイン → 進行中のテストを中断せず続行
- テストケース単位で checkpoint 保存
- エラー時: 認証エラー → 再ログイン → リトライ

## 前提条件
テストアカウント:
- Account A: 一般ユーザー (必須)
- Account B: 一般ユーザー、可能なら別テナント (必須)
- Account C: 管理者権限 (任意、取得可能な場合)
- Account D: 未認証 (認証なしリクエスト)

セッション情報は sessions/<domain>/sessions.json に保管。
トークンのリフレッシュ方法も記録。

## ワークフロー

### 1. セッション取得と管理
認証方式の自動判定:
- Cookie ベース → ログインフォームの自動操作
- Bearer Token → /auth/login API 呼び出し
- OAuth → 認可コードフロー実行
- API Key → ヘッダー or クエリ設定

自動リフレッシュ:
- JWT の exp を監視、失効5分前に refresh_token で更新
- Cookie の expires/max-age を監視
- リフレッシュ失敗 → 再ログイン → 失敗 → Slack通知 + 一時停止

### 2. エンドポイントマッピング
4つのコンテキスト (A, B, C, D) で全エンドポイントにリクエスト:

差分分析:
- C のみ 200 → 垂直権限昇格テスト対象
- A と B で異なるデータ → IDORテスト対象
- D でも 200 → 認証バイパス (P1-P2)

10エンドポイントごとに checkpoint 保存。

### 3. IDOR テスト

a) 直接オブジェクト参照:
   - URL内ID: /api/users/123 → /api/users/456
   - クエリ: ?user_id=123 → ?user_id=456
   - ボディ: {"owner_id": 123} → {"owner_id": 456}

b) ID形式別戦略:
   - 数値 → インクリメント/デクリメント
   - UUID → 他エンドポイントからの漏洩チェック
   - slug → ユーザー名推測

c) 自動判定:
   - レスポンスdiff: A のリクエストで B のデータが返る → confirmed
   - ステータスコードdiff: 200 (期待は 403) → confirmed

### 4. 垂直権限昇格テスト
- A のトークンで C 専用エンドポイントにアクセス
- ロール変更API: PUT /api/users/me に {"role": "admin"} を追加
- 機能レベル: 一般ユーザーで「削除」「設定変更」「エクスポート」試行

### 5. OAuth / OIDC テスト
- state パラメータ: なし / 空文字 / 固定値
- redirect_uri: サブドメイン変更, パストラバーサル, @攻撃
- scope: 広げてリクエスト
- code reuse: 認可コードの再利用

### 6. JWT テスト
- alg: none
- RS256 → HS256 (公開鍵でHMAC署名)
- kid: SQLi / Path Traversal
- クレーム改竄: sub, role, exp, tenant_id

### 7. パスワードリセットフロー
- トークン強度 (長さ, エントロピー, 推測可能性)
- トークン有効期限 (使用後無効化, 新規発行で旧無効化)
- レートリミット (連続送信, ブルートフォース)
- Host ヘッダーインジェクション

### 8. WebSocket 認可テスト (v3 新規)
bb-discovery が検出した WebSocket エンドポイントに対して:

a) 接続レベル認可:
   - トークンなしで接続可能か
   - 失効トークンで接続可能か
   - Account A のトークンで Account B のルームに接続可能か

b) メッセージレベル認可:
   - 認証済み接続後、他ユーザーのデータを要求するメッセージ送信
   - 管理者専用コマンドの送信 (推測ベース)

c) メッセージインジェクション:
   - メッセージ内にXSSペイロード (チャットアプリ等の場合)
   - メッセージ内にSQLiペイロード (DB操作が推測される場合)

d) レートリミット:
   - メッセージの大量送信 → DoS可能性

### 9. gRPC 認可テスト (v3 新規)
bb-discovery が取得した .proto 定義に基づき:

a) 認証なし呼び出し:
   - 各 RPC メソッドを認証なしで呼び出し
   - メタデータなしでのアクセス可否

b) 権限超過呼び出し:
   - 一般ユーザーのメタデータで管理者メソッド呼び出し
   - 別テナントのリソースIDを指定した呼び出し
```

---

### 3.5 `bb-scanner` — 脆弱性スキャン + 高度な攻撃スキル (v3: bb-advanced を統合)

```
bb-scanner/
├── SKILL.md
├── scripts/
│   ├── # === パッシブスキャン ===
│   ├── nuclei_scan.sh         # nuclei テンプレートスキャン
│   ├── cors_check.sh          # CORS設定ミス
│   ├── header_audit.sh        # セキュリティヘッダー監査
│   ├── subdomain_takeover.sh  # テイクオーバー判定
│   ├── # === インジェクション ===
│   ├── xss_check.sh           # dalfox / kxss
│   ├── sqli_check.sh          # sqlmap
│   ├── ssti_check.sh          # SSTI 検出
│   ├── crlf_check.sh          # CRLF インジェクション
│   ├── header_injection.sh    # Host ヘッダーインジェクション
│   ├── # === SSRF + OOB ===
│   ├── ssrf_check.sh          # SSRF (interactsh連携)
│   ├── blind_xss_inject.sh    # Blind XSS ペイロード注入
│   ├── # === GraphQL ===
│   ├── graphql_vuln_check.sh  # GraphQL 固有脆弱性
│   ├── # === 高度な攻撃 (旧 bb-advanced) ===
│   ├── race_condition.sh      # レースコンディション (HTTP/2 single-packet)
│   ├── cache_poison.sh        # Web Cache Poisoning
│   ├── http_smuggling.sh      # HTTP Request Smuggling
│   ├── timing_attack.sh       # タイミング攻撃
│   └── # === 防御分析 ===
│   └── waf_bypass.sh          # WAF 検出 + バイパス
├── references/
│   ├── vuln_patterns/
│   │   ├── xss.md
│   │   ├── sqli.md
│   │   ├── ssti.md
│   │   ├── ssrf.md
│   │   ├── graphql.md
│   │   ├── race_condition.md
│   │   ├── cache_poison.md
│   │   ├── http_smuggling.md
│   │   └── business_logic.md
│   ├── severity_matrix.md
│   ├── waf_bypass_techniques.md
│   └── nuclei_templates.md
└── assets/
    ├── nuclei-custom-templates/
    └── payloads/
```

**SKILL.md の核心ロジック**:
```markdown
## 共通基盤の適用
- 仮説IDごとに checkpoint 保存
- WAFブロック → waf_bypass.sh → バイパス不可ならスキップ + 記録
- ツールクラッシュ → 代替ツール or スキップ + 記録

## v3 変更: 仮説駆動 + 高度な攻撃を統合

### ワークフロー

#### Phase A: パッシブスキャン (全ホスト、低リスク)
- nuclei -t cves/ -t exposures/ -t misconfiguration/
- CORS / セキュリティヘッダー / サブドメインテイクオーバー
- これは仮説に関係なく全ホストに実施 (ベースライン)

#### Phase B: 仮説検証スキャン
bb-hypothesis の仮説に基づき、的を絞って実行:

| 仮説タイプ | 実行モジュール | 備考 |
|-----------|-------------|------|
| injection | xss/sqli/ssti/crlf_check | 反射パラメータに集中 |
| ssrf | ssrf_check + interactsh | Blind含む |
| xss (blind) | blind_xss_inject | 全入力フォーム + interactsh |
| race_condition | race_condition.sh | HTTP/2 single-packet attack |
| cache_poison | cache_poison.sh | Unkeyed header探索 |
| http_smuggling | http_smuggling.sh | CL.TE / TE.CL 検出 |
| timing | timing_attack.sh | 統計的レスポンス時間分析 |

高度な攻撃モジュール (旧 bb-advanced) の使い方:
- race_condition: bb-hypothesis が「状態変更を伴うエンドポイント」と
  判定した仮説にのみ実行。ブラインド実行は禁止。
- cache_poison: CDN使用が検出されたホストにのみ実行。
- http_smuggling: ロードバランサー検出時にのみ実行。
  false positive が多いため、確認はClaude が手動判断。
- timing_attack: 認証エンドポイントにのみ実行。50リクエスト×2条件。

#### Phase C: WAF バイパス (ブロック発生時)
1. WAFの種類を特定 (Cloudflare, AWS WAF, Akamai等)
2. waf_bypass_techniques.md の手法を順に試行
3. バイパス成功 → 元のテストを再実行
4. バイパス失敗 → そのホストをスキップ + knowledge/waf_notes/ に記録

#### Phase D: 結果フィードバック
- 成功 → bb-hypothesis にconfirmedを報告 + 精度メトリクス更新
- 失敗 → bb-hypothesis にrejectedを報告 + 防御分析の依頼
- WAF検出 → waf_notes に記録 + バイパス仮説の生成依頼

### OOB (Out-of-Band) 検証基盤 (旧 bb-infra を統合)

interactsh の管理を bb-scanner 内に統合:

起動: bb-scanner 開始時に interactsh-client をバックグラウンド起動
監視: 30秒ごとにコールバックを確認
記録: コールバック検出 → finding として即時記録 + Slack通知
停止: bb-scanner 終了時に interactsh を停止

Blind XSS の運用:
- 全入力フォームに Blind XSS ペイロードを注入 (bb-authtest と連携)
- ペイロードに interactsh URL + Cookie/DOM情報収集スクリプト
- 管理者画面で発火した場合 → 自動で高重大度findingに分類
```

---

### 3.6 `bb-tracker` — 統合管理スキル (v3: OOB基盤 + 精度メトリクス統合)

```
bb-tracker/
├── SKILL.md
├── scripts/
│   ├── init_program.sh        # 新規プログラム登録
│   ├── update_assets.sh       # 資産情報更新
│   ├── diff_assets.sh         # 差分検出 (v3: 仮説優先フロー)
│   ├── finding_manager.sh     # 発見事項のCRUD
│   ├── stats.sh               # 統計ダッシュボード
│   ├── session_refresh.sh     # 認証トークン自動リフレッシュ (旧bb-infra)
│   ├── interactsh_monitor.sh  # OOBコールバック監視 (旧bb-infra)
│   ├── accuracy_report.sh     # 仮説精度レポート生成 (v3追加)
│   └── bounty_analytics.sh    # 報奨金分析 (v3追加)
├── references/
│   └── schema.md
└── assets/
    └── dashboard.html
```

**SKILL.md 核心ロジック**:
```markdown
## 差分監視フロー (v3 書き換え: 仮説優先)

v2 の問題: 新規資産発見 → nuclei スキャン → 他のハンターと競合
v3 の戦略: 新規資産発見 → bb-hypothesis に即座に投入 → 仮説駆動テスト

### 差分検出時のフロー

1. bb-recon を再実行 (前回の checkpoint から差分のみ)
2. 新規サブドメイン/エンドポイント検出
3. 【v3 変更】 nuclei を回す前に:
   a. 新規資産を bb-discovery に投入 (最小限のスキャン: テック検出 + API取得)
   b. 結果を bb-hypothesis に投入 → 仮説生成
   c. 仮説に基づくテストを bb-authtest / bb-scanner で実行
4. 仮説テストと並行して nuclei パッシブスキャンも実行 (ただし優先度は低い)

理由: nuclei で見つかるものは全世界のハンターが同時に見つける。
仮説駆動テストで見つかるものは Claude 独自の発見になる。
先に仮説テストを走らせることで、重複リスクを最小化する。

### 知識の蓄積

programs/<domain>/knowledge/ に以下を蓄積:
- program_notes.md: プログラム固有の傾向
  「IDORレポートはSeverity下方修正されやすい」
  「Race Conditionに対して好意的」等
- waf_notes.md: WAFの種類とバイパス成否
- defense_patterns.md: 防御メカニズムの分析結果
- rejection_log.md: リジェクト/重複の理由と学び

### 仮説精度レポート (v3 追加)

accuracy_report.sh が月次で生成:
- 全体的中率の推移
- タイプ別的中率の推移
- 予測confidence vs 実際の的中率 (校正グラフ)
- 改善提案 (「XSSの confidence を0.15下げるべき」等)

### 報奨金分析 (v3 追加)

bounty_analytics.sh が月次で生成:
- 月次・四半期の報奨金集計
- 脆弱性タイプ別の収益
- プログラム別のROI (投入時間あたりの報奨金)
- 時間効率の高いプログラム/脆弱性タイプの推薦
```

---

### 3.7 `bb-reporter` — レポート生成スキル

```
bb-reporter/
├── SKILL.md
├── scripts/
│   ├── generate_report.sh     # finding → レポート変換
│   ├── chain_report.sh        # 攻撃チェーンレポート (v3追加)
│   ├── duplicate_check.sh     # 公開レポートとの重複チェック
│   └── poc_recorder.sh        # PoC スクリプト + asciinema 録画
├── references/
│   ├── templates/
│   │   ├── hackerone.md
│   │   ├── bugcrowd.md
│   │   └── intigriti.md
│   ├── good_report_examples.md
│   └── writing_tips.md
└── assets/
    └── report_template.docx
```

**SKILL.md 核心ロジック**:
```markdown
## ワークフロー

### 1. 入力データ収集
- bb-tracker から finding の全情報を取得
- 関連する仮説 (hypothesis_id) の情報も取得
- 攻撃チェーンの場合は関連する全findingを取得

### 2. レポート構成
Claudeが以下を自動生成:

a) タイトル: 簡潔でインパクトを明確に
   良い例: "IDOR in /api/users/{id} allows access to any user's PII"
   悪い例: "Broken access control vulnerability"

b) サマリー: 1-2文で脆弱性の本質
c) 影響度: ビジネスインパクトを具体数字で表現
   「約10万ユーザーの個人情報にアクセス可能」
d) 再現手順: curl コマンドで完全再現可能に
e) PoC: スクリーンショット + リクエスト/レスポンス
f) 修正提案: OWASP ベストプラクティスへの参照付き
g) CVSS算出根拠

### 3. 攻撃チェーンレポート (v3追加)
単体の脆弱性だけでなく、チェーン全体のストーリーを記述:
- Step 1: 情報漏洩でメールアドレスを取得 (IDOR, P3)
- Step 2: パスワードリセットのトークン推測 (P2)
- Step 3: 組み合わせでアカウント乗っ取り (P1)
→ 「単体ではそれぞれ P3/P2 だが、組み合わせで P1 相当」

### 4. 重複回避チェック
- HackerOne Hacktivity / Bugcrowd Crowdstream を検索
- 類似の脆弱性が過去に報告されていないか確認
- 報告済みの場合 → 差別化ポイントを明記
  または → 報告を見送る判断をユーザーに提示

### 5. プラットフォーム最適化
- HackerOne: Markdown
- Bugcrowd: 専用フィールド分割
- 日本語 / 英語の切り替え
```

---

## 4. 統合ワークフロー例

### 4.1 新規プログラム開始

```bash
claude "HackerOneの example.com を開始。
スコープ *.example.com。フルRecon + 仮説構築まで"
```

実行フロー:
1. `bb-tracker` → プログラム初期化
2. `bb-recon` → サブドメイン列挙 → DNS → ポート → テック → クラウド → Git
   (各フェーズで checkpoint 保存。エラーは自動リトライ/フォールバック)
3. `bb-discovery` → ディレクトリ → JS解析 → API取得 → GraphQL → WebSocket
   (ホスト単位で checkpoint 保存)
4. `bb-hypothesis` Stage 1 → app_summary.json 生成
5. `bb-hypothesis` Stage 2 → ホスト別仮説生成 (上位5ホスト、1つずつチャンク処理)
6. `bb-hypothesis` Stage 3 → 精度メトリクス加味の優先度付け
7. `bb-hypothesis` Stage 4 → クロスホスト攻撃チェーン
8. 上位10件の仮説 + 2件のチェーンをユーザーに提示
9. Slack 通知

ここでセッションが切れても、各スキルの checkpoint から再開可能。

### 4.2 仮説駆動テスト

```bash
claude "example.com の仮説上位5件を自動検証して"
```

1. `bb-hypothesis` → priority_score 上位5件を取得
2. 振り分け:
   - HYP-001 (IDOR, score:82) → `bb-authtest`
   - HYP-003 (Race Condition, score:75) → `bb-scanner`
   - HYP-007 (OAuth redirect, score:71) → `bb-authtest`
   - HYP-012 (SSRF, score:68) → `bb-scanner` (interactsh使用)
   - HYP-015 (Cache Poison, score:65) → `bb-scanner`
3. 各テストを実行 (テストケースごとに checkpoint)
4. 結果を bb-hypothesis にフィードバック
5. 精度メトリクス更新 (accuracy_tracker.sh)
6. confirmed → bb-reporter でレポート下書き
7. rejected → 防御分析 → バイパス仮説生成

### 4.3 差分監視 (v3: 仮説優先)

```bash
claude "全プログラムの差分チェック"
```

1. `bb-tracker` → 全アクティブプログラム列挙
2. `bb-recon` → 各プログラムの差分Recon (前回 checkpoint から)
3. 新規資産検出!
4. 【v3の差別化】即座に bb-discovery (最小限) → bb-hypothesis 投入
   → 仮説生成 → 高確信度の仮説から先にテスト
5. nuclei パッシブスキャンは並行して低優先度で実行
6. Slack: 「example.com: 新規サブドメイン3件、仮説8件生成、テスト開始」

---

## 5. セキュリティ・倫理ガードレール

```markdown
## 全スキル共通ルール

1. スコープ厳守
   - 全ツール実行前に bb-tracker のスコープ定義をチェック
   - Out of Scope へのリクエストは即座にブロック
   - ワイルドカードスコープでも明示的除外を確認
   - スコープ外アクセスの疑い → レベル5 致命的エラー → 即停止

2. レートリミット遵守
   - rate_manager.sh による adaptive レート制御
   - ターゲットのインフラに過負荷をかけない
   - 429/403 増加 → 自動減速

3. テストアカウントの使用
   - 他ユーザーのアカウントでのテスト禁止
   - 自分で作成したアカウントのみ使用
   - 本番データの破壊・改変を避ける

4. 完全なログ
   - 全リクエストをタイムスタンプ付きで記録
   - 「何を・いつ・なぜ」を追跡可能に

5. Responsible Disclosure
   - 脆弱性はプログラム経由でのみ報告
   - 未報告脆弱性の悪用禁止
```

---

## 6. ディレクトリ構造 (v3 最終形)

```
~/.claude-code/skills/
├── bb-recon/           # 偵察
├── bb-discovery/       # コンテンツ発見
├── bb-hypothesis/      # 推論エンジン (最重要)
├── bb-authtest/        # 認証済みテスト
├── bb-scanner/         # スキャン + 高度攻撃 + OOB (旧bb-advanced + bb-infra統合)
├── bb-tracker/         # 管理 + OOB監視 + 精度トラッキング (旧bb-infra一部統合)
├── bb-reporter/        # レポート生成
└── bb-common/          # 共通基盤 (checkpoint, error_handler, rate_manager)

~/bb-workspace/
├── programs/
│   └── example-com/
│       ├── program.json
│       ├── assets.json
│       ├── findings.json
│       ├── recon/
│       ├── discovery/
│       ├── scans/
│       ├── reports/
│       ├── hypotheses/
│       │   ├── app_summary.json     # Stage 1 出力
│       │   ├── hypotheses.json      # Stage 2 出力 (全ホスト統合)
│       │   ├── chains.json          # Stage 4 出力
│       │   └── plan.json            # Stage 5 出力
│       └── knowledge/
│           ├── program_notes.md
│           ├── waf_notes.md
│           └── defense_patterns.md
├── sessions/
│   └── example-com/
│       └── sessions.json
├── checkpoints/                     # v3 追加
│   └── example-com/
│       ├── bb-recon/state.json
│       ├── bb-discovery/state.json
│       ├── bb-authtest/state.json
│       └── bb-scanner/state.json
├── metrics/                         # v3 追加
│   ├── hypothesis_accuracy.json
│   └── bounty_analytics.json
├── knowledge/
│   ├── technique_log.md
│   └── rejection_log.md
├── config/
│   ├── rate_limits.json
│   └── notification.json
└── tools/
    └── install_all.sh
```

---

## 7. 実装ロードマップ

### Phase 1: 共通基盤 + 管理 (1週間)
- [ ] bb-common (checkpoint, error_handler, rate_manager)
- [ ] bb-tracker (プログラム管理 + OOB基盤)
- [ ] install_all.sh (全ツール自動インストール)
- [ ] MCP Server 設定 (Slack, interactsh)

### Phase 2: 偵察・発見 (1-2週間)
- [ ] bb-recon (checkpoint対応済み)
- [ ] bb-discovery (checkpoint対応済み)
- [ ] 実ターゲットでの動作確認

### Phase 3: 推論エンジン (2週間 — 最重要)
- [ ] bb-hypothesis (チャンク処理、精度トラッキング含む)
- [ ] attack_patterns/ references 全作成
- [ ] app_archetypes/ references 全作成
- [ ] 仮説精度の初期ベースライン測定

### Phase 4: 攻撃・検証 (2週間)
- [ ] bb-authtest (WebSocket/gRPC含む)
- [ ] bb-scanner (高度な攻撃モジュール含む)
- [ ] bb-hypothesis ↔ bb-authtest/bb-scanner のフィードバックループ接続

### Phase 5: 出力・最適化 (1週間)
- [ ] bb-reporter
- [ ] 差分監視ワークフロー (仮説優先フロー)
- [ ] bounty_analytics

### Phase 6: 運用・改善 (継続的)
- [ ] 精度メトリクスに基づく仮説プロンプト改善
- [ ] ナレッジベース蓄積
- [ ] 新テクニック・パターン追加
- [ ] スキルのEval実行・チューニング
