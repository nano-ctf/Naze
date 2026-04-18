---
description: >
  攻撃仮説を構築する。Recon/Discovery データを分析し、
  脆弱性仮説を優先度付きで生成。チャンク処理でコンテキスト管理。
  references/attack_patterns/ と references/app_archetypes/ を参照。
---

# Bug Bounty Hypothesis Skill

## トリガー条件

以下のいずれかについてユーザーが言及した場合にこのスキルを起動する:

- 「仮説」「hypothesis」「仮説構築」「攻撃仮説」
- 「脆弱性分析」「vulnerability analysis」
- 「攻撃パターン」「attack pattern」
- 「優先度付け」「prioritize」「priority」
- `/hypothesis` コマンドの実行
- 「どこを攻撃すべきか」「何をテストすべきか」という要求

---

## 設計原則

### 原則 1: チャンク処理必須
全データを一度にコンテキストに入れることは禁止。中規模ターゲットでも全データは ~400KB (~100K tokens) に達する。必ず6段階のチャンク処理を行う。

### 原則 2: 精度メトリクス参照
仮説の confidence は「直感」ではなく、`workspace/metrics/hypothesis_accuracy.json` の過去データに基づいて補正する。calibration_gap が大きいタイプは confidence を下方修正する。

### 原則 3: 重複リスクの低い仮説を優先
nuclei や標準スキャナーで検出可能な脆弱性は後回し。ビジネスロジック理解や攻撃チェーン構築が必要な、自動化困難な仮説に注力する。

### 原則 4: 1ホスト1チャンク
Stage 2 では絶対に複数ホストのデータを同時にコンテキストに入れない。前のホストのデータは破棄してから次のホストに移る。

---

## チャンク閾値

| 条件 | 閾値 | 対応 |
|------|------|------|
| ホスト数 | > 10 | Stage 1 でトップ10に絞る |
| エンドポイント数 (1ホスト) | > 100 | 機能グループ別に分割処理 |
| JS/API スペック | > 50KB | 要約を生成してから投入 |
| パラメータ数 (1ホスト) | > 200 | 反射点ありのパラメータを優先 |

---

## 参照ファイルマッピング

### attack_patterns/ (仮説カテゴリごとの参照)

| カテゴリ | 参照ファイル |
|---------|------------|
| a) IDOR / Broken Access Control | `references/attack_patterns/idor_patterns.md` |
| b) ビジネスロジック | `references/attack_patterns/business_logic_patterns.md` |
| c) 認証フロー (OAuth) | `references/attack_patterns/oauth_patterns.md` |
| c) 認証フロー (JWT) | `references/attack_patterns/jwt_patterns.md` |
| d) SSRF | `references/attack_patterns/ssrf_patterns.md` |
| e) インジェクション | `references/attack_patterns/injection_patterns.md` |
| f) ORM Leaking | `references/attack_patterns/orm_leak_patterns.md` |
| g) Parser Differentials | (推論ルール内蔵) |
| h) XS-Leak | (推論ルール内蔵) |
| i) AI/LLM | `references/ai_llm_patterns/` |
| j) フレームワーク固有 | (テクノロジースタックに応じて動的選択) |
| k) SAML | (推論ルール内蔵) |
| l) Blind SSTI | (推論ルール内蔵) |

### app_archetypes/ (Stage 1 でアプリ種別に応じて選択)

| アプリ種別 | 参照ファイル |
|-----------|------------|
| SaaS マルチテナント | `references/app_archetypes/saas_multi_tenant.md` |
| EC サイト | `references/app_archetypes/ecommerce.md` |
| フィンテック | `references/app_archetypes/fintech.md` |
| ソーシャルプラットフォーム | `references/app_archetypes/social_platform.md` |
| API プラットフォーム | `references/app_archetypes/api_platform.md` |
| AI 統合アプリ | `references/app_archetypes/ai_integrated_app.md` |

### chain_templates/ (Stage 4 でチェーン構築時に参照)

| チェーンパターン | 参照ファイル |
|----------------|------------|
| 情報漏洩 → ATO | `references/chain_templates/info_leak_to_ato.md` |
| SSRF → RCE | `references/chain_templates/ssrf_to_rce.md` |
| XSS → ATO | `references/chain_templates/xss_to_ato.md` |
| IDOR → データ漏洩 | `references/chain_templates/idor_to_data_breach.md` |
| レースコンディション → 金銭的損害 | `references/chain_templates/race_to_financial.md` |

### metrics/ (全ステージで精度補正に参照)

| ファイル | 用途 |
|---------|------|
| `workspace/metrics/hypothesis_accuracy.json` | 仮説タイプ別の的中率・calibration_gap・trend |

---

## 全6ステージ ワークフロー

### Stage 1: グローバルサマリー生成

**入力**: `alive_hosts.json` + `tech_stack.json` (軽量データのみ、合計 ~15KB)

**処理**:
1. 全ホストを俯瞰し、アプリケーション種別を判定する
   - ドメイン名、テクノロジースタック、エンドポイントパターンから推定
   - `app_archetypes/` の該当パターンファイルを選択する
2. ホストを「攻撃価値」で順位付けする
   - 最高: メインAPI、認証サービス、管理パネル、決済API
   - 高: ユーザー向けWebアプリ、内部API
   - 中: ドキュメントサイト、ステージング
   - 低: 静的アセット、CDN、ステータスページ
   - ホスト数 > 10 → トップ10に絞る
3. テクノロジースタックから初期の攻撃仮説メモを生成する

**出力**: `app_summary.json` (~2KB)

---

### Stage 2: ホスト別仮説生成 (チャンク処理の核心)

**最重要ルール**: 上位ホストから1つずつ処理。複数ホストを同時にコンテキストに入れない。

**入力** (1ホスト分、合計 ~40-90KB):
- `endpoints.json` (そのホスト分)
- `parameters.json` (そのホスト分)
- `js_analysis.json` (そのホスト分)
- `api_spec.json` (あれば)
- `app_summary.json` (コンテキスト用)
- `hypothesis_accuracy.json` (精度補正用)

**エンドポイント > 100件の場合**: URLの第2-3セグメントで機能グループに分割し、グループ単位で仮説生成 → マージ

**仮説カテゴリ (a-l)**:

#### a) IDOR / Broken Access Control
- IDパラメータの特定 (パス、クエリ、ボディ)
- ID形式評価: 数値連番 (confidence +0.15) > slug (+0.10) > UUID (漏洩確認必要)
- メソッド別severity: GET=medium, PUT/DELETE=high-critical
- ネストされたリソースは外側/内側/両方の3パターンをテスト
- 他エンドポイントからのID漏洩を照合

#### b) ビジネスロジック (レースコンディション含む)
- 状態変更エンドポイント (POST/PUT/PATCH/DELETE) を列挙
- 金銭操作キーワード: coupon, credit, balance, transfer, withdraw, purchase, checkout
- ワークフロー分析: ステップ省略、順序入れ替え、途中脱落
- 数値境界: 負数、0、小数、巨大数
- HTTP/2 single-packet による二重実行

#### c) 認証フロー
- パスワードリセット: トークン推測可能性、Host header injection
- OAuth: state 欠如、redirect_uri 検証不備、scope 昇格
- JWT: alg:none、RS256→HS256、kid injection、クレーム改竄
- MFA: ステップ省略、レスポンス改竄、バックアップコードブルートフォース

#### d) SSRF / 外部リクエスト
- URL受取パラメータ: url, callback, webhook, image_url, import_url, feed_url
- 機能別: URLプレビュー、ファイルインポート、Webhook設定、PDF生成
- クラウドメタデータ: 169.254.169.254, metadata.google.internal

#### e) インジェクション (XSS, SQLi, SSTI)
- XSS: 反射点の位置 (HTML/属性/JS/URL) でペイロード決定、CSP バイパス評価
- SQLi: DB操作パラメータ (search, filter, sort, id)、エラーメッセージ分析
- SSTI: テンプレート処理エンドポイント (メール、PDF、プレビュー)

#### f) ORM Leaking
- フィルタ/ソートAPI: filter[field], where[field], sort, order_by
- ORM推定: テクノロジースタックから (Sequelize, Prisma, Django ORM, ActiveRecord)
- 隠しフィールド推定: password_hash, role, is_admin, api_key
- ブーリアンベース抽出: filter[field][startsWith]=a

#### g) Parser Differentials
- リバースプロキシ vs アプリのパス解釈差異
- Content-Type 不一致
- ダブルエンコーディング

#### h) XS-Leak
- 認証状態でレスポンスが変化するエンドポイント
- ステータスコード差異 (200 vs 404)
- タイミング/サイズ差異のサイドチャネル

#### i) AI/LLM プロンプトインジェクション
- AI機能: チャットボット、テキスト生成、画像分析、コード生成
- システムプロンプト漏洩、権限外操作誘導、データ抽出
- 間接プロンプトインジェクション (メール、Webページ、アップロードファイル)

#### j) フレームワーク固有脆弱性
- Next.js: Server Actions CSRF、middleware bypass
- Spring: Actuator、SpEL injection
- Rails: Strong Parameters バイパス
- Laravel: Debug mode、.env 漏洩
- Express: Prototype pollution

#### k) SAML 認証バイパス
- XML Signature Wrapping
- コメントインジェクション
- 署名なしアサーション受理

#### l) Blind SSTI
- レスポンスに結果が表示されないSSTI
- 時間ベース、OOB (Interactsh)、エラーベースの検出

---

### Stage 2.5: Preflight Precondition Verifier [pt-verify]

**目的**: Stage 2 の仮説の `preconditions[]` を Discovery の `inferences[]` と突合し、refuted 仮説を早期除外する。

```bash
# --no-verify 指定時はスキップ
if [[ "${VERIFY_MODE:-on}" != "off" ]]; then
  bash "$PROJECT_ROOT/scripts/verify/precondition_resolver.sh" "$DOMAIN"
fi
```

**判定ロジック**:
- 全 required precondition が confirmed → `confidence_posterior += 0.10`
- いずれかの required が refuted → 仮説の `preflight_verdict = refuted`、Stage 3 で priority_score=0
- unknown かつ cheap_check あり → その場で Mode 1/2 を実行
- unknown かつ cheap_check なし → `preflight_verdict = preconditions_unknown`

**出力追加**: 各仮説に `preconditions[]`, `confidence_history[]`, `confidence_posterior`, `preflight_verdict` が追記される。

**メトリクス**: `by_stage.hypothesis_preflight.*` が自動更新。

---

### Stage 3: 優先度計算

**計算式**:
```
priority_score = (confidence × 0.20
               + severity_estimate × 0.25
               + bounty_estimate × 0.15
               + (1 - duplication_risk) × 0.20
               + accuracy_adjustment × 0.20)
               × precondition_confidence
```

**precondition_confidence (新規乗算項)** — Stage 2.5 の結果から算出:
- `preflight_verdict == "refuted"` → 0.0 (仮説自動除外)
- `preflight_verdict == "preconditions_confirmed"` → 1.0
- `preflight_verdict == "preconditions_unknown"` → 0.5 (required preconditions の verdict 構成による)

**severity 正規化**: critical=1.0, high=0.8, medium=0.5, low=0.2, info=0.0

**bounty 正規化**: $10000+=1.0, $5000-9999=0.8, $2000-4999=0.6, $500-1999=0.4, $100-499=0.2, <$100=0.1

**重複リスク基準**:
- nuclei 検出可能: 0.95
- 標準スキャナー検出可能: 0.80
- 認証済みテスト必要: 0.40
- ビジネスロジック理解必要: 0.20
- 攻撃チェーン組み合わせ: 0.10

**accuracy_adjustment**: `by_type[type].accuracy` (10件未満なら 0.50)

**calibration_gap 補正**: |gap| > 0.30 → confidence += gap * 0.5

---

### Stage 4: クロスホスト攻撃チェーン構築

**入力**: 全仮説の軽量サマリー (`{id, title, type, confidence, host}` のみ、~5KB)

**処理**:
1. `chain_templates/` のパターンに各仮説を照合
2. 異なるホストの仮説を横断的に組み合わせ
3. チェーンの成功確率 = 各ステップの confidence の積
4. チェーンのインパクトに基づいて chain_priority_score を付与

**出力**: `chains.json`

---

### Stage 5: テスト計画生成

priority_score 上位の仮説に対して具体的なテスト計画を生成:
- 使用スキル (pt-authtest / pt-scanner)
- 具体的HTTPリクエスト (メソッド、URL、ヘッダー、ボディ)
- セットアップ要件
- 成功判定条件
- 偽陽性チェック手順
- 所要時間見積もり

**バッチ化**: 同一スキルのテストをまとめて実行。pt-authtest → pt-scanner の順。

**出力**: `test_plan.json`

---

### Stage 6: フィードバックループ

テスト結果に基づく仮説更新:

- **confirmed**: finding 記録 → チェーン探索 → 類似エンドポイントに追加仮説 → `by_type[type].confirmed++`
- **rejected**: 原因分析 (防御メカニズム → バイパス仮説 / 前提誤り → 記録 / テスト不十分 → 再テスト) → `by_type[type].rejected++`
- **partial**: 条件絞り込み → 再テスト仮説 → `by_type[type].partial++`

精度メトリクス更新:
- accuracy 再計算: confirmed / (confirmed + rejected)
- calibration_gap 再計算: accuracy - avg_predicted_confidence
- trend 判定: 直近10件の accuracy と全体 accuracy を比較
- insights 自動生成: accuracy < 0.10 → 警告、gap < -0.30 → confidence 下方修正推奨

---

## 仮説出力フォーマット

```json
{
  "id": "HYP-001",
  "type": "idor",
  "category": "a",
  "title": "IDOR in /api/users/{id} - numeric ID allows enumeration",
  "target": {
    "host": "api.example.com",
    "endpoint": "/api/users/{id}",
    "method": "GET",
    "parameter": "id (path)",
    "parameter_type": "numeric_sequential"
  },
  "confidence": 0.75,
  "confidence_raw": 0.80,
  "confidence_adjustment": -0.05,
  "severity_estimate": "high",
  "bounty_estimate": "$2000-$5000",
  "duplication_risk": 0.30,
  "duplication_rationale": "認証済みテストが必要、スキャナーでは発見困難",
  "priority_score": 78,
  "accuracy_adjustment": 0.32,
  "test_plan": {
    "skill": "pt-authtest",
    "setup": ["Account A と Account B のセッションを取得"],
    "requests": [
      {
        "description": "Account B のトークンで Account A のプロファイルにアクセス",
        "method": "GET",
        "url": "/api/users/{account_a_id}",
        "headers": {"Authorization": "Bearer {account_b_token}"},
        "expected_vulnerable": "200 with Account A's data",
        "expected_secure": "403 or 404"
      }
    ],
    "success_criteria": "Account B のトークンで Account A のデータが返却される",
    "false_positive_check": "レスポンスの内容が Account A 固有のデータを含むか確認"
  },
  "rationale": "数値連番IDでユーザーリソースを参照しており、ID列挙は容易",
  "related_hypotheses": ["HYP-003"],
  "chain_potential": "HYP-003 (メール漏洩) と組み合わせて ATO チェーンの可能性"
}
```

---

## データフローまとめ

```
[pt-recon]                    [pt-discovery]
    │                              │
    ├─ alive_hosts.json            ├─ endpoints.json (per host)
    └─ tech_stack.json             ├─ parameters.json (per host)
         │                         ├─ js_analysis.json (per host)
         │                         └─ api_spec.json (per host)
         │                              │
         ▼                              │
  ┌─ Stage 1 ─────────────┐            │
  │ グローバルサマリー生成   │            │
  │ app_summary.json 出力   │            │
  └────────┬───────────────┘            │
           │                             │
           ▼                             ▼
  ┌─ Stage 2 ─────────────────────────────┐
  │ ホスト別仮説生成 (1ホストずつ)           │
  │ hypotheses/{host}/hypotheses.json 出力  │
  │ ← attack_patterns/*.md 参照             │
  │ ← hypothesis_accuracy.json 参照         │
  └────────┬──────────────────────────────┘
           │
           ▼
  ┌─ Stage 3 ──────────────┐
  │ 優先度計算               │
  │ prioritized_hypotheses   │
  └────────┬───────────────┘
           │
           ▼
  ┌─ Stage 4 ──────────────┐
  │ クロスホスト攻撃チェーン  │
  │ chains.json              │
  │ ← chain_templates/ 参照  │
  └────────┬───────────────┘
           │
           ▼
  ┌─ Stage 5 ──────────────┐
  │ テスト計画生成           │
  │ test_plan.json           │
  └────────┬───────────────┘
           │
           ▼
  [pt-authtest / pt-scanner]
           │
           ▼
  ┌─ Stage 6 ──────────────┐
  │ フィードバックループ     │
  │ メトリクス更新           │
  │ → hypothesis_accuracy    │
  └────────────────────────┘
```
