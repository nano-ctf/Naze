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

### Vuln Type Registry (Single Source of Truth)

**`references/vuln_registry.json`** が全 vuln type と artifact path を保持する。Stage 2 ではこの registry を読み込み、`status` (complete / partial / planned) を確認した上で attack_pattern を参照する。**ハードコードされた a-l 一覧を持たない**。

```bash
# 全 vuln type の status を一覧表示
bash "$PROJECT_ROOT/scripts/hypothesis/validate_registry.sh" --json
```

registry の各 entry が持つ情報:

```json
{
  "vuln_types": {
    "<type_slug>": {
      "label": "...",
      "hypothesis_category": "a-m",  // 大カテゴリ (categories_meta 参照)
      "owasp": ["A01:2021"],
      "severity_default": "high|medium|low|critical",
      "tester_agent": "idor-tester|injection-tester|...",
      "artifacts": {
        "attack_pattern": "references/attack_patterns/<type>_patterns.md",
        "oracle": "references/oracles/<type>_oracle.md",
        "refinement": "references/refinement_strategies/<type>_refinement.md",
        "poc": "references/poc_templates/<type>_poc.md"
      },
      "artifacts_present": { ... },     // validate_registry.sh が更新
      "completion_score": 0.0-1.0,
      "status": "complete|partial|planned"
    }
  }
}
```

**Stage 2 での registry 利用ルール**:
- `status == complete` の type は **Mythos pipeline 全段 (oracle / refinement / poc) が機能する** ので最優先で仮説生成
- `status == partial` の type は仮説は生成できるが、欠けている artifact (oracle 等) の段で fallback 動作 (LLM verdict / 既存 generic template) になる旨を仮説 metadata に記録
- `status == planned` の type は仮説生成しない (skill 起動時 warning)

**新 vuln type 追加手順** (拡張性):
1. `references/vuln_registry.json` の `vuln_types` に entry 追加
2. `references/attack_patterns/<type>_patterns.md` 等 4 artifact を作成 (順次 OK)
3. `bash scripts/hypothesis/validate_registry.sh` 実行 → status が自動更新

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
| `workspace/metrics/domains/<domain>/learning_context.json` | per-domain confirmed 履歴 + learned payload features (Stage 1 で読込) |
| `workspace/metrics/cross_domain_evasion.json` | vuln_type 別 marker 出現頻度 (Stage 3 priority 補正で利用) |

---

## 全6ステージ ワークフロー

### Stage 1: グローバルサマリー生成

**入力**: `alive_hosts.json` + `tech_stack.json` (軽量データのみ、合計 ~15KB) + per-domain learning_context (もしあれば、~5KB)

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
4. **Recon の vuln_priors.json をロード** (Phase 6.1 — tech-stack-driven prior)
   ```python
   priors_path = f"workspace/programs/{domain}/recon/vuln_priors.json"
   if os.path.exists(priors_path):
       priors = json.load(open(priors_path))
       app_summary["vuln_priors"] = {p["vuln_type"]: p for p in priors.get("priors", [])}
   ```
   `recon/infer_vuln_priors.sh` (Step 12) が tech stack / inferences / open ports から事前算出
5. **過去エンゲージから学習データをロード** (Phase 4 — learning loop read 側)
   ```python
   import re
   safe_domain = re.sub(r"[^a-zA-Z0-9._-]", "_", domain)
   ctx_path = f"workspace/metrics/domains/{safe_domain}/learning_context.json"
   if os.path.exists(ctx_path):
       ctx = json.load(open(ctx_path))
       app_summary["learning_context"] = {
           "previously_confirmed_types": list(ctx.get("learned_payload_features", {}).keys()),
           "winning_markers_per_type": ctx.get("learned_payload_features", {}),
           "confirmed_endpoint_patterns": [
               f["request_summary"]["url_pattern"]
               for f in ctx.get("confirmed_findings", [])
               if f.get("request_summary", {}).get("url_pattern")
           ],
       }
   ```
   `learning_context.json` は `scripts/hypothesis/extract_evasion.sh` (Phase 3) が confirmed finding ごとに書き込む。
   このデータは Stage 2 の relevance scoring と Stage 3 priority に伝播する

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

**仮説カテゴリ (registry-driven)**:

Stage 2 開始時に `references/vuln_registry.json` を読み込み、各 vuln type について:

1. **`status` を確認**:
   - `complete` → 通常通り仮説生成、Mythos pipeline (oracle / refine / poc) 全段使用可
   - `partial` → 仮説生成可。欠ける artifact (例: oracle 不在) は `pipeline_gaps[]` に記録 → tester は LLM verdict に fallback
   - `planned` → スキップ (artifact が未整備のため信頼できる仮説生成不可)
2. **`artifacts.attack_pattern` を参照** して category 固有の推論ルールを読み込む
3. **`hypothesis_category`** で大分類グルーピングし、ホスト・エンドポイントとの relevance を評価
4. **`severity_default`** を仮説の `severity_estimate` のベースラインに使用
5. **`tester_agent`** を仮説の `test_plan.dispatch_tester` に格納 (Stage 5 で利用)
6. **`maturity` を読み baseline confidence を補正** (Phase 4.5)
   - `validated` → confidence_raw += 0.10
   - `noisy` → confidence_raw -= 0.20
   - `developing` / `baseline` → 0
7. **Stage 1 の `app_summary.learning_context` を反映** (Phase 4.3)
   - vuln_type が `previously_confirmed_types` に含まれる → confidence_raw += 0.10 (per-domain で実証済み)
   - endpoint pattern が `confirmed_endpoint_patterns` にマッチ → relevance score += 0.15
8. **Stage 1 の `app_summary.vuln_priors` を反映** (Phase 6.1 — tech-stack prior)
   - registry の vuln_type に対応する prior が存在 → `relevance += prior.score * 0.30` (上限 +0.30)
   - prior.score < 0.20 の type は **Stage 2 で skip 候補** (時間節約、ただし `--no-skip` で強制実行可能)
   - prior 不在の type は中立 (= 既存 relevance scoring を変更しない)

**categories_meta** (registry の同名 field 参照): 大分類は `a` (IDOR) 〜 `m` (Supply Chain) で拡張可能。新カテゴリ追加は registry の `categories_meta` に 1 行追加するだけ。

**推論ルール本体は attack_pattern ファイル側に置く**。本 skill には category 別の推論ロジックを書かない (= ハードコード排除)。例えば IDOR は `references/attack_patterns/idor_patterns.md` を読んで「ID 形式評価」「メソッド別 severity」などの規則を取得する。

**spirit**: 「仮説 a-l」のような skill 内固定 enum を持たず、registry を回す。完全に動的な extensibility — 新 vuln type を `vuln_registry.json` に追加 + artifact 4 ファイルを新設すれば自動的に Stage 2 で生成対象になる。

**仮説 metadata に必須記録**:
- `vuln_type` (registry の slug、例: `idor`, `business_logic`)
- `pipeline_status` (`complete` / `partial`)
- `pipeline_gaps[]` (status==partial の場合、欠落 artifact 一覧)
- `tester_agent` (registry の `tester_agent`)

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

**計算式** (Phase 4 で marker_evidence_boost と maturity_adjustment を追加):
```
priority_score = (confidence × 0.20
               + severity_estimate × 0.25
               + bounty_estimate × 0.15
               + (1 - duplication_risk) × 0.20
               + accuracy_adjustment × 0.18
               + marker_evidence_boost × 0.02)         # Phase 4.4 (cross-domain learning)
               × precondition_confidence

# baseline confidence は registry の maturity を反映 (Phase 4.5)
confidence = confidence_raw + maturity_adjustment + calibration_correction
```

**precondition_confidence (Stage 2.5 由来)**:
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

**marker_evidence_boost (Phase 4.4 — cross-domain learning から)**:
```python
# workspace/metrics/cross_domain_evasion.json を参照
cross = json.load(open("workspace/metrics/cross_domain_evasion.json"))
vt_data = cross.get("by_vuln_type", {}).get(vuln_type, {})
total_confirmed = vt_data.get("total_confirmed", 0)
if total_confirmed >= 3:
    # 同 vuln_type が他 target でも確認されており、信頼度高い
    max_marker_freq = max(vt_data.get("markers_seen", {}).values(), default=0)
    marker_evidence_boost = min(0.15, max_marker_freq * 0.02)
else:
    marker_evidence_boost = 0   # データ不足 (false positive 防止のため中立)
```

**maturity_adjustment (Phase 4.5 — registry の `maturity` から)**:
- `validated` (total >= 5 AND accuracy >= 0.40) → +0.10
- `developing` (total >= 1) → 0.0
- `noisy` (total >= 20 AND accuracy < 0.10) → -0.20
- `baseline` (no data) → 0.0

`maturity` field は `scripts/hypothesis/update_registry_maturity.sh` が月次で更新する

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

### Stage 6: フィードバックループ (closed-loop learning)

Stage 6 は**計測** (accuracy 集計) **+ 学習** (確認済み所見の知識化) **+ 横展開** (類似仮説生成) の 3 軸で動作する。

#### 6-A: メトリクス更新 (既存)

- accuracy 再計算: `confirmed / (confirmed + rejected)`
- calibration_gap 再計算: `accuracy - avg_predicted_confidence`
- trend 判定: 直近10件の accuracy と全体 accuracy を比較
- insights 自動生成: `accuracy < 0.10` → 警告、`|gap| > 0.30` → confidence 補正推奨

#### 6-B: 確認所見からの学習抽出 (新)

confirmed 仮説 1 件に対して以下を **必ず** 実行 (拡張性: registry の vuln_type に依存しない汎用処理):

```bash
bash "$PROJECT_ROOT/scripts/hypothesis/extract_evasion.sh" \
  --finding-id "$FIND_ID" \
  --vuln-type "$VULN_TYPE" \
  --domain "$DOMAIN" \
  --oracle-result "$ORACLE_OUT" \
  --test-result "$TEST_OUT"
```

このスクリプトは:
1. 勝った probe を識別 (`attacker_cross_access`, `claim_tamper_probe` 等)
2. 評価マーカー (`double_url_encoding`, `alg_none_jwt`, `kid_path_traversal` 等) を正規表現で抽出
3. `references/refinement_strategies/<vuln_type>_refinement.md` に Tier 3 hint を追記 (idempotent)
4. `workspace/metrics/domains/<domain>/learning_context.json` に per-domain 学習を記録
5. `workspace/metrics/cross_domain_evasion.json` に anonymized cross-domain 統計を更新

**結果**: 同じ vuln type が次回出現したとき、Stage 2 で `learned_payload_features` を読んで baseline confidence を 0.05-0.15 持ち上げる。同じドメインを再エンゲージするときは `learning_context.json` の confirmed 履歴を Stage 1 でロードして payload 候補を skip / 優先順位調整。

#### 6-C: 横展開 — 類似エンドポイントへの仮説伝播 (新)

```bash
bash "$PROJECT_ROOT/scripts/hypothesis/infer_related.sh" \
  --finding-id "$FIND_ID" \
  --vuln-type "$VULN_TYPE" \
  --domain "$DOMAIN" \
  --hypothesis "$HYP_JSON"
```

スクリプトは:
1. confirmed 仮説の endpoint を normalize (`/api/users/123` → `/api/users/{id}`)
2. discovery の全 endpoint から同 pattern depth + `{id}` 含むものを抽出
3. 各候補に対して関連仮説を生成 (`source: infer_related`, baseline confidence +0.15)
4. `workspace/programs/<domain>/hypotheses/related/<finding_id>.json` に保存

これらは次回 Stage 5 (test plan) で自動取り込み。「IDOR 1 件確認 → 同 domain の他 30 endpoint に対する追加仮説」が無料で生成される。

#### 6-D: rejected 仮説のバイパス仮説生成

rejected 時:
- 原因が「防御メカニズム」(WAF / role check / signature 検証) → 同 vuln_type の Tier 3 / 4 を bypass 仮説として再発行
- 原因が「前提誤り」(precondition refuted) → registry の preconditions を更新
- 原因が「テスト不十分」(coverage gap) → 同 endpoint で別 probe (例: 別 method, 別 header) を試す再テスト仮説

#### 6-E: registry status feedback

各 vuln_type について `oracle_metrics.by_vuln_type[type].confirmed` が一定数以上 (例: 5 件) になり、かつ accuracy > 0.4 を維持したら:
- registry の該当 entry に `maturity: "validated"` flag を付与
- Stage 2 で baseline confidence +0.10 (= 検証済みの type は信頼度高い)

逆に `accuracy < 0.10 over 20 runs` の type は:
- registry に `maturity: "noisy"` を付与
- Stage 2 で baseline confidence -0.20 (= 偽陽性が多いので慎重に)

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
