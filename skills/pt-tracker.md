---
description: >
  プログラム管理、資産追跡、差分検出、Finding管理、仮説精度レポート、
  報奨金分析を実行。OOBコールバック監視も統合。
---

# pt-tracker スキル

v3設計書 セクション3.6 に基づく実装。

---

## プログラム管理

### 新規プログラム登録

`workspace/programs/<domain>/program.json` を作成する。

**program.json スキーマ:**
```json
{
  "name": "プログラム名",
  "platform": "hackerone | bugcrowd | intigriti | self-hosted",
  "url": "https://example.com",
  "scope": {
    "in": ["*.example.com", "api.example.com"],
    "out": ["blog.example.com", "status.example.com"]
  },
  "created_at": "2025-01-01T00:00:00Z",
  "status": "active | paused | closed"
}
```

**登録手順:**
1. `workspace/programs/<domain>/` ディレクトリを作成
2. `program.json` を上記スキーマで作成
3. `assets.json` の初期テンプレートを配置
4. `findings.json` の初期テンプレートを配置
5. `hypotheses/` ディレクトリを作成

### 資産情報更新

`workspace/programs/<domain>/assets.json` に recon/discovery 結果を統合する。

**assets.json スキーマ:**
```json
{
  "domain": "example.com",
  "last_updated": "2025-01-01T00:00:00Z",
  "subdomains": [
    {
      "hostname": "api.example.com",
      "ip": "1.2.3.4",
      "ports": [80, 443, 8080],
      "tech": ["nginx", "React", "Node.js"],
      "cdn": "cloudflare",
      "first_seen": "2025-01-01T00:00:00Z",
      "last_seen": "2025-01-01T00:00:00Z",
      "status": "alive | dead"
    }
  ],
  "endpoints": [
    {
      "url": "https://api.example.com/v1/users",
      "method": "GET",
      "params": ["id", "page", "limit"],
      "auth_required": true,
      "first_seen": "2025-01-01T00:00:00Z"
    }
  ],
  "cloud_assets": {
    "s3_buckets": [],
    "azure_blobs": [],
    "gcp_buckets": []
  },
  "git_leaks": []
}
```

### 差分検出

前回との diff を比較して新規サブドメイン/エンドポイントを検出する。

**検出ロジック:**
```bash
# 前回のスナップショットと比較
PREV_SNAPSHOT="workspace/programs/<domain>/snapshots/$(ls -t workspace/programs/<domain>/snapshots/ | sed -n '2p')"
CURR_SNAPSHOT="workspace/programs/<domain>/snapshots/$(ls -t workspace/programs/<domain>/snapshots/ | head -1)"

# サブドメイン差分
comm -13 \
  <(jq -r '.subdomains[].hostname' "$PREV_SNAPSHOT" | sort) \
  <(jq -r '.subdomains[].hostname' "$CURR_SNAPSHOT" | sort) \
  > workspace/programs/<domain>/diff_new_subdomains.txt

# エンドポイント差分
comm -13 \
  <(jq -r '.endpoints[].url' "$PREV_SNAPSHOT" | sort) \
  <(jq -r '.endpoints[].url' "$CURR_SNAPSHOT" | sort) \
  > workspace/programs/<domain>/diff_new_endpoints.txt
```

---

## 差分監視フロー (v3: 仮説優先)

**重要:** nuclei より先に仮説エンジンに投入する。

### フロー詳細

```
1. pt-recon 再実行 (checkpoint から差分のみ)
        │
        ▼
2. 新規資産検出
        │
        ├──────────────────────────────────┐
        ▼                                  ▼
3a. pt-discovery 最小スキャン         3b. nuclei パッシブスキャン
        │                              (低優先度、並行実行)
        ▼
4. pt-hypothesis 投入
        │
        ▼
5. 仮説駆動テスト (確信度順)
```

**Checkpoint 管理:**
```json
{
  "domain": "example.com",
  "last_recon": "2025-01-01T00:00:00Z",
  "last_discovery": "2025-01-01T00:00:00Z",
  "recon_cursor": {
    "subdomains_count": 42,
    "endpoints_count": 156
  }
}
```

---

## Finding 管理

### findings.json スキーマ

```json
{
  "findings": [
    {
      "id": "FIND-001",
      "type": "IDOR | XSS | SQLi | SSRF | OAuth | JWT | RCE | LFI | ...",
      "severity": "critical | high | medium | low | informational",
      "title": "Unauthenticated IDOR on /api/v1/users/{id}",
      "endpoint": "https://api.example.com/api/v1/users/123",
      "method": "GET",
      "status": "discovered | verified | reported | accepted | rejected | duplicate",
      "hypothesis_id": "HYP-003",
      "cvss_score": 8.1,
      "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
      "estimated_bounty": 2500,
      "actual_bounty": null,
      "poc_path": "workspace/programs/example.com/pocs/FIND-001/",
      "report_draft_path": "workspace/programs/example.com/reports/FIND-001.md",
      "created_at": "2025-01-01T00:00:00Z",
      "reported_at": null,
      "resolved_at": null,
      "notes": "追加メモ"
    }
  ]
}
```

### ステータス遷移

```
discovered
    │
    ▼ (手動/自動検証)
verified
    │
    ▼ (レポート提出)
reported
    │
    ├──▶ accepted  (報奨金確定)
    ├──▶ rejected  (スコープ外/不備)
    └──▶ duplicate (既知の報告)
```

### Finding 操作

**新規 Finding 追加:**
```bash
# findings.json に新規エントリを追加
FIND_ID="FIND-$(printf '%03d' $(jq '.findings | length + 1' findings.json))"
jq --argjson new_finding '{...}' '.findings += [$new_finding]' findings.json > findings.json.tmp
mv findings.json.tmp findings.json
```

**ステータス更新:**
```bash
jq --arg id "FIND-001" --arg status "reported" --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  '(.findings[] | select(.id == $id)) |= . + {status: $status, reported_at: $ts}' \
  findings.json > findings.json.tmp && mv findings.json.tmp findings.json
```

---

## 仮説精度レポート

### hypothesis_accuracy.json スキーマ

`workspace/metrics/hypothesis_accuracy.json` を月次更新する。

```json
{
  "last_updated": "2025-01-01T00:00:00Z",
  "overall": {
    "total_hypotheses": 150,
    "confirmed": 23,
    "rejected": 89,
    "pending": 38,
    "accuracy_rate": 0.205,
    "calibration_gap": -0.12
  },
  "by_type": {
    "idor": {
      "total": 35,
      "confirmed": 8,
      "accuracy_rate": 0.229,
      "avg_confidence_predicted": 0.65,
      "avg_confidence_actual": 0.229,
      "calibration_gap": -0.421
    },
    "xss": {
      "total": 28,
      "confirmed": 4,
      "accuracy_rate": 0.143,
      "avg_confidence_predicted": 0.55,
      "avg_confidence_actual": 0.143,
      "calibration_gap": -0.407
    },
    "sqli": {"total": 12, "confirmed": 3, "accuracy_rate": 0.25},
    "ssrf": {"total": 18, "confirmed": 5, "accuracy_rate": 0.278},
    "oauth": {"total": 22, "confirmed": 2, "accuracy_rate": 0.091},
    "jwt": {"total": 15, "confirmed": 1, "accuracy_rate": 0.067}
  },
  "monthly_trend": [
    {
      "month": "2025-01",
      "total": 45,
      "confirmed": 7,
      "accuracy_rate": 0.156
    }
  ],
  "improvement_suggestions": [
    "IDOR: 確信度スコアを0.3下方修正すべき (calibration_gap: -0.421)",
    "OAuth: テスト優先度を下げ、SSRF に注力すべき (ROI高)"
  ]
}
```

### calibration_gap 分析

```
calibration_gap = avg_confidence_actual - avg_confidence_predicted

gap < -0.3 : 過信 → 確信度スコアを下方修正
gap > +0.3 : 過小評価 → 確信度スコアを上方修正
-0.3 ≤ gap ≤ +0.3 : 適切なキャリブレーション
```

### 月次更新手順

1. 当月の全仮説をスキャン (confirmed/rejected が確定しているもの)
2. タイプ別集計
3. calibration_gap 計算
4. improvement_suggestions を更新
5. monthly_trend に追記
6. **段階別メトリクスも更新**: `by_inference_class`, `by_stage`, `by_chain_step`, `preflight_savings` セクションを `scripts/verify/accuracy_tracker_granular.sh` の履歴から集計し、月次スナップショットを記録する

### 段階別メトリクスの責務 (by_stage / by_inference_class / by_chain_step / preflight_savings)

これらのセクションは `scripts/verify/accuracy_tracker_granular.sh` が各検証ステップ実行時に更新する:

| セクション | 更新タイミング | 更新スクリプト |
|-----------|---------------|---------------|
| `by_stage.recon` | Recon Step 10/11 完了時 | `recon_verify.sh` 経由 |
| `by_stage.discovery` | Discovery Step 11 完了時 | `discovery_verify.sh` 経由 |
| `by_stage.hypothesis_preflight` | Hypothesis Stage 2.5 完了時 | `precondition_resolver.sh` 経由 |
| `by_stage.test_preflight` | Phase 4 preflight 実行時 | `preflight_request.sh` 経由 |
| `by_inference_class.*` | 任意の verify ステップ時 (手動または自動) | `accuracy_tracker_granular.sh inference_class_update` |
| `by_chain_step.*` | Stage 4.5 完了時 | `precondition_resolver.sh --chains` 経由 |
| `preflight_savings.*` | Phase 4 preflight 実行時 | `preflight_request.sh` 経由 |

pt-tracker は **統合レポート生成時** に `accuracy_tracker_granular.sh report` を呼び出し、段階別メトリクスを可視化する責務を持つ。

### Closed-loop Learning メトリクス (Phase 3)

bb-hunter の学習ループは confirmed finding から自動的に「学習資産」を生成する。pt-tracker はこれらの管理者:

| ファイル | 内容 | 生成元 |
|---------|------|-------|
| `workspace/metrics/cross_domain_evasion.json` | vuln_type 別の bypass marker 出現頻度 (anonymized) | `scripts/hypothesis/extract_evasion.sh` |
| `workspace/metrics/domains/<domain>/learning_context.json` | per-domain confirmed 履歴 + learned payload features | 同上 |
| `workspace/programs/<domain>/hypotheses/related/<finding_id>.json` | 横展開された関連仮説 | `scripts/hypothesis/infer_related.sh` |
| `references/refinement_strategies/<vuln_type>_refinement.md` の `<!-- learned-evasion:* -->` ブロック | Tier 3 hint として永続化された bypass payload | 同上 (extract_evasion) |

**運用ルール**:
- confirmed verdict が出たら **必ず** Stage 6-B (extract_evasion) と 6-C (infer_related) を実行
- 月次レポートでは `cross_domain_evasion.json` の marker 上位を可視化し「最も効くバイパス手法トレンド」として記録
- per-domain の `learning_context.json` は次回 `/engage` 開始時に Stage 1 で読み込まれる

### Vuln Type Registry 連携

`references/vuln_registry.json` の各 type について以下の **maturity** を pt-tracker が決定する:

| maturity | 条件 | Stage 2 への影響 |
|----------|------|-----------------|
| `validated` | confirmed >= 5 件 AND accuracy > 0.4 | baseline confidence +0.10 |
| `developing` | confirmed 1-4 件 OR データ不足 | 補正なし (中立) |
| `noisy` | accuracy < 0.10 over 20 runs | baseline confidence -0.20 |

maturity 更新スクリプト (`scripts/hypothesis/update_registry_maturity.sh`) は月次で実行 (将来実装)。現時点では accuracy_tracker.sh の `report` 出力から手動判定。

### ボトルネック診断

段階別メトリクスから仮説精度のボトルネックを特定する:

```
IF by_inference_class.archetype.accuracy < 0.5:
  → Recon での archetype 推論が不正確。cheap_check_catalog.md を見直す
IF by_inference_class.framework.accuracy < 0.5:
  → Framework 検出が不正確。pt-recon の Step 10 推論ルールを強化
IF by_inference_class.endpoint_role.accuracy < 0.5:
  → Discovery の endpoint 分類が不正確。pt-discovery の Step 11 を見直す
IF by_inference_class.precondition.accuracy < 0.5:
  → 仮説の precondition 設定が誤っている。hypothesis-agent Stage 2 の preconditions[] 生成ルールを調整
IF preflight_savings.preflight_rejected / by_stage.test_preflight.inferences_made > 0.4:
  → 40%超が preflight で除外 = 仮説生成が過剰に楽観的。Stage 2 の confidence_prior を下方修正
```

---

## 報奨金分析

### bounty_analysis.json スキーマ

`workspace/metrics/bounty_analysis.json`

```json
{
  "last_updated": "2025-01-01T00:00:00Z",
  "total_earned": 48500,
  "currency": "USD",
  "by_program": [
    {
      "domain": "example.com",
      "platform": "hackerone",
      "total_earned": 12500,
      "findings_accepted": 5,
      "avg_bounty": 2500,
      "time_invested_hours": 40,
      "hourly_rate": 312.5,
      "roi_score": 9.2
    }
  ],
  "by_vuln_type": [
    {
      "type": "SSRF",
      "total_earned": 18000,
      "findings_count": 4,
      "avg_bounty": 4500
    },
    {
      "type": "IDOR",
      "total_earned": 15000,
      "findings_count": 8,
      "avg_bounty": 1875
    }
  ],
  "quarterly_summary": [
    {
      "quarter": "2025-Q1",
      "earned": 18500,
      "findings": 9
    }
  ]
}
```

### ROI 計算式

```
ROI スコア = (total_earned / time_invested_hours) / 100
→ スコア 10以上: 最優先プログラム
→ スコア 5-10: 継続対象
→ スコア 5未満: 見直し対象
```

### 報奨金分析コマンド

```bash
# プログラム別ROI ランキング
jq '.by_program | sort_by(-.roi_score) | .[0:5]' workspace/metrics/bounty_analysis.json

# 脆弱性タイプ別平均報奨金
jq '.by_vuln_type | sort_by(-.avg_bounty)' workspace/metrics/bounty_analysis.json

# 四半期比較
jq '.quarterly_summary' workspace/metrics/bounty_analysis.json
```

---

## OOBコールバック監視

### interactsh 統合

```bash
# interactsh-client でリスナー起動
interactsh-client -server oast.pro -token $INTERACTSH_TOKEN \
  -output workspace/oob/callbacks.log &

OOB_HOST=$(interactsh-client -get-server 2>/dev/null)
echo "OOB Host: $OOB_HOST" > workspace/oob/current_host.txt
```

### コールバック検出ロジック

```bash
# 新着コールバックをポーリング
tail -f workspace/oob/callbacks.log | while IFS= read -r line; do
  HYPOTHESIS_ID=$(echo "$line" | grep -oP 'HYP-\d+')
  if [[ -n "$HYPOTHESIS_ID" ]]; then
    echo "[OOB HIT] $HYPOTHESIS_ID: $line" | tee -a workspace/oob/hits.log
    # 仮説ステータスを oob_confirmed に更新
    jq --arg id "$HYPOTHESIS_ID" \
      '(.hypotheses[] | select(.id == $id)) |= . + {status: "oob_confirmed", oob_hit: true}' \
      "workspace/programs/$(cat workspace/oob/current_domain.txt)/hypotheses/hypotheses.json" \
      > /tmp/hyp_tmp.json && mv /tmp/hyp_tmp.json \
      "workspace/programs/$(cat workspace/oob/current_domain.txt)/hypotheses/hypotheses.json"
  fi
done
```
