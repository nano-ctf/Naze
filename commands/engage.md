---
description: ターゲットに対してフルパイプラインを実行 (Agent Teams)
allowed-tools: Bash, Read, Write, Glob, Grep, Agent
---

# /engage コマンド

`/engage $ARGUMENTS` で実行。`$ARGUMENTS` はターゲットドメイン (例: `example.com`)。

## 全ステージで仮説-検証ループ (Hypothesize-Verify) が有効

各段階で `observe → infer → cheap-verify → verdict` サブループが自動実行される:

- **Recon**: Step 10/11 で framework/archetype の推論を抽出し cheap_check で検証
- **Discovery**: 各エンドポイントに endpoint_role と precondition の推論を付与
- **Hypothesis**: Stage 2.5 (preflight precondition) + Stage 4.5 (chain sanity) で refuted 仮説を早期除外
- **Test**: tester dispatch 前に最大 3 リクエストの preflight で偽陽性を排除

`--no-verify` フラグを指定すると全段階で検証ループがスキップされ、旧挙動になる。

---

## Phase 1: 並列偵察 (3エージェント同時起動)

3つのエージェントを同時に起動する。互いの完了を待たずに並列実行する。

### エージェント 1: Recon Agent (recon-agent)

サブドメイン列挙から始めてフル偵察を実行する。

担当タスク:
- サブドメイン列挙 (subfinder, amass, assetfinder, chaos)
- DNS 解決 + alive チェック (httpx)
- ポートスキャン (naabu)
- テクノロジー指紋 (whatweb, wappalyzer)
- クラウド資産検出 (S3, GCS, Azure Blob)
- Git リポジトリ・シークレット検出 (trufflehog, gitleaks)
- favicon ハッシュ → Shodan 検索

出力: `workspace/programs/<domain>/assets.json` + `alive_hosts.txt`

### エージェント 2: Discovery Agent (discovery-agent)

Recon の `alive_hosts.txt` が出次第、並行してクロール開始。

担当タスク:
- Web クロール (katana)
- ディレクトリ・ファイル探索 (feroxbuster)
- JavaScript 解析 (linkfinder, secretfinder)
- API 仕様取得 (swagger.json, openapi.yaml, graphql introspection)
- GraphQL スキーマ探索

出力: `workspace/programs/<domain>/endpoints.json` + `js_secrets.txt`

### エージェント 3: OSINT Agent (general-purpose)

WebSearch を使って過去の情報を収集する。

担当タスク:
- HackerOne Hacktivity の公開レポート確認 (`site:hackerone.com <domain>`)
- CVE データベースで既知脆弱性確認
- GitHub で設定ファイル・APIキー漏洩確認
- Wayback Machine でエンドポイント履歴確認
- ニュース・セキュリティブログで過去の事例確認

出力: `workspace/programs/<domain>/osint_report.md`

---

## Phase 2: 仮説構築 (Phase 1 完了後)

Phase 1 の全結果を仮説エンジンに投入する。

### エージェント 4: Hypothesis Agent (hypothesis-agent)

Phase 1 の全出力を入力として受け取る。大量データはチャンク処理する。

**入力:**
- `assets.json` (サブドメイン、テック、クラウド資産)
- `endpoints.json` (URL、パラメータ、認証要否)
- `js_secrets.txt` (JS から抽出したシークレット・エンドポイント)
- `osint_report.md` (過去の脆弱性・開示情報)

**実行ステージ:**

```
Stage 1: 技術スタック分析
  └─ フレームワーク、言語、クラウド構成から既知の脆弱性パターンをマッピング

Stage 2: エンドポイント分類
  └─ CRUD操作、認証フロー、ファイル操作、外部通信、管理機能を分類

Stage 3: 仮説生成
  └─ 各エンドポイントに対して攻撃仮説を生成 (確信度スコア付き)

Stage 4: 攻撃チェーン探索
  └─ 単体仮説を組み合わせてチェーン攻撃シナリオを構築

Stage 5: 優先順位付け
  └─ 確信度 × 想定報奨金 × 重複リスク → 優先度スコア算出
```

出力: `workspace/programs/<domain>/hypotheses/hypotheses.json`

---

## Phase 3: ユーザーへの提示

**表示内容:**

```
=== Hunt 完了: example.com ===

【上位10件の仮説】

#1 HYP-003 | IDOR on /api/v1/orders/{id}
   タイプ: IDOR | 確信度: 87% | 想定報奨金: $2,500 | 重複リスク: 低

#2 HYP-007 | SSRF via webhook URL parameter
   タイプ: SSRF | 確信度: 73% | 想定報奨金: $5,000 | 重複リスク: 中

#3 HYP-012 | JWT alg:none bypass on /api/admin
   タイプ: JWT | 確信度: 65% | 想定報奨金: $8,000 | 重複リスク: 低

[... 残り7件 ...]

【攻撃チェーン候補】
Chain-1: HYP-003 (IDOR) + HYP-019 (XSS) → Account Takeover (P1相当)
Chain-2: HYP-007 (SSRF) + HYP-031 (RCE) → RCE via SSRF Chain (Critical)

【OSINT 傾向】
- 過去のHackerOne レポート: 3件確認 (IDOR 2件、XSS 1件)
- 最新CVE: <CVE-YYYY-NNNNN> (使用フレームワークの既知脆弱性、recon が抽出した最新値)
- GitHubシークレット: APIキー候補 1件検出

【推奨テスト順序】
1. HYP-007 (SSRF) - 高報奨金、確信度高
2. HYP-003 (IDOR) - 確信度最高、確実な報告見込み
3. Chain-1 (IDOR+XSS) - チェーン成立でP1格上げ可能
4. HYP-012 (JWT) - 高報奨金だが実装次第

Phase 4 (テスト実行) を開始しますか? [y/n]
```

ユーザーの承認 (`y`) を待ってから Phase 4 を開始する。

---

## Phase 4: テスト実行 (承認後)

**各 tester 起動前に preflight sub-step を実行する** (`--no-verify` 指定時を除く):

```bash
bash scripts/verify/preflight_request.sh "$DOMAIN" "$HYPOTHESIS_ID"
# exit 0 → tester 起動
# exit 2 → rejected_preflight で記録し tester をスキップ (次の仮説へ)
```

preflight は 1 仮説あたり最大 3 HTTP リクエストで、未検証の required precondition を確認する。
refuted で除外された仮説は `preflight_savings.preflight_rejected` メトリクスに計上される。

仮説タイプに応じて適切なテスターエージェントを起動する。

| 仮説タイプ | 起動エージェント |
|-----------|---------------|
| `idor` | idor-tester |
| `injection` / `ssti` / `orm_leak` | injection-tester |
| `oauth` / `jwt` / `saml` | auth-tester |
| `prompt_injection` | llm-tester |
| `race_condition` / `cache_poison` / `http_smuggling` | advanced-tester |
| `ssrf` | injection-tester (ssrf_check.sh 使用) |
| `xss` | injection-tester |
| `sqli` | injection-tester |
| `lfi` | injection-tester |

**テスト実行方針:**
- 確信度 70% 以上の仮説を優先
- 攻撃チェーンの構成要素は連続してテスト
- 各テスト間に 2〜5 秒のウェイトを挿入 (レートリミット回避)

---

## Phase 5: 結果集約

テスト結果に応じて処理を分岐する。

### confirmed (脆弱性確認)

```bash
# findings.json に追記
# reporter-agent を起動してレポート下書き生成
echo "[CONFIRMED] $HYPOTHESIS_ID → レポート生成中..."
reporter-agent --finding "$FINDING_ID" --draft
```

### rejected (脆弱性なし)

```bash
# 防御実装を記録 (次回の参考)
jq --arg id "$HYPOTHESIS_ID" --arg defense "$DEFENSE_ANALYSIS" \
  '(.hypotheses[] | select(.id == $id)) |= . + {
    status: "rejected",
    defense_analysis: $defense,
    bypass_ideas: []
  }' hypotheses.json > /tmp/hyp.json && mv /tmp/hyp.json hypotheses.json

# バイパス仮説を生成してキューに追加
echo "バイパス手法を検討中..."
```

### 精度メトリクス更新

```bash
# hypothesis_accuracy.json を更新
python3 scripts/update_metrics.py \
  --domain "$DOMAIN" \
  --hypothesis-id "$HYPOTHESIS_ID" \
  --result "$RESULT"
```

---

## 実行例

```bash
# フルパイプライン実行 (仮説-検証ループが全段階で有効)
/engage example.com

# スコープを指定して実行
/engage example.com --scope "api.example.com,app.example.com"

# Phase 1 のみ実行 (偵察のみ)
/engage example.com --phase 1

# 既存の偵察結果から再開 (Phase 2 から)
/engage example.com --resume --from-phase 2

# 検証ループをスキップ (旧挙動での A/B 比較用)
/engage example.com --no-verify
```
