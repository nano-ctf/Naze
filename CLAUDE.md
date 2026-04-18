# Pentest Hunter System

## グローバルルール
- 全操作でスコープを厳守 (scope-guard.sh で強制)
- レートリミット: デフォルト 10 req/sec, adaptive mode
- テストアカウントのみ使用、本番データ破壊禁止
- 仮説駆動: nuclei より先に pt-hypothesis を実行
- **段階別仮説-検証ループ (デフォルト ON)**: Recon / Discovery / Hypothesis / Test の各段階で `observe → infer → cheap-verify → verdict` のサブループを実行。`--no-verify` で全段階のループをスキップ可能 (A/B 比較用)
- **Mythos 流 Oracle-Refine-PoC ループ (Test Phase)**: tester 実行後に `pt-oracle` で機械的 boolean 判定 → inconclusive なら `pt-refine` で tier 1→4 の payload 進化 (最大 4 iteration) → confirmed で `pt-poc` が poc.sh/poc.py/burp.xml/README.md を自動生成。`--no-refine` / `--no-poc` で個別 opt-out

## ツール一覧
subfinder, amass, assetfinder, httpx, nmap, nuclei, katana,
ffuf, feroxbuster, dalfox, sqlmap, interactsh-client, gitleaks,
trufflehog, gowitness, arjun, kiterunner, js-snitch,
enum4linux-ng, impacket, netexec, bloodhound-python, certipy,
testssl.sh, linpeas, winpeas, kerbrute, kubectl, kubeaudit,
onesixtyone, snmpwalk

---

## 現在のアクティブエンゲージメント

なし - `/scope <engagement_id>` で開始

---

## 学習済みの知識

初期状態 - 運用を通じて蓄積

---

## 仮説精度メトリクス

初期状態 - テスト実行後に更新

参照ファイル: `workspace/metrics/hypothesis_accuracy.json`

### 段階別メトリクス (by_stage, by_inference_class, by_chain_step, preflight_savings)

- **`by_inference_class`** - 推論クラス (archetype, framework, endpoint_role, precondition, chain_step) ごとの精度。「偵察推論が低いから仮説も低い」のか「推論は良いがテスト設計が甘い」のかを切り分ける
- **`by_stage`** - 各段階 (recon, discovery, hypothesis_preflight, test_preflight) での推論生成数・verdict 分布
- **`by_chain_step`** - chain_template 毎の step 条件付き成功率 (step_2_given_step_1 等)
- **`preflight_savings`** - Phase 4 preflight で除外された仮説数と、削減できた推定リクエスト数

---

## ツールバージョン

/install-tools 実行後に更新

| ツール | バージョン | ステータス |
|--------|-----------|-----------|
| subfinder | v2.13.0 | ✓ |
| amass | v4.2.0 | ✓ |
| assetfinder | latest | ✓ |
| httpx | latest | ✓ |
| nmap | 7.94SVN | ✓ |
| nuclei | v3.7.1 | ✓ |
| katana | latest | ✓ |
| ffuf | 2.1.0-dev | ✓ |
| feroxbuster | 2.13.1 | ✓ |
| dalfox | latest | ✓ |
| sqlmap | 1.10.3 | ✓ |
| interactsh-client | latest | ✓ |
| gitleaks | 8.24.3 | ✓ |
| trufflehog | 3.93.8 | ✓ |
| gowitness | latest | ✓ |
| arjun | 2.2.7 | ✓ |
| kiterunner | v1.0.2 | ✓ |

---

## コマンド一覧

| コマンド | 説明 |
|---------|------|
| `/recon <domain>` | サブドメイン列挙・DNS解決・ポートスキャン・スクリーンショット等の偵察フェーズを実行 |
| `/engage <domain>` | 偵察から脆弱性テストまでの全フローを自動実行 (pt-recon → pt-hypothesis → pt-scanner → pt-reporter) |
| `/hypothesis <domain>` | 収集済み情報から攻撃仮説を生成・優先度付け |
| `/test <domain> <hypothesis_id>` | 指定した仮説を実際にテスト・検証 |
| `/report <domain>` | 発見した脆弱性をレポート形式にまとめて出力 |
| `/status [domain]` | 現在の進捗・チェックポイント状態を確認 |
| `/diff <domain>` | 前回実行との差分を確認 (新サブドメイン・エンドポイント等) |
| `/scope <engagement_id>` | ペネトレーションテストのスコープとエンゲージメント情報を設定 |
| `/post-exploit <domain>` | 侵入後の横展開・権限昇格・情報収集を実行 |
| `/compliance <domain>` | コンプライアンスチェックとセキュリティ基準への準拠確認を実行 |
| `/retest <domain>` | 過去に発見した脆弱性の再テスト・修正確認を実行 |
| `/install-tools` | 全ペネトレーションテストツールを一括インストール |

## 仮説-検証ループの流れ

```
Recon (Step 1-8)          観察データ収集
  → Step 9-10              framework/archetype 推論 + cheap_check 検証
Discovery (Step 1-10)      観察データ収集 + 403 バイパス
  → Step 11                endpoint_role / precondition 推論 + cheap_grep 検証
Hypothesis Stage 1-2       app_summary + 仮説生成 (preconditions[] 付き)
  → Stage 2.5              precondition_resolver で refuted 仮説を除外
Hypothesis Stage 3-4       priority_score (precondition_confidence 乗算) + chains
  → Stage 4.5              矛盾 chain を除外
Hypothesis Stage 5-6       test_plan + フィードバック
Test Phase 4 preflight     tester 起動前に最大 3 リクエストで precondition 検証
  → tester dispatch        通過した仮説のみ本テストへ
```

`--no-verify` を付けると Step 9-10 / Step 11 / Stage 2.5 / Stage 4.5 / Phase 4 preflight が全てスキップされる。

## Mythos 流 Test Phase (Principle 1-3)

```
Phase 4 preflight (既存)
  → tester-agent 起動 (idor/injection/auth/advanced/llm-tester)
     → test_result.json (probes: baseline, payload, oob 等)
       → pt-oracle (Principle 1: Crash Oracle)
         → verdict ∈ {confirmed, refuted, inconclusive}
           → confirmed: pt-poc (Principle 3) で PoC 4 形式自動生成 → finding 確定
           → refuted: defense_analysis 記録、終了
           → inconclusive: pt-refine (Principle 2) でループ開始
              iter 1 (tier 1 canonical) → oracle → inconclusive?
                iter 2 (tier 2 encoding) → oracle → inconclusive?
                  iter 3 (tier 3 bypass) → oracle → inconclusive?
                    iter 4 (tier 4 context switch) → oracle → refuted_with_all_tiers
              途中で confirmed → pt-poc へ
```

**参照**:
- `references/oracles/<vuln_type>_oracle.md` — 機械的判定基準
- `references/refinement_strategies/<vuln_type>_refinement.md` — payload 進化 tier
- `references/poc_templates/<vuln_type>_poc.md` — PoC 生成テンプレート
- `skills/pt-oracle.md` / `pt-refine.md` / `pt-poc.md` — 各スキル仕様

**メトリクス**: `workspace/metrics/hypothesis_accuracy.json` に:
- `oracle_metrics.by_vuln_type.*` — oracle verdict 分布
- `refinement_metrics.by_vuln_type.*` — confirmed_at_iter_1/2/3/4 + avg_iterations_to_confirm
- `poc_metrics.by_vuln_type.*` — PoC 生成数
- **`refinement_metrics.<type>.avg_iterations_to_confirm`** が Mythos の「first-attempt 83%」相当指標
