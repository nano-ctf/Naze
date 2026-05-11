# Naze

> **スキャンする前に「考える」 Pentest 自動化プラットフォーム。**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Built on Claude Code](https://img.shields.io/badge/Built%20on-Claude%20Code-8A2BE2)](https://claude.ai/code)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Stars](https://img.shields.io/github/stars/nano-ctf/bb-hunter?style=social)](https://github.com/nano-ctf/bb-hunter/stargazers)

🌏 [English](README.md) · **日本語**

---

Anthropic の **[Claude Mythos](https://red.anthropic.com/2026/mythos-preview/)** は、LLM の主観判定の代わりに **機械的に決定可能な crash oracle** (Address Sanitizer) を使うことで、17 年もの間放置されていた FreeBSD の RCE (CVE-2026-4747) を自律的に再発見できることを示しました。Naze はこの原則を **ペネトレーションテスト全般** に移植します:

1. 偵察証拠から仮説を構築
2. 最小限のプローブを発射
3. **LLM ではなく boolean oracle が** `confirmed / refuted / inconclusive` を判定
4. `inconclusive` なら payload を最大 4 回 refine
5. `confirmed` した finding には 4 形式の PoC が同梱

> 偽陽性が「統計的に少ない」ではなく **構造的に発生し得ない**。Web / Active Directory / Cloud / Infra / LLM の 7 ドメインを横断。

### 30 秒デモ

```console
$ git clone https://github.com/nano-ctf/bb-hunter.git naze && cd naze
$ export NAZE_ROOT=$(pwd)
$ /install-tools                # 25+ tools (httpx, nuclei, certipy, …)
$ /scope demo                   # 対話的スコープ + RoE 設定
$ /engage example.com           # full pipeline (recon → hypothesis → test → PoC)
   …
   HYP-001  IDOR /api/v1/users/{id}                  [oracle] confirmed   (FIND-001)
   HYP-007  Reflected XSS /search?q=                 [oracle] refuted
   HYP-011  Open redirect /goto?url=                 [oracle] inconclusive → refining…
   HYP-011                                                [tier 2/4] confirmed   (FIND-002)
$ cat workspace/programs/example.com/findings/FIND-001/poc.sh
```

再現可能なターミナル録画ソースは [`docs/assets/hero.tape`](docs/assets/hero.tape) にあり、[`vhs`](https://github.com/charmbracelet/vhs) でローカル再生成できます。

### Naze を選ぶ理由

| | nuclei | bbot | Burp Scanner | **Naze** |
|---|---|---|---|---|
| アプローチ | テンプレ乱射 | recon → fuzz | spider + scan | **仮説 → oracle** |
| 判定根拠 | テンプレ一致 | tool 出力ヒューリスティック | scanner ヒューリスティック | **boolean crash oracle** |
| 偽陽性対策 | 手動 triage | 手動 triage | 手動 triage | **構造的に発生しない** |
| PoC 生成 | なし | なし | 手動 | **sh + py + Burp + md を自動** |
| 対象ドメイン | Web | Web + OSINT | Web | **Web + AD + Cloud + Infra + LLM** |
| 動作環境 | shell | shell | GUI | **Claude Code** (slash commands, agents, hooks) |

<details>
<summary>⚠️ <strong>許可された対象でのみ使用してください — 法的・利用上の注意 (クリックで展開)</strong></summary>

Naze はペネトレーションテスト自動化プラットフォームです。**所有者の明示的・書面による許可なく第三者のシステムに対して使用することは、ほぼ全ての法域で違法です。**

無許可アクセスは世界中で犯罪とされます:
- 🇺🇸 Computer Fraud and Abuse Act (CFAA) — 18 U.S.C. §1030
- 🇯🇵 不正アクセス禁止法
- 🇬🇧 Computer Misuse Act 1990
- 🇪🇺 Directive 2013/40/EU on attacks against information systems
- 🇸🇬 Computer Misuse Act 1993

**許可される使用**:
- ✅ Bug Bounty プログラム (常に対象がスコープ内であることを事前確認)
- ✅ 署名された契約と Rules of Engagement (RoE) を伴うエンゲージメント
- ✅ 自身が所有・管理するシステム (自前のラボ / ステージング環境)
- ✅ 主催者の許可がある Capture-The-Flag (CTF)

**禁止事項**:
- ❌ 許可のない第三者システムへの使用
- ❌ 実対象のデータ・findings・exploit をリポジトリに commit
- ❌ 未公開の脆弱性を特定ベンダーに対して武器化する PR

著者および貢献者は不正使用による損害について一切責任を負いません。本ソフトウェアを使用することにより、あなたは必要な全ての許可を有し、適用されるあらゆる法律を遵守していることを表明・保証します。詳細は [LICENSE](LICENSE) を参照。

</details>

---

## 目次

- [アーキテクチャ](#アーキテクチャ)
- [ショーケース: 実例形式の finding](#ショーケース-実例形式の-finding)
- [3 つの精度向上機構](#3-つの精度向上機構)
- [使用例](#使用例)
- [Quick Start](#quick-start)
- [コマンドリファレンス](#コマンドリファレンス)
- [ツール一覧](#ツール一覧)
- [ディレクトリ構成](#ディレクトリ構成)
- [メトリクスと校正](#メトリクスと校正)
- [ロードマップ](#ロードマップ)
- [コントリビュート](#コントリビュート)
- [Featured / Inspired by](#featured--inspired-by)
- [FAQ](#faq)

---

## アーキテクチャ

```mermaid
flowchart TD
    A["/engage &lt;target&gt;"] --> B[Phase 1: 並列偵察<br/>recon-agent · discovery-agent · OSINT]
    B --> B1["pt-verify (cheap-check)<br/>framework / archetype / endpoint role"]
    B1 --> C[Phase 2: 仮説構築<br/>hypothesis-agent · 6 stages]
    C --> C1["Stage 2.5 / 4.5 preflight<br/>precondition verifier"]
    C1 --> D[Phase 3: ユーザ承認ゲート]
    D --> E[Phase 4: Mythos 流テスト実行]
    E --> F[tester dispatch<br/>idor / injection / auth / advanced / llm / infra]
    F --> G{pt-oracle<br/>boolean verdict}
    G -- confirmed --> H[pt-poc<br/>sh + py + Burp + README]
    G -- refuted --> I[防御分析]
    G -- inconclusive --> J{pt-refine}
    J -- "tier 1→4" --> F
    J -- "全 tier 枯渇" --> K[refuted_with_all_tiers]
    H --> L[Phase 5: レポート生成<br/>H1 · Bugcrowd · 社内]
    L --> M[Phase 6: コンプライアンスマッピング<br/>OWASP · PCI-DSS · NIST · SOC2]

    classDef oracle fill:#7c3aed,color:#fff,stroke:#5b21b6;
    classDef confirmed fill:#16a34a,color:#fff,stroke:#15803d;
    classDef refuted fill:#dc2626,color:#fff,stroke:#991b1b;
    class G,H oracle
    class H confirmed
    class I,K refuted
```

★ = Naze の精度向上機構 (`pt-verify`, `pt-oracle`, `pt-refine`, `pt-poc`)。詳細は [3 つの精度向上機構](#3-つの精度向上機構)。

### コンポーネント

| カテゴリ | 数 | 役割 |
|----------|-----|------|
| **コマンド** (`/xxx`) | 12 | ユーザ向けエントリポイント |
| **スキル** (`pt-xxx`) | 14 | タスク別の再利用可能モジュール (recon, scanner, infra, compliance, oracle, refine, poc, …) |
| **エージェント** | 12 | 専門化エージェント (recon, discovery, hypothesis, 5 testers, post-exploit, compliance, reporter, infra-tester) |
| **References** | ~70 | 攻撃パターン、archetype、chain template、oracle 定義、refinement strategy、PoC template、compliance mapping |
| **スクリプト** | ~60 | 実装 (recon / discovery / hypothesis / scanner / auth / ad / infra / cloud / post-exploit / compliance / oracles / refinement / poc / verify) |

---

## ショーケース: 実例形式の finding

リポジトリには [`examples/sample_program/findings/FIND-001_sample_idor.json`](examples/sample_program/findings/FIND-001_sample_idor.json) として **redacted 済みのサンプル finding** が同梱されています。oracle の機械判定、PoC バンドル、メトリクスレコードまで含む完全なパイプライン出力です:

```json
{
  "id": "FIND-001",
  "title": "IDOR in /api/v1/users/{id} — Arbitrary User Profile Access",
  "severity": "high",
  "hypothesis_id": "HYP-001",
  "oracle_result": {
    "verdict": "confirmed",
    "vuln_type": "idor",
    "matched_signals": [
      { "id": "signal-a", "evidence": "hash(attacker_cross_access.body) == hash(victim_baseline.body)" },
      { "id": "signal-c", "evidence": "cross_status: 200 | unauth_control: 401" }
    ],
    "false_positive_guards_passed": true
  }
}
```

`examples/sample_program/findings/FIND-001_sample_idor.json` は再現用 4 ステップ・signal evidence・`poc.sh / poc.py / burp.xml / README.md` のパスを完備。`examples/sample_program/` ツリーまるごと、合成ターゲットでパイプラインを end-to-end 動かす fixture として使えます。

---

## 3 つの精度向上機構

従来の自動化は「全テンプレ発射 → 偽陽性の海に溺れる → 手動 triage」。Naze は 3 層で対処します。**これらの機構は Web / AD / Infra / Cloud / LLM tester に共通で適用されます。**

### 機構 1 — 段階別の仮説-検証ループ (`pt-verify`)

各段階 (recon / discovery / hypothesis / test) で `observe → infer → cheap-verify → verdict` のサブループを実行。観察と推論を厳格に分離することで、誤推論が下流段階に漏れません。

```
observation (alive_hosts.json, endpoints.json, ad_enum.json, …)
    ↓
inference   (「multi-tenant SaaS だ」「この endpoint は IDOR 候補」
             「この DC は Kerberoastable」)
    ↓
cheap-verify (既存 artefact への grep + 軽量 HEAD 最大 1-2 回)
    ↓
verdict = confirmed / refuted / unknown
```

誤推論を早期に検出できないと、下流テストが false positive に消費される。cheap verify は既存データへの regex + HEAD 1-2 回しか使わないので、ほぼゼロコストで精度を計測可能に改善します。

### 機構 2 — Mythos 流 Crash Oracle (`pt-oracle`)

**LLM の主観判定を排除**。すべての脆弱性 verdict は **機械的に評価可能な boolean 基準** で決定。Mythos が Cybench 100% と CVE-2026-4747 (17 年もの間放置されていた FreeBSD RCE) の自律的再発見を達成した最大の理由は「Address Sanitizer を perfect crash oracle として使う」原則。Naze はこの原則を Web / Infra / AD / Cloud のテストに移植しました。

各脆弱性タイプは 3 種類の signal group を持ちます:

```yaml
required_signals:     # 全て true → confirmed
  - evaluator: timing_delta
    criterion: (timing_probe - baseline) in [4000, 7000] ms
  - evaluator: body_grep
    criterion: matches /You have an error in your SQL syntax/

refutation_signals:   # いずれか true → refuted
  - evaluator: http_status
    criterion: status in [403, 406] and body contains "WAF"

inconclusive_signals: # どちらでもない → refine へ
  - evaluator: http_status
    criterion: status in [500] and body unclear
```

#### 同梱 Oracle — Web

| Vuln Type | Oracle ファイル | crash oracle の核 |
|-----------|----------------|------------------|
| IDOR | `oracles/idor_oracle.md` | 他ユーザ固有フィールドの leak |
| SQLi | `oracles/sqli_oracle.md` | timing delta + DB error signature |
| XSS | `oracles/xss_oracle.md` | canary 反射 × 実行コンテキスト |
| SSRF | `oracles/ssrf_oracle.md` | OOB callback + timing guard |
| SSTI | `oracles/ssti_oracle.md` | 算術評価 OR OOB OR timing |
| Race | `oracles/race_oracle.md` | N 並列で N+1 成功 |
| RCE | `oracles/rce_oracle.md` | OOB + command output |
| Auth Bypass | `oracles/auth_bypass_oracle.md` | protected リソース status 遷移 |
| Open Redirect | `oracles/open_redirect_oracle.md` | Location ヘッダ ホスト変化 |
| LFI | `oracles/lfi_oracle.md` | 既知ファイル signature |
| CORS | `oracles/cors_oracle.md` | 反射 ACAO + credentials=true |
| Cache Poisoning | `oracles/cache_poison_oracle.md` | unkeyed header / param で第三者レスポンス汚染 |
| HTTP Smuggling | `oracles/http_smuggling_oracle.md` | CL.TE / TE.CL / H2.* desync を socket 差分で確認 |
| Prompt Injection | `oracles/prompt_injection_oracle.md` | system prompt leak / canary exfil |

#### 同梱 Oracle — Infra / AD / Cloud

| Vuln Type | Oracle ファイル | crash oracle の核 |
|-----------|----------------|------------------|
| SMB Signing (Infra) | `oracles/smb_signing_oracle.md` | `signing_status != required` AND relay 試行が実際に成功 |
| Kerberoasting (AD) | `oracles/kerberoast_oracle.md` | `$krb5tgs$` 形式の TGS 取得 AND offline crack で平文取得 |
| ADCS ESC1 (AD) | `oracles/adcs_esc1_oracle.md` | 脆弱テンプレ + 任意 SAN で証明書発行 + PKINIT で TGT/NT hash 取得 |
| S3 Public Bucket (Cloud) | `oracles/s3_public_bucket_oracle.md` | 匿名 GET で `<ListBucketResult>` XML、または匿名 read/write 成功 |
| AWS IAM Overprivilege (Cloud) | `oracles/aws_iam_overprivilege_oracle.md` | 過剰信頼ポリシー + `sts:AssumeRole` 成功 + impactful action 実証 |

各 oracle に対応する `references/refinement_strategies/<type>_refinement.md` と `references/poc_templates/<type>_poc.md` も同梱。`infra-tester-agent` は `scripts/infra/`, `scripts/ad/`, `scripts/recon/cloud/` の出力を 1 つの `test_result.json` に集約してから `pt-oracle` に dispatch する (Web 仮説と完全に同じパス)。

### 機構 3 — Iterative Refine Loop (`pt-refine`)

Oracle が `inconclusive` を返したとき、**1 仮説内で最大 4 回まで payload を進化させて再試行**。Mythos が「first-attempt で PoC 成功率 83%」を達成した所以はこのループ。

```
iter 1 (Tier 1: Canonical)
    <svg/onload=alert(nz7a)>
    → oracle: inconclusive (HTML-entity escape)
        ↓
iter 2 (Tier 2: Encoding)
    %3Csvg%2Fonload%3Dalert(nz7a)%3E
    → oracle: inconclusive (WAF block)
        ↓
iter 3 (Tier 3: Filter bypass / polyglot)
    jaVasCript:/*-/*`/*...(polyglot payload)
    → oracle: CONFIRMED ✓
        ↓
pt-poc で PoC 自動生成 → finding 確定
```

各 tier のルールは `references/refinement_strategies/<vuln_type>_refinement.md` に定義。前 iteration の refutation signal から **次 tier を自動選定** するので、無駄な試行を減らせます (例: `waf_blocks_payload` 検出なら Tier 2 スキップで Tier 3 へ直行)。

### おまけ — PoC 自動生成 (`pt-poc`)

confirmed した仮説 1 つにつき `findings/<FIND-ID>/poc/` に **4 ファイル** 出力:

| ファイル | 用途 |
|----------|------|
| `poc.sh` | curl ベースの最小再現 (CI 実行可) |
| `poc.py` | Python requests (条件分岐 / timing / OOB 待機) |
| `burp.xml` | Burp Suite Repeater へ import |
| `README.md` | 再現手順 + evidence + impact + 修復 |

victim 固有データは **placeholder** (`{VICTIM_USER_ID}` 等) のまま残し、責任ある開示で安全に共有可能な PoC になります。

---

## 使用例

### 1. Web Bug Bounty

```bash
/scope my-h1-program          # engagement_type=external, scope=example.com
/engage example.com
```
Recon → Discovery → Hypothesis → Test (Oracle-Refine-PoC) → Report。

### 2. 内部 AD ペンテスト

```bash
/scope internal-2026q2        # engagement_type=internal, CIDR 指定
/engage 192.168.10.0/24 --engagement-type internal
```
nmap + SMB/LDAP/Kerberos 列挙 → BloodHound グラフ取り込み → Kerberoasting・ADCS 攻撃経路・強制認証・パスワードポリシー監査 → `findings.json` 統合。

### 3. クラウド設定レビュー (AWS)

```bash
/scope aws-review-2026
/engage my-aws-account --engagement-type cloud
```
`scripts/recon/cloud/aws_enum.sh` が IAM ポリシー / S3 露出 / Security Group / Lambda surface を列挙 → 脆弱設定に対する仮説を生成・検証。

### 4. ポストエクスプロイト (impact demo)

```bash
/post-exploit internal-2026q2 FIND-001
```
RCE 確定 finding に対し、**破壊なし** で到達可能な内部ネットワークを列挙、アクセス可能 DB を棚卸し、アクセス可能 PII 量を推定。`scripts/post-exploit/pivot_mapper.sh` が横展開経路を文書化 (実行はしない)。

### 5. コンプライアンス監査 (PCI-DSS)

```bash
/compliance internal-2026q2 --framework pci-dss
```
既存 findings を PCI-DSS v4.0 Requirement にマッピングし gap-analysis レポートを生成。`--framework all` で OWASP + PCI + NIST + SOC 2 を一括カバー。

### 6. LLM アプリのセキュリティテスト

```bash
/engage chatbot.example.com --engagement-type external
# discovery-agent が /chat, /complete を AI endpoint として識別
# → llm-tester 実行 → prompt_injection_oracle で verdict
```
system-prompt leak、indirect injection、tool abuse。LLM は確率的なので confirmed verdict には ≥ 2 / 3 再現が必要。

---

## Quick Start

### 0. clone + プロジェクトルート環境変数の設定

```bash
git clone https://github.com/nano-ctf/bb-hunter.git naze
cd naze
export NAZE_ROOT=$(pwd)
# Claude Code でこのディレクトリを開く
# 永続化するなら ~/.bashrc / ~/.zshrc へ追加
```

**重要**: `NAZE_ROOT` は全てのコマンド・スキル・エージェントが参照する環境変数。未設定だとスクリプトが動きません。

### 1. ツールインストール

```bash
/install-tools
```
25+ ツールを一括インストール (Web / AD / Infra / Cloud / Post-exploit)。詳細は [ツール一覧](#ツール一覧)。

### 2. スコープとエンゲージメント設定

```bash
/scope <engagement_id>
```
対話的に assets / `engagement_type` / `rules_of_engagement.prohibited_actions` / rate limit / テストアカウント認証情報を記録。`hooks/scope-guard.sh` が自動でスコープ外トラフィックを遮断。

### 3. フルパイプライン実行

```bash
/engage <target>
```

結果は `workspace/programs/<target>/` か `workspace/engagements/<engagement_id>/` に書き出されます。

### 4. 個別フェーズ (デバッグ / 再開)

```bash
/recon <target>              # recon のみ
/hypothesis <target>         # 仮説生成のみ (recon artefacts 必要)
/test HYP-001                # 単一仮説のテスト (Oracle-Refine-PoC ループ)
/report <target>             # レポート生成
/post-exploit <id> FIND-xxx  # 確定 finding のポストエクスプロイト
/compliance <id>             # コンプライアンスマッピング
```

---

## コマンドリファレンス

| コマンド | 説明 | 典型用途 |
|---------|------|---------|
| `/install-tools` | 25+ ツールを一括インストール | 初回セットアップ |
| `/scope <engagement_id>` | エンゲージメント情報登録 (type, RoE, rate limit) | 全エンゲージメントの前提 |
| `/engage <target>` | フルパイプライン | Web BB / AD pentest / クラウドレビュー |
| `/recon <target>` | recon のみ | 差分 recon |
| `/hypothesis <target>` | 仮説生成のみ (recon artefacts 必要) | 新データで再走 |
| `/test <HYP-ID \| top5 \| chain:CHAIN-001>` | 仮説テスト (Oracle-Refine-PoC) | 単一 / バッチ / chain |
| `/post-exploit <eng_id> <FIND-ID>` | 確定 finding の impact 実証 | RCE 後の内部列挙、IDOR 後の PII 推定 |
| `/compliance <eng_id> [--framework …]` | フレームワーク・マッピング + gap 分析 | PCI 監査、社内監査 |
| `/report <target>` | レポート生成 (H1 / Bugcrowd / 社内) | 提出物、納品 |
| `/status [target]` | 進捗・チェックポイント | 長時間検証中 |
| `/diff <target>` | 前回からの差分 | 継続モニタリング |
| `/retest <target>` | 過去 finding の再テスト | 修正確認 |

### 主要フラグ

すべての機構は **デフォルト ON**。以下は opt-out:

| フラグ | 効果 |
|--------|------|
| `--engagement-type <external\|internal\|cloud\|full_scope>` | engagement type を強制指定 |
| `--no-verify` | 全 verify サブループをスキップ (legacy / A-B 比較用) |
| `--no-refine` | Tier 1 で打ち止め |
| `--no-poc` | PoC 自動生成をスキップ |
| `--framework <name>` | `/compliance` を 1 フレームワークに限定 |

---

## ツール一覧

`/install-tools` でインストール:

| カテゴリ | ツール |
|----------|--------|
| **Web pentest** | subfinder, amass, assetfinder, httpx, katana, ffuf, feroxbuster, nuclei, dalfox, sqlmap, arjun, kiterunner, js-snitch, interactsh-client, gowitness |
| **Active Directory** | enum4linux-ng, impacket, netexec, bloodhound-python, certipy, kerbrute |
| **Infrastructure** | nmap, naabu, testssl.sh, onesixtyone, snmpwalk |
| **Cloud** | aws-cli, az-cli, gcloud |
| **Post-exploitation** | linpeas, winpeas |
| **Kubernetes** | kubectl, kubeaudit |
| **Secret detection** | gitleaks, trufflehog |

---

## ディレクトリ構成

```
naze/
├── CLAUDE.md                    # Global Claude Code 動作ルール
├── README.md / README_JP.md
├── commands/                    # /xxx コマンド定義 (12)
├── skills/                      # pt-xxx スキル (14)
├── agents/                      # 専門エージェント (12)
├── references/
│   ├── attack_patterns/
│   ├── app_archetypes/
│   ├── chain_templates/
│   ├── ai_llm_patterns/
│   ├── oracles/                 # ★ crash oracle 定義 (Web 14, Infra/AD/Cloud 5)
│   ├── refinement_strategies/   # ★ payload 進化 tier
│   ├── poc_templates/           # ★ PoC 生成テンプレ
│   ├── verify/                  # ★ cheap_check 辞書
│   ├── infra_patterns/
│   ├── compliance_mappings/
│   └── report_templates/
├── scripts/
│   ├── recon/ ad/ infra/ cloud/ scanner/ auth/
│   ├── post-exploit/ compliance/
│   ├── oracles/                 # apply_oracle.sh, oracle_runner.py
│   ├── refinement/              # refine_loop.sh
│   ├── poc/                     # generate_poc.sh
│   ├── verify/                  # recon_verify, discovery_verify, preflight_request
│   ├── tracker/                 # accuracy_report, bounty_analytics
│   └── pt-common/
├── hooks/                       # scope-guard, rate-limiter, checkpoint, …
├── examples/                    # sample_program/, sample_engagement/ — 動作する fixture
└── workspace/                   # 実行結果 (gitignored)
```

★ = Mythos 流パイプラインの一部。

---

## メトリクスと校正

`workspace/metrics/hypothesis_accuracy.json` が中央メトリクスストア。

- **基本カウンタ** — `total_hypotheses`, `total_confirmed`, `total_rejected`, `overall_accuracy`
- **vuln type 別精度** (`by_type`) — 予測 vs. 実測 confidence。`calibration_gap` が overconfidence を可視化
- **archetype 別精度** (`by_app_type`) — SaaS / Ecommerce / Fintech / AI-Integrated 等
- **段階・推論クラス別** (`by_stage`, `by_inference_class`) — recon 推論・仮説生成・テスト設計のどこで loss が出てるかを特定
- **Oracle metrics** (`oracle_metrics`) — vuln type 別の verdict 分布
- **Refinement metrics** — Mythos 等価 KPI: `confirmed_at_iter_1 / total_hypotheses_refined` が Naze の「first-attempt 83%」相当指標
- **Preflight savings** — tester 起動前に削減した仮説数 + 推定リクエスト数

```bash
# 全体レポート
bash scripts/verify/accuracy_tracker_granular.sh report

# vuln type 別詳細
bash scripts/tracker/accuracy_report.sh
```

---

## ロードマップ

コードベース内に track されている具体的な次ステップ (`naze-automation-design-v4-delta.md` §Phase 6 と FAQ Q5 を参照):

- [ ] **ソースコード解析** — 現状ブラックボックスのみ。OSS dep 解析統合予定 (Q3 2026)
- [ ] **Docker サンドボックスでの PoC 実行** — 現状 HTTP 検証のみ。コンテナ化 exploit リプレイ予定 (Q4 2026)
- [ ] **LDAP signing / SSL / default-creds Infra oracle** — `scripts/infra/` のアドホック判定を `references/oracles/` に統合
- [ ] **AS-REP roasting / ESC2-ESC11 AD oracle** — Kerberoast/ADCS ファミリーを拡張
- [ ] **PortSwigger Top 10 年次取り込みジョブ** — 各年の top techniques を oracle + refinement tier に自動変換
- [ ] **OWASP LLM Top 10 継続トラッキング** — upstream を監視して新カテゴリへのギャップレポートを emit
- [ ] **GraphQL / gRPC tester agent** — 既存 oracle を活用した surface 別 tester

これらに着手する PR は大歓迎です — [コントリビュート](#コントリビュート) を参照してください。

---

## コントリビュート

Naze は MIT ライセンス、Anthropic の Claude Code 上に構築されています。最速のコントリビュート方法は **新しい脆弱性タイプの追加** で、4 ファイルの「レシピ」です:

1. `references/oracles/<type>_oracle.md` — Crash Oracle 定義
2. `references/refinement_strategies/<type>_refinement.md` — Tier 1-4 payload
3. `references/poc_templates/<type>_poc.md` — 4 形式 PoC テンプレ
4. `scripts/oracles/oracle_runner.py` の `EVALUATORS` dict に `eval_<type>` を追加

`oracles/idor_oracle.md` と `oracles/smb_signing_oracle.md` をモデルにすればよく、それ以外は自動的に wire-in されます。詳細ガイド: [CONTRIBUTING.md](CONTRIBUTING.md)。Issue と PR はいずれも人間が review しています。セキュリティに関わる contribution は [SECURITY.md](SECURITY.md) に従ってください。

### Star History

[![Star History Chart](https://api.star-history.com/svg?repos=nano-ctf/bb-hunter&type=Date)](https://star-history.com/#nano-ctf/bb-hunter&Date)

---

## Featured / Inspired by

- **[Anthropic Claude Mythos preview](https://red.anthropic.com/2026/mythos-preview/)** — Naze の crash-oracle 原則の元
- **[Project Glasswing](https://www.anthropic.com/glasswing)** — Mythos の配布コンテキスト
- **["Address Sanitizer as a perfect crash oracle"](https://github.com/google/sanitizers)** — Mythos に影響を与えた ASan プロジェクト

---

## FAQ

### Q1. Web 以外 (AD / Cloud / 内部ネット) でも使えますか？

**はい、全て対応しています。**
- **AD pentest**: `/scope internal-xxx` で `engagement_type=internal` → `/engage <cidr>` で nmap + BloodHound + Kerberoasting + ADCS 攻撃経路検証が自動実行
- **Cloud review**: `engagement_type=cloud` で AWS / Azure / GCP の列挙 + public bucket + IAM レビュー
- **内部ネット監査**: `infra-tester-agent` が SMB signing、LDAP signing、SSL/TLS、デフォルト資格情報、パッチレベルをカバー
- **LLM アプリ**: AI endpoint が検出されると `llm-tester` が起動

[使用例](#使用例) を参照。

### Q2. `engagement_type` の選び方は？

| Type | 用途 | 主に発動するスキル |
|------|------|------|
| `external` | Web Bug Bounty、外部資産監査 | pt-recon (Web), pt-discovery, pt-scanner, pt-authtest |
| `internal` | 企業ネット監査、AD pentest | pt-infra (AD/SMB/LDAP), pt-recon (nmap), pt-post-exploit |
| `cloud` | AWS / Azure / GCP レビュー | pt-infra (cloud_enum), pt-recon (cloud assets) |
| `full_scope` | 上記すべての組み合わせ | 全部 |

`/scope <id>` が対話的に質問します。

### Q3. なぜ「仮説駆動」なのか？

従来のスキャナ (nuclei, Burp Scanner 等) は全テンプレを発射するため、別 hunter と重複 finding になりやすい。仮説駆動は「このアプリのコンテキストで最も隠れていそうな脆弱性は？」を起点に絞るため、他 hunter が見落としたものを拾いやすい。Naze は `duplication_risk` を `priority_score` に折り込んでいます。

### Q4. `--no-verify` / `--no-refine` / `--no-poc` はいつ使う？

- **A/B 比較**: 同一ターゲットで新旧モードを走らせ精度差を測定
- **高速デバッグ**: 仮説出力だけ欲しいなら refine / poc 無効化が速い
- **責任あるテスト**: ライブターゲットへの PoC 自動生成を避けたいなら `--no-poc`

### Q5. Mythos との距離は？

| Mythos の能力 | Naze のステータス |
|-------------------|------------------|
| 機械的 crash oracle (ASan 相当) | ✅ Web 14 vuln type + Infra/AD/Cloud 5 type (SMB Signing, Kerberoast, ADCS ESC1, S3 Public Bucket, AWS IAM Overprivilege) |
| Iterative refine loop (read → adjust → retry) | ✅ 4 tier × 最大 4 iter |
| PoC 自動生成 | ✅ 同時に 4 形式 (sh/py/xml/md) |
| 決定論的 verdict | ✅ 同じ input → 同じ output |
| 偽陽性抑制 | ✅ `false_positive_guards` が常に confirm をゲート |
| メトリクス (first-attempt rate) | ✅ `confirmed_at_iter_1` を追跡 |
| **ソースコード解析** | ❌ 現状ブラックボックスのみ (OSS dep 解析予定 — [ロードマップ](#ロードマップ)) |
| **Docker サンドボックス PoC 実行** | ❌ 現状 HTTP 検証のみ ([ロードマップ](#ロードマップ)) |

Infra (LDAP signing / SSL / 既定資格情報) / AD (AS-REP roasting / ESC2-ESC11) などは引き続きロードマップ。それまで該当する `scripts/infra/*.sh` / `scripts/ad/*.sh` の独自 boolean 判定を併用します。

### Q6. 最も成熟している oracle は？

1. **IDOR** (`oracles/idor_oracle.md`) — 2 アカウント設計が汎用化しやすい
2. **SSRF** (`oracles/ssrf_oracle.md`) — Interactsh OOB は false positive ほぼ ゼロ
3. **SQLi** (`oracles/sqli_oracle.md`) — 4-7 秒 timing delta + DB signature 併用

LLM は確率的なので `prompt_injection_oracle.md` は 3/5 再現性閾値を採用。

### Q7. 途中で失敗した場合のリカバリは？

各フェーズが `checkpoint.log` を書き出すので `/engage <target> --resume` で失敗点から再開できます。個別スクリプトは `workspace/<engagements|programs>/<id>/<phase>/checkpoint.log` を確認し該当ステップから再走。

### Q8. 新しい脆弱性タイプの追加方法は？

4 ファイルで完了 — [コントリビュート](#コントリビュート) を参照。

### Q9. スコープ外ホストに誤ってアクセスしないか？

すべての HTTP / SMB / LDAP リクエストは `hooks/scope-guard.sh` を経由。スコープ外トラフィックはブロック + ログ。`engagement.json` の `rules_of_engagement.prohibited_actions` (例: "no DoS", "no production data exfil") も **全エージェントが厳格に enforce** します。

### Q10. レートリミットは？

デフォルト 10 req/s + adaptive (429 検知で自動減速)。仮説間に 3-5 秒の wait を挿入。エンゲージメント単位で `engagement.json` で override 可能。

---

## ライセンスと免責

- このツールは **明示的・書面による許可があるスコープ内でのみ使用してください**
- エンゲージメント種別ごとの必須許可:
  - **Web Bug Bounty**: プログラムのルールとスコープに従う
  - **内部 / AD pentest**: 署名された契約と書面の Rules of Engagement (RoE)
  - **クラウドレビュー**: アカウント所有者の書面同意 + 該当する AWS / Azure / GCP のペネトレーションテストポリシーに準拠
- `engagement.json` の `rules_of_engagement.prohibited_actions` (DoS、本番データ破壊、実 exfil 等) は **全エージェントが厳格に遵守**
- findings は **Coordinated Disclosure** で開示してください
- MIT ライセンス。著者は本ソフトウェアの使用に起因する損害について一切責任を負いません

---

## 参考資料

- `CLAUDE.md` — Global Claude Code 動作ルール
- `naze-automation-design-v3.md` — 3-stage chunking アーキテクチャ
- `naze-automation-design-v4-delta.md` — v4 delta (+11 attack types + AI/LLM)
- `naze-implementation-blueprint.md` — Subagent + Hook + Skill 設計
- `naze-agent-teams-guide.md` — Agent-teams パターン
