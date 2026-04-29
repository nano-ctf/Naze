# BB Hunter (日本語版)

> 🌐 **English version**: [README.md](README.md)

> ## ⚠️ AUTHORIZED USE ONLY — 認可された使用のみ
>
> bb-hunter はペネトレーションテスト自動化ツールです。
> **ターゲットシステムの所有者から明示的な書面での許可を得ていない場合、使用は違法です。**
>
> ほぼ全ての国で不正アクセスは犯罪とされています:
> - 🇺🇸 Computer Fraud and Abuse Act (CFAA) — 18 U.S.C. §1030
> - 🇯🇵 不正アクセス禁止法
> - 🇬🇧 Computer Misuse Act 1990
> - 🇪🇺 Directive 2013/40/EU
> - 🇸🇬 Computer Misuse Act 1993
>
> **許容される使用**:
> - ✅ Bug Bounty プログラム (スコープ内であることを必ず確認)
> - ✅ 書面の契約 + Rules of Engagement (RoE) を伴うペンテスト業務
> - ✅ 自分が所有する / 運用権限を持つシステム / ラボ環境
> - ✅ 主催者が認可する CTF 競技
>
> **絶対に禁止**:
> - ❌ 無許可の第三者システムに対する使用
> - ❌ 本リポジトリへの実ターゲットデータ/実 finding/実エクスプロイトの commit
> - ❌ 特定ベンダーを狙い撃ちする未公開脆弱性の実装を PR として提出
>
> 著者・貢献者は誤用に対して一切の責任を負いません。本ツールを使用することで、
> あなたは必要な全ての認可を取得済みであること、および適用される全ての法律に
> 準拠することを表明・保証したものとみなされます。詳細は [LICENSE](LICENSE) を参照。

---

**仮説駆動型のペネトレーションテスト自動化プラットフォーム** — Web / Active Directory / Cloud / Infrastructure / Post-exploitation / Compliance / LLM を統合した 7 ドメイン対応システム。Claude Code 上で動作する。

Anthropic の **Claude Mythos** が示した「**コードを読んで仮説を立て、実際に動かして検証し、PoC まで出力する**」methodology をペンテスト領域全般に適用。12 コマンド、14 スキル、12 専門エージェントで構成される。

---

## もくじ

- [何ができるのか](#何ができるのか)
- [代表的なユースケース](#代表的なユースケース)
- [クイックスタート](#クイックスタート)
- [アーキテクチャ](#アーキテクチャ)
- [3 つの精度向上機構](#3-つの精度向上機構)
- [コマンド一覧](#コマンド一覧)
- [ツール一覧](#ツール一覧)
- [ディレクトリ構成](#ディレクトリ構成)
- [メトリクスと精度計測](#メトリクスと精度計測)
- [FAQ](#faq)
- [ライセンス・免責](#ライセンス免責)

---

## 何ができるのか

### ひとことで

**ターゲット (ドメイン / CIDR / クラウドアカウント) を 1 つ渡すだけで、偵察 → 攻撃面発見 → 脆弱性仮説生成 → 検証 → PoC 付きレポートまで自動化**。Bug Bounty, 社内ペンテスト, クラウド構成レビュー, AD 監査, コンプライアンス監査 などに対応。

### 対応ドメイン一覧

| ドメイン | 主な機能 | 代表エージェント・スキル |
|---------|---------|------------------------|
| **Web pentest** | XSS, SQLi, IDOR, SSRF, SSTI, Race, Auth bypass, LFI, RCE, CORS, Open Redirect | `injection-tester`, `idor-tester`, `auth-tester`, `advanced-tester` / `pt-scanner`, `pt-authtest` |
| **Active Directory** | Kerberos (Kerberoasting, AS-REP Roasting), ADCS 攻撃パス, 強制認証 (PetitPotam), パスワードポリシー監査, ACL 悪用 | `infra-tester-agent` / `pt-infra` + `scripts/ad/*`, `scripts/recon/ad/*` |
| **Infrastructure / Network** | SMB signing, LDAP signing, SSL/TLS 監査, デフォルトクレデンシャル, DNS ゾーン転送, メール (SPF/DKIM/DMARC), パッチレベル | `infra-tester-agent` / `pt-infra` + `scripts/infra/*` |
| **Cloud (AWS/Azure/GCP)** | バケット列挙 (S3/Azure Blob/GCS), IAM 設定レビュー, 公開資産検出, メタデータ API | `infra-tester-agent` + `scripts/recon/cloud/*` (aws_enum, azure_enum, gcp_enum) |
| **Post-exploitation** | 権限昇格パス特定 (LinPEAS/WinPEAS), 内部列挙, データ分類, 横展開マッピング, トークン抽出 | `post-exploit-agent` / `pt-post-exploit` + `scripts/post-exploit/*` |
| **Compliance** | OWASP Top 10 2021, PCI-DSS v4.0, NIST 800-53, SOC 2 マッピング + ギャップ分析 | `compliance-agent` / `pt-compliance` + `scripts/compliance/*` |
| **LLM / AI** | プロンプトインジェクション, ツール悪用, System Prompt Leak, 間接 injection | `llm-tester` / `pt-scanner` + `references/ai_llm_patterns/` |

### なぜ従来の自動化ツールと違うのか

- **ブラインド実行しない**: nuclei テンプレを端から全部投げるのではなく、**仮説駆動** (先に仮説を立ててから検証)
- **LLM の主観を排除**: 脆弱性判定は正規表現・timing delta・OOB callback・HTTP status 等の **機械的 boolean 基準** (= Mythos の "Address Sanitizer as crash oracle" 原則)
- **仮説精度が時間とともに向上**: 全ての verdict がメトリクスに蓄積され、次回の confidence 補正に使われる
- **PoC が自動で付く**: 発見された脆弱性は即座に動作する再現スクリプトになる (報告書にそのまま貼れる)
- **エンゲージメント駆動**: `engagement.json` に RoE (Rules of Engagement) を定義し、スコープ外・禁止アクションは全エージェントが尊重

---

## 代表的なユースケース

### ユースケース 1: Web Bug Bounty

```bash
/scope my-h1-program                  # engagement_type=external, スコープ=example.com
/engage example.com
```
→ Recon → Discovery → Hypothesis → Test (Oracle-Refine-PoC) → Report で脆弱性発見 + PoC 生成。

### ユースケース 2: 社内 AD ペンテスト

```bash
/scope internal-2026q2                 # engagement_type=internal, CIDR 指定
/engage 192.168.10.0/24 --engagement-type internal
```
→ nmap + SMB/LDAP/Kerberos 列挙 → BloodHound グラフ収集 → Kerberoasting, ADCS 攻撃パス, 強制認証, パスワードポリシー監査 → findings.json にまとめる。

### ユースケース 3: クラウド構成レビュー (AWS)

```bash
/scope aws-review-2026
/engage my-aws-account --engagement-type cloud
```
→ `scripts/recon/cloud/aws_enum.sh` で IAM ポリシー, S3 公開設定, セキュリティグループ, Lambda 関数の露出を列挙 → 脆弱設定に対して仮説生成・検証。

### ユースケース 4: Post-exploit (確認済み finding のインパクト実証)

```bash
/post-exploit internal-2026q2 FIND-001
```
→ 確認済み RCE finding に対して、**破壊せず** 内部ネットワーク範囲、到達可能な DB サーバ、アクセス可能な PII データ量を列挙。`scripts/post-exploit/pivot_mapper.sh` で横展開経路を文書化 (実行はしない)。

### ユースケース 5: コンプライアンス監査 (PCI-DSS)

```bash
/compliance internal-2026q2 --framework pci-dss
```
→ 発見済み findings を PCI-DSS v4.0 の各 Requirement にマッピング → ギャップ分析レポート出力 (Req 2/6/8/10/11 をカバー)。`--framework all` で OWASP + PCI + NIST + SOC2 を一括。

### ユースケース 6: LLM アプリのセキュリティテスト

```bash
/engage chatbot.example.com --engagement-type external
# discovery-agent が /chat, /complete 等の AI エンドポイントを検出
# → llm-tester が起動 → prompt_injection_oracle で判定
```
→ System Prompt Leak, 間接 injection, ツール悪用を検証。LLM は確率的なので 3 回試行中 2 回以上の再現で confirmed。

---

## クイックスタート

### 0. リポジトリをクローンして環境変数を設定

```bash
git clone https://github.com/<user>/bb-hunter.git
cd bb-hunter
export BB_HUNTER_ROOT=$(pwd)

# Claude Code でこのディレクトリを開く
# (シェル起動時に自動設定したい場合は .bashrc / .zshrc に export を追加)
```

**重要**: `BB_HUNTER_ROOT` は全てのコマンド/スキル/エージェントが参照するプロジェクトルート環境変数です。未設定だとスクリプトが動作しません。

### 1. ツールをインストール

```bash
/install-tools
```
25+ のツールを一括インストール (Web / AD / Infra / Cloud / Post-exploit をカバー — 下の [ツール一覧](#ツール一覧) 参照)。

### 2. スコープとエンゲージメントを設定

```bash
/scope <engagement_id>
```
対象資産, `engagement_type` (external / internal / cloud / full_scope), RoE の prohibited_actions, レートリミット, テストアカウント情報を登録。`hooks/scope-guard.sh` がスコープ外への接続を自動ブロックする。

### 3. フル実行

```bash
/engage <target>
```
- Web: `/engage example.com`
- AD: `/engage 192.168.10.0/24 --engagement-type internal`
- Cloud: `/engage my-aws-account --engagement-type cloud`

結果は `workspace/programs/<target>/` または `workspace/engagements/<engagement_id>/` に保存される。

### 4. 個別フェーズ実行 (デバッグや再開用)

```bash
/recon <target>              # 偵察のみ
/hypothesis <target>         # 仮説生成のみ (Recon 済み前提)
/test HYP-001                # 特定仮説のテスト (Oracle-Refine-PoC ループ)
/report <target>             # レポート生成
/post-exploit <id> FIND-xxx  # 確認済み finding の Post-exploit
/compliance <id>             # コンプライアンスマッピング
```

---

## アーキテクチャ

### 全体フロー (`/engage` 実行時)

```
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 1: 並列偵察 (engagement_type に応じた 3-4 エージェント同時起動)│
│                                                                      │
│   ┌─ recon-agent ────────────────────┐                              │
│   │   Web:    subdomain→alive→tech   │                              │
│   │   Infra:  port→service→SSL/TLS    │← 推論 (framework/archetype)│
│   │   AD:     ad_enum→kerberos_check  │  + cheap verify (pt-verify) │
│   │   Cloud:  aws/azure/gcp_enum      │                              │
│   │   LDAP/SMB/SNMP 列挙              │                              │
│   └───────────────────────────────────┘                              │
│                                                                      │
│   ┌─ discovery-agent (Web 系のみ) ─┐                                │
│   │   katana → ffuf → JS 解析       │← endpoint_role + precondition│
│   │   → API spec → GraphQL          │   推論 (pt-verify)            │
│   └─────────────────────────────────┘                                │
│                                                                      │
│   ┌─ OSINT (general-purpose) ─────┐                                  │
│   │   H1 report + CVE + Git漏洩    │                                 │
│   └────────────────────────────────┘                                 │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 2: 仮説構築 (hypothesis-agent)                                 │
│                                                                      │
│   Stage 1:   グローバルサマリー (app archetype / env 判定)           │
│   Stage 2:   仮説生成 (カテゴリ a-l: Web / AD / Infra / Cloud 横断)  │
│   Stage 2.5: Preflight Precondition Verifier (pt-verify) ★          │
│   Stage 3:   優先度計算 (precondition_confidence 乗算)                │
│   Stage 4:   クロスホスト攻撃チェーン構築                              │
│   Stage 4.5: Chain Precondition Sanity (pt-verify) ★                │
│   Stage 5:   テスト計画生成                                            │
│   Stage 6:   フィードバックループ                                      │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 3: ユーザー承認ゲート                                           │
│   上位 10 仮説 + 攻撃チェーンを表示 → 承認を待つ                      │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 4: Mythos 流テスト実行 ★★★                                    │
│                                                                      │
│   For each 仮説 (type に応じて tester を dispatch):                  │
│     ・Web系: idor-tester / injection-tester / auth-tester /          │
│              advanced-tester / llm-tester                            │
│     ・Infra/AD/Cloud: infra-tester-agent                             │
│                                                                      │
│     1) Preflight gate (cheap HTTP で precondition 確認)              │
│     2) tester-agent 起動 → test_result.json (probes)                 │
│     3) pt-oracle: 機械的 boolean 判定                                │
│        ├─ confirmed → pt-poc へ                                     │
│        ├─ refuted → defense_analysis 記録                            │
│        └─ inconclusive → pt-refine ループ                            │
│            iter 1 (canonical) → iter 2 (encoding)                    │
│            → iter 3 (bypass) → iter 4 (context switch)              │
│     4) pt-poc: poc.sh / poc.py / burp.xml / README.md 生成           │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 4b: Post-exploitation (オプション、/post-exploit で実行)       │
│                                                                      │
│   確認済み finding に対して:                                          │
│     ・RCE/SSRF → internal_enum.sh (内部サービス列挙)                 │
│     ・IDOR/AuthBypass → data_classification.sh (PII 量推定)          │
│     ・AD 侵害 → pivot_mapper.sh (横展開経路のマッピング、実行なし)    │
│     ・Linux/Windows → linpeas/winpeas (権限昇格パス)                 │
│   ※ 破壊禁止・データ取得禁止、文書化のみ                              │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 5: レポート生成 (reporter-agent)                                │
│   findings.json + poc/ → 報告書 draft (H1/Bugcrowd/内部フォーマット)  │
└─────────────────────────┬───────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────────────────┐
│ Phase 6: Compliance Mapping (オプション、/compliance で実行)         │
│   findings → OWASP / PCI-DSS / NIST / SOC2 へマッピング              │
│   → ギャップ分析レポート (Pass / Partial / Fail / Not Tested)         │
└─────────────────────────────────────────────────────────────────────┘
```

★ = 本システムの精度向上機構 (下の [3 つの精度向上機構](#3-つの精度向上機構))

### コンポーネント

| 種類 | 数 | 役割 |
|------|-----|------|
| **Commands** (`/xxx`) | 12 | ユーザーが直接呼び出すエントリポイント |
| **Skills** (`pt-xxx`) | 14 | 特定タスク (recon, scanner, infra, compliance, oracle, refine, poc...) を実行する再利用モジュール |
| **Agents** | 12 | 専門エージェント (recon, discovery, hypothesis, 5 tester, post-exploit, compliance, reporter, infra-tester) |
| **References** | ~70 | attack patterns, app archetypes, chain templates, oracle 定義, refinement 戦略, PoC テンプレート, コンプライアンス mapping |
| **Scripts** | ~60 | 各スキル実装 (recon/discovery/hypothesis/scanner/auth/ad/infra/cloud/post-exploit/compliance/oracles/refinement/poc/verify) |

---

## 3 つの精度向上機構

従来の自動ペンテストは「全部のテンプレを投げる → 誤検知だらけ → 手で取捨選択」だった。bb-hunter は 3 段階の仕組みで精度を上げる。**これらの機構は Web・AD・Infra・Cloud・LLM すべての tester で共通に動作する**。

### 機構 1: 段階別仮説-検証ループ (pt-verify)

各段階 (recon / discovery / hypothesis / test) で **"observe → infer → cheap-verify → verdict"** のサブループを実行。観察データと推論を厳密に分離し、誤推論が下流に伝搬するのを防ぐ。

```
観察 (alive_hosts.json, endpoints.json, ad_enum.json 等)
    ↓
推論 (infer: "これは SaaS マルチテナント" / "このエンドポイントは IDOR 候補" /
       "このドメインコントローラは Kerberoasting 可能")
    ↓
cheap-verify (既取得データの grep + 軽量 HEAD で真偽確認)
    ↓
verdict = confirmed / refuted / unknown
```

**なぜ重要か**: 誤推論を検出せずに仮説生成に進むと、後のテストで大量の false positive が発生する。cheap verify は既存データに対する regex と 1-2 回の HEAD リクエストのみなので、ほぼコストゼロで精度が大幅に向上する。

### 機構 2: Mythos 流 Crash Oracle (pt-oracle)

**LLM の主観判定を排除**し、全ての脆弱性判定を **機械的 boolean 基準** で下す。これは Mythos が Cybench 100% / CVE-2026-4747 (17 年物 FreeBSD RCE) を自律発見できた最大の理由: 「Address Sanitizer を perfect crash oracle として使う」原則を Web / Infra / AD / Cloud に持ち込んだもの。

各脆弱性タイプに対して 3 種類のシグナル定義を持つ:

```yaml
required_signals:     # 全て true なら confirmed
  - evaluator: timing_delta
    criterion: (timing_probe - baseline) in [4000, 7000] ms
  - evaluator: body_grep
    criterion: matches /You have an error in your SQL syntax/

refutation_signals:   # いずれか true なら refuted
  - evaluator: http_status
    criterion: status in [403, 406] and body contains "WAF"

inconclusive_signals: # refuted でも confirmed でもない → refine へ
  - evaluator: http_status
    criterion: status in [500] and body unclear
```

#### Oracle 一覧 (現状)

| Vuln Type | Oracle 定義 | 機械的判定の核 |
|-----------|------------|--------------|
| IDOR | `oracles/idor_oracle.md` | 他ユーザ固有フィールドの response hash 一致 |
| SQLi | `oracles/sqli_oracle.md` | timing delta 4-7s AND DB error signature |
| XSS | `oracles/xss_oracle.md` | canary reflection × executable context (dom_sink) |
| SSRF | `oracles/ssrf_oracle.md` | OOB callback 着信 (60s 以内) |
| SSTI | `oracles/ssti_oracle.md` | `{{7*7}}` → 49 OR OOB OR timing |
| Race | `oracles/race_oracle.md` | N 並列で status=200 が N+1 個以上 |
| RCE | `oracles/rce_oracle.md` | OOB + command output in response |
| Auth Bypass | `oracles/auth_bypass_oracle.md` | protected リソースの status 遷移 (401→200) |
| Open Redirect | `oracles/open_redirect_oracle.md` | Location header のホスト変化 |
| LFI | `oracles/lfi_oracle.md` | 既知ファイル signature (passwd, win.ini) |
| CORS | `oracles/cors_oracle.md` | ACAO 反射 + credentials=true |
| Prompt Injection | `oracles/prompt_injection_oracle.md` | system prompt leak / canary exfil |

#### Infra/AD/Cloud 用 Oracle (shipped)

| Vuln Type | Oracle ファイル | crash oracle の核 |
|-----------|----------------|------------------|
| SMB Signing (Infra) | `oracles/smb_signing_oracle.md` | `signing_status != required` AND relay 試行が実際に成功 |
| Kerberoasting (AD) | `oracles/kerberoast_oracle.md` | `$krb5tgs$` 形式の TGS 取得 AND offline crack で平文取得 |
| ADCS ESC1 (AD) | `oracles/adcs_esc1_oracle.md` | 脆弱テンプレート + 任意 SAN で証明書発行 + PKINIT で TGT/NT hash 取得 |
| S3 Public Bucket (Cloud) | `oracles/s3_public_bucket_oracle.md` | 匿名 GET で `<ListBucketResult>` XML、または匿名 read/write 成功 |
| AWS IAM Overprivilege (Cloud) | `oracles/aws_iam_overprivilege_oracle.md` | 過剰信頼ポリシー + `sts:AssumeRole` 成功 + impactful action の実証 |

各 oracle に対応する `references/refinement_strategies/<type>_refinement.md` と
`references/poc_templates/<type>_poc.md` も同梱。`infra-tester-agent` は
`scripts/infra/`, `scripts/ad/`, `scripts/recon/cloud/` の出力を 1 つの
`test_result.json` に集約してから `pt-oracle` に dispatch する (Web 仮説と完全に同じパス)。

### 機構 3: Iterative Refine Loop (pt-refine)

Oracle が `inconclusive` を返したとき、**1 仮説内で最大 4 回まで payload を進化させて再試行**する。Mythos が「first-attempt で PoC 成功率 83%」を達成した所以はこのループ。

```
iter 1 (Tier 1: Canonical)
    <svg/onload=alert(bb7a)>
    → oracle: inconclusive (HTML-entity escape)
        ↓
iter 2 (Tier 2: Encoding)
    %3Csvg%2Fonload%3Dalert(bb7a)%3E
    → oracle: inconclusive (WAF block)
        ↓
iter 3 (Tier 3: Filter bypass / polyglot)
    jaVasCript:/*-/*`/*...(polyglot payload)
    → oracle: CONFIRMED ✓
        ↓
pt-poc で PoC 自動生成 → finding 確定
```

各 tier のルールは `references/refinement_strategies/<vuln_type>_refinement.md` に定義。前 iteration の refutation signal から **次 tier を自動選定** するので、無駄な試行を減らせる (例: `waf_blocks_payload` が検出されたら Tier 2 スキップで Tier 3 へ直行)。

### 機構番外: PoC Auto-generation (pt-poc)

Confirmed になった仮説は、即座に **4 形式の PoC** を `findings/<FIND-ID>/poc/` に生成:

| ファイル | 用途 |
|---------|------|
| `poc.sh` | curl ベースの最小再現 (CI で再実行可能) |
| `poc.py` | Python requests (条件分岐 / timing / OOB 待機) |
| `burp.xml` | Burp Suite Repeater にインポート可能 |
| `README.md` | 再現手順 + evidence + 影響評価 + 修正提案 |

Victim の実データは **placeholder (`{VICTIM_USER_ID}` 等)** として残すので、責任ある開示にそのまま使える。

---

## コマンド一覧

| コマンド | 説明 | 主なユースケース |
|---------|------|----------------|
| `/install-tools` | 25+ のペンテストツールを一括インストール | 初回セットアップ |
| `/scope <engagement_id>` | エンゲージメント情報を登録 (type=external/internal/cloud/full_scope, RoE, レート制限) | あらゆるエンゲージメント開始前 |
| `/engage <target>` | フルパイプライン実行 (Recon → Discovery → Hypothesis → Test → Report) | Web BB, AD pentest, クラウドレビュー |
| `/recon <target>` | 偵察フェーズのみ | 既存データの差分確認 |
| `/hypothesis <target>` | 仮説構築のみ (Recon 済み前提) | 仮説だけ見直したい |
| `/test <HYP-ID \| top5 \| chain:CHAIN-001>` | 仮説テスト (Mythos 流 Oracle-Refine-PoC) | 個別検証 / バッチテスト / チェーン検証 |
| `/post-exploit <eng_id> <FIND-ID>` | 確認済み finding のインパクト実証 | RCE 後の内部列挙, IDOR の PII 量推定, 横展開マッピング |
| `/compliance <eng_id> [--framework all\|owasp\|pci-dss\|nist\|soc2]` | 発見を各フレームワークにマッピング + ギャップ分析 | 監査レポート作成, PCI 準拠確認 |
| `/report <target>` | 報告書 draft 生成 (H1/Bugcrowd/内部フォーマット) | Bug Bounty 提出, 業務報告書 |
| `/status [target]` | 進捗・チェックポイント状態 | 長時間実行の確認 |
| `/diff <target>` | 前回実行との差分 (新サブドメイン等) | 継続監視 |
| `/retest <target>` | 過去発見脆弱性の再テスト (修正確認) | 再テスト engagement |

### 主要なフラグ

すべて「デフォルト ON」。オプトアウト用:

| フラグ | 効果 |
|-------|------|
| `--engagement-type <external\|internal\|cloud\|full_scope>` | エンゲージメントタイプを明示指定 (`/engage` 時) |
| `--no-verify` | 段階別検証ループを全 skip (旧挙動、A/B 比較用) |
| `--no-refine` | refine loop を tier 1 のみで停止 |
| `--no-poc` | PoC 自動生成を skip (手動検証のみ) |
| `--framework <name>` | `/compliance` で特定フレームワークのみ (デフォルトは all) |

### 使用例

```bash
# 基本 (Web)
/engage example.com

# 社内 AD 監査
/scope internal-2026q2
/engage 192.168.10.0/24 --engagement-type internal

# クラウド構成レビュー (AWS)
/scope aws-review
/engage my-aws-account --engagement-type cloud

# 検証ループなしで A/B 比較
/engage example.com --no-verify

# 特定仮説のテスト (PoC 生成なし)
/test HYP-042 --no-poc

# 上位 5 仮説を一括テスト
/test top5

# 攻撃チェーン実行
/test chain:CHAIN-001

# Post-exploit (confirmed finding のインパクト実証)
/post-exploit internal-2026q2 FIND-001

# コンプライアンス監査 (PCI-DSS のみ)
/compliance internal-2026q2 --framework pci-dss
```

---

## ツール一覧

`/install-tools` で一括導入される 25+ ツールの分類:

| カテゴリ | ツール |
|---------|--------|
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
bb-hunter/
├── CLAUDE.md                         # Claude Code の操作ルール (全体ガイドライン)
├── README.md                         # 本ファイル
├── bb-automation-design-v3.md        # 設計ドキュメント v3 (3-stage chunking)
├── bb-automation-design-v4-delta.md  # v4 追加機能 (+11 attack types + AI/LLM)
├── bb-implementation-blueprint.md    # アーキテクチャ設計書
├── bb-agent-teams-guide.md           # エージェント連携ガイド
├── teams.json                        # エージェント編成設定
│
├── commands/                         # /xxx コマンド定義 (12 コマンド)
│   ├── engage.md, recon.md, hypothesis.md, test.md, report.md
│   ├── post-exploit.md, compliance.md, retest.md
│   └── status.md, diff.md, scope.md, install-tools.md
│
├── skills/                           # pt-xxx スキル (14 スキル)
│   ├── pt-recon.md                   # 偵察 (Web + AD + Infra + Cloud 統合)
│   ├── pt-discovery.md               # Web コンテンツ発見
│   ├── pt-hypothesis.md              # 仮説構築
│   ├── pt-scanner.md                 # Web スキャン系テスト
│   ├── pt-authtest.md                # 認証系テスト
│   ├── pt-infra.md                   # AD / Infra / Cloud 統合テスト
│   ├── pt-post-exploit.md            # ポストエクスプロイト
│   ├── pt-compliance.md              # コンプライアンスマッピング
│   ├── pt-verify.md                  # ★ 段階別仮説-検証ループ
│   ├── pt-oracle.md                  # ★ Crash Oracle 判定
│   ├── pt-refine.md                  # ★ Iterative Refine Loop
│   ├── pt-poc.md                     # ★ PoC 自動生成
│   ├── pt-tracker.md                 # メトリクス集計
│   └── pt-reporter.md                # レポート生成
│
├── agents/                           # 専門エージェント (12 エージェント)
│   ├── recon-agent.md                # 偵察統括
│   ├── discovery-agent.md            # Web コンテンツ発見
│   ├── hypothesis-agent.md           # 6 stage + 2.5/4.5 検証
│   ├── idor-tester.md                # ← pt-oracle/refine/poc 統合
│   ├── injection-tester.md           # ← 同上 (XSS/SQLi/SSTI 等)
│   ├── auth-tester.md                # ← 同上 (OAuth/JWT/SAML)
│   ├── advanced-tester.md            # ← 同上 (race/cache poison/smuggling)
│   ├── llm-tester.md                 # ← 同上 (prompt injection)
│   ├── infra-tester-agent.md         # AD / Infra / Cloud
│   ├── post-exploit-agent.md         # インパクト実証
│   ├── compliance-agent.md           # OWASP/PCI/NIST/SOC2 マッピング
│   └── reporter-agent.md             # レポート生成
│
├── references/                       # 参照データベース
│   ├── attack_patterns/              # 脆弱性タイプごとの攻撃パターン
│   ├── app_archetypes/               # アプリ種別 (saas, ecommerce, fintech 等)
│   ├── chain_templates/              # 攻撃チェーン
│   ├── ai_llm_patterns/              # LLM 攻撃パターン
│   ├── oracles/                      # ★ Crash Oracle 定義 (Web 12 type)
│   ├── refinement_strategies/        # ★ Payload 進化戦略
│   ├── poc_templates/                # ★ PoC 生成テンプレート
│   ├── verify/                       # ★ cheap_check 辞書
│   ├── infra_patterns/               # インフラ系テスト patterns
│   ├── compliance_mappings/          # OWASP Top 10, PCI-DSS, NIST, SOC2
│   └── report_templates/             # レポートテンプレート
│
├── scripts/                          # 実装スクリプト (領域別に分類)
│   ├── recon/                        # 偵察 (subdomain/dns/port/tech/cloud/ad/...)
│   │   ├── ad/                       # AD 列挙 (ad_enum, ad_acl_check, kerberos_check)
│   │   └── cloud/                    # クラウド列挙 (aws_enum, azure_enum, gcp_enum)
│   ├── discovery/                    # Web コンテンツ発見
│   ├── hypothesis/                   # 仮説処理 (priority_calculator, chain_analyzer)
│   ├── scanner/                      # Web スキャン系 (WAF 検出, OOB 監視)
│   ├── auth/                         # 認証テスタ 12 種 (OAuth, JWT, SAML, WebSocket, gRPC...)
│   ├── ad/                           # AD 攻撃 (adcs_check, coerce_check, password_spray, policy_audit)
│   ├── infra/                        # インフラ監査 (smb_signing, ssl_audit, default_creds, patch_check, mail_security, dns_zone_transfer)
│   ├── post-exploit/                 # 権限昇格・横展開 (linux/windows_privesc, internal_enum, data_classification, pivot_mapper, token_extraction)
│   ├── compliance/                   # フレームワークマッピング (owasp, pci_dss, nist, soc2 mapper)
│   ├── oracles/                      # ★ apply_oracle.sh, oracle_runner.py
│   ├── refinement/                   # ★ refine_loop.sh
│   ├── poc/                          # ★ generate_poc.sh, placeholder_resolver.py
│   ├── verify/                       # ★ recon_verify, discovery_verify, preflight_request
│   ├── tracker/                      # メトリクス (accuracy_report, bounty_analytics, finding_manager)
│   ├── reporter/                     # レポート生成サポート
│   ├── pt-common/                    # 共通ユーティリティ (evidence.sh, scope_guard 共通)
│   └── install/                      # /install-tools の実装
│
├── hooks/                            # Claude Code hook
│   ├── scope-guard.sh                # スコープ外アクセスを自動ブロック
│   ├── rate-limiter.sh               # レートリミット強制
│   └── ...
│
└── workspace/                        # 実行結果 (gitignore 対象)
    ├── programs/<domain>/            # Web BB 用 (Recon → Discovery → Hypothesis → Test → Report)
    ├── engagements/<engagement_id>/  # 契約型エンゲージメント (Internal/Cloud/AD + Post-exploit + Compliance)
    └── metrics/
        └── hypothesis_accuracy.json  # 全メトリクス (後述)
```

★ = Mythos 模倣で新規追加された部分

---

## メトリクスと精度計測

`workspace/metrics/hypothesis_accuracy.json` が中央メトリクスストア。以下のセクションを持つ:

### 基本メトリクス
- `total_hypotheses`, `total_confirmed`, `total_rejected`, `overall_accuracy`

### 脆弱性タイプ別精度 (`by_type`)
```json
"idor": {
  "total": 42, "confirmed": 12, "rejected": 25,
  "accuracy": 0.320,
  "avg_predicted_confidence": 0.65,
  "calibration_gap": -0.33,    // 過信度 (predicted 65%, actual 32%)
  "trend": "improving"
}
```

### アプリ種別精度 (`by_app_type`)
SaaS / Ecommerce / Fintech / AI Integrated 等、archetype ごとの命中率。

### 段階別精度 (`by_stage`, `by_inference_class`)
「精度が低いのは偵察の推論ミスか、仮説生成のミスか、テスト設計ミスか?」を切り分け可能:
```json
"by_inference_class": {
  "archetype":     {"accuracy": 0.85},  // archetype 判定は概ね正確
  "framework":     {"accuracy": 0.70},  // framework 判定はまあまあ
  "endpoint_role": {"accuracy": 0.60},  // endpoint 分類に改善余地
  "precondition":  {"accuracy": 0.45}   // precondition 設定が甘い
}
```

### Oracle メトリクス (`oracle_metrics`)
```json
"by_vuln_type": {
  "idor": {"oracle_applied": 12, "confirmed": 4, "refuted": 7, "inconclusive": 1}
}
```

### Refinement メトリクス — Mythos 相当指標
```json
"xss": {
  "total_hypotheses_refined": 8,
  "confirmed_at_iter_1": 3,     // Tier 1 canonical で confirm = "first-attempt"
  "confirmed_at_iter_2": 2,
  "confirmed_at_iter_3": 1,
  "refuted_after_all_tiers": 2,
  "avg_iterations_to_confirm": 1.67
}
```
`confirmed_at_iter_1 / total_hypotheses_refined` が **Mythos の「first-attempt 83%」相当指標**。

### Preflight 削減メトリクス
```json
"preflight_savings": {
  "total_hypotheses": 45,
  "preflight_rejected": 18,    // 40% が事前検証で除外 → tester 起動せず
  "full_tester_avoided_requests_estimate": 900
}
```

### PoC メトリクス
```json
"poc_metrics": {"total_generated": 12, "by_vuln_type": {"idor": 4, "xss": 3, "ssrf": 2}}
```

### メトリクス閲覧

```bash
# 全体レポート
bash scripts/verify/accuracy_tracker_granular.sh report

# 脆弱性タイプ別の詳細
bash scripts/tracker/accuracy_report.sh
```

---

## FAQ

### Q1. Web 以外で使える? AD / Cloud / 社内ネットワークは?

**はい、全部使えます。**
- **AD ペンテスト**: `/scope internal-xxx` で `engagement_type=internal` を設定 → `/engage <cidr>` で nmap + BloodHound + Kerberoasting + ADCS 攻撃パス検証まで自動
- **クラウドレビュー**: `engagement_type=cloud` で AWS/Azure/GCP 列挙 + 公開バケット + IAM 設定確認
- **社内ネットワーク監査**: `infra-tester-agent` が SMB signing, LDAP signing, SSL/TLS, デフォルトクレデンシャル, パッチレベルをチェック
- **LLM アプリテスト**: AI endpoint が検出されると `llm-tester` が自動起動

詳細は [代表的なユースケース](#代表的なユースケース) を参照。

### Q2. `engagement_type` の選び方

| タイプ | 用途 | 主に動くスキル |
|-------|------|---------------|
| `external` | Web Bug Bounty, 外部公開資産の監査 | pt-recon (Web), pt-discovery, pt-scanner, pt-authtest |
| `internal` | 社内 ネットワーク監査, AD ペンテスト | pt-infra (AD/SMB/LDAP), pt-recon (nmap), pt-post-exploit |
| `cloud` | AWS/Azure/GCP 構成レビュー | pt-infra (cloud_enum), pt-recon (cloud assets) |
| `full_scope` | 総合ペンテスト (external + internal + cloud) | 上記全て |

`/scope <id>` 実行時に対話的に選択される。

### Q3. なぜ「仮説駆動」が重要なのか?

従来の自動スキャナー (nuclei, Burp Scanner 等) は全テンプレを端から投げるので、同じ脆弱性を多数のハンターが重複発見する ("duplication risk")。仮説駆動 = まず「このアプリの文脈ならこういう脆弱性が隠れていそう」と推論してから狙い撃ちするので、**他ハンターが見逃した脆弱性** に辿り着ける確率が上がる。bb-hunter では `duplication_risk` を `priority_score` に組み込んでいる。

### Q4. `--no-verify` / `--no-refine` / `--no-poc` はいつ使う?

- **A/B 比較**: 旧挙動と新挙動を同じターゲットで走らせて精度差を測る
- **高速デバッグ**: 仮説生成まで見たいだけ (テスト不要) のときは refine/poc を切ると速い
- **責任ある開示テスト**: 本番ターゲットで不用意に PoC を自動生成したくないときは `--no-poc`

### Q5. Mythos 模倣はどこまでできているのか?

| Mythos 特性 | 実装状況 |
|------------|----------|
| 機械的 crash oracle (ASan 相当) | ✅ Web 12 vuln type + Infra/AD/Cloud 5 type (SMB Signing, Kerberoast, ADCS ESC1, S3 Public Bucket, AWS IAM Overprivilege) |
| Iterative refine loop (read→adjust→retry) | ✅ 4 tier × 最大 4 iter |
| PoC auto-generation | ✅ 4 形式同時生成 (sh/py/xml/md) |
| 再現可能 verdict (決定論的) | ✅ 同 input で同 output |
| False positive 抑制 | ✅ `false_positive_guards` 必須通過 |
| メトリクス (first-attempt rate) | ✅ `confirmed_at_iter_1` を集計 |
| **ソースコード分析** | ❌ 現在 blackbox のみ (将来の OSS 依存分析で追加予定) |
| **Docker sandbox PoC 実行** | ❌ 現在 HTTP ベースのみ (Phase C で検討) |

Note: 本リリースで Infra (SMB Signing) / AD (Kerberoasting / ADCS ESC1) / Cloud (S3 Public Bucket / AWS IAM Overprivilege) の oracle・refinement・PoC テンプレートを同梱。LDAP signing / SSL / 既定資格情報 (Infra)、AS-REP roasting / ESC2-ESC11 (AD) などは引き続きロードマップ。それまで該当する `scripts/infra/*.sh` / `scripts/ad/*.sh` の独自 boolean 判定を併用する。

### Q6. どの Oracle 定義がもっとも成熟しているか?

1. **IDOR** (`oracles/idor_oracle.md`) — 2 アカウント設計が汎用的に機能
2. **SSRF** (`oracles/ssrf_oracle.md`) — Interactsh OOB は false positive がほぼゼロ
3. **SQLi** (`oracles/sqli_oracle.md`) — timing delta 4-7s + DB signature 複合判定

LLM が確率的なので `prompt_injection_oracle.md` は 3/5 再現性判定を入れるなど工夫。

### Q7. エラーで止まったときの復旧方法

各フェーズは `checkpoint.log` を書いているので、`/engage <target> --resume` で中断点から再開可能。個別スクリプトは `workspace/<engagements\|programs>/<id>/<phase>/checkpoint.log` を確認して該当ステップから再実行。

### Q8. 新しい脆弱性タイプを追加したい

最小 4 ファイルで追加できる:
1. `references/oracles/<type>_oracle.md` — Crash Oracle 定義
2. `references/refinement_strategies/<type>_refinement.md` — Tier 1-4 の payload
3. `references/poc_templates/<type>_poc.md` — 4 形式のテンプレート
4. `scripts/oracles/oracle_runner.py` の `EVALUATORS` dict に `eval_<type>` 関数

既存の `idor_oracle.md` などを参考に定義すれば、他は全て自動で連携する。

### Q9. スコープ外にアクセスしないか心配

全ての HTTP・SMB・LDAP リクエストは `hooks/scope-guard.sh` を通る。スコープ外ホストへの接続は自動ブロック + 警告。`engagement.json` の `rules_of_engagement.prohibited_actions` も全エージェントで遵守される (例: "no DoS", "no production data exfil")。

### Q10. レートリミットは?

デフォルト 10 req/sec、adaptive mode (429 検出で自動減速)。仮説間に 3-5 秒のウェイト挿入。`engagement.json` で上書き可能。

---

## ライセンス・免責

- 本ツールは **書面で明示的な認可を得たスコープ内** でのみ使用すること
- 各エンゲージメントタイプで必須の認可:
  - **Web Bug Bounty**: Bug Bounty プログラムの規約・スコープ遵守
  - **社内ペンテスト / AD 監査**: **書面の業務委託契約 + RoE (Rules of Engagement) 文書**
  - **クラウドレビュー**: クラウドアカウント所有者の書面承認 + AWS/Azure/GCP の脆弱性テストポリシー遵守
- `engagement.json` の `rules_of_engagement.prohibited_actions` (例: DoS, 本番データ破壊, 実データ exfil) は **全エージェントで厳格に遵守** される
- 発見した脆弱性は **責任ある開示 (Coordinated Disclosure)** を行うこと
- 本ツールの使用により生じた損害について作者は責任を負わない

---

## 参考資料

- `CLAUDE.md` — Claude Code 全体ガイドライン
- `bb-automation-design-v3.md` — 3-stage chunking アーキテクチャ
- `bb-automation-design-v4-delta.md` — v4 追加機能 (+11 attack types + AI/LLM)
- `bb-implementation-blueprint.md` — Subagent + Hook + Skill 設計
- `bb-agent-teams-guide.md` — エージェント連携パターン
- [Claude Mythos Preview (red.anthropic.com)](https://red.anthropic.com/2026/mythos-preview/) — 本システムの精度向上機構の参考元
- [Project Glasswing](https://www.anthropic.com/glasswing) — Mythos の配布形態
