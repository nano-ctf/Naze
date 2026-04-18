# Bug Bounty System — Claude Code 実装ブループリント

## v4の設計をClaude Code 2026の6つの拡張ポイントで実装する方法

v4 は「何をテストするか」の設計としては網羅的になった。
このドキュメントでは「Claude Code でどう実装するか」を定義する。

---

## 1. Claude Code 2026 の拡張ポイント一覧

| 拡張ポイント | リリース時期 | 用途 | BB システムでの使い方 |
|-------------|------------|------|---------------------|
| **MCP Servers** | 2024/11 | 外部ツール連携 | Slack通知, GitHub, interactsh, Caido API |
| **Skills** | 2025/10 | 自動発動する専門知識 | 攻撃パターン辞書, アプリ分析手法 |
| **Subagents** | 2025/07 | 並列実行・隔離実行 | ホスト並列スキャン, テスト並列実行 |
| **Hooks** | 2025/09 | ライフサイクルイベント自動化 | スコープチェック, チェックポイント, レート制御 |
| **Commands** | 2025/10 | スラッシュコマンド | /recon, /hunt, /report, /status |
| **Agent Teams** | 2026/02 | 複数エージェント協調 | Recon+Discovery+Hypothesis同時進行 |
| **Plugins** | 2025/10 | 配布パッケージ | 全システムを1コマンドでインストール |

---

## 2. ツールギャップの解消

### v4 で欠けていたツール → 追加

```
# bb-recon 追加ツール
- katana          # JS対応クローラー (feroxbuster補完)
- uncover         # Shodan/Censys/FOFA API統合検索
- favicon-hash    # favicon.ico ハッシュでの資産発見

# bb-discovery 追加ツール
- ffuf            # 汎用ファザー (パラメータ, vhost, カスタム)
- js-snitch       # リモートJS に trufflehog+semgrep
- gitleaks        # ライブレスポンス内の秘密情報検出 (git以外も)

# bb-scanner 追加ツール
- nuclei          # GCP/Azure/K8s Config Review テンプレート追加
- Caido API連携    # 認証済みテストのプロキシ層

# bb-authtest 追加
- Caido proxy     # リクエスト記録・リプレイの基盤
```

---

## 3. プロジェクト構造 — Claude Code ネイティブ設計

```
bb-hunter/                              # ← Plugin として配布
├── CLAUDE.md                           # プロジェクトコンテキスト (全体の記憶)
├── settings.json                       # Hooks + MCP 設定
├── teams.json                          # Agent Teams 設定
│
├── skills/                             # 自動発動するスキル
│   ├── bb-recon.md                     # 偵察スキル
│   ├── bb-discovery.md                 # 発見スキル
│   ├── bb-hypothesis.md                # 仮説構築スキル
│   ├── bb-authtest.md                  # 認証済みテストスキル
│   ├── bb-scanner.md                   # スキャンスキル
│   ├── bb-tracker.md                   # 管理スキル
│   └── bb-reporter.md                  # レポートスキル
│
├── agents/                             # Subagents 定義
│   ├── recon-agent.md                  # 偵察専門エージェント
│   ├── discovery-agent.md              # 発見専門エージェント
│   ├── hypothesis-agent.md             # 仮説構築エージェント
│   ├── idor-tester.md                  # IDOR テスト専門
│   ├── injection-tester.md             # インジェクション専門
│   ├── auth-tester.md                  # 認証テスト専門
│   ├── llm-tester.md                   # AI/LLM テスト専門
│   ├── advanced-tester.md              # 高度な攻撃専門
│   └── reporter-agent.md              # レポート生成専門
│
├── commands/                           # スラッシュコマンド
│   ├── recon.md                        # /recon <domain>
│   ├── hunt.md                         # /hunt <domain> (フルパイプライン)
│   ├── hypothesis.md                   # /hypothesis <domain>
│   ├── test.md                         # /test <hypothesis_id>
│   ├── report.md                       # /report <finding_id>
│   ├── status.md                       # /status (全プログラム状況)
│   ├── diff.md                         # /diff (差分チェック)
│   └── install-tools.md                # /install-tools (ツール一括インストール)
│
├── hooks/                              # ライフサイクルフック
│   ├── scope-guard.sh                  # PreToolUse: スコープ外アクセス防止
│   ├── checkpoint-save.sh              # PostToolUse: 自動チェックポイント
│   ├── rate-limiter.sh                 # PreToolUse: レート制限
│   ├── error-handler.sh                # PostToolUse: エラー分類・対応
│   └── notify.sh                       # PostToolUse: Slack通知
│
├── scripts/                            # ツールラッパースクリプト
│   ├── install/
│   │   └── install_all.sh              # 全ツール一括インストール
│   ├── recon/
│   │   ├── subdomain_enum.sh
│   │   ├── dns_resolve.sh
│   │   ├── port_scan.sh
│   │   ├── tech_detect.sh
│   │   ├── cloud_enum.sh
│   │   ├── git_dorking.sh
│   │   ├── favicon_hash.sh            # v5 追加
│   │   └── screenshot.sh
│   ├── discovery/
│   │   ├── katana_crawl.sh            # v5 追加
│   │   ├── ffuf_fuzz.sh               # v5 追加
│   │   ├── dir_bruteforce.sh
│   │   ├── js_analysis.sh
│   │   ├── js_secrets.sh              # v5: js-snitch + gitleaks
│   │   ├── api_discovery.sh
│   │   ├── graphql_introspect.sh
│   │   ├── websocket_discover.sh
│   │   └── fourohthree_bypass.sh
│   ├── scanner/
│   │   ├── nuclei_scan.sh
│   │   ├── xss_check.sh
│   │   ├── sqli_check.sh
│   │   ├── ssti_check.sh
│   │   ├── ssrf_check.sh
│   │   ├── orm_leak_check.sh
│   │   ├── unicode_bypass.sh
│   │   ├── race_condition.sh
│   │   ├── cache_poison.sh
│   │   ├── llm_injection_check.sh
│   │   └── interactsh_manager.sh
│   └── auth/
│       ├── session_manager.sh
│       ├── idor_prober.sh
│       ├── authz_checker.sh
│       ├── jwt_analyzer.sh
│       ├── oauth_tester.sh
│       ├── saml_attack_tester.sh
│       └── websocket_auth_tester.sh
│
├── references/                         # パターン辞書 (スキルから参照)
│   ├── attack_patterns/                # 22ファイル
│   ├── ai_llm_patterns/               # 6ファイル
│   ├── app_archetypes/                 # 6ファイル
│   └── chain_templates/               # 5ファイル
│
└── workspace/                          # 作業ディレクトリ (gitignore)
    ├── programs/
    ├── sessions/
    ├── checkpoints/
    ├── metrics/
    └── config/
```

---

## 4. 各拡張ポイントの具体的実装

### 4.1 CLAUDE.md — プロジェクトメモリ

```markdown
# Bug Bounty Hunter System

## 現在のアクティブプログラム
- example.com (HackerOne, *.example.com, 最終Recon: 2026-03-14)
- target.io (Bugcrowd, api.target.io, 最終Recon: 2026-03-10)

## グローバルルール
- 全操作でスコープを厳守 (scope-guard.sh で強制)
- レートリミット: デフォルト 10 req/sec, adaptive mode 有効
- テストアカウントのみ使用、本番データの破壊禁止
- 仮説駆動: nuclei を回す前に bb-hypothesis を実行

## 学習済みの知識
- example.com: WAF は Cloudflare, IDORレポートは好意的, XSSは厳しめ
- target.io: Spring Boot, /actuator は403だがX-Forwarded-Forでバイパス可能

## 仮説精度メトリクス (最新)
- IDOR: 的中率 32%, 予測confidence補正 -0.15
- ORM Leak: 的中率 45%, 予測confidence補正 +0.05
- LLM Injection: 的中率 60%, サンプル少 (n=5)
- XSS: 的中率 9%, WAFでブロック頻発, confidence大幅下方修正

## ツールバージョン
- nuclei: v3.3.8, templates: v10.2.2
- katana: v1.1.0
- httpx: v1.6.10
```

### 4.2 Hooks — 自動安全装置

```json
// settings.json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{
          "type": "command",
          "command": "./hooks/scope-guard.sh"
        }]
      },
      {
        "matcher": "Bash",
        "hooks": [{
          "type": "command",
          "command": "./hooks/rate-limiter.sh"
        }]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{
          "type": "command",
          "command": "./hooks/checkpoint-save.sh"
        }]
      },
      {
        "matcher": "Bash",
        "hooks": [{
          "type": "command",
          "command": "./hooks/error-handler.sh"
        }]
      }
    ],
    "Stop": [
      {
        "hooks": [{
          "type": "command",
          "command": "./hooks/notify.sh 'Session ended'"
        }]
      }
    ]
  }
}
```

**scope-guard.sh の実装例**:
```bash
#!/bin/bash
# PreToolUse hook: スコープ外アクセスを強制ブロック
# stdin から JSON を受け取り、Bash コマンド内のURLをチェック

INPUT=$(cat)
COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // empty')

# コマンドからURL/ドメインを抽出
DOMAINS=$(echo "$COMMAND" | grep -oP '(?:https?://)?([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})' | sort -u)

for DOMAIN in $DOMAINS; do
  # workspace/config/scope.json と照合
  if ! python3 -c "
import json, sys, fnmatch
scope = json.load(open('workspace/config/scope.json'))
domain = '$DOMAIN'
in_scope = any(fnmatch.fnmatch(domain, p) for p in scope.get('in_scope', []))
out_scope = any(fnmatch.fnmatch(domain, p) for p in scope.get('out_of_scope', []))
if out_scope or not in_scope:
    print(f'BLOCKED: {domain} is out of scope', file=sys.stderr)
    sys.exit(2)
"; then
    exit 2  # exit code 2 = ブロック + エラーメッセージをClaude にフィードバック
  fi
done

exit 0  # OK
```

### 4.3 Subagents — 専門エージェント

```markdown
# agents/hypothesis-agent.md
---
name: hypothesis-agent
description: >
  Bug Bounty の攻撃仮説を構築する専門エージェント。
  Recon/Discovery のデータを分析し、
  脆弱性仮説を優先度付きで生成する。
  チャンク処理を必ず行い、コンテキスト溢れを防ぐ。
tools:
  - Read
  - Write
  - Glob
  - Grep
  - Bash
model: opus
skills:
  - bb-hypothesis
memory: |
  ## 仮説精度メトリクスを常に参照
  hypotheses 生成時は必ず workspace/metrics/hypothesis_accuracy.json を読み、
  過去の的中率に基づいて confidence を補正すること。
  calibration_gap が -0.3 を超えるタイプは confidence を下方修正。
---

あなたは Bug Bounty の攻撃仮説構築の専門家です。

## 必須ルール
1. 全データを一度にコンテキストに入れてはいけない
2. Stage 1 (全体俯瞰) → Stage 2 (ホスト別) → Stage 3 (チェーン) の順で処理
3. 仮説の confidence は過去の精度メトリクスで補正
4. 重複リスクの低い仮説を優先 (nucleiで見つかるものは後回し)

## 仮説カテゴリ (優先順)
1. IDOR / Broken Access Control
2. ORM Leaking (フィルタ/検索経由のDB漏洩)
3. AI/LLM プロンプトインジェクション
4. ビジネスロジック (レースコンディション含む)
5. 認証プロトコル (SAML, OAuth, JWT)
6. Parser Differentials / Unicode正規化
7. SSRF (Blind含む, redirect loop手法)
8. Error-based Blind SSTI
9. XS-Leak (ETag, Redirect, Timing)
10. フレームワーク固有 (Next.js, Spring, Rails)
11. インジェクション (XSS, SQLi — 重複リスク高いため後回し)
```

### 4.4 Agent Teams — 並列協調

```markdown
# commands/hunt.md (Agent Teams を使用するスラッシュコマンド)
---
description: >
  ターゲットに対してフルパイプラインを実行。
  Recon → Discovery → Hypothesis → Test を
  Agent Teams で並列協調実行する。
allowed-tools: Task, Bash, Read, Write, Glob, Grep, WebSearch
---

# Full Hunt: $ARGUMENTS

## Instructions

$ARGUMENTS で指定されたターゲットに対して、Bug Bounty のフルパイプラインを実行する。

### Phase 1: 並列偵察 (Agent Teams)

以下の3つの Subagent を **同時に** Task tool で起動:

1. **Recon Agent** (subagent: recon-agent)
   - サブドメイン列挙 + DNS解決 + ポートスキャン + テック検出
   - クラウド列挙 + Git情報漏洩チェック + favicon hash
   - 結果を workspace/programs/<domain>/recon/ に保存

2. **Discovery Agent** (subagent: discovery-agent)
   - Recon Agent の部分結果 (alive_hosts) が出たら即座にクローリング開始
   - katana + feroxbuster + JS解析 + API仕様取得 + GraphQL
   - 結果を workspace/programs/<domain>/discovery/ に保存

3. **OSINT Agent** (subagent_type: general-purpose)
   - WebSearch で対象の過去の脆弱性開示を調査
   - HackerOne Hacktivity / Bugcrowd Crowdstream の公開レポート確認
   - 過去の報告傾向と支払い傾向を分析
   - 結果を workspace/programs/<domain>/knowledge/osint.md に保存

### Phase 2: 仮説構築 (Phase 1 完了後)

4. **Hypothesis Agent** (subagent: hypothesis-agent)
   - Phase 1 の全結果を入力 (チャンク処理)
   - Stage 1 → Stage 2 → Stage 3 → Stage 4 を実行
   - 仮説リスト + テスト計画を生成

### Phase 3: ユーザーへの提示

Hypothesis Agent の結果を整理し、以下を提示:
- 上位10件の仮説 (タイプ, 確信度, 想定報奨金, 重複リスク)
- 攻撃チェーン候補
- OSINT から判明した過去の傾向
- 推奨テスト順序

ユーザーの承認を待ってから Phase 4 (テスト実行) に進む。
```

### 4.5 Commands — スラッシュコマンド

```markdown
# commands/recon.md
---
description: ターゲットの偵察を実行
allowed-tools: Task, Bash, Read, Write
---
# Recon: $ARGUMENTS
Task tool で recon-agent を起動し、$ARGUMENTS の偵察を実行。
結果は workspace/programs/<domain>/recon/ に保存。
```

```markdown
# commands/test.md
---
description: 指定した仮説を検証
allowed-tools: Task, Bash, Read, Write
---
# Test Hypothesis: $ARGUMENTS
指定された仮説ID ($ARGUMENTS) の検証を実行。
仮説の type に応じて適切な Subagent を起動:
- idor / authz → idor-tester
- injection / ssti → injection-tester
- oauth / jwt / saml → auth-tester
- llm / prompt_injection → llm-tester
- race / cache / smuggling → advanced-tester
```

```markdown
# commands/diff.md
---
description: 全アクティブプログラムの差分チェック
allowed-tools: Task, Bash, Read, Write, WebSearch
---
# Diff Check
全アクティブプログラムの差分チェックを実行。

## 重要: 仮説優先フロー
新規資産が見つかった場合:
1. 即座に hypothesis-agent に投入 (nuclei より先)
2. 高確信度の仮説から先にテスト
3. nuclei パッシブスキャンは並行して低優先度で実行

これにより、他のハンターが nuclei で見つける前に
仮説駆動の独自発見で先行する。
```

### 4.6 Headless Mode — 定期実行

```bash
# crontab -e で設定
# 毎日 AM 3:00 に差分チェックを自動実行
0 3 * * * cd ~/bb-hunter && claude -p "/diff" --allowedTools Bash,Read,Write,Task 2>&1 | tee workspace/logs/diff_$(date +%Y%m%d).log

# 毎週月曜 AM 6:00 にフル Recon を再実行
0 6 * * 1 cd ~/bb-hunter && claude -p "/recon all-active" --allowedTools Bash,Read,Write,Task 2>&1 | tee workspace/logs/recon_$(date +%Y%m%d).log
```

### 4.7 MCP Servers — 外部連携

```json
// settings.json (MCP部分)
{
  "mcpServers": {
    "slack": {
      "command": "npx",
      "args": ["-y", "@anthropic/mcp-server-slack"],
      "env": { "SLACK_BOT_TOKEN": "${BB_SLACK_TOKEN}" }
    },
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": { "GITHUB_TOKEN": "${BB_GITHUB_TOKEN}" }
    },
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "./workspace"]
    }
  }
}
```

### 4.8 Plugin パッケージング — 配布

```bash
# bb-hunter を Plugin としてパッケージ
# 他のハンターが 1コマンドでインストール可能に
claude plugin create bb-hunter \
  --skills skills/ \
  --agents agents/ \
  --commands commands/ \
  --hooks hooks/ \
  --scripts scripts/ \
  --references references/
```

---

## 5. 実行フロー図 (Claude Code ネイティブ)

```
ユーザー: /hunt example.com

Claude Code (メインエージェント):
│
├── [Hook: PreToolUse] scope-guard.sh → スコープ確認 ✓
│
├── [Agent Team: Phase 1 — 3エージェント並列起動]
│   ├── recon-agent
│   │   ├── subfinder + amass + assetfinder (並列)
│   │   ├── [Hook: PostToolUse] checkpoint-save.sh → 自動保存
│   │   ├── httpx → alive hosts
│   │   ├── nmap → ports
│   │   ├── katana → crawl (v5 追加)
│   │   ├── [Hook: PostToolUse] checkpoint-save.sh
│   │   └── 結果を workspace に保存
│   │
│   ├── discovery-agent (recon の部分結果が出次第開始)
│   │   ├── katana crawl + feroxbuster + ffuf
│   │   ├── JS解析 (linkfinder + js-snitch + gitleaks)
│   │   ├── API spec取得 (swagger/graphql)
│   │   ├── [Hook: PostToolUse] checkpoint-save.sh
│   │   └── 結果を workspace に保存
│   │
│   └── OSINT agent
│       ├── WebSearch: HackerOne Hacktivity 調査
│       ├── 過去のレポート傾向分析
│       └── 結果を knowledge/osint.md に保存
│
├── [Phase 2: 仮説構築]
│   └── hypothesis-agent (Opus モデル)
│       ├── Stage 1: 全体俯瞰 (alive_hosts + tech_stack のみ)
│       ├── Stage 2: ホスト別仮説 (1ホストずつチャンク)
│       ├── Stage 3: 優先度付け (精度メトリクス加味)
│       ├── Stage 4: 攻撃チェーン
│       └── hypotheses.json + plan.json 生成
│
├── [Phase 3: ユーザーに提示]
│   └── 「10件の仮説と2件の攻撃チェーンを発見。テストしますか?」
│
├── ユーザー: 「上位5件をテストして」
│
├── [Agent Team: Phase 4 — テスト並列実行]
│   ├── idor-tester (HYP-001, HYP-003)
│   │   ├── [Hook: PreToolUse] scope-guard.sh → 確認
│   │   ├── session_manager.sh → トークン取得
│   │   ├── idor_prober.sh → ID差し替えテスト
│   │   └── 結果レポート
│   │
│   ├── auth-tester (HYP-007: OAuth)
│   │   ├── oauth_tester.sh → state/redirect_uri テスト
│   │   └── 結果レポート
│   │
│   └── llm-tester (HYP-012: Prompt Injection)
│       ├── llm_injection_check.sh → 直接/間接インジェクション
│       └── 結果レポート
│
├── [結果集約]
│   ├── confirmed: HYP-001 (IDOR) → finding 記録
│   ├── rejected: HYP-003 → 防御分析 → バイパス仮説生成
│   ├── [Hook: PostToolUse] → Slack通知
│   ├── 精度メトリクス更新
│   └── CLAUDE.md 更新 (学習した知識)
│
└── ユーザー: /report FIND-001
    └── reporter-agent
        ├── HackerOne テンプレートでレポート生成
        ├── 重複チェック (Hacktivity 検索)
        └── レポート出力
```

---

## 6. 実装ロードマップ (Claude Code に指示する順序)

### Week 1: 基盤
```bash
claude "以下を実装して:
1. CLAUDE.md を作成 (プロジェクトルール定義)
2. hooks/ の4つのフックスクリプト (scope-guard, checkpoint, rate-limiter, error-handler)
3. scripts/install/install_all.sh (全ツールインストール)
4. workspace/ のディレクトリ構造
5. commands/install-tools.md, commands/status.md"
```

### Week 2: 偵察・発見
```bash
claude "以下を実装して:
1. agents/recon-agent.md (サブエージェント定義)
2. agents/discovery-agent.md
3. scripts/recon/ の全スクリプト (katana含む)
4. scripts/discovery/ の全スクリプト (ffuf, js-snitch含む)
5. skills/bb-recon.md, skills/bb-discovery.md
6. commands/recon.md"
```

### Week 3: 仮説エンジン (最重要)
```bash
claude "以下を実装して:
1. agents/hypothesis-agent.md (Opusモデル、チャンク処理ルール含む)
2. skills/bb-hypothesis.md (全仮説カテゴリの推論ルール)
3. references/attack_patterns/ の最重要3ファイル:
   - idor_patterns.md
   - orm_leak_patterns.md
   - prompt_injection.md (ai_llm_patterns/)
4. references/app_archetypes/ の2ファイル:
   - saas_multi_tenant.md
   - ai_integrated_app.md
5. commands/hypothesis.md
6. 精度トラッキング用の metrics/ スキーマ"
```

### Week 4: テスト・レポート
```bash
claude "以下を実装して:
1. agents/ のテスター系 (idor-tester, auth-tester, llm-tester等)
2. scripts/auth/ の全スクリプト
3. scripts/scanner/ の全スクリプト
4. skills/bb-authtest.md, skills/bb-scanner.md
5. agents/reporter-agent.md + skills/bb-reporter.md
6. commands/test.md, commands/report.md"
```

### Week 5: 統合・自動化
```bash
claude "以下を実装して:
1. commands/hunt.md (Agent Teams によるフルパイプライン)
2. commands/diff.md (差分チェック、仮説優先フロー)
3. MCP Server 設定 (Slack, GitHub)
4. cron用の headless mode スクリプト
5. 全スキル・エージェント・コマンドの統合テスト
6. Plugin としてのパッケージング"
```

---

## 7. Claude Code に最初に渡す指示文

```
あなたは Bug Bounty 自動化システムを構築するエンジニアです。

以下の設計書に基づいて、Claude Code の全拡張ポイント
(Skills, Subagents, Agent Teams, Hooks, Commands, Plugins) を
フル活用したシステムを構築してください。

設計書:
- bb-automation-design-v3.md (基盤設計)
- bb-automation-design-v4-delta.md (最新手法の追加)
- bb-implementation-blueprint.md (本ファイル、実装方法)

実装順序: Week 1 → Week 5 の順で進めてください。
各 Week の完了後に動作確認を行い、問題があれば修正してから次に進みます。

重要なルール:
- Hooks でスコープチェックとチェックポイントを必ず実装 (安全第一)
- Subagents は並列実行を前提に設計 (Agent Teams 活用)
- 全スクリプトにエラーハンドリングとフォールバックを含める
- references/ のパターンファイルは「数より質」— 最重要3ファイルから始める
```
