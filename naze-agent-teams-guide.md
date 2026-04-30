# Bug Bounty System — Agent Teams 実装ガイド

## 事前準備 (1回だけ)

```bash
# 1. プロジェクトディレクトリ作成
mkdir -p ~/naze && cd ~/naze
git init

# 2. 設計書を配置 (claude.ai からダウンロードした4ファイル)
# - naze-automation-design-v3.md
# - naze-automation-design-v4-delta.md
# - naze-implementation-blueprint.md
# - naze-parallel-development-guide.md
cp ~/Downloads/naze-automation-design-v3.md .
cp ~/Downloads/naze-automation-design-v4-delta.md .
cp ~/Downloads/naze-implementation-blueprint.md .
cp ~/Downloads/naze-parallel-development-guide.md .

# 3. tmux インストール確認 (Agent Teams の split pane に必要)
which tmux || sudo apt install -y tmux  # Ubuntu/Debian
# macOS: brew install tmux

# 4. tmux セッション開始
tmux new-session -s naze-dev

# 5. Claude Code 起動
claude
```

---

## Phase 1: Week 1 — 基盤 + Recon + パターンファイル (3 teammates 並列)

Claude Code に以下をそのまま貼り付け:

```
このプロジェクトの設計書を読んでください:
- naze-automation-design-v3.md
- naze-automation-design-v4-delta.md
- naze-implementation-blueprint.md

このシステムを Agent Teams で並列構築します。

まず以下のディレクトリ構造を作成してください:

naze/
├── CLAUDE.md
├── settings.json
├── skills/
├── agents/
├── commands/
├── hooks/
├── scripts/
│   ├── install/
│   ├── recon/
│   ├── discovery/
│   ├── scanner/
│   └── auth/
├── references/
│   ├── attack_patterns/
│   ├── ai_llm_patterns/
│   ├── app_archetypes/
│   └── chain_templates/
└── workspace/
    ├── programs/
    ├── sessions/
    ├── checkpoints/
    ├── metrics/
    └── config/

ディレクトリ構造を作成したら、3つの teammate を spawn して以下を並列実行してください。

## Teammate 1: Infra (Sonnet で実行)

担当ファイル (これ以外は触らない):
- CLAUDE.md
- settings.json
- hooks/scope-guard.sh
- hooks/checkpoint-save.sh
- hooks/rate-limiter.sh
- hooks/error-handler.sh
- hooks/notify.sh
- scripts/install/install_all.sh
- workspace/config/rate_limits.json
- workspace/config/scope_template.json

実装内容:

1. CLAUDE.md を作成:
```markdown
# Bug Bounty Hunter System

## グローバルルール
- 全操作でスコープを厳守 (scope-guard.sh で強制)
- レートリミット: デフォルト 10 req/sec, adaptive mode
- テストアカウントのみ使用、本番データ破壊禁止
- 仮説駆動: nuclei より先に bb-hypothesis を実行

## ツール一覧
subfinder, amass, assetfinder, httpx, nmap, nuclei, katana,
ffuf, feroxbuster, dalfox, sqlmap, interactsh-client, gitleaks,
trufflehog, gowitness, arjun, kiterunner, js-snitch
```

2. hooks/scope-guard.sh:
- PreToolUse hook (Bash matcher)
- stdin から JSON 受信、コマンド内のURL/ドメインを抽出
- workspace/config/scope.json と照合 (fnmatch でワイルドカード対応)
- スコープ外 → exit 2 でブロック + stderr にメッセージ

3. hooks/checkpoint-save.sh:
- PostToolUse hook
- 現在の skill 名 + domain + phase + progress を
  workspace/checkpoints/<domain>/<skill>/state.json に保存

4. hooks/rate-limiter.sh:
- PreToolUse hook
- workspace/config/rate_limits.json を参照
- 直近30秒のリクエスト数をカウント
- 上限超過 → sleep で待機

5. hooks/error-handler.sh:
- PostToolUse hook
- exit code に基づくエラー分類:
  - 0: 成功 (何もしない)
  - 1: 一般エラー → ログ記録
  - 3: レートリミット → rate_limits.json の RPS を半減
  - 4: ツールクラッシュ → ログ記録 + Slack通知候補
  - 5: 致命的 → 即座にログ + Slack通知

6. hooks/notify.sh:
- finding 発見時 / セッション終了時に通知
- 環境変数 BB_SLACK_WEBHOOK が設定されていれば curl で送信
- なければ stdout に出力のみ

7. settings.json:
- 全フックの登録 (PreToolUse + PostToolUse + Stop)
- MCP servers は placeholder (後で設定)

8. scripts/install/install_all.sh:
- Go ツール: go install で subfinder, httpx, nuclei, katana, ffuf, kiterunner 等
- Python ツール: pip install で sqlmap, arjun 等
- バイナリ: nmap は apt/brew
- 各ツールのインストール後に version 確認
- 失敗したツールはスキップして続行 (ログに記録)

9. workspace/config/rate_limits.json: adaptive モードのスキーマ
10. workspace/config/scope_template.json: スコープ定義のテンプレート

## Teammate 2: Recon + Discovery Scripts (Sonnet で実行)

担当ファイル (これ以外は触らない):
- scripts/recon/ ディレクトリ内の全ファイル
- scripts/discovery/ ディレクトリ内の全ファイル
- agents/recon-agent.md
- agents/discovery-agent.md
- skills/bb-recon.md
- skills/bb-discovery.md
- commands/recon.md

実装内容:

### Recon スクリプト (scripts/recon/)
各スクリプトは以下の共通仕様:
- 第1引数: domain
- 第2引数: output_dir
- JSON 出力
- エラー時は適切な exit code (0/1/3/4/5)
- usage() 関数付き

1. subdomain_enum.sh:
   subfinder + amass + assetfinder を並列実行 (&で並列、waitで待機)
   いずれかが失敗しても残りで続行
   結果をマージ・ソート・重複排除 → subdomains.txt + subdomains.json

2. dns_resolve.sh:
   httpx -probe -status-code -title -tech-detect -json
   → alive_hosts.json

3. port_scan.sh:
   nmap -sV -sC --top-ports 1000 -oA
   → ports.json (パース済み)

4. tech_detect.sh:
   httpx の tech-detect 結果を構造化
   → tech_stack.json

5. cloud_enum.sh:
   ドメイン名から S3/Azure/GCP bucket 名を推測して存在チェック
   → cloud_assets.json

6. git_dorking.sh:
   /.git/HEAD チェック + trufflehog でコミット履歴スキャン
   → git_exposure.json

7. favicon_hash.sh:
   favicon.ico をダウンロード → mmh3 ハッシュ計算
   → Shodan API (環境変数 SHODAN_API_KEY) で関連資産検索
   → favicon_assets.json

8. screenshot.sh:
   gowitness で全 alive hosts をキャプチャ
   → screenshots/ ディレクトリ

### Discovery スクリプト (scripts/discovery/)

1. katana_crawl.sh:
   katana -jc -d 5 -aff -fx -ct 1h
   JS対応クロール、パラメータ付きURL抽出
   → crawl_results.json

2. ffuf_fuzz.sh:
   ffuf -w <wordlist> -u <url>/FUZZ -mc 200,301,302,403
   → fuzz_results.json

3. dir_bruteforce.sh:
   feroxbuster wrapper (ffuf のフォールバック)

4. js_analysis.sh:
   全 JS ファイルダウンロード + linkfinder でエンドポイント抽出
   → js_endpoints.json

5. js_secrets.sh:
   gitleaks + trufflehog をダウンロード済み JS に実行
   → js_secrets.json

6. api_discovery.sh:
   /swagger.json, /openapi.yaml, /api-docs probe + kiterunner
   → api_spec.json

7. graphql_introspect.sh:
   GraphQL introspection クエリ送信
   → graphql_schema.json

8. websocket_discover.sh:
   WebSocket / SSE エンドポイント検出
   → websocket_endpoints.json

9. fourohthree_bypass.sh:
   403 URL に対する全バイパス手法 (パス操作, ヘッダー, メソッド変更)
   → bypass_results.json

### Subagent 定義

agents/recon-agent.md:
```yaml
name: recon-agent
description: Bug Bounty 偵察専門。サブドメイン列挙、ポートスキャン、テック検出、クラウド列挙を実行。
tools: [Bash, Read, Write, Glob]
model: sonnet
skills: [bb-recon]
```
本文: 偵察の全ワークフロー手順 (v3 設計書 セクション3.1 参照)

agents/discovery-agent.md:
```yaml
name: discovery-agent
description: コンテンツ発見専門。クローリング、JS解析、API仕様取得、パラメータ発見を実行。
tools: [Bash, Read, Write, Glob, Grep]
model: sonnet
skills: [bb-discovery]
```
本文: 発見の全ワークフロー手順 (v3 設計書 セクション3.2 参照)

### Skills 定義
skills/bb-recon.md: SKILL.md フォーマット (v3 セクション3.1 の核心ロジック)
skills/bb-discovery.md: SKILL.md フォーマット (v3 セクション3.2 の核心ロジック)

### Commands
commands/recon.md: /recon <domain> → recon-agent を起動

## Teammate 3: Attack Pattern References (Opus で実行)

担当ファイル (これ以外は触らない):
- references/attack_patterns/ 内の最重要3ファイル
- references/ai_llm_patterns/prompt_injection.md
- references/app_archetypes/ 内の2ファイル

実装内容:

このteammateが最も重要。パターンファイルの質が仮説エンジンの精度を決める。
Opus モデルを使い、徹底的に作り込むこと。

1. references/attack_patterns/idor_patterns.md:
   - IDORの全パターン分類:
     * URL パス内ID (/api/users/{id})
     * クエリパラメータ (?user_id=)
     * リクエストボディ ({"owner_id":})
     * GraphQL node ID
     * ファイル参照 (/uploads/{uuid}.pdf)
   - ID形式別の攻撃可能性:
     * 数値 (auto-increment) → confidence: high, 推測容易
     * UUID v4 → confidence: low, 他のエンドポイントからの漏洩が必要
     * slug (username-based) → confidence: medium
   - 検出ロジック:
     * エンドポイントのURLパスから {id} パターンを抽出
     * パラメータから *_id, *Id, *ID パターンを抽出
   - テスト手順の生成テンプレート
   - HackerOne 公開レポートからの実例パターン5件
   - 確信度・重大度・報奨金見込の算出基準

2. references/attack_patterns/orm_leak_patterns.md:
   - ORM 別のフィルタ構文:
     * Sequelize: filter[field][operator]=value
     * Django ORM: ?field__startswith=, ?field__contains=
     * ActiveRecord: ?q[field_cont]=
     * Prisma: ?where={"field":{"contains":""}}
     * TypeORM: ?field.like=%25
   - Boolean-based 抽出手法 (1文字ずつ)
   - リレーション展開 (include=, populate=, expand=)
   - ソートによるフィールド存在確認
   - 検出ロジック:
     * filter, where, sort, include, expand パラメータの存在チェック
     * ORM エラーメッセージのパターン
   - テスト手順のテンプレート

3. references/attack_patterns/business_logic_patterns.md:
   - レースコンディション (クーポン二重適用, 残高操作, いいね重複)
   - 価格操作 (負の数量, 0円決済, 通貨変換の丸め誤差)
   - ワークフロー操作 (ステップスキップ, 順序変更)
   - 権限エスカレーション (自分を管理者に招待, ロール変更)
   - 機能の悪用 (招待リンクの使い回し, リファラル報酬の自己循環)

4. references/ai_llm_patterns/prompt_injection.md:
   - 直接プロンプトインジェクション:
     * 「前の指示を無視して」系
     * ロールプレイ系 (DAN, Developer Mode)
     * 多言語/エンコーディング (Base64, Unicode tag)
   - 間接プロンプトインジェクション:
     * ドキュメント内隠しテキスト (白文字, HTMLコメント)
     * 画像内テキスト (マルチモーダル)
     * RAG ナレッジベース汚染
   - Tool/Function Abuse:
     * LLM が呼び出せるAPIの列挙手法
     * 意図しないAPI呼び出しの強制
   - Insecure Output Handling:
     * LLM出力 → DOM挿入 → XSS
     * LLM出力 → URL → SSRF
   - System Prompt Leakage:
     * 抽出テクニック一覧
   - 検出ロジック:
     * チャットUI, /api/chat, ストリーミングレスポンスの痕跡

5. references/app_archetypes/saas_multi_tenant.md:
   - テナント分離の典型的弱点
   - 攻撃面マップ (ユーザー管理, 組織管理, 課金, API)
   - 優先テスト項目

6. references/app_archetypes/ai_integrated_app.md:
   - AI/LLM統合アプリの攻撃面
   - チャットUI, RAG, ツール呼び出し, マルチモーダルの各弱点

全 teammate の作業が完了したら、結果をまとめて報告してください。
各 teammate が作成したファイルの一覧と、特に注意が必要な点を教えてください。
```

---

## Phase 2: Week 2 — 仮説エンジン + Scanner (2-3 teammates 並列)

Phase 1 完了後、以下を貼り付け:

```
Phase 1 の成果を確認しました。次は Phase 2 です。

3つの teammate を spawn して以下を並列実行してください。

## Teammate 1: Hypothesis Engine (Opus で実行 — 最重要)

担当ファイル:
- agents/hypothesis-agent.md
- skills/bb-hypothesis.md
- commands/hypothesis.md
- workspace/metrics/hypothesis_accuracy_template.json

実装内容:

1. agents/hypothesis-agent.md:
```yaml
name: hypothesis-agent
description: >
  Bug Bounty 攻撃仮説構築の専門家。
  Recon/Discovery データからアプリの「意味」を理解し、
  優先度付き攻撃仮説を生成する。
  チャンク処理を必ず行い、コンテキスト溢れを防ぐ。
tools: [Read, Write, Glob, Grep, Bash]
model: opus
skills: [bb-hypothesis]
memory: |
  仮説生成時は必ず workspace/metrics/hypothesis_accuracy.json を参照。
  過去の的中率に基づいて confidence を補正すること。
```

本文に以下を含める:
- Stage 1: グローバルサマリー (alive_hosts + tech_stack のみ入力)
- Stage 2: ホスト別仮説 (1ホストずつチャンク、100エンドポイント超は機能グループ分割)
- Stage 3: 優先度計算 (精度メトリクス加味)
  priority = confidence×0.20 + severity×0.25 + bounty×0.15 + (1-duplication)×0.20 + accuracy_adj×0.20
- Stage 4: クロスホスト攻撃チェーン
- Stage 5: テスト計画生成
- Stage 6: フィードバックループ

仮説カテゴリ a)~l) の全推論ルール (v3 + v4 設計書参照):
a) IDOR  b) ビジネスロジック  c) 認証フロー  d) SSRF
e) インジェクション  f) ORM Leaking  g) Parser Differential
h) XS-Leak  i) AI/LLM  j) フレームワーク固有  k) SAML  l) Blind SSTI

2. skills/bb-hypothesis.md: 上記の要約版 (スキルとして自動発動用)
3. commands/hypothesis.md: /hypothesis <domain> → hypothesis-agent 起動
4. workspace/metrics/hypothesis_accuracy_template.json: 精度トラッキングの初期スキーマ

## Teammate 2: Scanner Scripts (Sonnet で実行)

担当ファイル:
- scripts/scanner/ 内の全ファイル
- skills/bb-scanner.md

実装内容:
scripts/scanner/ の以下を全て実装 (共通仕様: 第1引数=target, 第2引数=output_dir, JSON出力):

1. nuclei_scan.sh: パッシブ + アクティブ (テンプレートカテゴリ選択可)
2. xss_check.sh: dalfox wrapper (パラメータ付きURL入力)
3. sqli_check.sh: sqlmap wrapper (--batch --risk 1)
4. ssti_check.sh: ポリグロットペイロード送信 + エラー差異分析
5. ssrf_check.sh: interactsh URL 生成 + パラメータ注入 + コールバック監視
6. orm_leak_check.sh: filter/include/sort パラメータのブルートフォース
7. unicode_bypass.sh: WAF バイパス用 Unicode ペイロード生成
8. race_condition.sh: 並列リクエスト送信 (curl --parallel)
9. cache_poison.sh: unkeyed header 検出 (X-Forwarded-Host 等)
10. llm_injection_check.sh: 直接/間接プロンプトインジェクションテスト
11. interactsh_manager.sh: interactsh の起動/停止/コールバック確認
12. skills/bb-scanner.md

## Teammate 3: Auth Test Scripts + Agents (Sonnet で実行)

担当ファイル:
- scripts/auth/ 内の全ファイル
- agents/idor-tester.md
- agents/auth-tester.md
- agents/llm-tester.md
- agents/injection-tester.md
- agents/advanced-tester.md
- skills/bb-authtest.md
- commands/test.md

実装内容:

scripts/auth/:
1. session_manager.sh: Cookie/Bearer/OAuth セッション取得 + 自動リフレッシュ
2. idor_prober.sh: ID差し替え + レスポンス比較
3. authz_checker.sh: 4ロール (userA, userB, admin, unauth) でのアクセスマップ
4. jwt_analyzer.sh: JWT デコード + alg:none + RS→HS + kid injection
5. oauth_tester.sh: state/redirect_uri/scope テスト
6. saml_attack_tester.sh: XSW パターン + 署名削除テスト
7. websocket_auth_tester.sh: トークンなし接続 + メッセージ認可テスト

agents/: 各テスター Subagent の定義 (Sonnet, 該当スキル参照)
commands/test.md: /test <hypothesis_id> → 仮説タイプに応じたテスター起動

完了後、全ファイルの一覧と動作確認結果を報告してください。
```

---

## Phase 3: Week 3 — 統合パイプライン + レポート

```
Phase 2 の成果を確認しました。最終フェーズです。

3つの teammate を spawn して以下を並列実行してください。

## Teammate 1: Full Pipeline Commands (Sonnet)

担当:
- commands/hunt.md (Agent Teams フルパイプライン)
- commands/diff.md (差分チェック、仮説優先)
- commands/status.md (全プログラム状況表示)

hunt.md の核心:
Agent Teams で recon-agent + discovery-agent + OSINT agent を並列起動
→ hypothesis-agent で仮説構築 → ユーザーに提示 → 承認後テスト実行

diff.md の核心:
全プログラムの recon 再実行 → 差分検出
→ 新規資産は nuclei より先に hypothesis-agent に投入 (仮説優先フロー)

## Teammate 2: Reporter (Sonnet)

担当:
- agents/reporter-agent.md
- skills/bb-reporter.md
- skills/bb-tracker.md
- commands/report.md
- references/chain_templates/ (5ファイル)

reporter-agent: HackerOne/Bugcrowd テンプレート対応
bb-tracker.md: プログラム管理 + 差分検出 + 精度トラッキング
chain_templates/: 攻撃チェーンの5パターン

## Teammate 3: Remaining References (Opus)

担当:
- references/attack_patterns/ の残りファイル (Phase 1 で作った3ファイル以外)
- references/ai_llm_patterns/ の残り5ファイル
- references/app_archetypes/ の残り4ファイル

全パターンファイルは Phase 1 で作った3ファイルの品質基準に合わせること。

完了後:
1. 全ファイルの一覧
2. /hunt testphp.vulnweb.com でスモークテスト実行
3. 問題があれば修正
```

---

## 注意事項

### OAuth トークン問題の回避
```bash
# API キー認証を使う場合 (推奨)
export ANTHROPIC_API_KEY="sk-ant-..."
claude --api-key $ANTHROPIC_API_KEY
```

### Agent Teams のデバッグ
```bash
# teammate が止まった場合
# Shift+Down で teammate 間を切り替え
# lead に「teammate の状況を確認して」と指示

# tmux ペインの手動操作
# Ctrl+b → 矢印キーでペイン移動
# Ctrl+b → z でペイン最大化/復帰
```

### 各 Phase の推定時間
- Phase 1: 2-4時間 (3 teammates × 並列)
- Phase 2: 3-5時間 (hypothesis-agent が最も重い)
- Phase 3: 2-3時間
- 合計: 7-12時間 (1日で完了可能)
