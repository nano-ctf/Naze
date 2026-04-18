# 並列開発 — 各ターミナルに渡す指示文

## 前提: セットアップ

```bash
# リポジトリ初期化
mkdir ~/bb-hunter && cd ~/bb-hunter && git init
# 設計書を配置
cp bb-automation-design-v3.md .
cp bb-automation-design-v4-delta.md .
cp bb-implementation-blueprint.md .
git add . && git commit -m "initial: design docs"

# 3つの worktree を作成
git worktree add ../bb-hunter-infra feat/infra
git worktree add ../bb-hunter-recon feat/recon
git worktree add ../bb-hunter-intel feat/intelligence

# tmux で3セッション起動
tmux new-session -d -s infra -c ~/bb-hunter-infra
tmux new-session -d -s recon -c ~/bb-hunter-recon
tmux new-session -d -s intel -c ~/bb-hunter-intel

# 各セッションで Claude Code 起動
tmux send-keys -t infra "claude" Enter
tmux send-keys -t recon "claude" Enter
tmux send-keys -t intel "claude" Enter
```

---

## Terminal 1: Infra Stream に渡す指示文

```
あなたは Bug Bounty 自動化システムの「基盤インフラ」担当です。

設計書:
- bb-automation-design-v3.md (セクション2: 共通基盤設計)
- bb-implementation-blueprint.md (セクション4.2: Hooks, 4.6: Headless)

### あなたの担当範囲 (他のファイルは触らないでください)
- CLAUDE.md
- settings.json (hooks + MCP設定)
- hooks/ ディレクトリ全体
- scripts/install/
- workspace/ ディレクトリ構造
- config/ ディレクトリ

### 実装順序

#### Week 1
1. CLAUDE.md を作成 (プロジェクトルール、グローバル設定)
2. hooks/scope-guard.sh — PreToolUse: 全Bashコマンドのスコープチェック
   - stdin から JSON を受け取り、コマンド内のURLをスコープと照合
   - スコープ外 → exit 2 でブロック
3. hooks/checkpoint-save.sh — PostToolUse: 実行状態の自動保存
   - checkpoints/<domain>/<skill>/state.json に進捗を書き込む
4. hooks/rate-limiter.sh — PreToolUse: adaptive レート制限
   - config/rate_limits.json を参照、エラー率に応じて自動調整
5. hooks/error-handler.sh — PostToolUse: エラー分類と自動リトライ
6. hooks/notify.sh — Stop時 + finding発見時のSlack通知
7. settings.json にフック登録
8. workspace/ のディレクトリ構造を作成
9. scripts/install/install_all.sh — 全ツール一括インストール
   (subfinder, httpx, nuclei, katana, ffuf, feroxbuster, nmap,
    dalfox, sqlmap, interactsh-client, gitleaks, trufflehog,
    js-snitch, gowitness, arjun, kiterunner)

#### Week 2
1. config/rate_limits.json のスキーマと初期値
2. config/scope.json のスキーマ
3. workspace/metrics/ のスキーマ (hypothesis_accuracy.json)
4. MCP Server 設定 (Slack, GitHub, filesystem)

#### Week 3
1. cron 用の headless mode スクリプト
2. commands/install-tools.md スラッシュコマンド
3. commands/status.md スラッシュコマンド
4. Plugin パッケージングの準備

### 重要なルール
- hooks は全て POSIX sh 互換で書く (bash依存を避ける)
- scope-guard.sh は exit code 2 でブロック (Claude Code の仕様)
- エラーハンドリングは5レベル (v3設計書 セクション2.2 参照)
- 他の stream が作る skills/, agents/, commands/ には触らない
```

---

## Terminal 2: Recon + Discovery Stream に渡す指示文

```
あなたは Bug Bounty 自動化システムの「偵察・発見・スキャン」担当です。

設計書:
- bb-automation-design-v3.md (セクション3.1 bb-recon, 3.2 bb-discovery, 3.5 bb-scanner)
- bb-automation-design-v4-delta.md (セクション3.1, 3.4 の追加分)
- bb-implementation-blueprint.md (セクション3 プロジェクト構造)

### あなたの担当範囲 (他のファイルは触らないでください)
- scripts/recon/ ディレクトリ全体
- scripts/discovery/ ディレクトリ全体
- scripts/scanner/ ディレクトリ全体
- agents/recon-agent.md
- agents/discovery-agent.md
- skills/bb-recon.md
- skills/bb-discovery.md
- skills/bb-scanner.md
- commands/recon.md

### 実装順序

#### Week 1: Recon スクリプト
1. scripts/recon/subdomain_enum.sh
   - subfinder + amass + assetfinder を並列実行
   - いずれかがクラッシュしても残りで続行 (フォールバック)
   - 結果マージ・重複排除
2. scripts/recon/dns_resolve.sh — httpx で生存確認
3. scripts/recon/port_scan.sh — nmap wrapper
4. scripts/recon/tech_detect.sh — httpx + wappalyzer
5. scripts/recon/cloud_enum.sh — S3/Azure/GCP bucket推測
6. scripts/recon/git_dorking.sh — .git漏洩 + trufflehog
7. scripts/recon/favicon_hash.sh — favicon hash → Shodan検索
8. scripts/recon/screenshot.sh — gowitness wrapper
9. agents/recon-agent.md — Subagent定義
10. skills/bb-recon.md — スキル定義
11. commands/recon.md — /recon スラッシュコマンド

#### Week 2: Discovery スクリプト
1. scripts/discovery/katana_crawl.sh — JS対応クロール
   - depth-first + headless mode
   - パラメータ付きURL抽出
2. scripts/discovery/ffuf_fuzz.sh — パラメータ/vhost fuzzing
3. scripts/discovery/dir_bruteforce.sh — feroxbuster
4. scripts/discovery/js_analysis.sh — linkfinder
5. scripts/discovery/js_secrets.sh — js-snitch + gitleaks (ライブ)
6. scripts/discovery/api_discovery.sh — swagger/openapi取得 + kiterunner
7. scripts/discovery/graphql_introspect.sh
8. scripts/discovery/websocket_discover.sh
9. scripts/discovery/fourohthree_bypass.sh — 403バイパス全手法
10. agents/discovery-agent.md
11. skills/bb-discovery.md

#### Week 3-4: Scanner スクリプト
1. scripts/scanner/nuclei_scan.sh — パッシブ + アクティブ
2. scripts/scanner/xss_check.sh — dalfox
3. scripts/scanner/sqli_check.sh — sqlmap
4. scripts/scanner/ssti_check.sh — blind SSTI (ポリグロット対応)
5. scripts/scanner/ssrf_check.sh — interactsh連携
6. scripts/scanner/orm_leak_check.sh — ORM Leaking テスト
7. scripts/scanner/unicode_bypass.sh — Unicode正規化バイパス
8. scripts/scanner/race_condition.sh — HTTP/2 single-packet
9. scripts/scanner/cache_poison.sh — unkeyed header検出
10. scripts/scanner/llm_injection_check.sh — プロンプトインジェクション
11. scripts/scanner/interactsh_manager.sh — OOB基盤
12. skills/bb-scanner.md

### 全スクリプト共通ルール
- 各スクリプトの先頭に usage() 関数
- JSON 出力 (他のスキルとのデータ受け渡し用)
- checkpoint 保存ポイントを含める (hooks が自動保存するが、大きな中間結果は明示的に保存)
- エラー時は stderr に出力 + exit code で分類
  - 0: 成功
  - 1: 一般エラー
  - 2: スコープ外 (hooks でキャッチ)
  - 3: レートリミット
  - 4: ツールクラッシュ (フォールバック可能)
  - 5: 致命的エラー (停止が必要)
- 他の stream が作る hooks/, agents/hypothesis-agent.md 等には触らない
```

---

## Terminal 3: Intelligence Stream に渡す指示文

```
あなたは Bug Bounty 自動化システムの「知能・仮説・テスト」担当です。
このストリームが最も重要です。システム全体の差別化はここで決まります。

設計書:
- bb-automation-design-v3.md (セクション3.3 bb-hypothesis, 3.4 bb-authtest)
- bb-automation-design-v4-delta.md (セクション3.2, 3.3 の追加分)
- bb-implementation-blueprint.md (セクション4.3, 4.4, 4.5)

### あなたの担当範囲 (他のファイルは触らないでください)
- references/ ディレクトリ全体
- agents/hypothesis-agent.md
- agents/idor-tester.md
- agents/injection-tester.md
- agents/auth-tester.md
- agents/llm-tester.md
- agents/advanced-tester.md
- agents/reporter-agent.md
- scripts/auth/ ディレクトリ全体
- skills/bb-hypothesis.md
- skills/bb-authtest.md
- skills/bb-tracker.md
- skills/bb-reporter.md
- commands/hunt.md, hypothesis.md, test.md, report.md, diff.md

### 実装順序

#### Week 1: 最重要パターンファイル (数より質)
まず3つのパターンファイルだけを徹底的に作り込む:

1. references/attack_patterns/idor_patterns.md
   - IDORの全パターン (数値ID, UUID, slug, ネスト参照, GraphQL node)
   - 検出ロジック (エンドポイントのIDパラメータ抽出 → 仮説生成)
   - 確信度の基準 (数値ID = high, UUID = medium等)
   - 実際のHackerOne開示レポートからのパターン

2. references/attack_patterns/orm_leak_patterns.md
   - ORM Leaking の全パターン (filter, include, sort, search)
   - フレームワーク別 (Sequelize, Django ORM, ActiveRecord, Prisma, TypeORM)
   - Boolean-based 抽出手法
   - 検出 → 仮説生成 → テスト手順

3. references/ai_llm_patterns/prompt_injection.md
   - 直接/間接プロンプトインジェクション
   - Tool abuse, RAG poisoning, System prompt leakage
   - Insecure output handling (LLM → XSS/SSRF)
   - 検出手法 (LLMエンドポイントの痕跡パターン)

#### Week 2: 仮説エンジン
1. agents/hypothesis-agent.md — Opus モデル、チャンク処理
   - Stage 1-5 の全ロジック
   - 精度メトリクスに基づく confidence 補正
   - 重複リスク評価基準
2. skills/bb-hypothesis.md — 仮説生成の全カテゴリ (a~l)
3. references/app_archetypes/saas_multi_tenant.md
4. references/app_archetypes/ai_integrated_app.md
5. commands/hypothesis.md

#### Week 3: テスターエージェント + 認証テスト
1. agents/idor-tester.md — IDOR テスト専門
2. agents/auth-tester.md — OAuth/JWT/SAML テスト専門
3. agents/llm-tester.md — AI/LLM テスト専門
4. scripts/auth/session_manager.sh — セッション管理 + 自動リフレッシュ
5. scripts/auth/idor_prober.sh — ID差し替えテスト
6. scripts/auth/authz_checker.sh — 権限昇格テスト
7. scripts/auth/jwt_analyzer.sh — JWT解析 + 攻撃
8. scripts/auth/oauth_tester.sh
9. scripts/auth/saml_attack_tester.sh
10. scripts/auth/websocket_auth_tester.sh
11. skills/bb-authtest.md
12. commands/test.md

#### Week 4: レポート + 残りのパターンファイル
1. agents/reporter-agent.md
2. skills/bb-reporter.md
3. commands/report.md
4. 残りの references/attack_patterns/ (19ファイル)
5. 残りの references/ai_llm_patterns/ (5ファイル)
6. references/chain_templates/ (5ファイル)

#### Week 5: 統合 + フルパイプライン
1. commands/hunt.md — Agent Teams によるフルパイプライン
2. commands/diff.md — 差分チェック (仮説優先)
3. skills/bb-tracker.md
4. teams.json — Agent Teams 設定
5. 全スキル・エージェント・コマンドの統合テスト

### 最重要ルール
- references/ のパターンファイルは「数より質」
  Week 1 の3ファイルに全力を注ぐ。ここの品質が仮説精度を決める。
- hypothesis-agent は必ずチャンク処理を実装
  全データを一度にコンテキストに入れることは禁止
- 他の stream が作る hooks/, scripts/recon/ 等には触らない
```

---

## マージ手順 (毎週金曜日)

```bash
# main に全ストリームをマージ
cd ~/bb-hunter
git checkout main

# 各 worktree の変更をコミット (各ターミナルで事前に実行)
# tmux send-keys -t infra "git add -A && git commit -m 'week N: infra'" Enter
# tmux send-keys -t recon "git add -A && git commit -m 'week N: recon'" Enter
# tmux send-keys -t intel "git add -A && git commit -m 'week N: intel'" Enter

# マージ
git merge feat/infra --no-edit
git merge feat/recon --no-edit
git merge feat/intelligence --no-edit

# 衝突は CLAUDE.md のみ (手動マージ30秒)
# 統合テスト
claude "全スキルとエージェントが正しく連携するかテストして"

# 次週のブランチを切る
git worktree remove ../bb-hunter-infra
git worktree remove ../bb-hunter-recon
git worktree remove ../bb-hunter-intel
git worktree add ../bb-hunter-infra feat/infra-w$(expr $WEEK + 1)
git worktree add ../bb-hunter-recon feat/recon-w$(expr $WEEK + 1)
git worktree add ../bb-hunter-intel feat/intel-w$(expr $WEEK + 1)
```

---

## Agent Teams を使った統合テスト (Week 5)

```bash
# main ブランチで Claude Code を起動
cd ~/bb-hunter && claude

# 以下を指示:
"Agent Teams を使って、bb-hunter システムの統合テストを実行して。

4つの teammate を起動:
1. recon + discovery のスモークテスト (testphp.vulnweb.com に対して)
2. hypothesis engine のテスト (モックデータで仮説生成)
3. authtest のテスト (DVWA 等のやられサイトで IDOR テスト)
4. reporter のテスト (モック finding からレポート生成)

各 teammate の結果をまとめて、問題があれば修正して"
```
