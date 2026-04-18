---
description: Bug Bounty 偵察を実行。サブドメイン列挙、DNS解決、ポートスキャン、テック検出、クラウド列挙、Git漏洩チェック、スクリーンショット。
---

# Bug Bounty Recon Skill

## トリガー条件

以下のいずれかについてユーザーが言及した場合にこのスキルを起動する:

- 「偵察」「recon」「reconnaissance」という言葉
- 「サブドメイン」「subdomain」「subdomain enum」「列挙」
- 「ポートスキャン」「port scan」「nmap」
- 「テック検出」「tech detection」「technology stack」
- 「クラウド列挙」「cloud enum」「S3」「bucket」
- `/recon` コマンドの実行
- 「ターゲットを調べて」「ドメインを調査して」という要求

## 事前確認

1. 対象ドメインの確認: `DOMAIN="<ユーザーが指定したドメイン>"`
2. スコープ確認: 対象がBug Bountyプログラムのスコープ内か確認
3. 出力ディレクトリ設定:
   ```
   PROJECT_ROOT="${BB_HUNTER_ROOT}"
   OUTPUT_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/recon"
   SCRIPTS="$PROJECT_ROOT/scripts/recon"
   ```

## ワークフロー手順

### Phase 1: 環境準備

```bash
mkdir -p "$OUTPUT_DIR"
chmod +x "$SCRIPTS"/*.sh
echo "Recon started: $(date -u +"%Y-%m-%dT%H:%M:%SZ")" > "$OUTPUT_DIR/recon.log"
```

### Phase 2: サブドメイン列挙

スクリプト: `scripts/recon/subdomain_enum.sh`

```bash
bash "$SCRIPTS/subdomain_enum.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/recon.log"
```

成功確認: `$OUTPUT_DIR/subdomains.txt` にドメインが列挙されていること

### Phase 3: DNS解決 (生存確認)

スクリプト: `scripts/recon/dns_resolve.sh`

```bash
bash "$SCRIPTS/dns_resolve.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/recon.log"
```

成功確認: `$OUTPUT_DIR/alive_hosts.json` に生存ホストが記録されていること

### Phase 4: ポートスキャン

スクリプト: `scripts/recon/port_scan.sh`

```bash
bash "$SCRIPTS/port_scan.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/recon.log"
```

成功確認: `$OUTPUT_DIR/ports.json` にポート情報が記録されていること

### Phase 5: テック検出

スクリプト: `scripts/recon/tech_detect.sh`

```bash
bash "$SCRIPTS/tech_detect.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/recon.log"
```

成功確認: `$OUTPUT_DIR/tech_stack.json` に技術スタックが記録されていること

### Phase 6: クラウド資産列挙

スクリプト: `scripts/recon/cloud_enum.sh`

```bash
bash "$SCRIPTS/cloud_enum.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/recon.log"
```

成功確認: `$OUTPUT_DIR/cloud_assets.json` にクラウド資産が記録されていること

### Phase 7: Git情報漏洩チェック

スクリプト: `scripts/recon/git_dorking.sh`

```bash
bash "$SCRIPTS/git_dorking.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/recon.log"
```

成功確認: `$OUTPUT_DIR/git_exposure.json` にGit露出情報が記録されていること

### Phase 8: Faviconハッシュ検索

スクリプト: `scripts/recon/favicon_hash.sh`

```bash
# SHODAN_API_KEYが設定されていればShodan検索も実行
bash "$SCRIPTS/favicon_hash.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/recon.log"
```

成功確認: `$OUTPUT_DIR/favicon_assets.json` にfaviconハッシュが記録されていること

### Phase 9: スクリーンショット取得

スクリプト: `scripts/recon/screenshot.sh`

```bash
bash "$SCRIPTS/screenshot.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/recon.log"
```

成功確認: `$OUTPUT_DIR/screenshots/` にPNGファイルが保存されていること

### Phase 10: 推論抽出 (Inference Emission) [pt-verify]

スクリプト: `scripts/verify/recon_verify.sh` (mode=cheap_grep)

```bash
# --no-verify 指定時はスキップ
if [[ "${VERIFY_MODE:-on}" != "off" ]]; then
  bash "$PROJECT_ROOT/scripts/verify/recon_verify.sh" "$DOMAIN" --mode cheap_grep 2>&1 | tee -a "$OUTPUT_DIR/recon.log"
fi
```

成功確認: `$OUTPUT_DIR/assets.json` に `inferences[]` が追記されていること

**推論抽出ルール** (詳細は `references/verify/cheap_check_catalog.md`):

| claim_type | トリガー | confidence_prior |
|-----------|---------|-----------------|
| framework | `tech_stack.json` / `alive_hosts.json` のシグネチャ (Express, Next.js, Rails, Django, Spring 等) | 0.70-0.85 |
| archetype | `discovery/*/endpoints.json` のパスパターン (SaaS, EC, Fintech, AI) | 0.70-0.80 |

- 観察データ (alive_hosts, tech_stack 等) は**変更しない**。`inferences[]` は独立セクションとして追記される。
- 各推論は `claim`, `derived_from`, `confidence_prior`, `falsification{cheap_check, expected_true_signal}`, `verdict`, `verifier` を持つ。

### Phase 11: Cheap HTTP Verify [pt-verify]

スクリプト: `scripts/verify/recon_verify.sh` (mode=cheap_http)

```bash
if [[ "${VERIFY_MODE:-on}" != "off" ]]; then
  bash "$PROJECT_ROOT/scripts/verify/recon_verify.sh" "$DOMAIN" --mode cheap_http 2>&1 | tee -a "$OUTPUT_DIR/recon.log"
fi
```

成功確認: Phase 10 で `verdict: unknown` だった framework 推論が `confirmed` または `refuted` に更新されていること

**制約**:
- 1 inference あたり HEAD 1 回まで
- 許可パス: `/robots.txt`, `/sitemap.xml`, `/favicon.ico`, `/rails/info/routes`, `/actuator`, `/.env`, `/_next/static/`, `/swagger.json`, `/graphql`
- タイムアウト 8 秒、リトライは 1 回
- 429 検出時は即座に停止 (レートリミット尊重)

## チェックポイント対応

各フェーズ開始時に `$OUTPUT_DIR/checkpoint.log` に記録する:

```bash
echo "$(date -u +"%Y-%m-%dT%H:%M:%SZ") - Phase: $BB_PHASE - Status: started" >> "$OUTPUT_DIR/checkpoint.log"
```

再開時は `checkpoint.log` を参照して完了済みフェーズをスキップ:

```bash
COMPLETED_PHASES=$(grep "Status: completed" "$OUTPUT_DIR/checkpoint.log" 2>/dev/null | awk '{print $4}' || echo "")
```

## エラーリカバリ手順

| エラー | 対処法 |
|--------|--------|
| ツール未インストール | フォールバックで代替ツールを使用、またはそのフェーズをスキップ |
| 空の結果 | 前フェーズの出力を確認。入力ファイルが存在するか確認 |
| ネットワークエラー | プロキシ設定やVPN接続を確認。リトライ |
| 権限エラー | sudo権限確認。non-rootモードで再実行 |
| タイムアウト | スキャン対象を絞り、並列数を減らして再実行 |

## 完了後のアクション

偵察完了後にユーザーに報告すべき重要指標:

- 発見されたサブドメイン総数
- 生存ホスト数とHTTPS/HTTP比率
- 開放ポートとサービスのサマリー
- 検出された技術スタック一覧
- 公開クラウドバケット（存在する場合は緊急報告）
- Git露出ホスト（存在する場合は緊急報告）
- faviconハッシュでの追加ホスト発見数

すべての成果物は `workspace/programs/<domain>/recon/` に保存済みであることを確認する。
