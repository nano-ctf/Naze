---
description: コンテンツ発見を実行。クローリング、JS解析、API仕様取得、403バイパス、WebSocket検出。
---

# Bug Bounty Discovery Skill

## トリガー条件

以下のいずれかについてユーザーが言及した場合にこのスキルを起動する:

- 「発見」「discovery」「content discovery」という言葉
- 「クローリング」「crawl」「katana」「spider」
- 「ディレクトリ」「dir」「bruteforce」「fuzzing」「ffuf」「feroxbuster」
- 「JS解析」「JavaScript」「js analysis」「endpoint」
- 「API」「swagger」「openapi」「GraphQL」「introspection」
- 「WebSocket」「SSE」「realtime」「socket.io」
- 「403バイパス」「403 bypass」「forbidden bypass」
- 「シークレット」「secret」「token」「api key」「leaked credentials」
- `/discovery` コマンドの実行

## 事前確認

1. 対象ドメインの確認: `DOMAIN="<ユーザーが指定したドメイン>"`
2. Recon成果物の存在確認（alive_hosts.json が必要）
3. 出力ディレクトリ設定:
   ```
   PROJECT_ROOT="${BB_HUNTER_ROOT}"
   RECON_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/recon"
   OUTPUT_DIR="$PROJECT_ROOT/workspace/programs/$DOMAIN/discovery"
   SCRIPTS="$PROJECT_ROOT/scripts/discovery"
   ```
4. alive_hosts.jsonをDiscoveryディレクトリにコピー（スクリプトが参照するため）:
   ```bash
   cp "$RECON_DIR/alive_hosts.json" "$OUTPUT_DIR/alive_hosts.json" 2>/dev/null || true
   ```

## ワークフロー手順

### Phase 1: 環境準備

```bash
mkdir -p "$OUTPUT_DIR"
chmod +x "$SCRIPTS"/*.sh
echo "Discovery started: $(date -u +"%Y-%m-%dT%H:%M:%SZ")" > "$OUTPUT_DIR/discovery.log"

# Recon成果物のコピー
cp "$RECON_DIR/alive_hosts.json" "$OUTPUT_DIR/" 2>/dev/null && \
    echo "[*] Copied alive_hosts.json from recon" || \
    echo "[WARN] alive_hosts.json not found - some steps may fail"
```

### Phase 2: クローリング

スクリプト: `scripts/discovery/katana_crawl.sh`

```bash
bash "$SCRIPTS/katana_crawl.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/discovery.log"
```

成功確認: `$OUTPUT_DIR/crawl_results.json` にURLが列挙されていること

### Phase 3: ディレクトリファジング

スクリプト: `scripts/discovery/ffuf_fuzz.sh`

```bash
bash "$SCRIPTS/ffuf_fuzz.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/discovery.log"
```

成功確認: `$OUTPUT_DIR/fuzz_results.json` にヒットが記録されていること

### Phase 4: ディレクトリブルートフォース

スクリプト: `scripts/discovery/dir_bruteforce.sh`

```bash
bash "$SCRIPTS/dir_bruteforce.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/discovery.log"
```

成功確認: `$OUTPUT_DIR/dir_results.json` にヒットが記録されていること

### Phase 5: JS解析

スクリプト: `scripts/discovery/js_analysis.sh`

```bash
bash "$SCRIPTS/js_analysis.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/discovery.log"
```

成功確認:
- `$OUTPUT_DIR/js_endpoints.json` にエンドポイントが記録されていること
- `$OUTPUT_DIR/js_files/` にJSファイルがダウンロードされていること

### Phase 6: JSシークレットスキャン

スクリプト: `scripts/discovery/js_secrets.sh`

```bash
bash "$SCRIPTS/js_secrets.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/discovery.log"
```

成功確認: `$OUTPUT_DIR/js_secrets.json` にスキャン結果が記録されていること

### Phase 7: API仕様発見

スクリプト: `scripts/discovery/api_discovery.sh`

```bash
bash "$SCRIPTS/api_discovery.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/discovery.log"
```

成功確認: `$OUTPUT_DIR/api_spec.json` にAPI仕様情報が記録されていること

### Phase 8: GraphQL Introspection

スクリプト: `scripts/discovery/graphql_introspect.sh`

```bash
bash "$SCRIPTS/graphql_introspect.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/discovery.log"
```

成功確認: `$OUTPUT_DIR/graphql_schema.json` にGraphQL情報が記録されていること

### Phase 9: WebSocket/SSE発見

スクリプト: `scripts/discovery/websocket_discover.sh`

```bash
bash "$SCRIPTS/websocket_discover.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/discovery.log"
```

成功確認: `$OUTPUT_DIR/websocket_endpoints.json` にエンドポイントが記録されていること

### Phase 10: 403バイパス

スクリプト: `scripts/discovery/fourohthree_bypass.sh`

```bash
# fuzz_results.jsonまたはdir_results.jsonから403 URLを自動読み込み
bash "$SCRIPTS/fourohthree_bypass.sh" "$DOMAIN" "$OUTPUT_DIR" 2>&1 | tee -a "$OUTPUT_DIR/discovery.log"
```

成功確認: `$OUTPUT_DIR/bypass_results.json` にバイパス結果が記録されていること

### Phase 11: 推論抽出と Cheap Verify [pt-verify]

スクリプト: `scripts/verify/discovery_verify.sh`

```bash
# --no-verify 指定時はスキップ
if [[ "${VERIFY_MODE:-on}" != "off" ]]; then
  bash "$PROJECT_ROOT/scripts/verify/discovery_verify.sh" "$DOMAIN" 2>&1 | tee -a "$OUTPUT_DIR/discovery.log"
fi
```

成功確認: `$OUTPUT_DIR/<host>/endpoints.json` の各エンドポイントに `inferences[]` が追記されていること

**推論ルール** (詳細は `references/verify/cheap_check_catalog.md`):

| claim_type | 検証内容 | confidence_prior |
|-----------|---------|-----------------|
| `endpoint_role` | URL パスパターン + HTTP メソッドで `auth/crud_read/crud_write/upload/webhook/ai_feature/public_static` に分類 | 0.80 |
| `precondition: id_numeric_sequential` | パスパラメータが `/[0-9]+` パターン | 0.75 |
| `precondition: id_uuid` | パスパラメータが UUID 形式 | 0.75 |
| `precondition: auth_required` | 既取得 `unauth_status` が 401/403 | 0.90 |
| `precondition: cacheable` | `Cache-Control: public/max-age` ヘッダー | 0.85 |

**制約**:
- 新規 HTTP リクエストは発行しない (Phase 1-10 で既取得のアーティファクトのみ使用)
- 観察データ (url, method, status, headers) は**変更しない**。`inferences[]` は独立セクションとして追記される
- 1 エンドポイントあたり通常 2-5 の推論が emit される

## チェックポイント対応

```bash
echo "$(date -u +"%Y-%m-%dT%H:%M:%SZ") - Phase: $BB_PHASE - Status: started" >> "$OUTPUT_DIR/checkpoint.log"
# フェーズ完了後:
echo "$(date -u +"%Y-%m-%dT%H:%M:%SZ") - Phase: $BB_PHASE - Status: completed" >> "$OUTPUT_DIR/checkpoint.log"
```

再開時:
```bash
COMPLETED=$(grep "Status: completed" "$OUTPUT_DIR/checkpoint.log" 2>/dev/null | grep -oP 'Phase: \K[^ ]+' || echo "")
```

## テックスタック別戦略

### WordPress サイト検出時
追加で以下をプローブ:
- `/wp-json/wp/v2/users` - ユーザー列挙
- `/wp-admin/` - 管理画面アクセス
- `/xmlrpc.php` - XML-RPC利用可否
- `/wp-content/uploads/` - アップロードファイル

### Spring Boot Actuator 検出時
以下を優先:
- `/actuator/env` - 環境変数（認証情報含む可能性）
- `/actuator/heapdump` - ヒープダンプ
- `/actuator/logfile` - ログファイル
- `/actuator/beans` - Beanの一覧

### GraphQL 検出時
- Introspectionが有効 → スキーマ全体を取得して解析
- BatchクエリでDoS/SSRF可能性を確認
- 認証なしでのmutation実行を試みる

### REST API 検出時
- IDOR: `/api/users/1`, `/api/users/2` で他ユーザーデータにアクセス可能か
- 過剰なデータ露出: レスポンスに不要なフィールドが含まれていないか
- HTTP メソッド: POST/PUT/PATCH/DELETE の権限確認

### SPA (Single Page Application) 検出時
- `main.js` / `app.js` / `bundle.js` のJS解析を優先
- ルーティング設定からエンドポイントを特定
- ソースマップ (`.js.map`) の露出確認

## 完了後のアクション

発見フェーズ完了後にユーザーに報告すべき重要指標:

- クロールしたURL総数・パラメータ付きURL数
- 発見したディレクトリ・ファイル数
- 解析したJSファイル数・抽出エンドポイント数
- 発見したシークレット・認証情報（あれば緊急報告）
- 発見したAPI仕様（OpenAPI/Swagger/GraphQL）
- WebSocket/SSEエンドポイント数
- 403バイパス成功数（あれば緊急報告）

すべての成果物は `workspace/programs/<domain>/discovery/` に保存済みであることを確認する。
