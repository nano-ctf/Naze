---
description: >
  認証済みテストを実行。IDOR検証、権限昇格テスト、
  OAuth/JWT/SAMLテスト、WebSocket認可テスト、セッション管理テスト。
---

# Bug Bounty 認証テストスキル

このスキルは認証済み状態でのテストを統括します。セッション取得から IDOR、権限昇格、認証プロトコルの脆弱性検証まで一貫して実行します。

---

## 使用方法

```
/pt-authtest [target] [output_dir] [options]
```

**引数:**
- `target`: テスト対象の URL またはドメイン
- `output_dir`: 結果の保存先ディレクトリ
- `--user-a <email:password>`: Account A の認証情報
- `--user-b <email:password>`: Account B の認証情報
- `--admin <email:password>`: 管理者アカウントの認証情報
- `--endpoints <file>`: テスト対象エンドポイントリスト

---

## セッション取得と管理

### セッション初期化

```bash
# Account A のログイン
bash scripts/auth/session_manager.sh login "$TARGET" "$OUTPUT_DIR" \
  -u "$USER_A_EMAIL" \
  -p "$USER_A_PASS" \
  -s "account_a"

# Account B のログイン
bash scripts/auth/session_manager.sh login "$TARGET" "$OUTPUT_DIR" \
  -u "$USER_B_EMAIL" \
  -p "$USER_B_PASS" \
  -s "account_b"

# 管理者ログイン (あれば)
bash scripts/auth/session_manager.sh login "$TARGET" "$OUTPUT_DIR" \
  -u "$ADMIN_EMAIL" \
  -p "$ADMIN_PASS" \
  -s "admin"
```

### トークン抽出

```bash
# セッション情報からトークンを取得
SESSION_FILE=$(bash scripts/auth/session_manager.sh list "$TARGET" "$OUTPUT_DIR" | \
  python3 -c "import json,sys; print(json.load(sys.stdin)['session_file'])")

TOKEN_A=$(python3 -c "
import json
with open('$SESSION_FILE') as f:
    s = json.load(f)
print(s.get('account_a', {}).get('access_token', ''))
")

TOKEN_B=$(python3 -c "
import json
with open('$SESSION_FILE') as f:
    s = json.load(f)
print(s.get('account_b', {}).get('access_token', ''))
")

TOKEN_ADMIN=$(python3 -c "
import json
with open('$SESSION_FILE') as f:
    s = json.load(f)
print(s.get('admin', {}).get('access_token', ''))
")
```

### セッション有効性確認

```bash
# 各セッションの有効期限を確認
for SESSION_NAME in account_a account_b admin; do
  bash scripts/auth/session_manager.sh check "$TARGET" "$OUTPUT_DIR" -s "$SESSION_NAME"
done

# リフレッシュ (必要な場合)
bash scripts/auth/session_manager.sh refresh "$TARGET" "$OUTPUT_DIR" -s account_a
```

---

## エンドポイントマッピング (4コンテキスト)

4つの認証コンテキストで全エンドポイントをテストし、アクセス制御マトリクスを生成します。

### エンドポイントリスト収集

```bash
# JS ファイルからエンドポイントを抽出
curl -s "$TARGET" | grep -oP "(?<=src=)['\"][^'\"]+\.js['\"]" | \
  xargs -I{} curl -s "$TARGET{}" | \
  grep -oP "['\"/][a-z0-9_/.-]+(?:/[a-z0-9_.-]+)+" | \
  sort -u > "$OUTPUT_DIR/endpoints_from_js.txt"

# Swagger/OpenAPI から収集
curl -s "$TARGET/api-docs" -o "$OUTPUT_DIR/swagger.json" 2>/dev/null || true
curl -s "$TARGET/openapi.json" -o "$OUTPUT_DIR/openapi.json" 2>/dev/null || true

python3 - <<'PYEOF' > "$OUTPUT_DIR/endpoints_from_swagger.txt"
import json, glob

for swagger_file in glob.glob("$OUTPUT_DIR/swagger*.json") + glob.glob("$OUTPUT_DIR/openapi*.json"):
    try:
        with open(swagger_file) as f:
            data = json.load(f)
        base = data.get("basePath", "/api")
        for path in data.get("paths", {}).keys():
            print(f"{base}{path}")
    except:
        pass
PYEOF

# リストを統合
cat "$OUTPUT_DIR/endpoints_from_js.txt" \
    "$OUTPUT_DIR/endpoints_from_swagger.txt" | \
    sort -u > "$OUTPUT_DIR/all_endpoints.txt"
```

### アクセス制御マトリクス生成

```bash
bash scripts/auth/authz_checker.sh \
  -e "$OUTPUT_DIR/all_endpoints.txt" \
  -A "$TOKEN_A" \
  -B "$TOKEN_B" \
  -D "$TOKEN_ADMIN" \
  "$TARGET" "$OUTPUT_DIR/authz"
```

### マトリクス分析

```bash
python3 - <<'PYEOF'
import json

with open("$OUTPUT_DIR/authz/authz_results.json") as f:
    data = json.load(f)

matrix = data.get("response_matrix", {})
anomalies = data.get("anomalies", {})

print("=== アクセス制御マトリクス異常 ===")
print(f"垂直権限昇格: {len(anomalies.get('vertical_escalation', []))} 件")
print(f"水平権限昇格: {len(anomalies.get('horizontal_escalation', []))} 件")
print(f"未認証アクセス: {len(anomalies.get('unauthenticated_access', []))} 件")

print("\n=== 管理者エンドポイントへの一般ユーザーアクセス ===")
for endpoint, codes in matrix.items():
    admin_code = codes.get("admin", "000")
    user_a_code = codes.get("user_a", "000")
    if admin_code == "200" and user_a_code == "200":
        print(f"  {endpoint}: admin={admin_code}, user_a={user_a_code}")
PYEOF
```

---

## IDOR テスト

### 基本 IDOR プローブ

```bash
# 数値IDを含むエンドポイントを検出
grep -E '/[0-9]+' "$OUTPUT_DIR/all_endpoints.txt" | head -20 > "$OUTPUT_DIR/numeric_id_endpoints.txt"

# 各エンドポイントでIDOR テスト
while IFS= read -r endpoint; do
  bash scripts/auth/idor_prober.sh \
    -A "$TOKEN_A" \
    -B "$TOKEN_B" \
    "${TARGET}${endpoint}" "$OUTPUT_DIR/idor"
done < "$OUTPUT_DIR/numeric_id_endpoints.txt"
```

### Account A のリソースIDを取得して IDOR テスト

```bash
# Account A でリソース一覧を取得
A_RESOURCES=$(curl -s -H "Authorization: Bearer $TOKEN_A" \
  "$TARGET/api/profile" | python3 -c "
import json, sys
data = json.load(sys.stdin)
print(data.get('id', data.get('user_id', '')))
")

if [[ -n "$A_RESOURCES" ]]; then
  bash scripts/auth/idor_prober.sh \
    -A "$TOKEN_A" \
    -B "$TOKEN_B" \
    "$TARGET/api/users/$A_RESOURCES" "$OUTPUT_DIR/idor_profile"
fi
```

### 高度なIDOR手法

```bash
# JSON ネストオブジェクト経由のIDOR
curl -s -X POST \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN_B" \
  -d "{\"user\": {\"id\": \"$A_RESOURCE_ID\"}, \"action\": \"view\"}" \
  "$TARGET/api/data"

# HTTP パラメータポリューション
curl -s "$TARGET/api/messages?user_id=$B_ID&user_id=$A_ID" \
  -H "Authorization: Bearer $TOKEN_B"

# 配列形式
curl -s "$TARGET/api/data?ids[]=$A_ID&ids[]=$B_ID" \
  -H "Authorization: Bearer $TOKEN_B"
```

---

## 垂直権限昇格テスト

### 管理者機能への一般ユーザーアクセス

```bash
# 管理者専用エンドポイントリスト生成
cat > "$OUTPUT_DIR/admin_endpoints.txt" <<'EOF'
/api/admin/users
/api/admin/settings
/api/admin/logs
/api/admin/reports
/api/users (全ユーザー一覧)
/api/system/config
/api/audit/logs
/management/users
/admin/dashboard
/api/v1/admin
EOF

bash scripts/auth/authz_checker.sh \
  -e "$OUTPUT_DIR/admin_endpoints.txt" \
  -A "$TOKEN_A" \
  -D "$TOKEN_ADMIN" \
  "$TARGET" "$OUTPUT_DIR/authz_vertical"
```

### 機能レベル権限昇格 (BFLA)

```bash
# 権限変更 API への一般ユーザーアクセス
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN_A" \
  -H "Content-Type: application/json" \
  -d '{"user_id": "$A_ID", "role": "admin"}' \
  "$TARGET/api/users/$A_ID/role"

# プロフィール更新での role フィールド注入
curl -s -X PUT \
  -H "Authorization: Bearer $TOKEN_A" \
  -H "Content-Type: application/json" \
  -d '{"name": "New Name", "role": "admin", "is_admin": true}' \
  "$TARGET/api/profile"
```

---

## OAuth / JWT / SAML テスト

### JWT 解析

```bash
# Bearer トークンを取得して JWT テスト
bash scripts/auth/jwt_analyzer.sh \
  -t "$TOKEN_A" \
  -e "$TARGET/api/admin" \
  "$TARGET" "$OUTPUT_DIR/jwt"
```

### OAuth フロー検証

```bash
bash scripts/auth/oauth_tester.sh \
  -c "$OAUTH_CLIENT_ID" \
  -r "$OAUTH_REDIRECT_URI" \
  -t "$OAUTH_TOKEN_ENDPOINT" \
  "$OAUTH_AUTH_ENDPOINT" "$OUTPUT_DIR/oauth"
```

### SAML テスト

```bash
# SAML レスポンスを傍受してファイルに保存した後
bash scripts/auth/saml_attack_tester.sh \
  -f "$SAML_RESPONSE_FILE" \
  -e "admin@target.com" \
  "$ACS_URL" "$OUTPUT_DIR/saml"
```

---

## WebSocket 認可テスト

```bash
# WebSocket エンドポイントの発見
curl -s "$TARGET" | grep -oP "wss?://[^'\"\s]+"

# WebSocket 認可テスト
bash scripts/auth/websocket_auth_tester.sh \
  -A "$TOKEN_A" \
  -B "$TOKEN_B" \
  -c "$A_CHANNEL_ID" \
  "wss://api.example.com/ws" "$OUTPUT_DIR/websocket"
```

---

## セッション管理テスト

### セッション Cookie のセキュリティ

```bash
python3 - <<'PYEOF'
import subprocess, re

# ログインしてセッション Cookie を取得
result = subprocess.run([
    "curl", "-s", "-D", "-", "-X", "POST",
    "-d", f"username=$USER_A_EMAIL&password=$USER_A_PASS",
    "$TARGET/login"
], capture_output=True, text=True)

headers = result.stdout
cookie_lines = [l for l in headers.split('\n') if l.lower().startswith('set-cookie')]

issues = []
for cookie in cookie_lines:
    if 'httponly' not in cookie.lower():
        issues.append(f"Missing HttpOnly: {cookie}")
    if 'secure' not in cookie.lower():
        issues.append(f"Missing Secure: {cookie}")
    if 'samesite' not in cookie.lower():
        issues.append(f"Missing SameSite: {cookie}")

if issues:
    print("Cookie security issues found:")
    for issue in issues:
        print(f"  - {issue}")
else:
    print("Cookie security attributes: OK")
PYEOF
```

### ログアウト後のセッション無効化

```bash
# ログイン → トークン取得
TOKEN=$(curl -s -X POST \
  -d "username=$USER_A_EMAIL&password=$USER_A_PASS" \
  "$TARGET/login" | python3 -c "import json,sys; print(json.load(sys.stdin).get('token',''))")

# ログアウト
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  "$TARGET/logout"

# 無効化されたトークンで再アクセス
CODE=$(curl -s -o /dev/null -w "%{http_code}" \
  -H "Authorization: Bearer $TOKEN" \
  "$TARGET/api/me")

[[ "$CODE" == "200" ]] && echo "[VULN] Token still valid after logout!" || \
  echo "Token properly invalidated (HTTP $CODE)"
```

---

## 結果集約

```bash
python3 - <<'PYEOF'
import json, glob

all_vulns = []

result_files = {
    "idor": "$OUTPUT_DIR/idor*/*_results.json",
    "authz": "$OUTPUT_DIR/authz*/*_results.json",
    "jwt": "$OUTPUT_DIR/jwt/*_results.json",
    "oauth": "$OUTPUT_DIR/oauth/*_results.json",
    "saml": "$OUTPUT_DIR/saml/*_results.json",
    "websocket": "$OUTPUT_DIR/websocket/*_results.json",
}

for vuln_type, pattern in result_files.items():
    for f in glob.glob(pattern, recursive=True):
        with open(f) as fp:
            try:
                data = json.load(fp)
            except:
                continue

        # Type-specific vulnerability extraction
        if vuln_type == "idor" and data.get("idor_detected"):
            for finding in data.get("vulnerable_findings", []):
                all_vulns.append({"type": "IDOR", "severity": "High", **finding})
        elif vuln_type == "authz" and data.get("total_anomalies", 0) > 0:
            for anomaly_type, findings in data.get("anomalies", {}).items():
                for finding in findings:
                    all_vulns.append({"type": f"AuthZ-{anomaly_type}", "severity": "High", **finding})
        elif vuln_type == "jwt" and data.get("vulnerable"):
            for attack in data.get("successful_attack_details", []):
                all_vulns.append({"type": "JWT", "severity": "Critical", **attack})
        elif vuln_type == "oauth" and data.get("vulnerabilities_found", 0) > 0:
            for finding in data.get("vulnerable_findings", []):
                all_vulns.append({"type": "OAuth", "severity": "High", **finding})
        elif vuln_type == "saml" and data.get("vulnerable"):
            for finding in data.get("bypass_findings", []):
                all_vulns.append({"type": "SAML", "severity": "Critical", **finding})
        elif vuln_type == "websocket" and data.get("vulnerabilities_found", 0) > 0:
            for finding in data.get("vulnerable_findings", []):
                all_vulns.append({"type": "WebSocket", "severity": "High", **finding})

print(json.dumps({
    "total_vulnerabilities": len(all_vulns),
    "vulnerabilities": all_vulns
}, indent=2, ensure_ascii=False))
PYEOF
```

---

## テスト完了チェックリスト

### セッション管理
- [ ] ログイン・ログアウトの Cookie 属性確認
- [ ] セッション固定化テスト
- [ ] ログアウト後のトークン無効化確認
- [ ] 同時セッション制限確認

### IDOR / BOLA
- [ ] 数値 ID の前後値でのテスト
- [ ] UUID/ハッシュ ID での Account B アクセス
- [ ] HTTP メソッド変更でのアクセス
- [ ] 未認証でのアクセス

### 権限昇格
- [ ] 4コンテキストでのエンドポイントマトリクス
- [ ] 管理者専用機能への一般ユーザーアクセス
- [ ] Mass Assignment テスト
- [ ] 機能レベル認可テスト (BFLA)

### 認証プロトコル
- [ ] JWT: alg:none, RS256→HS256, kid インジェクション
- [ ] OAuth: state, redirect_uri, scope, PKCE
- [ ] SAML: XSW 8パターン, 署名削除
- [ ] WebSocket: 未認証, 失効トークン, クロスアカウント
