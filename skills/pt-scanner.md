---
description: >
  脆弱性スキャンと高度な攻撃を実行。nucleiパッシブスキャン、
  仮説検証スキャン(XSS/SQLi/SSTI/SSRF/ORM Leak/Race/Cache Poison)、
  WAFバイパス、OOB検証を含む。
---

# Bug Bounty スキャンスキル

このスキルは脆弱性スキャンの全フェーズを統括します。パッシブスキャンから高度な仮説検証まで、段階的かつ効率的にターゲットを評価します。

---

## 使用方法

```
/pt-scanner [target] [output_dir] [options]
```

**引数:**
- `target`: スキャン対象の URL またはドメイン
- `output_dir`: 結果の保存先ディレクトリ
- `--hypothesis <type>`: 仮説タイプ指定 (後述)
- `--severity <level>`: nuclei の severity フィルタ [default: critical,high,medium]
- `--waf-bypass`: WAF バイパスモードを有効化

---

## Phase A: パッシブスキャン (全ホスト対象)

パッシブスキャンは全ホストに対して実行し、既知の CVE、設定ミス、技術情報を収集します。

### A-1: Nuclei スキャン

```bash
# 基本スキャン
bash scripts/scanner/nuclei_scan.sh \
  -s "critical,high,medium" \
  "$TARGET" "$OUTPUT_DIR/nuclei"

# ファイルリスト入力 (サブドメイン全体)
bash scripts/scanner/nuclei_scan.sh \
  -l "$SUBDOMAINS_FILE" \
  -s "critical,high,medium" \
  "$TARGET" "$OUTPUT_DIR/nuclei_all"

# カスタムテンプレート追加
bash scripts/scanner/nuclei_scan.sh \
  -t "$CUSTOM_TEMPLATES_DIR" \
  -s "critical,high" \
  "$TARGET" "$OUTPUT_DIR/nuclei_custom"
```

### A-2: 結果の優先度付け

```bash
# Critical/High のみ抽出
python3 -c "
import json
with open('$OUTPUT_DIR/nuclei/nuclei_results.json') as f:
    data = json.load(f)

critical = [f for f in data['findings'] if f.get('info',{}).get('severity') in ['critical','high']]
print(f'Critical/High: {len(critical)}')
for f in critical[:10]:
    print(f'  [{f[\"info\"][\"severity\"]}] {f[\"info\"][\"name\"]} - {f[\"host\"]}')
"
```

---

## Phase B: 仮説検証スキャン

ターゲットの特性に基づいて仮説を立て、対応するスキャナーを実行します。

### 仮説タイプ → 実行モジュール 対応表

| 仮説タイプ | スクリプト | 主な検出対象 |
|-----------|-----------|-------------|
| `xss` | `xss_check.sh` | 反射型・格納型 XSS |
| `sqli` | `sqli_check.sh` | SQL インジェクション |
| `ssti` | `ssti_check.sh` | テンプレートインジェクション |
| `ssrf` | `ssrf_check.sh` | サーバーサイドリクエストフォージェリ |
| `orm` | `orm_leak_check.sh` | ORM フィルタ漏洩 |
| `race` | `race_condition.sh` | レースコンディション |
| `cache` | `cache_poison.sh` | キャッシュポイズニング |
| `unicode` | `unicode_bypass.sh` | Unicode/エンコード WAF バイパス |
| `llm` | `llm_injection_check.sh` | プロンプトインジェクション |

### B-1: XSS 仮説

**適用条件**: ユーザー入力がページに反映される、検索機能、コメント機能がある

```bash
# 基本 XSS テスト
bash scripts/scanner/xss_check.sh \
  "$TARGET" "$OUTPUT_DIR/xss"

# 反射パラメータ指定
bash scripts/scanner/xss_check.sh \
  -p "$PARAM_FILE" \
  "$TARGET" "$OUTPUT_DIR/xss_params"
```

### B-2: SQLi 仮説

**適用条件**: ログイン機能、検索機能、フィルタリング機能がある

```bash
bash scripts/scanner/sqli_check.sh \
  "$TARGET" "$OUTPUT_DIR/sqli"
```

### B-3: SSTI 仮説

**適用条件**: テンプレートエンジンを使用するページ (Python/Ruby/Java バックエンド)

```bash
bash scripts/scanner/ssti_check.sh \
  -p "name,template,search,query,msg" \
  "$TARGET" "$OUTPUT_DIR/ssti"
```

### B-4: SSRF 仮説

**適用条件**: URLを受け取るパラメータがある (url=, redirect=, callback=, webhook= 等)

```bash
bash scripts/scanner/ssrf_check.sh \
  "$TARGET" "$OUTPUT_DIR/ssrf"
```

### B-5: ORM Leak 仮説

**適用条件**: REST API、フィルタパラメータ付きエンドポイント (Node.js/Python/Go バックエンド)

```bash
bash scripts/scanner/orm_leak_check.sh \
  -f "username" \
  -A "$AUTH_TOKEN" \
  "$TARGET_API" "$OUTPUT_DIR/orm"
```

### B-6: レースコンディション 仮説

**適用条件**: クーポン適用、送金、ポイント付与、在庫管理

```bash
bash scripts/scanner/race_condition.sh \
  -n 25 \
  -m POST \
  -d "$REQUEST_BODY" \
  -A "$AUTH_TOKEN" \
  "$TARGET_ENDPOINT" "$OUTPUT_DIR/race"
```

### B-7: キャッシュポイズニング 仮説

**適用条件**: CDN を使用、キャッシュヘッダーが存在、静的ファイルを配信

```bash
bash scripts/scanner/cache_poison.sh \
  "$TARGET" "$OUTPUT_DIR/cache"
```

### B-8: Unicode/WAF バイパス 仮説

**適用条件**: WAF が検出される、アクセス制限された管理パス

```bash
bash scripts/scanner/unicode_bypass.sh \
  -p "/admin" \
  "$TARGET" "$OUTPUT_DIR/unicode"
```

### B-9: LLM インジェクション 仮説

**適用条件**: AI チャットボット、LLM API エンドポイント、AI 支援機能

```bash
bash scripts/scanner/llm_injection_check.sh \
  -f "message" \
  -A "$AUTH_TOKEN" \
  "$TARGET/api/chat" "$OUTPUT_DIR/llm"
```

---

## Phase C: WAF バイパス

WAF が検出された場合に実行する追加テスト。

### C-1: WAF 特定

```bash
# wafw00f でWAFを特定
wafw00f "$TARGET" 2>/dev/null || \
  curl -s -A "' OR 1=1 --" "$TARGET" | grep -i "cloudflare\|akamai\|imperva\|sucuri"
```

### C-2: WAF バイパス実行

```bash
# Unicode バイパス
bash scripts/scanner/unicode_bypass.sh "$TARGET" "$OUTPUT_DIR/unicode_bypass"

# SQLi tamper スクリプト
bash scripts/scanner/sqli_check.sh \
  -T "space2comment,between,randomcase,charunicodeescape" \
  "$TARGET" "$OUTPUT_DIR/sqli_bypass"

# XSS WAF バイパスモード
bash scripts/scanner/xss_check.sh -w "$TARGET" "$OUTPUT_DIR/xss_bypass"
```

### C-3: エンコーディングバリアント

```bash
python3 - <<'PYEOF'
import urllib.parse

# 様々なエンコーディングで SQL インジェクションを試行
payload = "' OR 1=1 --"
variants = [
    payload,
    urllib.parse.quote(payload),
    urllib.parse.quote(urllib.parse.quote(payload)),  # double encoded
    payload.replace(' ', '/**/'),  # comment bypass
    payload.replace(' ', '%09'),   # tab bypass
    payload.replace("'", "0x27"),  # hex bypass
]
for v in variants:
    print(v)
PYEOF
```

---

## Phase D: 結果フィードバック

### D-1: 結果集約

```bash
python3 - <<'PYEOF'
import json, glob, os

all_findings = []
severity_map = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

for result_file in glob.glob("$OUTPUT_DIR/**/*_results.json", recursive=True):
    with open(result_file) as f:
        try:
            data = json.load(f)
        except:
            continue

    scan_type = data.get("scan_type", "unknown")
    findings = data.get("findings", [])

    # Extract critical findings
    for finding in findings:
        severity = finding.get("severity", finding.get("confidence", "low"))
        if severity_map.get(severity, 0) >= 2:  # medium and above
            all_findings.append({
                "scan_type": scan_type,
                "severity": severity,
                "finding": finding,
                "source": result_file
            })

# Sort by severity
all_findings.sort(key=lambda x: severity_map.get(x["severity"], 0), reverse=True)

print(json.dumps({
    "total_critical_findings": len(all_findings),
    "findings": all_findings[:50]  # top 50
}, indent=2))
PYEOF
```

### D-2: 次のステップ推奨

```bash
# 発見した脆弱性タイプに応じて次の手順を提案
python3 - <<'PYEOF'
import json

summary_file = "$OUTPUT_DIR/scan_summary.json"
recommendations = {
    "sqli": "SQLmap でデータベース内容を確認。blindi/union の判別後、--dbs --tables --dump を実行。",
    "ssti": "エンジンに応じた RCE ペイロードでコマンド実行を確認。",
    "xss": "管理者への攻撃ベクターを検討。Stored XSS の場合は特に注意。",
    "ssrf": "内部サービス、クラウドメタデータへのアクセスを確認。",
    "race": "ビジネスロジックへの影響を確認。PoC で何回まで実行可能か記録。",
    "cache": "他のユーザーへの影響を確認。PoC で再現可能か記録。",
}
for vuln_type, rec in recommendations.items():
    print(f"[{vuln_type.upper()}] {rec}")
PYEOF
```

---

## OOB 検証基盤 (interactsh 管理)

SSRF、XXE、SSTI などで OOB コールバックが必要な場合に使用します。

### OOB セッション管理

```bash
# interactsh 起動
bash scripts/scanner/interactsh_manager.sh start "$TARGET" "$OUTPUT_DIR/oob"

# OOB URL を取得
OOB_URL=$(cat "$OUTPUT_DIR/oob/interactsh_status.json" | python3 -c "import json,sys; print(json.load(sys.stdin)['oob_url'])")
echo "OOB URL: $OOB_URL"

# SSRF テストで OOB URL を使用
bash scripts/scanner/ssrf_check.sh \
  -u "$OOB_URL" \
  "$TARGET" "$OUTPUT_DIR/ssrf_oob"

# コールバック確認
bash scripts/scanner/interactsh_manager.sh check "$TARGET" "$OUTPUT_DIR/oob"

# セッション停止
bash scripts/scanner/interactsh_manager.sh stop "$TARGET" "$OUTPUT_DIR/oob"
```

### OOB コールバック分析

```bash
python3 - <<'PYEOF'
import json

with open("$OUTPUT_DIR/oob/interactsh_status.json") as f:
    status = json.load(f)

callbacks = status.get("callbacks", [])
print(f"Total OOB callbacks: {len(callbacks)}")
for cb in callbacks:
    print(f"  Protocol: {cb.get('protocol')}")
    print(f"  Source: {cb.get('remote-address')}")
    print(f"  Time: {cb.get('timestamp')}")
PYEOF
```

---

## スキャン完了チェックリスト

- [ ] nuclei スキャン完了 (全テンプレート)
- [ ] XSS テスト完了
- [ ] SQLi テスト完了
- [ ] SSTI テスト完了
- [ ] SSRF テスト完了 (OOB 含む)
- [ ] ORM Leak テスト完了
- [ ] レースコンディション テスト完了
- [ ] キャッシュポイズニング テスト完了
- [ ] Unicode/WAF バイパス テスト完了
- [ ] LLM インジェクション テスト完了 (該当する場合)
- [ ] 全結果の集約・優先度付け完了
