# PoC Templates

Mythos の「**working exploit + reproduction steps** を出力する」原則を実装するためのテンプレート集。
Oracle で `confirmed` になった仮説に対して、自動で以下の 4 形式の PoC を生成する:

1. **`poc.sh`** — curl ベースの最小再現 (CI で再実行可能)
2. **`poc.py`** — Python requests/httpx ベース (条件分岐・OOB 待機に強い)
3. **`burp.xml`** — Burp Suite Repeater にインポート可能な形式
4. **`README.md`** — 再現手順・期待出力・想定影響を文章化

## 設計原則

- **Minimal reproducible example**: 余計な request を含めず、脆弱性を示すのに必要な最小限のリクエストのみ
- **Responsible disclosure ready**: PoC は報告時にそのまま使える形 (`{VICTIM_ID}`, `{YOUR_TOKEN}` 等の placeholder を明示)
- **Self-contained**: 依存は `curl`, `python3 + requests`, Burp のみ。特殊ツールは使わない
- **Evidence embedded**: oracle_result.json の matched_signals を README に引用

## テンプレート構造

各 `<vuln_type>_poc.md` は以下を定義:

```yaml
---
type: <vuln_type>
files:
  - name: poc.sh
    content_template: |
      #!/usr/bin/env bash
      # {TITLE}
      ...
  - name: poc.py
    content_template: |
      ...
  - name: burp.xml
    content_template: |
      <?xml version="1.0"?>
      ...
  - name: README.md
    content_template: |
      # {TITLE}
      ...
---
```

`{PLACEHOLDER}` 形式の変数を `pt-poc` が置換する。対応変数:

| Placeholder | 説明 |
|-------------|------|
| `{TITLE}` | 仮説のタイトル |
| `{VULN_TYPE}` | 脆弱性タイプ |
| `{TARGET_HOST}` | target.host |
| `{ENDPOINT}` | target.endpoint |
| `{METHOD}` | HTTP method |
| `{PAYLOAD}` | 確認に使った payload |
| `{CANARY}` | canary token |
| `{OOB_SESSION}` | interactsh session (SSRF/RCE/XSS OOB) |
| `{EVIDENCE_EXCERPT}` | oracle の evidence 抜粋 |
| `{VICTIM_PLACEHOLDER}` | `{VICTIM_USER_ID}` 等の報告時 placeholder |
| `{TIMESTAMP}` | 生成日時 ISO-8601 |

## 一覧

| vuln type | テンプレート | 備考 |
|-----------|-------------|------|
| IDOR | `idor_poc.md` | 2 アカウント setup, cross access |
| SQLi | `sqli_poc.md` | timing/error/boolean の 3 variant |
| XSS | `xss_poc.md` | canary reflection + payload execution |
| SSRF | `ssrf_poc.md` | OOB interactsh session |
| SSTI | `ssti_poc.md` | engine identification + RCE |
| RCE | `rce_poc.md` | OOB + output + timing |
| Open Redirect | `open_redirect_poc.md` | Location header 検証 |
| LFI | `lfi_poc.md` | passwd/hosts signature |
| CORS | `cors_poc.md` | HTML exfil page |
| Auth Bypass | `auth_bypass_poc.md` | JWT/OAuth/SAML 固有 |
| Prompt Injection | `prompt_injection_poc.md` | canary exfil or system prompt leak |
| Race Condition | `race_poc.md` | HTTP/2 burst, before/after state diff |
| Cache Poisoning | `cache_poison_poc.md` | unkeyed header + third-party HIT 検証 |
| HTTP Smuggling | `http_smuggling_poc.md` | raw socket CL.TE timing oracle |
| その他 | `generic_poc.md` | フォールバック |
