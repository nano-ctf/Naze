---
type: cors
max_iterations: 4
---

# CORS Refinement Strategy

## Tier 1: Canonical Attacker Origin

```
Origin: https://attacker.example.com
Origin: http://attacker.example.com
Origin: https://attacker.example.com:8080
```

**成功条件**: oracle signal-a (acao_reflects_attacker_origin) AND signal-b (credentials_allowed)。
**次 tier トリガー**: ACAO ヘッダなし or allowlist で attacker origin 拒否。

## Tier 2: Subdomain / Suffix Regex Weakness

```
# 末尾結合: 正規表現が *.example.com を ^.*example\.com$ で書いていると hit
Origin: https://attacker-example.com
Origin: https://attackerexample.com
Origin: https://example.com.attacker.com
Origin: https://example.com@attacker.com  (userinfo)
Origin: https://example_com.attacker.com  (underscore)

# 先頭結合: regex が "https://example.com" を contains で書いている場合
Origin: https://attacker.example.com.evil.com
Origin: https://example.com.attacker.com
```

**成功条件**: 上記いずれかの variant で ACAO に reflect。
**次 tier トリガー**: 全変種で reject。

## Tier 3: Special Origin Values

```
Origin: null
# → sandboxed iframe, data: URI, file:// から exploit 可能

Origin: <empty>  (header value 空)
Origin: *
Origin: https:
Origin: https://
Origin: https://target.com.attacker.com  (concatenation hijack)

# Case manipulation
Origin: HTTPS://attacker.example.com
Origin: https://ATTACKER.example.com

# Trailing dot
Origin: https://attacker.example.com.
```

**成功条件**: `Origin: null` が reflect され ACAC=true。
**次 tier トリガー**: いずれも reject。

## Tier 4: Method / Preflight / Header Tricks

```
# Preflight bypass: simple request (GET/POST text/plain) は preflight 不要
# → preflight で reject されても actual request が通る場合あり

# Method-specific check
OPTIONS /api/me  → 通る
GET     /api/me  with Origin: attacker → 通る (different policy)

# Wildcard subprotocol abuse
Origin: https://attacker.example.com
Access-Control-Request-Headers: Authorization, X-Custom

# DNS rebinding (高度)
- 自前 DNS で attacker.example.com を 2 段階 (まず target IP, 次に attacker IP)
- ACAO check が短期 TTL の中で別 IP に解決される可能性
```

**成功条件**: 通常 GET で ACAO reflect されるが OPTIONS で reject されない (or 逆)。
**尽きたら**: refuted_with_all_tiers。

## Tier Priority Rules

- **no_acao_for_attacker_origin (r1)** → Tier 2 (subdomain regex weakness)
- **credentials_false_or_missing (r2)** → exfil 不可、severity 下げて refuted
- **sensitive_data_only_unauth (r3)** → public endpoint、refuted
- **subdomain_regex_weakness (i1)** → Tier 2
- **null_origin_privileged (i2)** → Tier 3 を直接 (`Origin: null` PoC)
- **preflight_only_succeeds (i3)** → Tier 4 (method 切り替え)

## メモ

- 必ず認証 cookie / Authorization 付きで再現すること (unauth では PII 出ない)
- ブラウザは `ACAO: *` + credentials を rejct するため、wildcard reflect は exfil 不能
- `Origin: null` は data: URI や sandboxed iframe からの exploit を要する → PoC は HTML
