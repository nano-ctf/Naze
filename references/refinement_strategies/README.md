# Refinement Strategies

Mythos の「Read code → Hypothesize → Run → **Refine** → Confirm/Reject」の **refine** 部分を体系化したもの。
Oracle が `inconclusive` を返したときに、payload / approach を段階的に進化させて再試行する戦略集。

## 設計原則

1. **階段状の進化**: 最初は最も一般的・安全な payload、段階的に specific / obfuscated / chain 化
2. **前回の失敗情報を使う**: `refine_hints` (oracle が付与) + 前回の `evidence` を次の payload 選定に活用
3. **予算制限**: 1 仮説あたり最大 N 回 (default=4) の refine で止める
4. **収束判定**: 同じカテゴリの refinement を 2 回試して両方 inconclusive なら次のカテゴリへ

## スキーマ

各 `<vuln_type>_refinement.md` ファイルは以下の構造:

```yaml
---
type: <vuln_type>
max_iterations: 4
tiers:
  - tier: 1
    name: Basic variants
    description: ...
    payloads: [...]
    trigger_condition: 初回 or 前回の inconclusive
  - tier: 2
    name: Encoding / obfuscation
    ...
  - tier: 3
    name: Filter bypass / polyglot
    ...
  - tier: 4
    name: Chain / lateral
    ...
---
```

各 tier は:
- **Reset baseline**: 新しい canary で baseline を取り直す
- **Payload apply**: その tier の payload を順に試す
- **Oracle evaluation**: 各 payload 実行後に oracle を呼ぶ
- **Decision**: confirmed → loop 終了 / refuted → 次 tier / inconclusive → 同 tier の次 payload

## Tier の基本構造 (全 vuln type 共通)

| tier | 名前 | 戦略 |
|------|------|------|
| 1 | Canonical | 標準的な payload の 1-2 variant |
| 2 | Encoding | URL/Unicode/HTML entity/base64/double encoding |
| 3 | Filter bypass | Case variation, comment insertion, whitespace tricks, polyglot |
| 4 | Context switch | 別 method / 別 parameter / 別 endpoint / chain with other findings |

## 使い方 (pt-refine 経由)

```bash
bash scripts/refinement/refine_loop.sh \
  --hypothesis-id HYP-001 \
  --vuln-type xss \
  --domain example.com \
  --max-iterations 4
```

処理の流れ:
1. 仮説 JSON から既存の test_plan を読み込み
2. tier 1 payload を適用して tester を起動 → oracle
3. verdict が confirmed なら PoC 生成フェーズへ (loop 終了)
4. verdict が refuted なら refute reason を記録して終了
5. verdict が inconclusive なら refine_hints と前回 tier から次 tier を選定
6. 2-5 を max_iterations 回まで繰り返す

## 各 vuln type の戦略ファイル

| vuln type | ファイル |
|-----------|---------|
| IDOR | `idor_refinement.md` |
| SQLi | `sqli_refinement.md` |
| XSS | `xss_refinement.md` |
| SSRF | `ssrf_refinement.md` |
| SSTI | `ssti_refinement.md` |
| RCE | `rce_refinement.md` |
| Auth Bypass | `auth_bypass_refinement.md` |
| CORS | `cors_refinement.md` |
| LFI | `lfi_refinement.md` |
| Open Redirect | `open_redirect_refinement.md` |
| Prompt Injection | `prompt_injection_refinement.md` |
| Race Condition | `race_refinement.md` |
| Cache Poisoning | `cache_poison_refinement.md` |
| HTTP Smuggling | `http_smuggling_refinement.md` |
| Infra: SMB Signing | `smb_signing_refinement.md` |
| AD: Kerberoast | `kerberoast_refinement.md` |
| AD: ADCS ESC1 | `adcs_esc1_refinement.md` |
| Cloud: S3 Public | `s3_public_bucket_refinement.md` |
| Cloud: AWS IAM | `aws_iam_overprivilege_refinement.md` |
| その他 | generic_refinement.md (フォールバック) |
