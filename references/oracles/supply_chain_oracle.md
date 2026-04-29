---
type: supply_chain
severity_cap: critical
description: Supply chain 攻撃 (dependency confusion / typosquatting / abandoned package / leaked CI tokens) の機械的判定基準。
---

# Supply Chain Oracle

## 適用範囲

- **A**: Dependency confusion — 内部 package と同名の public package を attacker が公開
- **B**: Typosquatting — `requets`, `lodahs`, `expresss` 等の typo package
- **C**: Abandoned package takeover — maintainer 不在の package を attacker が乗っ取り
- **D**: Leaked CI / build secrets — `.github/workflows`, `Dockerfile`, `package.json` 等で expose
- **E**: Subresource integrity 不在 — CDN 経由 script に SRI なし、CDN 改竄に弱い
- **F**: Unpinned dependency — `^x.y.z` で minor/patch 自動取得、攻撃者が悪意 patch を release

## 前提データ (test_result.json)

```json
{
  "target_host": "target.example.com",
  "exposed_manifest_probe": {
    "description": "package manifest が公開されているか",
    "endpoints_tested": ["/package.json", "/composer.json", "/Gemfile.lock", "/requirements.txt", "/yarn.lock", "/.npmrc"],
    "found": [
      {"endpoint": "/package.json", "status": 200, "body": "{\"name\":\"target-app\",\"dependencies\":{\"@target/internal-utils\":\"^1.0.0\",\"requets\":\"^2.0.0\",\"lodash\":\"^4.0.0\"}}"}
    ]
  },
  "internal_packages_extracted": [
    {"name": "@target/internal-utils", "version": "^1.0.0"},
    {"name": "@target/auth-helper", "version": "1.2.3"}
  ],
  "public_registry_check": {
    "description": "internal package 名で public npm/PyPI/RubyGems を検索",
    "checked": [
      {"name": "@target/internal-utils", "registry": "npm", "exists_publicly": false, "claim_window_open": true},
      {"name": "@target/auth-helper", "registry": "npm", "exists_publicly": true, "publisher": "unknown_attacker", "version": "99.99.99", "publish_date": "2026-04-28"}
    ]
  },
  "typosquat_check": {
    "description": "Levenshtein 距離 1-2 の suspicious package",
    "candidates": [
      {"actual": "requests", "in_manifest": "requets", "distance": 1, "registry_exists": true, "downloads_last_week": 50, "publisher": "untrusted_user"},
      {"actual": "lodash", "in_manifest": "lodahs", "distance": 1, "registry_exists": true, "publisher": "another_unknown"}
    ]
  },
  "abandoned_check": {
    "description": "manifest 内 package が abandoned status",
    "checked": [
      {"name": "old-popular-lib", "last_publish": "2018-03-15", "maintainer_emails": ["bouncing@dead-domain.com"]}
    ]
  },
  "ci_secrets_probe": {
    "description": "GitHub workflows / Dockerfile に secret patterns",
    "endpoints_tested": ["/.github/workflows/deploy.yml", "/Dockerfile", "/docker-compose.yml", "/.gitlab-ci.yml"],
    "found_secrets": [
      {"file": "/.github/workflows/deploy.yml", "pattern": "AWS_ACCESS_KEY_ID", "value_excerpt": "AKIA...EXAMPLE"}
    ]
  },
  "sri_check_probe": {
    "description": "HTML response 内の <script src=https://cdn.*> に integrity attr が無い",
    "page_url": "/",
    "external_scripts": [
      {"src": "https://cdn.jsdelivr.net/npm/some-pkg@2.5.0/dist/some.min.js", "integrity_present": false},
      {"src": "https://cdn.example.com/internal-script.js", "integrity_present": false, "host_owned_by_target": false}
    ]
  },
  "unpinned_deps": {
    "description": "manifest 内で `^` `~` `*` `latest` 指定の dep 数",
    "total_deps": 42,
    "unpinned_count": 28,
    "pinned_to_specific_commit_or_hash": 0
  }
}
```

## required_signals (Category 別、いずれか 1 つで confirmed)

### Category A: Dependency Confusion

#### signal-A1: claimable_internal_package
- **evaluator**: `json_path`
- **criterion**:
  - `public_registry_check.checked[*]` に `exists_publicly == false AND claim_window_open == true` のエントリがある
  - AND name が `@<scope>/...` の scoped package、または targeted org の internal namespace
  - AND manifest 内で `^` 指定 (= public registry に新 version 出ると自動取得)
- **false_positive_guards**:
  - 同名 package が他 registry (PyPI / RubyGems) で既に占有されていないこと
  - target org が namespace を public registry で予約済みでないこと (npm scope ownership 確認)

#### signal-A2: malicious_version_already_published
- **evaluator**: `json_path`
- **criterion**:
  - `public_registry_check.checked[*]` に `exists_publicly == true` AND `publisher` が target org と関係ない unknown account
  - AND `version` が manifest の dep 範囲 (`^1.0.0` なら `1.x.x`) に hit する high version (e.g. `1.99.99`)
  - AND publish_date が最近 (< 90 days)
- **意味**: 既に attacker が同名 package を public に publish 済 → 次 npm install で取り込まれる

### Category B: Typosquatting

#### signal-B1: typosquat_in_use
- **evaluator**: `json_path`
- **criterion**:
  - `typosquat_check.candidates[*]` に `distance <= 2 AND registry_exists == true AND publisher == untrusted_user` がある
  - AND in_manifest の package が actual の正規 package と Levenshtein 距離 1-2
  - AND in_manifest 名の downloads_last_week がオリジナルより極端に少ない (< 1% of original)
- **false_positive_guards**:
  - oprhan downloads (CI bot のみ) でないこと: 過去 30 日で 10+ unique downloaders
  - in_manifest 名が typo ではなく fork (例: `lodash-es`) でないことを名前パターンで判定

### Category C: Abandoned Package Takeover Risk

#### signal-C1: abandoned_with_takeover_window
- **evaluator**: `json_path`
- **criterion**:
  - `abandoned_check.checked[*].last_publish` が 24+ months 前
  - AND maintainer の primary email が dead domain (DNS lookup で NXDOMAIN) もしくは bouncing
  - AND package が依然として download される (hijack 価値あり)
- **false_positive_guards**:
  - `npm view <pkg> maintainers` で maintainer email を verify
  - dead-domain は MX record 不在 + bounce response ($SUBJ test send) で確証

### Category D: Leaked CI / Build Secrets

#### signal-D1: ci_secret_pattern_match
- **evaluator**: `body_grep`
- **criterion**:
  - `ci_secrets_probe.found_secrets[*]` に AWS / GCP / Slack / GitHub PAT pattern hit
  - AND endpoint status 200 (publicly accessible)
- **false_positive_guards**:
  - secret value が placeholder / example でない (`AKIAEXAMPLE`, `AAAA1234` 等を除外)
  - 実際に validate (boto3 STS, GitHub `gh auth status` 等)

### Category E: Missing SRI on External Scripts

#### signal-E1: third_party_script_no_sri
- **evaluator**: `json_path`
- **criterion**:
  - `sri_check_probe.external_scripts[*]` に `integrity_present == false AND host_owned_by_target == false` がある
  - AND domain が CDN (jsdelivr/unpkg/cdnjs) または third-party (analytics, ads)
- **false_positive_guards**:
  - script が target 自身の host (`https://target.example.com/...`) でない
  - script タグに `nonce`, `crossorigin="anonymous"` で integrity 代替が無いこと

### Category F: Unpinned Dependencies (advisory)

#### signal-F1: unpinned_critical_deps
- **evaluator**: `json_path`
- **criterion**:
  - `unpinned_deps.unpinned_count / unpinned_deps.total_deps > 0.5`
  - AND `pinned_to_specific_commit_or_hash == 0`
- **意味**: dep の自動 patch 取得 + lockfile 不在で Category A/B/C 全部の リスクを増幅

## refutation_signals

### signal-r1: scope_ownership_verified
- **criterion**: target org が npm scope (`@target`) を所有 (`npm view @target/anything`) → dep confusion 不可

### signal-r2: registry_pinning
- **criterion**: `.npmrc` に `registry=https://internal.npm.target.com/` AND `package-lock.json` が integrity hash で pinned

### signal-r3: typosquat_actually_legit
- **criterion**: `requets` / `lodahs` 等の名前が実は target org が所有する fork or alias (`npm view <pkg> author`)

### signal-r4: abandoned_taken_over_by_legit
- **criterion**: abandoned package の latest version が target 自身 or trusted maintainer によって fork され継続

### signal-r5: secrets_in_response_are_examples
- **criterion**: `AKIAEXAMPLE`, `xxxxx`, `<your-key-here>` などの placeholder で valid key ではない

## inconclusive_signals

### signal-i1: scope_partially_owned
- **criterion**: target org が `@target/x` は所有しているが `@target/y` (manifest 内別 dep) は不明
- **推奨 refine**: 各 internal package について個別 ownership を npm view で verify

### signal-i2: typosquat_unconfirmed_publisher
- **criterion**: typo package の publisher が "unknown" だが malicious 確証なし
- **推奨 refine**: package の install script / postinstall を取得して静的解析 (`tar -xzf <pkg>.tgz && cat package/postinstall.js`)

### signal-i3: abandoned_but_no_obvious_takeover
- **criterion**: maintainer email が valid で active だが publish していない
- **推奨 refine**: maintainer の social media / GitHub activity を確認、自然死か aware かを判定

### signal-i4: cdn_script_pinned_by_version
- **criterion**: SRI なしだが script src が specific version (`v2.5.0`)、CDN が immutable
- **推奨 refine**: CDN の immutability policy (jsdelivr-immutable等) を確認、history で同 URL の content がいつでも改竄可能か検証

## PoC 生成ヒント

| Category | PoC コア要素 |
|----------|------------|
| A: dep confusion | npm に同名 placeholder package を 0.0.1 で publish (実害なし、postinstall で attacker server に call back のみ。実証で十分、悪意 payload は禁止) |
| B: typosquat | 既存 typosquat package の static 解析 (postinstall script の挙動 + ネットワーク call) |
| C: abandoned | maintainer email recovery 可否 (DNS の MX, ownership transfer 可能性の調査) |
| D: leaked secrets | 抽出された AKIA を `aws sts get-caller-identity` で valid 確認 (実権限を悪用しない) |
| E: SRI 不在 | curl で CDN response の sha256 を取得 → 同 src の sha256 を別タイミングで再取得 → mismatch しないことだけ verify (CDN 改竄実証はしない) |
| F: unpinned | manifest scan で `^` count 出力、CVE database (`npm audit` / `pip-audit`) と照合 |

PoC は**実害を出さない reconnaissance level に留める**。dependency confusion の actual exploit (内部 build server で attacker package が install される確認) は target 組織の同意必須。

## メトリクス記録

```json
{
  "oracle_metrics": {
    "by_vuln_type": {
      "supply_chain": {
        "oracle_applied": 0,
        "confirmed_by_category": {"A":0,"B":0,"C":0,"D":0,"E":0,"F":0},
        "refuted": 0,
        "inconclusive": 0
      }
    }
  }
}
```

## tester 連携メモ

`advanced-tester` (supply-chain-tester に分離可能) は順序:
1. exposed manifest scan (Category A/B/C/F の前提)
2. internal package list の抽出 → public registry check (Category A)
3. typo distance 計算 → suspicious publisher 確認 (Category B)
4. last_publish age + maintainer email validate (Category C)
5. CI workflows / Dockerfile / .env scan with gitleaks/trufflehog (Category D)
6. HTML パース → external script SRI チェック (Category E)
7. `^` count + audit (Category F)

責任ある開示: dep confusion は組織の build pipeline に直接影響するため、disclose チャネル (security@target.com 等) を事前確認。
