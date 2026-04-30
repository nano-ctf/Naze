# Crash Oracle References

Mythos の「Address Sanitizer = perfect crash oracle」原則を Web pentest に適用したもの。
**LLM の主観判定を排除**し、**機械的に評価可能な boolean 基準**で仮説の verdict を確定する。

## なぜ Oracle が重要か

Mythos が Cybench 100% / PoC first-attempt 83% を達成できたのは ASan のような「構造的に false positive を出さない oracle」を使っているから。
bb-hunter の Web pentest でも同じ厳格さを適用することで:
- LLM の hallucination による false positive を構造的に排除
- 仮説の confirmed/refuted 判定が再現可能 (決定論的)
- tester agent 間で判定基準のブレがなくなる

## Oracle スキーマ

各 oracle ファイル (`<vuln_type>_oracle.md`) は以下の構造を持つ:

```yaml
---
type: idor | sqli | xss | ssrf | ssti | race_condition | auth_bypass | lfi | rce | open_redirect | prompt_injection | cors | cache_poison | http_smuggling
severity_cap: critical | high | medium | low
required_signals:
  - signal_id: unique identifier
    evaluator: http_status | body_grep | header_grep | timing_delta | oob_callback | response_hash_diff | json_path | dom_sink
    criterion: 厳格な boolean 判定式
    false_positive_guards: 追加の排除条件
refutation_signals:
  - signal_id: secure behavior marker
    evaluator: ...
    criterion: ...
inconclusive_signals:
  - signal_id: needs further testing
    evaluator: ...
    criterion: ...
---
```

## 3 値判定

すべての oracle は **3 値** の verdict を返す:

| verdict | 意味 | 後続アクション |
|---------|------|---------------|
| `confirmed` | required_signals が **全て** true かつ refutation_signals が **全て** false | PoC 生成へ |
| `refuted` | refutation_signals の **いずれか** が true | 防御あり、bypass 仮説へ |
| `inconclusive` | required も refutation も決定的でない | pt-refine で payload を進化させて再試行 |

**重要な原則**: "confirmed" に 1 つでも曖昧さがあれば必ず `inconclusive` とする (false positive を出すより refine に回す)。

## False Positive Guards

各 signal には必ず `false_positive_guards` を付ける。例:
- 反射 XSS: canary が **実行コンテキストで reflect** しているか (HTML body の単なるテキストだけでなく `<script>` や属性値に)
- SQLi timing: `sleep(5)` の **差分が 4-7 秒の範囲**、かつ同一エンドポイントへの control リクエストが 1 秒未満
- SSRF: OOB callback が **仮説送信から 60 秒以内** に届き、**本番環境のホストからの DNS lookup でない** こと

## Evaluator 種別

| evaluator | 評価方法 | 実装 |
|-----------|---------|------|
| `http_status` | HTTP ステータスコードの等値/範囲判定 | `oracle_runner.py: http_status()` |
| `body_grep` | レスポンスボディの正規表現マッチ | `oracle_runner.py: body_grep()` |
| `header_grep` | レスポンスヘッダーの正規表現マッチ | `oracle_runner.py: header_grep()` |
| `timing_delta` | baseline とのタイミング差 (ms) | `oracle_runner.py: timing_delta()` |
| `oob_callback` | Interactsh への callback 着信 | `oracle_runner.py: oob_callback()` |
| `response_hash_diff` | レスポンスハッシュの A/B 差異 | `oracle_runner.py: response_hash_diff()` |
| `json_path` | JSON フィールドの値検査 | `oracle_runner.py: json_path()` |
| `dom_sink` | JS での sink 到達性 (DOM parse + static trace) | `oracle_runner.py: dom_sink()` |

すべての evaluator は `scripts/oracles/oracle_runner.py` に実装され、`apply_oracle.sh` から呼び出される。

## 一覧 (vuln type × oracle ファイル)

### Web

| vuln type | oracle ファイル | crash oracle の核 |
|-----------|----------------|------------------|
| IDOR | `idor_oracle.md` | 他ユーザ固有フィールドの leak |
| SQLi | `sqli_oracle.md` | timing delta + DB error signature |
| XSS | `xss_oracle.md` | canary 反射 × 実行コンテキスト |
| SSRF | `ssrf_oracle.md` | OOB callback + timing guard |
| SSTI | `ssti_oracle.md` | 算術式の評価結果 OR timing OOB |
| Race Condition | `race_oracle.md` | N 並列で N+1 成功 |
| Auth Bypass | `auth_bypass_oracle.md` | protected リソースの status 遷移 |
| LFI | `lfi_oracle.md` | 既知ファイルシグネチャの抽出 |
| RCE | `rce_oracle.md` | command output + OOB |
| Open Redirect | `open_redirect_oracle.md` | Location ヘッダーのホスト変化 |
| Prompt Injection | `prompt_injection_oracle.md` | system prompt leak + 権限外操作の成功 |
| CORS | `cors_oracle.md` | 任意 Origin の Access-Control-Allow-Origin + credentials |
| Cache Poisoning | `cache_poison_oracle.md` | キャッシュヘッダー + 汚染レスポンスの第三者への返却 |

### Infra / AD / Cloud

| vuln type | oracle ファイル | crash oracle の核 |
|-----------|----------------|------------------|
| SMB Signing | `smb_signing_oracle.md` | signing not_required + 実際の relay 成功 |
| Kerberoasting | `kerberoast_oracle.md` | $krb5tgs$ 形式の TGS 取得 + offline crack 成功 |
| ADCS ESC1 | `adcs_esc1_oracle.md` | 任意 SAN で証明書発行 + PKINIT で TGT/NT hash 取得 |
| S3 Public Bucket | `s3_public_bucket_oracle.md` | 匿名 ListBucketResult / GET / PUT 成功 |
| AWS IAM Overprivilege | `aws_iam_overprivilege_oracle.md` | 過剰信頼ポリシー + 実 assume-role + impactful action |

これら Infra/AD/Cloud oracle は `infra-tester-agent` が `scripts/infra/`, `scripts/ad/`,
`scripts/recon/cloud/` の出力を `test_result.json` に集約してから `pt-oracle` で評価する。

## 使い方 (tester agent 側)

```bash
# 仮説 HYP-001 に対して、1 回のテスト結果を oracle に投げる
bash scripts/oracles/apply_oracle.sh \
  --hypothesis-id HYP-001 \
  --vuln-type idor \
  --test-result /tmp/test_result.json

# 返り値: verdict + matched_signals + evidence
# → confirmed なら pt-poc へ
# → refuted なら bypass 仮説生成へ
# → inconclusive なら pt-refine へ
```
