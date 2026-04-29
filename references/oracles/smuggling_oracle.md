---
type: smuggling
severity_cap: critical
description: HTTP Request Smuggling (CL.TE / TE.CL / TE.TE / H2.CL / H2.TE) の機械的判定基準。
  Mythos 流 crash oracle で frontend と backend の parsing disagreement を boolean 判定する。
---

# HTTP Request Smuggling Oracle

## 適用範囲

- **CL.TE**: frontend が Content-Length を信用し backend が Transfer-Encoding を優先
- **TE.CL**: frontend が Transfer-Encoding、backend が Content-Length
- **TE.TE**: 両者 TE を読むが obfuscation で frontend を欺く
- **H2.CL**: HTTP/2 → HTTP/1.1 downgrade で CL を smuggle
- **H2.TE**: 同 downgrade で TE を smuggle
- **Cl.0 / Te.0**: H2 from/to nginx h2c stripping

## 前提データ (test_result.json)

tester は以下の probe を取得すること:

```json
{
  "endpoint": "https://target.example.com/",
  "frontend_arch": "cloudflare|akamai|nginx|haproxy|alb|unknown",
  "baseline": {
    "request": "GET / HTTP/1.1\r\nHost: target.example.com\r\n\r\n",
    "response": {"status": 200, "body": "...", "headers": {}}
  },
  "cl_te_probe": {
    "description": "CL says 6 (just G), TE chunked says 0 (terminator) + smuggled GET",
    "request_raw": "POST / HTTP/1.1\r\nHost: target.example.com\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG",
    "response": {"status": 200, "elapsed_ms": 50},
    "follow_up": {
      "description": "次の通常リクエストが smuggled G を prefix として受け取るか",
      "request_raw": "GET / HTTP/1.1\r\nHost: target.example.com\r\n\r\n",
      "response": {"status": 404, "body": "GGET / not found"}
    }
  },
  "te_cl_probe": {
    "description": "TE chunked says 5c+SMUGGLED, CL says 4 → frontend reads 4 bytes",
    "request_raw": "POST / HTTP/1.1\r\nHost: target.example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n5c\r\nGPOST / HTTP/1.1\r\nHost: target.example.com\r\n\r\n",
    "response": {"status": 200, "elapsed_ms": 5500, "timeout_observed": true}
  },
  "te_te_probe": {
    "description": "obfuscated TE で frontend が CL に fallback、backend は TE を読む",
    "request_raw": "POST / HTTP/1.1\r\nHost: target.example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: x\r\n\r\n5c\r\nGPOST...",
    "response": {"status": 200, "elapsed_ms": 5500}
  },
  "h2_cl_probe": {
    "description": "HTTP/2 で content-length pseudo header を smuggle",
    "request_h2_pseudo": {":method": "POST", ":path": "/", "content-length": "0"},
    "request_h2_body": "GET /admin HTTP/1.1\r\nHost: target.example.com\r\n\r\n",
    "response": {"status": 200, "back_response_admin": true}
  },
  "victim_request": {
    "description": "smuggle 後に他ユーザのリクエストを観測 (cookie / Authorization の hijack)",
    "captured_headers": {"Cookie": "session=victim_session_xyz"}
  }
}
```

## required_signals (カテゴリ別、いずれか 1 つで confirmed)

### Category A: CL.TE confirmed

#### signal-A1: cl_te_smuggle_observed
- **evaluator**: `body_grep` + `http_status`
- **criterion**:
  - `cl_te_probe.follow_up.response.status IN [400, 404, 405]`
  - AND `cl_te_probe.follow_up.response.body` に prefix された smuggled prefix (`G`, `GG`, `GET` 等) が見える、OR `Method Not Allowed` エラーで smuggled byte が混入したことを示す
- **false_positive_guards**:
  - baseline (smuggle なし) GET / が status 200 で応答する (= endpoint 自体は live)
  - 同 prefix を URL に直接含む通常リクエスト `GET /G HTTP/1.1` が同じ 404 を返さない (= 偶然のマッチではない)

### Category B: TE.CL confirmed

#### signal-B1: te_cl_timeout_indicates_smuggle
- **evaluator**: `timing_delta`
- **criterion**:
  - `te_cl_probe.response.elapsed_ms > 5000`
  - AND `te_cl_probe.response.timeout_observed == true`
  - AND baseline の elapsed_ms < 200ms
- **false_positive_guards**:
  - 同 endpoint が普段 5s+ で応答していない (baseline で確認)
  - frontend type が確認済み (cloudflare 等の特定 LB が誤検知傾向にないことを確認)

### Category C: TE.TE (header obfuscation)

#### signal-C1: te_te_obfuscation_accepted
- **evaluator**: `timing_delta`
- **criterion**:
  - `te_te_probe.response.elapsed_ms > 5000` (TE.CL と同じ症状)
  - AND obfuscated TE header (`Transfer-Encoding: x`, `Transfer_Encoding: chunked`, `Transfer-Encoding : chunked`) を frontend が無視している (= response は 200/timeout)
- **false_positive_guards**:
  - obfuscated header なしの probe (baseline TE) では timeout が出ない

### Category D: H2.CL / H2.TE (downgrade)

#### signal-D1: h2_downgrade_smuggle_observed
- **evaluator**: `json_path` + `body_grep`
- **criterion**:
  - HTTP/2 で `:method=POST :path=/ content-length:0` を送り body に smuggled `GET /admin` を含める
  - response に `/admin` の content (`admin` panel HTML / `admin only` メッセージ) が含まれる
  - OR 通常 user では到達不可能な resource の応答が返る
- **false_positive_guards**:
  - 通常の HTTP/1.1 で `GET /admin` を試して 401/403 を確認 (admin endpoint が gate されている)
  - smuggled なしの H2 リクエストが `/` を返す

### Category E: Victim request hijack

#### signal-E1: cross_user_header_captured
- **evaluator**: `header_grep`
- **criterion**: smuggle 後の自身の応答に他ユーザの `Cookie:`, `Authorization:`, `X-Csrf-Token:` 等が含まれる
- **意味**: smuggling で別ユーザのリクエストを prefix 化して読み取った
- **false_positive_guards**:
  - 取得した header value が自身の session と異なる
  - test 環境の victim account を意図的にリクエストさせている (race for proof)

## refutation_signals (いずれか true で refuted)

### signal-r1: frontend_normalizes_headers
- **criterion**: `cl_te_probe.response.status IN [400]` AND body に `Bad Request: ambiguous Content-Length and Transfer-Encoding` 系メッセージ
- **意味**: frontend が ambiguous header を正しく拒否

### signal-r2: te_chunked_fully_consumed
- **criterion**: TE.CL probe で smuggled prefix が **次の** 通常リクエストに混入しない (follow_up が 200 で正常応答)

### signal-r3: h2_downgrade_disabled
- **criterion**: H2.CL probe で response が 400 (`Bad Request: invalid HTTP/2 to 1.1 conversion`)、または backend が pure H2 で downgrade しない

### signal-r4: idempotent_after_smuggle
- **criterion**: 全 probe (CL.TE / TE.CL / TE.TE / H2.CL) 後に通常リクエストが完全に正常応答 (副作用ゼロ)

## inconclusive_signals

### signal-i1: timing_marginal
- **criterion**: elapsed_ms が 1500-4000ms (timeout には至らないが baseline より明確に遅い)
- **推奨 refine**: tier 2 — Content-Length と chunked サイズの差を増やして timing をクリアにする

### signal-i2: response_500_on_smuggle
- **criterion**: probe の response が 500 (server がリクエストパースで落ちている)
- **推奨 refine**: tier 2 — chunk size 表記を変える (大文字 `5C` vs 小文字 `5c`、leading zero `05c` 等)

### signal-i3: prefix_visible_but_no_status_change
- **criterion**: smuggled prefix が follow_up に見えるが status は同じ → 別 user request 経由の hijack には至っていない
- **推奨 refine**: tier 3 — 完全な smuggled request を組み立てて response queuing を狙う

### signal-i4: h2_partial_downgrade
- **criterion**: H2 downgrade probe で部分的成功 (content-length pseudo は通るが body smuggle は不発)
- **推奨 refine**: pseudo header を `transfer-encoding` に切り替える、`X-Forwarded-*` 系 header smuggling を試す

## PoC 生成ヒント

confirmed Category 別:

| Category | PoC コア要素 |
|----------|------------|
| A: CL.TE | python script で生 socket → CL=6 + TE chunked=0 で smuggled `G` を後段に prefix |
| B: TE.CL | smuggle 後に 5s 待って timeout 確認、baseline timing 計測 |
| C: TE.TE | obfuscated TE header を 4-5 variants 列挙し受理されるものを特定 |
| D: H2.CL/TE | nghttp2 / httpx HTTP/2 で smuggle 構築 |
| E: hijack | 別 attacker session で normal request を rotate 連発し他ユーザ header キャプチャを実証 |

PoC は **必ず副作用を最小化**する。本番 endpoint で smuggling は他ユーザに影響を及ぼすため:
- 測定はステージング / dedicated test endpoint のみ
- 本番では `/health`, `/robots.txt` 等の影響軽微な path で実証
- victim hijack PoC は test 環境で attacker 自身を victim として扱う (cross-user 証明はステージングで)

## メトリクス記録

```json
{
  "oracle_metrics": {
    "by_vuln_type": {
      "smuggling": {
        "oracle_applied": 0,
        "confirmed_by_category": {"A":0,"B":0,"C":0,"D":0,"E":0},
        "refuted": 0,
        "inconclusive": 0
      }
    }
  }
}
```

## tester 連携メモ

`advanced-tester` (将来 `smuggling-tester` 分離可能) は順序:
1. baseline (HTTP/1.1 GET) で endpoint 動作確認
2. CL.TE probe → A 判定
3. timeout 出ない場合 TE.CL → B 判定
4. timeout 出ない場合 TE.TE 各 obfuscation variant → C 判定
5. H2 サポートあれば H2.CL/TE → D 判定
6. confirmed 後、victim hijack 実証 (E) は test env のみ

各 probe 後は **必ず 30s 待って** 後続リクエストへの影響をフラッシュする (response queuing 蓄積防止)。
