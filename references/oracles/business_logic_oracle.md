---
type: business_logic
severity_cap: high
description: ビジネスロジック欠陥 (workflow skip / state mutation / value constraint violation) の機械的判定基準。
  Mythos 流 crash oracle を business logic に拡張: 状態が「期待される不変条件」を破ったかを boolean で判定する。
---

# Business Logic Oracle

## 適用範囲

- workflow step skip / out-of-order step (例: 認証スキップで支払成立)
- value constraint violation (例: 負数注文、0 円購入、上限超過)
- state mutation race (1 度しか起こせない state 遷移を 2 回起こせる) — race condition と被る部分は `race_oracle` を優先
- privilege drift (操作中に権限が変わる、ロール昇格)
- discount stacking (排他のはずの coupon が積み重なる)

## 前提データ (test_result.json)

```json
{
  "baseline_state": {
    "description": "テスト前のリソース状態 (credits, balance, order_status, role 等)",
    "snapshot": {"credits": 100, "balance": 0, "orders_count": 0, "role": "user"}
  },
  "workflow_probe": {
    "description": "ステップ skip / 順序入れ替えを試みる",
    "expected_steps": ["cart_add", "address_set", "payment_authorize", "checkout"],
    "executed_steps": ["cart_add", "checkout"],
    "request_log": [
      {"step": "cart_add", "method": "POST", "url": "/api/cart/add", "status": 200},
      {"step": "checkout", "method": "POST", "url": "/api/checkout", "status": 200, "body": {"order_id": "O-123"}}
    ]
  },
  "value_probe": {
    "description": "境界値 / 不正値を投入",
    "request": {"method": "POST", "url": "/api/orders", "body": {"qty": -5, "price": 0}},
    "response": {"status": 200, "body": {"order_id": "O-124", "total": 0}}
  },
  "stacking_probe": {
    "description": "排他のはずの coupon を複数同時適用",
    "request": {"method": "POST", "url": "/api/cart/coupons", "body": {"coupons": ["WELCOME10", "VIP20", "FLASH50"]}},
    "response": {"status": 200, "body": {"discount_total": 80}}
  },
  "post_state": {
    "description": "テスト後のリソース状態",
    "snapshot": {"credits": 100, "balance": -50, "orders_count": 2, "role": "user"}
  },
  "control_baseline": {
    "description": "正規 workflow を完走した場合の expected post_state (テスト前計測)",
    "expected_snapshot": {"credits": 100, "balance": 0, "orders_count": 1, "role": "user"}
  }
}
```

tester は **必ず** `baseline_state` と `post_state` を取得すること (state diff を取れないと verdict 不可)。

## required_signals (全て true で confirmed)

### signal-a: invariant_violated
- **evaluator**: `json_path`
- **criterion**: post_state が control_baseline の `expected_snapshot` と異なる **かつ** その差分が「正当な操作では発生し得ない」値域
  - 例 1: `balance` が負数になる (`post_state.balance < 0` AND business rule で禁止)
  - 例 2: `orders_count` が `executed_steps` の数を超える
  - 例 3: discount_total が cart_total の `> 100%`
- **false_positive_guards**:
  - control_baseline が test 直前に同じ条件で計測されていること (古い snapshot を使わない)
  - control_baseline と post_state は同じ user/account の view から取得していること

### signal-b: server_accepted_invalid_input
- **evaluator**: `http_status` + `json_path`
- **criterion**: 不正値投入 (`value_probe`) に対し:
  - `value_probe.response.status IN [200, 201]`
  - AND response body が成功フィールド (`order_id`, `success: true` 等) を含む
- **false_positive_guards**:
  - 同じ endpoint への正常値リクエストが先行していて 200 を返している (endpoint 自体は live)
  - 不正値が server-side 検証ロジックによって「サニタイズ後 valid」になっていない (raw body をそのまま返さない場合は次の signal で確認)

### signal-c: state_change_persisted
- **evaluator**: `json_path`
- **criterion**: 不正値投入後、別リクエスト (`GET /api/cart` など) で投入値が永続化されている
  - 例: `qty=-5` が persisted されて応答に現れる
- **false_positive_guards**:
  - 永続化確認は **別セッション** で行う (キャッシュ反映のみではない)
  - 5 秒待ってからの取得 (eventual consistency 対策)

## refutation_signals (いずれか true で refuted)

### signal-r1: server_rejects_invalid_input
- **evaluator**: `http_status`
- **criterion**: `value_probe.response.status IN [400, 422]` AND body に validation error message
- **意味**: 入力検証が機能している

### signal-r2: idempotency_or_workflow_lock
- **evaluator**: `body_grep`
- **criterion**: workflow skip 試行に対し response に `workflow_state_invalid|step_required|missing_prerequisite` 系メッセージ AND status 4xx

### signal-r3: post_state_unchanged
- **evaluator**: `json_path`
- **criterion**: `post_state.snapshot == control_baseline.expected_snapshot` (unchanged) かつ抜け目のない workflow が完了
- **意味**: server が rollback / decline した

### signal-r4: coupon_exclusivity_enforced
- **evaluator**: `json_path`
- **criterion**: `stacking_probe.response.body.discount_total` が単一 coupon 適用と同等
- **意味**: 排他制御が機能している

## inconclusive_signals (refine へ)

### signal-i1: response_500_or_timeout
- **criterion**: `value_probe.response.status IN [500, 502, 503, 504]`
- **推奨 refine**: tier 2 — encoding 変化 (negative number → string `"-5"`, scientific `1e-308`, hex `0xFFFFFFFF`)

### signal-i2: state_change_partial
- **criterion**: post_state の一部 field のみが変化、他は control と同じ
- **推奨 refine**: 関連エンドポイントを連鎖実行 (カート→決済→確定 を変則順序で)

### signal-i3: workflow_step_skipped_but_no_persist
- **criterion**: skip した step に対する response が 200 だが post_state に変化なし (server 側で silent drop)
- **推奨 refine**: tier 3 — explicit state validation 失敗を狙う (header に `X-Step-Validated: true` を偽造、order_id を別ユーザーから流用)

### signal-i4: partial_currency_underflow
- **criterion**: `post_state.balance` が負だが小さい (rounding error 範囲)
- **推奨 refine**: 大きな negative qty / 連続実行で蓄積させる

## PoC 生成ヒント

confirmed 時の PoC に含めるべき要素:

1. **baseline_state の取得手順** — `curl -H "Auth..." /api/me/snapshot > before.json`
2. **不正操作のリクエスト sequence** — 数回繰り返し成立するパターン
3. **post_state の差分 diff** — `diff <(jq -S . before.json) <(jq -S . after.json)`
4. **business impact 計算** — credits 損失額 / 不正注文額 / role 昇格
5. **mitigation 推奨** — server-side validation, state machine enforcement, idempotency key, transactional consistency

## メトリクス記録

```json
{
  "oracle_metrics": {
    "by_vuln_type": {
      "business_logic": {
        "oracle_applied": 0,
        "confirmed": 0,
        "refuted": 0,
        "inconclusive": 0,
        "false_positive_guards_rejected": 0
      }
    }
  }
}
```

## tester 連携メモ

tester (advanced-tester) は最低限以下の probe を取得すること:
- `baseline_state.snapshot` (テスト前)
- `workflow_probe` (step skip 試行)
- `value_probe` (境界値)
- `stacking_probe` (排他制御 challenge)
- `post_state.snapshot` (テスト後)
- `control_baseline.expected_snapshot` (正規 workflow 結果)

これらが揃わない場合 oracle は `inconclusive` を返す (false positive 防止)。
