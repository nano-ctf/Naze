---
type: saml
severity_cap: critical
description: SAML 2.0 認証バイパス (XSW / signature stripping / comment injection / unsigned assertion) の機械的判定基準。
---

# SAML Oracle

## 適用範囲

- XML Signature Wrapping (XSW1-8 variants)
- Signature stripping (`SignedInfo` 削除受理)
- Comment injection (`user@example.com<!---->.attacker.com` で email 比較バイパス)
- Unsigned assertion 受理 (Assertion 全体に署名なし)
- Audience / Issuer / Conditions の missing 受理
- Replay (期限切れ assertion / 過去の valid assertion 再利用)
- KeyInfo 改竄 (attacker key を埋め込み)

## 前提データ (test_result.json)

```json
{
  "endpoint": "https://target.example.com/saml/acs",
  "victim_assertion_b64": "PD94bWwg...",
  "decoded_victim": {
    "issuer": "https://idp.example.com",
    "name_id": "victim@example.com",
    "audience": "https://target.example.com",
    "conditions": {"not_before": "2026-04-29T00:00:00Z", "not_on_or_after": "2026-04-29T01:00:00Z"},
    "signature_valid": true
  },
  "baseline_login": {
    "request": {"method": "POST", "url": "/saml/acs", "body": {"SAMLResponse": "<base64 victim assertion>"}},
    "response": {"status": 302, "set_cookie": "session=<victim_session>"}
  },
  "xsw_probe": {
    "description": "XSW1: 署名済み assertion を envelop し attacker assertion を sibling に追加",
    "modified_b64": "PD94bWwg...",
    "response": {"status": 302, "set_cookie": "session=<attacker_or_victim>"}
  },
  "sig_strip_probe": {
    "description": "<ds:Signature> 要素を削除した assertion",
    "modified_b64": "PD94bWwg...",
    "response": {"status": 302, "set_cookie": "session=..."}
  },
  "comment_inject_probe": {
    "description": "NameID を <NameID>attacker@a.com<!---->.victim.com</NameID> に改竄",
    "modified_b64": "PD94bWwg...",
    "response": {"status": 302, "set_cookie": "session=...", "logged_in_as": "attacker@a.com"}
  },
  "kid_swap_probe": {
    "description": "署名鍵を attacker 自身の証明書に差し替え + 全 assertion を attacker 鍵で再署名",
    "modified_b64": "PD94bWwg...",
    "response": {"status": 302, "set_cookie": "session=<victim>"}
  },
  "expired_replay_probe": {
    "description": "1時間前の expired assertion を再投入",
    "modified_b64": "<original expired victim assertion>",
    "response": {"status": 302}
  },
  "audience_skip_probe": {
    "description": "<Audience> を別 SP の URL に書き換える",
    "modified_b64": "PD94bWwg...",
    "response": {"status": 302}
  },
  "control_invalid_user": {
    "description": "明らかに invalid な user (no idp record) で認証",
    "response": {"status": 401, "body": "user not found"}
  }
}
```

## required_signals (Category 別、いずれか 1 つで confirmed)

### Category A: XSW (XML Signature Wrapping)

#### signal-A1: xsw_attacker_identity_accepted
- **evaluator**: `json_path` + `header_grep`
- **criterion**:
  - `xsw_probe.response.status IN [200, 302]`
  - AND `set_cookie` を使って `/api/me` を取得すると attacker の identity (sibling 化した attacker assertion) として認証されている
  - AND attacker の email/sub と一致する body
- **false_positive_guards**:
  - `control_invalid_user` が 401 を返す (= identity 検証は機能している)
  - victim の original assertion が `baseline_login` で正常に動作する

### Category B: Signature Stripping

#### signal-B1: unsigned_assertion_accepted
- **evaluator**: `http_status`
- **criterion**:
  - `sig_strip_probe.response.status IN [200, 302]`
  - AND set_cookie が発行され `/api/me` で victim として認証される
  - AND request body の assertion には `<ds:Signature>` 要素がない
- **false_positive_guards**:
  - 本来の signed assertion (baseline) が同 endpoint で受理されること (= endpoint 動作確認)
  - 完全に空の `SAMLResponse=""` だと 400 が返る (= 形式チェックは生きている)

### Category C: Comment Injection (NameID alias)

#### signal-C1: comment_truncates_name_id
- **evaluator**: `json_path`
- **criterion**:
  - `comment_inject_probe.response.logged_in_as == "attacker@a.com"` (左半分のみ採用された)
  - AND signature は victim email 全体 (`attacker@a.com.victim.com`) で valid
  - AND victim email 全体 (`...victim.com`) は実在 victim に紐付くアカウント
- **false_positive_guards**:
  - server が `attacker@a.com` を新規ユーザとして登録するのではなく、既存 victim account に session を発行している
  - 同様の comment なし NameID では認証拒否される

### Category D: KeyInfo Swap (attacker-signed)

#### signal-D1: attacker_keyinfo_accepted
- **evaluator**: `http_status`
- **criterion**:
  - `kid_swap_probe.response.status IN [200, 302]`
  - AND attacker 鍵で署名された assertion (`<KeyInfo>` に attacker cert を埋め込み) が受理される
  - AND verifier が IdP の trusted keystore ではなく assertion 内の `<KeyInfo>` を信用
- **false_positive_guards**:
  - 同 attacker 鍵で署名した assertion を `<KeyInfo>` を空 (= IdP keystore に fallback) で送信すると拒否される

### Category E: Replay (expired)

#### signal-E1: expired_assertion_accepted
- **evaluator**: `http_status`
- **criterion**:
  - `expired_replay_probe.response.status IN [200, 302]`
  - AND assertion の `Conditions.NotOnOrAfter` が現在時刻より過去
- **false_positive_guards**:
  - clock skew tolerance を超えた expiration (例: 24h 以上前)
  - `control_invalid_user` が 401 (= validation 機能している)

### Category F: Audience / Issuer Skip

#### signal-F1: audience_mismatch_accepted
- **evaluator**: `http_status`
- **criterion**:
  - `audience_skip_probe.response.status IN [200, 302]`
  - AND `<Audience>` が target SP と異なる URL (例: 別 SP の Entity ID)
- **意味**: assertion を別 SP 向けのものから再利用可能 → SP confusion attack

## refutation_signals

### signal-r1: signature_validation_strict
- **criterion**: 全 probe (XSW / sig_strip / kid_swap) が status 401/403 + body に `Invalid SAML signature|signature verification failed`

### signal-r2: name_id_canonicalized
- **criterion**: comment_inject_probe で server が NameID 全体 (`attacker@a.com.victim.com`) を採用 OR comment を strip して `attackerexample.com` 等に正規化

### signal-r3: expiration_enforced
- **criterion**: expired_replay_probe.response.status IN [401, 403] AND body に `assertion expired|notOnOrAfter`

### signal-r4: audience_strict_match
- **criterion**: audience_skip_probe.response.status IN [401, 403] AND body に `Audience mismatch`

### signal-r5: keyinfo_ignored
- **criterion**: kid_swap_probe で attacker 鍵を使った全 variant が拒否される (verifier が IdP keystore のみ信用)

## inconclusive_signals

### signal-i1: xsw_partial_acceptance
- **criterion**: XSW probe で session は発行されるが victim identity (XSW 前と同じ) のまま → wrapping は成功しているが sibling assertion は無視
- **推奨 refine**: XSW2-8 variants を順次試行 (sibling 配置位置を変える)

### signal-i2: comment_filtered_but_not_canonicalized
- **criterion**: comment_inject_probe で `attacker@a.com<!---->.victim.com` の comment 部分が削除されるが NameID 抽出ロジックは依然として右側を見る
- **推奨 refine**: tier 3 — 別の XML char (CDATA, entity, namespace prefix) で NameID を分割

### signal-i3: replay_within_window
- **criterion**: expired_replay_probe で 5分以内の "expired" は受理されるが 24h 前は拒否
- **推奨 refine**: skew window を測定し PoC に時間制約として記載

### signal-i4: kid_swap_partial
- **criterion**: kid swap で signature 検証は通るが authentication step で UnknownIssuer エラー
- **推奨 refine**: `<Issuer>` も attacker 自身に書き換え + IdP metadata fetch を triggering

## PoC 生成ヒント

| Category | PoC コア要素 |
|----------|------------|
| A: XSW | python `lxml` で SignedInfo を保ったまま attacker assertion を sibling に挿入 (SAMLRaider Burp ext 推奨) |
| B: sig strip | XML から `<ds:Signature>...</ds:Signature>` を完全に削除して base64 再エンコード |
| C: comment | NameID 内に `<!---->` を埋め込み、SignedInfo digest が一致するように XML canonicalization 注意 |
| D: keyinfo | attacker 自身の x509 cert を生成し全 assertion を attacker 鍵で再署名、`<KeyInfo>` に cert 埋込 |
| E: replay | 過去の victim 認証 (テスト環境) の assertion を保存し、期限切れ後に再送 |
| F: audience | `<Audience>` を別 SP (例: `https://attacker-sp.com`) に書き換え、再署名なしで送信 |

PoC スクリプトは Python の `python3-saml` または `xmlsec` を依存に使う。SAMLRaider (Burp extension) は手動再現に最適。

## メトリクス記録

```json
{
  "oracle_metrics": {
    "by_vuln_type": {
      "saml": {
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

`auth-tester` で SAML SSO 検出時:
1. baseline (正規 victim assertion) で session 取得確認
2. Category B (sig strip) → 最も検出容易
3. Category A (XSW) → 主要攻撃面
4. Category E (replay) → operational ミス検出
5. Category C/D/F → 環境依存、relevance 高い場合のみ

各 probe 間に IdP からの新 assertion を再取得 (clock skew / nonce 影響回避)。
