---
type: kerberoast
severity_cap: high
description: Kerberoasting (SPN を持つアカウントの TGS をオフライン解析) の機械的判定基準
---

# Kerberoasting Oracle

## 前提データ

`infra-tester-agent` は `scripts/recon/ad/kerberos_check.sh` および
`impacket-GetUserSPNs` の出力を集約し、test_result.json を以下構造で出す:

```json
{
  "spn_enumeration": {
    "domain": "corp.example.com",
    "dc_ip": "10.0.0.10",
    "as_authenticated_user": "low_priv@corp.example.com",
    "spn_accounts": [
      {
        "sam_account_name": "svc_sql",
        "service_principal_names": ["MSSQLSvc/db01.corp.example.com:1433"],
        "memberOf": ["CN=Domain Admins,..."],
        "pwdLastSet": "2018-03-15T00:00:00Z",
        "useraccountcontrol_kerberos_preauth": true
      }
    ]
  },
  "tgs_request": {
    "executed": true,
    "tool": "GetUserSPNs.py",
    "tgs_obtained": [
      {
        "sam_account_name": "svc_sql",
        "ticket_hash": "$krb5tgs$23$*svc_sql$corp.example.com$...",
        "etype": 23
      }
    ]
  },
  "offline_crack": {
    "executed": true,
    "tool": "hashcat",
    "wordlist": "rockyou.txt",
    "rules": "best64.rule",
    "duration_s": 1820,
    "cracked": [
      {"sam_account_name": "svc_sql", "plaintext_redacted": "Sp****!2018"}
    ]
  },
  "control": {
    "non_spn_account_tgs_failed": true
  }
}
```

`offline_crack.executed=false` の場合 (TGS 取得まで止め) は `inconclusive` 止まり。

## required_signals (全て true で confirmed)

### signal-a: account_has_spn
- **evaluator**: `json_path`
- **criterion**: `len(spn_enumeration.spn_accounts) >= 1`
- **false_positive_guards**:
  - 各 SPN アカウントで `service_principal_names` が空配列でないこと

### signal-b: tgs_obtained
- **evaluator**: `json_path`
- **criterion**: `len(tgs_request.tgs_obtained) >= 1` AND `tgs_request.executed == true`
- **false_positive_guards**:
  - `ticket_hash` が `$krb5tgs$` で始まる正規フォーマット
  - `etype` が 23 (RC4-HMAC) または 17/18 (AES) のいずれか
  - 23 (RC4) を最優先で扱う (オフライン crack 速度が桁違い)

### signal-c: offline_crack_succeeds
- **evaluator**: `json_path`
- **criterion**: `len(offline_crack.cracked) >= 1` AND `offline_crack.executed == true`
- **false_positive_guards**:
  - `plaintext_redacted` が空でないこと
  - `duration_s` が極端に短い (<1s) 場合は誤判定の疑い (テストハッシュ流用) → 別 wordlist で再試行

## refutation_signals

### signal-r1: no_spn_in_domain
- **evaluator**: `json_path`
- **criterion**: `len(spn_enumeration.spn_accounts) == 0`
- **意味**: kerberoastable なアカウントが存在しない

### signal-r2: aes_only_strong_password
- **evaluator**: `json_path`
- **criterion**: 全 SPN アカウントの `etype IN [17, 18]` AND `offline_crack.executed == true` AND `offline_crack.cracked == []` AND `duration_s >= 3600`
- **意味**: AES 暗号 + 強力なパスワードで実質クラック不能 (継続予算なし)

### signal-r3: pre_auth_disabled_only
- **evaluator**: `json_path`
- **criterion**: 全 SPN アカウントが service account ではなく機械アカウント (`$` 終端) のみ
- **意味**: 機械アカウントのパスワードはランダム + 30 日ローテートで現実的にクラック不能

## inconclusive_signals

### signal-i1: tgs_obtained_not_yet_cracked
- **criterion**: signal-b 達成、`offline_crack.executed == false`
- **推奨 refine**: hashcat -m 13100 -a 0 (RC4) または -m 19700 (AES) で wordlist 追加投入

### signal-i2: rc4_disabled_only_aes_left
- **criterion**: 全 ticket が AES (etype 17/18)
- **推奨 refine**: 既知パスワード spray (Season + Year, CompanyName + 数字) を試行

### signal-i3: low_priv_account_only
- **criterion**: クラック成功したが対象が `Domain Users` のみで privesc に使えない
- **推奨 refine**: `bloodhound` 経由で同アカウント所有のリソースから lateral movement 経路探索

## PoC 生成ヒント

confirmed の場合:
- 列挙: `GetUserSPNs.py -dc-ip <dc> <domain>/<low_priv_user>:<password> -request`
- ハッシュ抽出例 (redacted): `$krb5tgs$23$*svc_sql$corp.example.com$MSSQLSvc/db01...`
- crack: `hashcat -m 13100 -a 0 hashes.txt rockyou.txt -r best64.rule`
- 影響: SPN アカウントのパスワード平文取得 → 当該サービスへの直接認証、特権あれば DA 昇格
- 修復: SPN アカウントを 25 文字以上のランダム長へ、AES のみを許可、可能なら gMSA へ移行
