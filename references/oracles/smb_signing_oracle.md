---
type: smb_signing
severity_cap: high
description: SMB Signing 不在 (relay 攻撃前提) の機械的判定基準
---

# SMB Signing Oracle

Infra/AD 系の oracle は HTTP probe ではなく、`scripts/infra/smb_signing_check.sh`
が出力する JSON と、relay 試行の結果 (`scripts/ad/coerce_check.sh` または
`netexec smb -L --gen-relay-list`) を入力に取る。

## 前提データ

tester agent (`infra-tester-agent`) は `test_result.json` に以下を含める:

```json
{
  "smb_scan": {
    "target": "10.0.0.10",
    "port_445_open": true,
    "signing_status": "not_required",
    "raw_output": "Message signing enabled but not required"
  },
  "relay_attempt": {
    "executed": true,
    "tool": "ntlmrelayx",
    "relay_target": "10.0.0.10",
    "coercion_source": "10.0.0.20",
    "auth_received": true,
    "auth_relayed": true,
    "post_relay_action": "smb_share_listing",
    "post_relay_succeeded": true,
    "evidence_path": "workspace/.../relay_attempt.log"
  },
  "control": {
    "signed_target": "10.0.0.30",
    "signed_target_signing_status": "required",
    "relay_to_signed_failed": true
  }
}
```

`relay_attempt.executed=false` の場合 (受動スキャンのみ) は `inconclusive` 止まりとする。

## required_signals (全て true で confirmed)

### signal-a: signing_not_required
- **evaluator**: `json_path`
- **criterion**: `smb_scan.signing_status IN ["not_required", "disabled"]` AND `smb_scan.port_445_open == true`
- **false_positive_guards**:
  - `raw_output` が空文字でないこと (スキャン失敗の誤判定回避)

### signal-b: relay_authentication_succeeded
- **evaluator**: `json_path`
- **criterion**: `relay_attempt.auth_relayed == true` AND `relay_attempt.post_relay_succeeded == true`
- **false_positive_guards**:
  - `relay_attempt.executed == true` (実際に試行したことの保証)
  - `relay_attempt.tool` が ntlmrelayx / impacket-ntlmrelayx / netexec のいずれか

## refutation_signals (いずれか true で refuted)

### signal-r1: signing_required
- **evaluator**: `json_path`
- **criterion**: `smb_scan.signing_status == "required"`
- **意味**: SMB signing が強制されており relay 不可

### signal-r2: relay_rejected_by_target
- **evaluator**: `json_path`
- **criterion**: `relay_attempt.executed == true` AND `relay_attempt.auth_relayed == false`
- **意味**: 認証を受け取ったが relay 先で拒否された (signing/EPA/SMB protections)

### signal-r3: control_target_relay_failed
- **evaluator**: `json_path`
- **criterion**: `control.relay_to_signed_failed == false`
- **意味**: signing required な control 先にも relay 成功した = 環境異常 (FP)

## inconclusive_signals (refine へ)

### signal-i1: scan_only_no_relay_attempt
- **criterion**: `relay_attempt.executed == false`
- **推奨 refine**: `petitpotam` / `printerbug` / `coerce_plus` で coercion を試行して relay へ

### signal-i2: coercion_failed
- **criterion**: `relay_attempt.auth_received == false`
- **推奨 refine**: 別の coercion 経路 (PrinterBug, DFSCoerce, MS-FSRVP) を試す

## PoC 生成ヒント

confirmed の場合、以下を PoC に含める:
- `nmap --script smb2-security-mode -p 445 <target>` の出力
- relay listener: `ntlmrelayx.py -tf relay_targets.txt -smb2support`
- coercion: `coercer coerce -u <user> -p <pwd> -d <domain> -l <listener_ip> -t <victim_dc>`
- 結果: 共有一覧またはコマンド実行ログ
- 影響: 認証情報を持つユーザの権限で任意 SMB アクションが実行可能
