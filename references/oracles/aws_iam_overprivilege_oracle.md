---
type: aws_iam_overprivilege
severity_cap: critical
description: AWS IAM 過剰権限 (信頼ポリシーの誤設定 / privilege escalation 経路) の機械的判定基準
---

# AWS IAM Overprivilege Oracle

## 前提データ

`infra-tester-agent` は `scripts/recon/cloud/aws_enum.sh` の IAM 列挙
(roles, policies, users) と、`aws sts assume-role` / `aws iam simulate-principal-policy`
の試行結果をまとめる:

```json
{
  "principal_under_test": {
    "arn": "arn:aws:iam::111111111111:user/test-account",
    "account_id": "111111111111",
    "is_external": false
  },
  "iam_inventory": {
    "roles_inspected": 42,
    "trust_policy_findings": [
      {
        "role_arn": "arn:aws:iam::111111111111:role/legacy-deploy",
        "principal_type": "AWS",
        "trusted_principal": "*",
        "external_id_required": false,
        "mfa_required": false
      }
    ],
    "managed_policy_findings": [
      {
        "role_arn": "arn:aws:iam::111111111111:role/data-pipeline",
        "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"
      }
    ],
    "privesc_paths": [
      {
        "from_principal": "arn:aws:iam::111111111111:user/test-account",
        "to_principal": "arn:aws:iam::111111111111:role/admin",
        "edge_action": "iam:PassRole + lambda:CreateFunction",
        "tool": "PMapper"
      }
    ]
  },
  "assume_attempt": {
    "executed": true,
    "from_principal_arn": "arn:aws:iam::111111111111:user/test-account",
    "target_role_arn": "arn:aws:iam::111111111111:role/legacy-deploy",
    "external_id_used": null,
    "succeeded": true,
    "credentials_obtained": true,
    "validated_action": "sts:GetCallerIdentity",
    "validated_action_succeeded": true
  },
  "control": {
    "non_trusted_role_assume_failed": true
  }
}
```

`assume_attempt.executed` が false の場合は `inconclusive` 止まり (静的監査のみ)。

## required_signals

**Mythos 原則**: 静的監査だけでは confirmed としない。signal-b (実 assume +
validated action) が必須。signal-a, signal-c は corroborating context として
severity / 経路情報に使う。

### signal-a (corroborating): trust_policy_allows_unintended_principal
- **evaluator**: `json_path`
- **criterion**:
  - `len(iam_inventory.trust_policy_findings) >= 1` AND 少なくとも 1 つで:
    - `trusted_principal == "*"` OR `trusted_principal` が外部アカウント (account_id ≠ `principal_under_test.account_id`)
    - AND `external_id_required == false`
    - AND `mfa_required == false`
- **false_positive_guards**:
  - `Condition` 句に `aws:SourceArn` 等の追加制約がない (静的監査側で確認)

### signal-b (required): assume_role_succeeds_for_unintended_principal
- **evaluator**: `json_path`
- **criterion**:
  - `assume_attempt.executed == true` AND `assume_attempt.succeeded == true`
  - AND `assume_attempt.credentials_obtained == true`
  - AND `assume_attempt.validated_action_succeeded == true`
- **false_positive_guards**:
  - `from_principal_arn` がテスト用低特権で、対象 role が高特権 (Administrator 等) を持つ
  - control.non_trusted_role_assume_failed == true (信頼設定されていない role への assume が失敗していること)

### signal-c (corroborating): privesc_path_exists_and_executable
- **evaluator**: `json_path`
- **criterion**:
  - `len(iam_inventory.privesc_paths) >= 1`
  - AND 少なくとも 1 経路で `from_principal == principal_under_test.arn`
  - AND `assume_attempt.succeeded == true` でその経路の最初のホップが実証されている
- **false_positive_guards**:
  - `tool` が `PMapper` または `CloudFox` の機械的解析結果

## refutation_signals

### signal-r1: trust_policies_strict
- **evaluator**: `json_path`
- **criterion**: `iam_inventory.trust_policy_findings == []` AND `iam_inventory.privesc_paths == []`
- **意味**: 静的監査で過剰信頼が検出されない

### signal-r2: external_id_or_mfa_blocks_assume
- **evaluator**: `json_path`
- **criterion**: `assume_attempt.executed == true` AND `assume_attempt.succeeded == false` AND signal-a で external_id/mfa が要求される設定
- **意味**: 条件付き信頼ポリシーで防御されている

### signal-r3: scp_blocks_action
- **evaluator**: `body_grep`
- **criterion**: `assume_attempt` のエラーメッセージに `explicit deny in a service control policy` を含む
- **意味**: Organizations SCP で阻止 (root account でも overrides 不可)

## inconclusive_signals

### signal-i1: static_finding_no_assume_attempt
- **criterion**: signal-a true、`assume_attempt.executed == false`
- **推奨 refine**: `aws sts assume-role --role-arn <target> --role-session-name bb-hunter-test`

### signal-i2: assume_succeeds_no_meaningful_action
- **criterion**: `assume_attempt.succeeded == true` だが取得 credentials で何もできない (sts:GetCallerIdentity しか通らない)
- **推奨 refine**: `aws iam simulate-principal-policy` で対象 role の effective policy を列挙し、impactful action を選択して試行

### signal-i3: cross_account_pivot_required
- **criterion**: 1 ホップで privesc 不可だが多段 assume で到達可能
- **推奨 refine**: PMapper の `query` で多段経路を探索し、各 hop を順次実証

## PoC 生成ヒント

confirmed の場合:
- 列挙: `aws iam list-roles | jq '.Roles[] | select(.AssumeRolePolicyDocument | tojson | contains("\"*\""))'`
- 経路解析: `pmapper graph --account <id> create && pmapper query "preset privesc <principal>"`
- 実証: `aws sts assume-role --role-arn <target> --role-session-name bb-hunter-test`
- 影響: 低特権 → Administrator 昇格、データ全件アクセス、cross-account pivot
- 修復: 信頼ポリシーの principal を絞る、`aws:SourceArn` / `sts:ExternalId` / MFA 条件を必須化、`iam:PassRole` を resource constraint で絞る、SCP で sts:AssumeRole 制限
