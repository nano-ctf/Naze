---
description: 修復済み脆弱性のリテスト（修復検証）
allowed-tools: Bash, Read, Write, Glob, Agent
---

# /retest コマンド

修復済みの脆弱性に対して元のテストケースを再実行し、修復を検証します。

## 使用方法

```
/retest <engagement_id> [--finding <finding_id>]
```

- finding_id省略時: remediation_status が "retest_pending" の全発見を対象

## 実行手順

1. 対象発見を特定（指定IDまたはretest_pending状態の全件）
2. 各発見の元テスト手順を取得
3. テストを再実行
4. エビデンスを `evidence/<finding_id>/retest/` に保存
5. 結果を比較（修復前 vs 修復後）
6. findings.json の retest_result を更新 (passed/failed)
7. 差分レポートを生成

## 変数定義

```bash
ARGS=($ARGUMENTS)
ENGAGEMENT_ID="${ARGS[0]:-}"
FINDING_ID=""
# --finding オプションの解析
for i in "${!ARGS[@]}"; do
  if [[ "${ARGS[$i]}" == "--finding" ]]; then
    FINDING_ID="${ARGS[$((i+1))]:-}"
  fi
done
ENGAGEMENT_DIR="workspace/engagements/$ENGAGEMENT_ID"
```

## リテストフロー

```bash
# 1. 対象発見の取得
bash scripts/tracker/retest_manager.sh list "$ENGAGEMENT_ID"

# 2. 各発見のリテスト
bash scripts/tracker/retest_manager.sh execute "$ENGAGEMENT_ID" "$FINDING_ID"

# 3. 結果サマリー
bash scripts/tracker/retest_manager.sh summary "$ENGAGEMENT_ID"
```

## 出力形式

```
Retest Results: ENG-001
━━━━━━━━━━━━━━━━━━━━━━━━━━
Finding  | Original Severity | Retest Result | Status
─────────|────────────────---|───────────────|─────────
FIND-001 | Critical          | PASSED ✓      | verified_fixed
FIND-003 | High              | FAILED ✗      | retest_pending
FIND-005 | Medium            | PASSED ✓      | verified_fixed
━━━━━━━━━━━━━━━━━━━━━━━━━━
Total: 3 retested | 2 passed | 1 failed
```

## 注意事項

- リテスト前に修復が完了していることをクライアントに確認
- リテスト用のエビデンスは別ディレクトリ（retest/）に保存
- 修復が不十分な場合、元のFindingを "retest_pending" に戻す
