---
description: 発見をコンプライアンスフレームワークにマッピング
allowed-tools: Bash, Read, Write, Glob, Agent
---

# /compliance コマンド

発見された脆弱性をコンプライアンスフレームワークにマッピングし、ギャップ分析レポートを生成します。

## 使用方法

```
/compliance <engagement_id> [--framework <framework_name>]
```

- framework: OWASP-TOP10 | PCI-DSS | NIST-800-53 | SOC2 | all (default: engagement.jsonのcompliance_frameworks)

## 実行手順

1. エンゲージメント情報からターゲットフレームワークを特定
2. 全発見を収集
3. compliance-agent を起動して各フレームワークにマッピング
4. ギャップ分析結果を `workspace/engagements/<id>/compliance/` に保存
5. サマリーを表示

## 変数定義

```bash
ARGS=($ARGUMENTS)
ENGAGEMENT_ID="${ARGS[0]:-}"
FRAMEWORK="${ARGS[2]:-all}"  # --framework の後の値
ENGAGEMENT_DIR="workspace/engagements/$ENGAGEMENT_ID"
```

## エージェント起動

compliance-agent に以下を渡して起動:
- engagement_id
- target framework(s)
- findings.json パス

## 出力形式

### サマリー表示

```
Compliance Mapping: ENG-001
━━━━━━━━━━━━━━━━━━━━━━━━━━
Framework        | Pass | Partial | Fail | Not Tested
─────────────────|──────|─────────|──────|───────────
OWASP Top 10     |  6   |    1    |   3  |     0
PCI-DSS v4.0     | 15   |    3    |   5  |     2
NIST 800-53      | 20   |    5    |   8  |    12
━━━━━━━━━━━━━━━━━━━━━━━━━━
```

詳細はJSON形式で `compliance/` ディレクトリに保存。
