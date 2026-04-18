---
description: Mythos 流の「動作する PoC + 再現手順」自動生成スキル。confirmed 仮説から curl/Python/Burp/README の 4 形式を出力。
---

# Bug Bounty PoC Generation Skill (pt-poc)

## トリガー条件

- `pt-oracle` が `verdict: confirmed` を返した直後 (自動起動)
- `/test` または `/report` コマンド内で finding 確定時
- 手動呼び出し: 「PoC 作成」「proof of concept」「再現スクリプト」という言葉

## 目的

Mythos が **first-attempt で動作する exploit** を 83% 生成できる所以は、確認した脆弱性に対して即座に再現可能な PoC を出力するから。pt-poc はこれを bb-hunter に実装する:

- 報告書に**そのまま貼り付けられる** PoC を生成
- 3 形式 + README で受け手の環境に合わせて選択可能
  - `poc.sh` — 最小 curl (誰でも実行可)
  - `poc.py` — Python (条件分岐・OOB 待機・timing 測定に強い)
  - `burp.xml` — Burp Suite Repeater インポート形式
  - `README.md` — 再現手順 + evidence + 修正提案

## 出力先

```
workspace/programs/<domain>/findings/<FIND-ID>/
├── poc/
│   ├── poc.sh
│   ├── poc.py
│   ├── burp.xml
│   └── README.md
├── evidence/
│   ├── oracle_result.json
│   ├── baseline_response.html
│   └── payload_response.html
└── metadata.json
```

## ワークフロー

```
confirmed 仮説 + oracle_result.json
      ↓
pt-poc が references/poc_templates/<vuln_type>_poc.md を読み込み
      ↓
placeholder ({TARGET_HOST}, {PAYLOAD}, {CANARY} 等) を仮説データで置換
      ↓
4 ファイル (poc.sh, poc.py, burp.xml, README.md) を生成
      ↓
findings/<FIND-ID>/poc/ に書き出し
      ↓
findings.json と仮説 JSON に poc_generated_at を記録
```

## 呼び出し方

```bash
bash "$PROJECT_ROOT/scripts/poc/generate_poc.sh" \
  --hypothesis-id HYP-001 \
  --vuln-type idor \
  --oracle-result /path/to/oracle_result.json \
  --domain example.com \
  --finding-id FIND-042
```

## Placeholder 置換ルール

| Placeholder | ソース |
|-------------|--------|
| `{TITLE}` | hypothesis.title |
| `{VULN_TYPE}` | hypothesis.type |
| `{TARGET_HOST}` | hypothesis.target.host |
| `{ENDPOINT}` | hypothesis.target.endpoint (path params 保持) |
| `{METHOD}` | hypothesis.target.method |
| `{SEVERITY}` | oracle_result.severity_estimate or hypothesis.severity_estimate |
| `{PAYLOAD}` | 最後に confirmed した refinement iteration の payload_used |
| `{URL_ENCODED_PAYLOAD}` | URL-encoded version of {PAYLOAD} |
| `{CANARY}` | test_result.canary_token or auto-generated |
| `{OOB_SESSION}` | test_result.oob.interactsh_session |
| `{EVIDENCE_EXCERPT}` | oracle_result.matched_signals を 5 行以内に要約 |
| `{TIMESTAMP}` | 現在時刻 (ISO-8601) |
| `{VICTIM_USER_ID}`, `{ATTACKER_USER_ID}`, `{VICTIM_TOKEN}`, `{ATTACKER_TOKEN}` | 報告時に受け手が埋める placeholder (そのまま残す) |
| `{LEAKED_FIELDS}` | IDOR の場合、response body から検出された sensitive field 名 |

## 責任ある開示のルール

生成される PoC には以下を **埋め込まない**:
- 実際の本番 victim のトークン/Cookie (placeholder のみ)
- PII データ (email, SSN, 完全な ID) → redacted 推奨
- 攻撃者側の IP / サーバ情報
- 内部 URL の完全な情報 (OOB session は fresh なものに差し替え前提)

README には必ず以下を含める:
- 「Responsible Disclosure」notice
- Suggested Fix section (具体的な修正提案)

## メトリクス

```json
{
  "poc_metrics": {
    "total_generated": 12,
    "by_vuln_type": {
      "idor": 4,
      "xss": 3,
      "ssrf": 2,
      ...
    },
    "first_attempt_poc_rate": 0.67,
    "last_updated": "..."
  }
}
```

`first_attempt_poc_rate` = (refinement iteration 1 で confirmed された仮説 / confirmed 総数) → Mythos の 83% 相当値をトラッキング。

## 参照ファイル

- `references/poc_templates/README.md` — スキーマ
- `references/poc_templates/<vuln_type>_poc.md` — vuln type 毎テンプレ
- `scripts/poc/generate_poc.sh` — 生成エントリ
- `scripts/poc/placeholder_resolver.py` — placeholder 置換ロジック
