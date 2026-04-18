# workspace/ — ローカル実行結果の保存先

このディレクトリには bb-hunter の実行結果 (recon データ, hypothesis, findings, PoC 等) が保存されます。

## ⚠️ このディレクトリは公開されません

`workspace/` 配下は `.gitignore` により **全て除外** されています。理由:

1. **実ターゲットの recon データ** を含む (subdomain, endpoint, JS secret 等)
2. **確認済み脆弱性の詳細と PoC** を含む (Bug Bounty プログラムの責任ある開示に反する可能性)
3. **Session token / cookie** を含む可能性がある
4. **顧客/契約固有のスコープ情報** を含む (`engagement.json` の RoE 等)

これらを public repo に push すると、以下のリスクがあります:
- Bug Bounty プラットフォーム (HackerOne, Intigriti, Bugcrowd 等) の開示規約違反
- ターゲット組織の法的権利侵害
- GDPR / 個人情報保護法 違反の可能性
- 未公開脆弱性の漏洩 (他攻撃者による悪用)

## ディレクトリ構造

```
workspace/
├── README.md                           # このファイル (公開対象)
├── config/                             # ランタイム設定
│   ├── scope.json                      # 現在のスコープ (実プログラム情報を含むため非公開)
│   ├── rate_limits.json
│   └── notification.json
│
├── programs/<domain>/                  # Bug Bounty / 外部ターゲット別の結果
│   ├── assets.json
│   ├── recon/                          # 偵察結果
│   ├── discovery/                      # Web コンテンツ発見
│   ├── hypotheses/                     # 仮説
│   ├── test_results/                   # Oracle 結果
│   ├── refinement/                     # Refine loop 中間データ
│   ├── findings/<FIND-ID>/             # 確定 finding + poc/ + evidence/
│   └── findings.json
│
├── engagements/<engagement_id>/        # 契約型 (internal / cloud / full_scope)
│   ├── engagement.json                 # RoE + スコープ + prohibited_actions
│   ├── recon/
│   ├── post-exploit/
│   ├── compliance/
│   ├── findings/
│   └── findings.json
│
├── metrics/
│   └── hypothesis_accuracy.json        # 全メトリクス (精度キャリブレーション用)
│
├── sessions/                           # HTTP session / cookie (非公開)
└── logs/                               # 実行ログ (非公開)
```

## 新規セットアップ時

`workspace/` は初回実行時に各コマンドが自動作成します。手動で事前準備する必要はありません。
サニタイズされたサンプルデータは [`examples/`](../examples/) を参照してください。

## 自分の作業データを共有したい場合

- **一般的な知見 (攻撃パターン, アーキタイプ)**: PR で `references/` に追加
- **精度メトリクスの集約結果**: サニタイズして `docs/` または blog 記事等で公開
- **実ターゲット固有の findings**: 絶対に本 repo へ PR しない (プラットフォームの開示フローに従う)
