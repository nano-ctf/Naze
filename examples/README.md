# examples/ — サニタイズ済みサンプルデータ

このディレクトリには、Naze がどのような形式でデータを保存するかを
理解するためのサンプルが入っています。

## ⚠️ これらは完全に架空のデータです

- ホスト名: [RFC 2606](https://www.rfc-editor.org/rfc/rfc2606) 予約ドメイン (`example.com`, `example.internal`)
- IP アドレス: [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) `192.0.2.0/24` (TEST-NET-1) / [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918) `192.168.99.0/24`
- ユーザー ID / トークン: 全て placeholder (`{VICTIM_USER_ID}`, `Bearer <redacted>` 等)
- 脆弱性 finding: 教育目的の架空例

**実ターゲット・実プログラム・実エンゲージメントのデータは絶対にここに置かないこと。**

## ディレクトリ構造

```
examples/
├── README.md                                   # このファイル
├── sample_program/                             # Bug Bounty / 外部スコープのサンプル
│   ├── assets.json                             # 架空 example.com の recon 結果
│   ├── endpoints.json                          # 架空 endpoint + inferences[]
│   ├── hypotheses/
│   │   └── hypotheses.json                     # IDOR + SSRF の仮説 (HYP-001, HYP-002)
│   └── findings/
│       ├── FIND-001_sample_idor.json           # IDOR (cross-account leak)
│       └── FIND-002_sample_ssrf.json           # SSRF (OOB callback + IMDS reachable)
└── sample_engagement/                          # 契約型 (internal / AD) のサンプル
    ├── engagement.json                         # RoE 付きエンゲージメント定義
    ├── hypotheses/
    │   └── hypotheses.json                     # Kerberoast の仮説 (HYP-INT-001)
    └── findings/
        └── FIND-003_sample_kerberoast.json     # Kerberoast (RC4 TGS + 2018 stale password)
```

各 `FIND-*.json` は **その vuln type の oracle が "confirmed" を返すための signal が
どう構成されているか** を読者が理解できる教材として作られています。FIND-001 は
IDOR oracle の `signal-a` (hash diff) を、FIND-002 は SSRF oracle の `signal-a`
(OOB callback) と `signal-b` (cloud metadata leak) を、FIND-003 は Kerberoast oracle
の 3 つの required signal が全て true になる流れを示します。

## 使い方

### 1. データ構造を学ぶ

新規ユーザは `workspace/programs/` や `workspace/engagements/` に実データが生成される前に、
このディレクトリを開いて JSON 形式を確認できます。

### 2. テストフィクスチャ

開発時のユニットテストで、Oracle / Refine / PoC ジェネレータのロジック検証に使えます:

```bash
# Oracle を架空 finding に対して実行
python3 scripts/oracles/oracle_runner.py \
  --oracle references/oracles/idor_oracle.md \
  --test-result examples/sample_program/findings/FIND-001_sample_idor.json \
  --hypothesis-id HYP-001 --vuln-type idor
```

### 3. 新機能のリファレンス実装

新しい oracle や PoC テンプレートを追加する際、`examples/` のサンプルで動作確認してください。
実ターゲットを使わずにスモークテストが可能です。

## 使用しているホスト/IP アドレス

|  種別 | 使用した値 | 出典 |
|-------|-----------|------|
| ドメイン | `example.com`, `example.internal` | RFC 2606 / 一般的な internal 慣習 |
| IPv4 | `192.0.2.1`, `203.0.113.1` | RFC 5737 (TEST-NET) |
| IPv4 (internal) | `192.168.99.1/24` | RFC 1918 (private) |
| メール | `admin@example.com` | RFC 2606 |

これらは **インターネット上では絶対にルーティングされません** (TEST-NET) または **複数組織で共有可能なプライベート空間** (RFC 1918) です。
