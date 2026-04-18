---
description: ペンテストエンゲージメントのスコーピングと初期化
allowed-tools: Bash, Read, Write, Glob
---

# /scope コマンド

$ARGUMENTS をエンゲージメントIDとして、新規ペンテストエンゲージメントを初期化します。

## 使用方法

```
/scope <engagement_id> <engagement_type> <target>
```

- engagement_id: エンゲージメントID (例: ENG-001)
- engagement_type: external | internal | web_app | api | mobile | cloud | full_scope
- target: 主要ターゲット (ドメインまたはIPレンジ)

## 実行手順

1. 引数を解析する
2. `scripts/tracker/init_engagement.sh` を実行してエンゲージメントを初期化
3. スコープ定義を表示して確認を求める
4. 認可確認チェックリストを表示する

## 変数定義

```bash
ARGS=($ARGUMENTS)
ENGAGEMENT_ID="${ARGS[0]:-}"
ENGAGEMENT_TYPE="${ARGS[1]:-external}"
TARGET="${ARGS[2]:-}"
```

## 初期化

```bash
bash scripts/tracker/init_engagement.sh "$ENGAGEMENT_ID" "$ENGAGEMENT_TYPE" "$TARGET"
```

## 認可確認チェックリスト

初期化後、以下のチェックリストを表示する:

- [ ] クライアントからの書面による承認を受領済み
- [ ] テスト対象のスコープをクライアントと確認済み
- [ ] Rules of Engagement (RoE) を定義済み
- [ ] 緊急連絡先を設定済み
- [ ] テスト時間帯をクライアントと合意済み
- [ ] テスト用アカウント/クレデンシャルを受領済み
- [ ] 除外対象（本番DB等）を確認済み

## 出力

エンゲージメント情報とスコープのサマリーを表示する。
`workspace/engagements/<engagement_id>/engagement.json` の内容を整形表示。
